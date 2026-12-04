//! The lookup client: request, response parsing, error mapping and caching.

use crate::config::MispConfig;
use crate::indicator::{Indicator, IndicatorType};
use crate::transport::{Transport, TransportError};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

/// One enrichment record, shaped like the draft `enrichments` table
/// (docs/reference/data-model.md) minus `id` and `event_id`, which persistence
/// assigns when it attaches the record to an event.
///
/// It has no evidence type, risk or confidence on purpose: MISP is context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Enrichment {
    pub indicator: String,
    pub indicator_type: IndicatorType,
    pub provider: &'static str,
    pub matched: bool,
    pub misp_event_ids: Vec<String>,
    pub tags: Vec<String>,
    pub looked_up_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Source details for each matching MISP attribute, for display beside the
/// evidence. Not a column in the draft data model; held here until Kishanth
/// decides whether to store it (see dharshan-integration-contracts.md).
/// All strings come from MISP and must be rendered as text, never as HTML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MispAttributeMatch {
    pub attribute_id: Option<String>,
    pub event_id: String,
    pub attribute_type: Option<String>,
    pub category: Option<String>,
    pub to_ids: Option<bool>,
    pub event_info: Option<String>,
    pub org: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LookupResult {
    pub enrichment: Enrichment,
    pub matches: Vec<MispAttributeMatch>,
    /// True when served from the cache: `looked_up_at` is then the time of the
    /// original lookup, not now.
    pub from_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MispError {
    #[error("MISP rejected the API key (HTTP {0})")]
    Unauthorized(u16),
    #[error("MISP rate limit reached (HTTP 429){}", .retry_after_secs.map(|s| format!("; retry after {s}s")).unwrap_or_default())]
    RateLimited { retry_after_secs: Option<u64> },
    #[error("MISP timed out")]
    Timeout,
    #[error("MISP unavailable (HTTP {0})")]
    Unavailable(u16),
    #[error("unexpected HTTP status {0} from MISP")]
    UnexpectedStatus(u16),
    #[error("malformed MISP reply: {0}")]
    MalformedResponse(String),
    #[error("{0}")]
    Transport(TransportError),
}

type Clock = Box<dyn Fn() -> DateTime<Utc> + Send + Sync>;

pub struct MispClient<T: Transport> {
    cfg: MispConfig,
    transport: T,
    cache: Mutex<HashMap<Indicator, (DateTime<Utc>, LookupResult)>>,
    clock: Clock,
}

impl<T: Transport> MispClient<T> {
    pub fn new(cfg: MispConfig, transport: T) -> Self {
        Self::with_clock(cfg, transport, Box::new(Utc::now))
    }

    pub fn with_clock(cfg: MispConfig, transport: T, clock: Clock) -> Self {
        Self {
            cfg,
            transport,
            cache: Mutex::new(HashMap::new()),
            clock,
        }
    }

    /// Look an indicator up in the team's own MISP. Never sends anything else
    /// anywhere (docs/sensors/misp.md: never send lab indicators to third parties).
    pub fn lookup(&self, indicator: &Indicator) -> Result<LookupResult, MispError> {
        let now = (self.clock)();
        if let Some(hit) = self.cached(indicator, now) {
            return Ok(hit);
        }

        let body =
            json!({ "returnFormat": "json", "value": indicator.value(), "limit": self.cfg.limit });
        let reply = self
            .transport
            .post_json(
                &self.cfg.rest_search_url(),
                self.cfg.api_key.expose(),
                &body,
            )
            .map_err(|e| match e {
                TransportError::Timeout => MispError::Timeout,
                other => MispError::Transport(other),
            })?;
        match reply.status {
            200 => {}
            401 | 403 => return Err(MispError::Unauthorized(reply.status)),
            429 => {
                return Err(MispError::RateLimited {
                    retry_after_secs: reply.retry_after_secs,
                });
            }
            500..=599 => return Err(MispError::Unavailable(reply.status)),
            s => return Err(MispError::UnexpectedStatus(s)),
        }

        let matches = parse_attributes(&reply.body, indicator)?;
        let misp_event_ids: Vec<String> = matches
            .iter()
            .map(|m| m.event_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let tags: Vec<String> = matches
            .iter()
            .flat_map(|m| m.tags.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let expires = now + chrono::Duration::from_std(self.cfg.cache_ttl).unwrap_or_default();
        let result = LookupResult {
            enrichment: Enrichment {
                indicator: indicator.value().to_string(),
                indicator_type: indicator.kind(),
                provider: "misp",
                matched: !matches.is_empty(),
                misp_event_ids,
                tags,
                looked_up_at: now,
                expires_at: expires,
            },
            matches,
            from_cache: false,
        };
        // Only successful lookups are cached; failures are retried next time.
        if let Ok(mut c) = self.cache.lock() {
            c.insert(indicator.clone(), (expires, result.clone()));
        }
        Ok(result)
    }

    fn cached(&self, indicator: &Indicator, now: DateTime<Utc>) -> Option<LookupResult> {
        let mut cache = self.cache.lock().ok()?;
        match cache.get(indicator) {
            Some((expires, r)) if *expires > now => Some(LookupResult {
                from_cache: true,
                ..r.clone()
            }),
            Some(_) => {
                cache.remove(indicator);
                None
            }
            None => None,
        }
    }
}

/// Parse a `restSearch` JSON reply: `{"response": {"Attribute": [...]}}`.
/// Attributes whose value does not actually refer to the indicator are dropped,
/// so a loose server-side match never shows up as context.
fn parse_attributes(
    body: &str,
    indicator: &Indicator,
) -> Result<Vec<MispAttributeMatch>, MispError> {
    let malformed = |m: &str| MispError::MalformedResponse(m.to_string());
    let v: Value =
        serde_json::from_str(body).map_err(|e| malformed(&format!("invalid JSON: {e}")))?;
    let response = v
        .get("response")
        .ok_or_else(|| malformed("no \"response\" key"))?;
    let attrs = match response {
        Value::Object(o) => match o.get("Attribute") {
            Some(Value::Array(a)) => a.as_slice(),
            None => &[],
            Some(_) => return Err(malformed("\"Attribute\" is not an array")),
        },
        // Some MISP versions answer an empty search with "response": [].
        Value::Array(a) if a.is_empty() => &[],
        _ => return Err(malformed("\"response\" is not an object")),
    };

    let mut out = Vec::new();
    for a in attrs {
        let a = a
            .as_object()
            .ok_or_else(|| malformed("attribute is not an object"))?;
        let Some(value) = a.get("value").and_then(Value::as_str) else {
            return Err(malformed("attribute has no string value"));
        };
        if !indicator.matches_attribute_value(value) {
            continue;
        }
        let event_id =
            id_string(a.get("event_id")).ok_or_else(|| malformed("attribute has no event_id"))?;
        let event = a.get("Event").and_then(Value::as_object);
        out.push(MispAttributeMatch {
            attribute_id: id_string(a.get("id")),
            event_id,
            attribute_type: str_of(a, "type"),
            category: str_of(a, "category"),
            to_ids: a.get("to_ids").and_then(Value::as_bool),
            event_info: event.and_then(|e| str_of(e, "info")),
            org: event
                .and_then(|e| e.get("Orgc"))
                .and_then(Value::as_object)
                .and_then(|o| str_of(o, "name")),
            tags: a
                .get("Tag")
                .and_then(Value::as_array)
                .map(|ts| {
                    ts.iter()
                        .filter_map(|t| t.get("name")?.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        });
    }
    Ok(out)
}

fn str_of(m: &Map<String, Value>, k: &str) -> Option<String> {
    m.get(k).and_then(Value::as_str).map(str::to_string)
}

fn id_string(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
