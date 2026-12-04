//! MISP enrichment and Arkime references (Dharshan). REVIEW(Kishanth): new worker step.
//!
//! Both are context around evidence, never evidence:
//! * MISP results go to `enrichments`, referencing an event. They create no event,
//!   open no investigation, and are not read by risk rules or the controller.
//! * Arkime references go to `pcap_refs` only when an Arkime base URL is configured,
//!   so PHANTOM never implies packet captures exist where no Arkime is deployed.
//!
//! Both steps are opt-in (`PHANTOM_MISP_URL`, `PHANTOM_ARKIME_BASE_URL`) and never
//! fail a tick: a lookup failure records nothing, logs, and backs off.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use phantom_arkime::{ArkimeConfig, pcap_ref_for_event};
use phantom_domain::CanonicalEvent;
use phantom_misp::{
    Indicator, IndicatorType, LookupResult, LookupScope, MispClient, MispError, Transport,
};
use phantom_storage::PgPool;
use phantom_storage::events::{self, NewEnrichment};
use serde_json::Value;
use tracing::{info, warn};

use crate::WorkerError;

/// Events older than this are not enriched on a (re)start.
const LOOKBACK_HOURS: i64 = 24;
const EVENTS_PER_TICK: i64 = 50;
const LOOKUPS_PER_TICK: usize = 20;
const INDICATORS_PER_EVENT: usize = 4;
const BACKOFF_SECS: i64 = 60;

/// One indicator lookup. Implemented by the MISP client; tests use a mock.
pub trait Enricher: Send + Sync {
    fn lookup(&self, indicator: &Indicator) -> Result<LookupResult, MispError>;
}

impl<T: Transport + Send + Sync> Enricher for MispClient<T> {
    fn lookup(&self, indicator: &Indicator) -> Result<LookupResult, MispError> {
        MispClient::lookup(self, indicator)
    }
}

type Keyset = Option<(DateTime<Utc>, String)>;

#[derive(Default)]
pub struct IntelState {
    misp: Option<Arc<dyn Enricher>>,
    /// What may be sent to MISP (lab-internal indicators never are).
    scope: LookupScope,
    arkime: Option<ArkimeConfig>,
    misp_cursor: Mutex<Keyset>,
    arkime_cursor: Mutex<Keyset>,
    backoff_until: Mutex<Option<DateTime<Utc>>>,
}

impl IntelState {
    pub fn new(misp: Option<Arc<dyn Enricher>>, arkime: Option<ArkimeConfig>) -> Self {
        Self {
            misp,
            arkime,
            ..Default::default()
        }
    }

    /// Adds the lab's own networks and domain suffixes to the built-in exclusions.
    pub fn with_scope(mut self, scope: LookupScope) -> Self {
        self.scope = scope;
        self
    }

    /// From the environment. Unset = disabled. Set but invalid = error (refuse to start).
    pub fn from_env() -> Result<Self, String> {
        let misp: Option<Arc<dyn Enricher>> = match std::env::var("PHANTOM_MISP_URL") {
            Err(_) => None,
            Ok(_) => {
                let cfg = phantom_misp::MispConfig::from_env().map_err(|e| format!("MISP: {e}"))?;
                let transport =
                    phantom_misp::UreqTransport::new(&cfg).map_err(|e| format!("MISP: {e}"))?;
                Some(Arc::new(MispClient::new(cfg, transport)))
            }
        };
        let arkime = match std::env::var(phantom_arkime::ENV_BASE_URL) {
            Err(_) => None,
            Ok(_) => Some(ArkimeConfig::from_env().map_err(|e| format!("Arkime: {e}"))?),
        };
        let scope = LookupScope::from_env().map_err(|e| format!("MISP: {e}"))?;
        Ok(Self::new(misp, arkime).with_scope(scope))
    }

    pub fn misp_enabled(&self) -> bool {
        self.misp.is_some()
    }

    pub fn arkime_enabled(&self) -> bool {
        self.arkime.is_some()
    }
}

fn get<T: Clone>(m: &Mutex<T>) -> T {
    match m.lock() {
        Ok(g) => g.clone(),
        Err(p) => p.into_inner().clone(),
    }
}

fn set<T>(m: &Mutex<T>, v: T) {
    match m.lock() {
        Ok(mut g) => *g = v,
        Err(p) => *p.into_inner() = v,
    }
}

/// Public addresses only: lab-internal and special-purpose addresses are not
/// threat intelligence and would only leak lab layout into lookups. The lab's own
/// public ranges are excluded too when listed in `PHANTOM_MISP_INTERNAL_CIDRS`.
pub fn is_lookup_worthy(ip: IpAddr) -> bool {
    phantom_misp::scope::is_public_ip(ip)
}

/// Indicators worth looking up for one event under the built-in scope.
pub fn indicators(e: &CanonicalEvent) -> Vec<Indicator> {
    indicators_in(e, &LookupScope::default())
}

/// Indicators worth looking up for one event, de-duplicated, at most a few.
/// Anything `scope` does not allow is dropped here, before a request exists.
pub fn indicators_in(e: &CanonicalEvent, scope: &LookupScope) -> Vec<Indicator> {
    let mut out: Vec<Indicator> = Vec::new();
    let mut push = |i: Indicator| {
        if scope.allows(&i) && !out.contains(&i) && out.len() < INDICATORS_PER_EVENT {
            out.push(i);
        }
    };
    if let Some(n) = &e.network {
        for ip in [&n.dst_ip, &n.src_ip].into_iter().flatten() {
            if let Ok(addr) = ip.parse::<IpAddr>()
                && is_lookup_worthy(addr)
                && let Ok(i) = Indicator::new(IndicatorType::Ip, ip)
            {
                push(i);
            }
        }
    }
    let names: Vec<&str> = match e.data.get("protocol").and_then(Value::as_str) {
        Some("dns") => e.data["dns"]
            .get("queries")
            .and_then(Value::as_array)
            .map(|q| {
                q.iter()
                    .filter_map(|x| x.get("rrname").and_then(Value::as_str))
                    .collect()
            })
            .or_else(|| {
                e.data["dns"]
                    .get("rrname")
                    .and_then(Value::as_str)
                    .map(|s| vec![s])
            })
            .unwrap_or_default(),
        Some("http") => e.data["http"]
            .get("hostname")
            .and_then(Value::as_str)
            .into_iter()
            .collect(),
        Some("tls") => e.data["tls"]
            .get("sni")
            .and_then(Value::as_str)
            .into_iter()
            .collect(),
        _ => vec![],
    };
    for n in names {
        if let Ok(i) = Indicator::new(IndicatorType::Domain, n) {
            push(i);
        }
    }
    // File-integrity changes: the new content's hash (strongest available only,
    // one lookup per file). Wazuh's syscheck block is kept verbatim in data.
    if let Some(sc) = e.data.get("syscheck") {
        for (field, kind) in [
            ("sha256_after", IndicatorType::Sha256),
            ("sha1_after", IndicatorType::Sha1),
            ("md5_after", IndicatorType::Md5),
        ] {
            if let Some(Ok(i)) = sc
                .get(field)
                .and_then(Value::as_str)
                .map(|h| Indicator::new(kind, h))
            {
                push(i);
                break;
            }
        }
    }
    out
}

/// Looks up new events' indicators and stores the results. Returns rows written.
pub async fn enrich(
    pool: &PgPool,
    state: &IntelState,
    now: DateTime<Utc>,
) -> Result<usize, WorkerError> {
    let Some(misp) = state.misp.clone() else {
        return Ok(0);
    };
    if get(&state.backoff_until).is_some_and(|t| now < t) {
        return Ok(0);
    }
    let since = now - Duration::hours(LOOKBACK_HOURS);
    let batch =
        events::enrichment_candidates(pool, get(&state.misp_cursor), since, EVENTS_PER_TICK)
            .await?;
    let (mut written, mut lookups) = (0usize, 0usize);
    for e in &batch {
        for ind in indicators_in(e, &state.scope) {
            if lookups >= LOOKUPS_PER_TICK {
                return Ok(written); // cursor not advanced past `e`: resume here next tick
            }
            lookups += 1;
            let client = Arc::clone(&misp);
            let i2 = ind.clone();
            let result = tokio::task::spawn_blocking(move || client.lookup(&i2)).await?;
            match result {
                Ok(r) => {
                    let en = &r.enrichment;
                    let row = NewEnrichment {
                        event_id: &e.id,
                        indicator: &en.indicator,
                        indicator_type: &en.indicator_type.to_string(),
                        matched: en.matched,
                        misp_event_ids: &en.misp_event_ids,
                        tags: &en.tags,
                        looked_up_at: en.looked_up_at,
                        expires_at: Some(en.expires_at),
                    };
                    if events::insert_enrichment(pool, &row).await? {
                        written += 1;
                    }
                }
                Err(err) => {
                    let wait = match &err {
                        MispError::RateLimited {
                            retry_after_secs: Some(s),
                        } => i64::try_from(*s).unwrap_or(BACKOFF_SECS).clamp(1, 3600),
                        _ => BACKOFF_SECS,
                    };
                    warn!(error = %err, indicator = ind.value(), backoff_secs = wait, "MISP lookup failed; no enrichment recorded");
                    set(&state.backoff_until, Some(now + Duration::seconds(wait)));
                    return Ok(written); // retry this event after the backoff
                }
            }
        }
        set(&state.misp_cursor, Some((e.ingested_at, e.id.clone())));
    }
    if written > 0 {
        info!(written, "MISP enrichments recorded");
    }
    Ok(written)
}

/// Records Arkime references for new events that carry a Community ID.
pub async fn record_pcap_refs(
    pool: &PgPool,
    state: &IntelState,
    now: DateTime<Utc>,
) -> Result<usize, WorkerError> {
    let Some(cfg) = &state.arkime else {
        return Ok(0);
    };
    let since = now - Duration::hours(LOOKBACK_HOURS);
    let batch =
        events::enrichment_candidates(pool, get(&state.arkime_cursor), since, EVENTS_PER_TICK * 10)
            .await?;
    let mut n = 0;
    for e in &batch {
        if let Some(cid) = e.community_id() {
            match pcap_ref_for_event(cfg, cid, e.timestamp) {
                Ok(r) => {
                    events::upsert_pcap_ref(
                        pool,
                        &r.community_id,
                        r.start_time,
                        r.end_time,
                        r.arkime_node.as_deref(),
                    )
                    .await?;
                    n += 1;
                }
                Err(err) => {
                    warn!(event = %e.id, error = %err, "no Arkime reference for this event")
                }
            }
        }
        set(&state.arkime_cursor, Some((e.ingested_at, e.id.clone())));
    }
    Ok(n)
}
