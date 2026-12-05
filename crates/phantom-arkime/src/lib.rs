//! Arkime investigation links for PHANTOM.
//!
//! PHANTOM stores *links*, never packets (architecture §4, docs/sensors/arkime.md).
//! A link is built from a flow's Community ID and a time range, because that is
//! what `pcap_refs` holds (docs/reference/data-model.md); PHANTOM does not
//! store Arkime's own session IDs.
//!
//! Link format, from docs/sensors/arkime.md:
//! `<base>/sessions?expression=communityId == "<id>"&startTime=<epoch>&stopTime=<epoch>`
//!
//! *Verify* the `communityId` field name and the time parameters against the
//! deployed Arkime version (the doc marks them unverified). This crate calls
//! no Arkime API, and a link may find nothing if capture was down or the PCAP
//! was already deleted: callers must say "packets may not be available".
//! A link is a pointer for an analyst, never a verdict on the traffic.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use url::Url;

pub const ENV_BASE_URL: &str = "PHANTOM_ARKIME_BASE_URL";
pub const ENV_WINDOW_SECS: &str = "PHANTOM_ARKIME_WINDOW_SECS";
pub const ENV_NODE: &str = "PHANTOM_ARKIME_NODE";
/// How long Arkime keeps PCAP and sessions (hours). Optional: unset means PHANTOM
/// cannot tell whether old packets still exist, and says so.
pub const ENV_RETENTION_HOURS: &str = "PHANTOM_ARKIME_RETENTION_HOURS";

/// Default half-width of the window around an event (the doc says "a small
/// window"; this value is Dharshan's choice, configurable).
pub const DEFAULT_WINDOW_SECS: i64 = 60;
/// Longest time range a link may cover.
pub const MAX_RANGE_SECS: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("{0} is not set")]
    MissingConfig(&'static str),
    #[error("invalid Arkime base URL: {0}")]
    InvalidBaseUrl(String),
    #[error("invalid Community ID {0:?}: expected \"1:\" followed by 28 base64 characters")]
    InvalidCommunityId(String),
    #[error("invalid time range: {0}")]
    InvalidRange(String),
    #[error("invalid {name}: {reason}")]
    InvalidSetting { name: &'static str, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArkimeConfig {
    base_url: Url,
    pub window: Duration,
    pub node: Option<String>,
    /// Arkime's PCAP/session retention, if the operator states it.
    pub retention: Option<Duration>,
}

impl ArkimeConfig {
    pub fn new(base_url: &str) -> Result<Self, LinkError> {
        Ok(Self {
            base_url: validate_base_url(base_url)?,
            window: Duration::seconds(DEFAULT_WINDOW_SECS),
            node: None,
            retention: None,
        })
    }

    pub fn from_env() -> Result<Self, LinkError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, LinkError> {
        let base = get(ENV_BASE_URL)
            .filter(|s| !s.is_empty())
            .ok_or(LinkError::MissingConfig(ENV_BASE_URL))?;
        let mut cfg = Self::new(&base)?;
        if let Some(w) = get(ENV_WINDOW_SECS) {
            let secs = w
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|s| (1..=3600).contains(s))
                .ok_or_else(|| LinkError::InvalidSetting {
                    name: ENV_WINDOW_SECS,
                    reason: "must be an integer from 1 to 3600".into(),
                })?;
            cfg.window = Duration::seconds(secs);
        }
        if let Some(n) = get(ENV_NODE).filter(|s| !s.is_empty()) {
            if !n
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                || n.len() > 64
            {
                return Err(LinkError::InvalidSetting {
                    name: ENV_NODE,
                    reason: "use 1-64 of [A-Za-z0-9._-]".into(),
                });
            }
            cfg.node = Some(n);
        }
        if let Some(h) = get(ENV_RETENTION_HOURS).filter(|s| !s.trim().is_empty()) {
            let hours = h
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|h| (1..=24 * 3650).contains(h))
                .ok_or_else(|| LinkError::InvalidSetting {
                    name: ENV_RETENTION_HOURS,
                    reason: "must be an integer number of hours from 1 to 87600".into(),
                })?;
            cfg.retention = Some(Duration::hours(hours));
        }
        Ok(cfg)
    }

    pub fn base_url(&self) -> &str {
        self.base_url.as_str()
    }
}

/// A `pcap_refs` row as the draft data model describes it, minus `id` and
/// `created_at`, which persistence assigns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PcapRef {
    pub community_id: String,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub arkime_node: Option<String>,
}

/// Build the `pcap_refs` row for a network event: event time ± the window
/// (docs/sensors/arkime.md, "PHANTOM integration").
pub fn pcap_ref_for_event(
    cfg: &ArkimeConfig,
    community_id: &str,
    event_time: DateTime<Utc>,
) -> Result<PcapRef, LinkError> {
    validate_community_id(community_id)?;
    Ok(PcapRef {
        community_id: community_id.to_string(),
        start_time: event_time - cfg.window,
        end_time: event_time + cfg.window,
        arkime_node: cfg.node.clone(),
    })
}

/// Build the viewer link for a flow. The URL never carries credentials:
/// the base URL is rejected if it has any, and the analyst logs in to Arkime.
pub fn session_link(
    cfg: &ArkimeConfig,
    community_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<String, LinkError> {
    validate_community_id(community_id)?;
    if end < start {
        return Err(LinkError::InvalidRange("end is before start".into()));
    }
    if (end - start).num_seconds() > MAX_RANGE_SECS {
        return Err(LinkError::InvalidRange(format!(
            "longer than {MAX_RANGE_SECS} seconds"
        )));
    }
    // Round outwards so the whole range is covered at second resolution.
    let start_epoch = start.timestamp();
    let stop_epoch = if end.timestamp_subsec_nanos() > 0 {
        end.timestamp() + 1
    } else {
        end.timestamp()
    };
    let expression = format!("communityId == \"{community_id}\"");
    let mut base = cfg.base_url.as_str().to_string();
    if !base.ends_with('/') {
        base.push('/');
    }
    Ok(format!(
        "{base}sessions?expression={}&startTime={start_epoch}&stopTime={stop_epoch}",
        percent_encode(&expression)
    ))
}

/// Link for a stored `pcap_refs` row.
pub fn link_for_ref(cfg: &ArkimeConfig, r: &PcapRef) -> Result<String, LinkError> {
    session_link(cfg, &r.community_id, r.start_time, r.end_time)
}

/// Whether the packets behind a reference can be expected in Arkime. PHANTOM never
/// asks Arkime (it stores links only), so this is an expectation from time and the
/// stated retention, never a promise: capture may have been down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefAvailability {
    /// The window has not closed yet; the session may still be growing or unindexed.
    Pending,
    /// Within the stated retention: packets should exist if capture was running.
    Retained,
    /// Older than the stated retention: Arkime has probably deleted the packets.
    PossiblyExpired,
    /// No retention stated: nothing can be said about old packets.
    Unknown,
}

impl RefAvailability {
    /// Analyst-facing wording ("packets may not be available", docs/sensors/arkime.md).
    pub fn note(self) -> &'static str {
        match self {
            RefAvailability::Pending => {
                "capture window still open; the session may not be indexed yet"
            }
            RefAvailability::Retained => {
                "packets should be in Arkime if capture was running; they may still be missing"
            }
            RefAvailability::PossiblyExpired => {
                "older than Arkime's retention; packets have probably been deleted"
            }
            RefAvailability::Unknown => "packets may not be available",
        }
    }
}

/// Classifies a stored reference at `now`.
pub fn availability(cfg: &ArkimeConfig, r: &PcapRef, now: DateTime<Utc>) -> RefAvailability {
    if r.end_time > now {
        return RefAvailability::Pending;
    }
    match cfg.retention {
        None => RefAvailability::Unknown,
        // The oldest packet the link asks for decides.
        Some(keep) if now - r.start_time > keep => RefAvailability::PossiblyExpired,
        Some(_) => RefAvailability::Retained,
    }
}

/// Community ID v1: `1:` + base64 of a 20-byte SHA-1 (28 characters, one `=`).
pub fn validate_community_id(id: &str) -> Result<(), LinkError> {
    let bad = || LinkError::InvalidCommunityId(id.chars().take(80).collect());
    let b64 = id.strip_prefix("1:").ok_or_else(bad)?;
    let body_ok = b64.len() == 28
        && b64.ends_with('=')
        && !b64[..27].contains('=')
        && b64[..27]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/');
    if body_ok { Ok(()) } else { Err(bad()) }
}

/// RFC 3986 percent-encoding: everything except unreserved characters.
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn validate_base_url(s: &str) -> Result<Url, LinkError> {
    let bad = |r: &str| LinkError::InvalidBaseUrl(r.to_string());
    let url = Url::parse(s).map_err(|e| bad(&e.to_string()))?;
    // The Arkime viewer serves plain HTTP by default; both are allowed because
    // the link carries no secret. Prefer https where the viewer has a certificate.
    if !matches!(url.scheme(), "http" | "https") {
        return Err(bad("scheme must be http or https"));
    }
    if url.host_str().is_none() {
        return Err(bad("no host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(bad(
            "must not contain a query or fragment (tokens must never go in links)",
        ));
    }
    Ok(url)
}
