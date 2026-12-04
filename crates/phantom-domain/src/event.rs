//! Canonical event model (schema v1). See `docs/reference/event-schema.md`.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::ValidationError;

pub const SCHEMA_VERSION: &str = "1.0";

/// Largest serialized `data` object accepted on one event.
pub const MAX_DATA_BYTES: usize = 64 * 1024;
/// Largest identifier-like string field (IDs, names, keys).
pub const MAX_ID_LEN: usize = 512;

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = ValidationError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok($name::$variant),)+
                    other => Err(ValidationError::UnknownValue {
                        field: stringify!($name),
                        value: other.to_owned(),
                    }),
                }
            }
        }
    };
}

string_enum!(
    /// Sensors that produce events. MISP and Arkime are not here: they never produce events.
    SensorKind {
        Blackspider => "blackspider",
        Suricata => "suricata",
        Zeek => "zeek",
        Wazuh => "wazuh",
        Osquery => "osquery",
        Falco => "falco",
        Sysmon => "sysmon",
    }
);

string_enum!(
    /// Event type registry. Change only together with `docs/reference/event-schema.md`.
    EventType {
        AuthAttempt => "auth_attempt",
        SessionStart => "session_start",
        SessionEnd => "session_end",
        CommandObservation => "command_observation",
        CommandCompleted => "command_completed",
        NetworkAttempt => "network_attempt",
        FirewallBlock => "firewall_block",
        BehaviorDetection => "behavior_detection",
        TacticPrediction => "tactic_prediction",
        IdsAlert => "ids_alert",
        NetworkFlow => "network_flow",
        ProtocolRecord => "protocol_record",
        HostAlert => "host_alert",
        FileIntegrityChange => "file_integrity_change",
        HostState => "host_state",
        RuntimeAlert => "runtime_alert",
        ProcessStart => "process_start",
        ProcessEnd => "process_end",
        NetworkConnection => "network_connection",
    }
);

string_enum!(
    /// How an event relates to reality. `correlated` belongs to links, not events.
    EvidenceType {
        Observed => "observed",
        Inferred => "inferred",
        Predicted => "predicted",
    }
);

impl EventType {
    /// The only evidence type an event of this type may carry. Enforcing this keeps
    /// predictions from ever being stored as observations.
    pub fn required_evidence_type(self) -> EvidenceType {
        match self {
            EventType::TacticPrediction => EvidenceType::Predicted,
            EventType::BehaviorDetection => EvidenceType::Inferred,
            _ => EvidenceType::Observed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSource {
    pub sensor: SensorKind,
    pub sensor_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub raw_event_ref: String,
    pub adapter_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_offset: Option<u64>,
    pub dedup_key: String,
}

/// What an adapter produces: an event before PHANTOM assigns IDs and stores it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedEvent {
    pub timestamp: DateTime<Utc>,
    pub source_time_raw: String,
    pub event_type: EventType,
    pub evidence_type: EvidenceType,
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub command_id: Option<String>,
    #[serde(default)]
    pub network: Option<NetworkInfo>,
    #[serde(default)]
    pub process: Option<ProcessInfo>,
    #[serde(default)]
    pub rule: Option<RuleInfo>,
    #[serde(default)]
    pub data: Map<String, Value>,
    #[serde(default)]
    pub quality: Map<String, Value>,
    /// Built with [`crate::fingerprint::dedup_key`].
    pub dedup_key: String,
}

impl NormalizedEvent {
    /// Rejects events that would corrupt evidence semantics or exceed size limits.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let required = self.event_type.required_evidence_type();
        if self.evidence_type != required {
            return Err(ValidationError::EvidenceTypeMismatch {
                event_type: self.event_type,
                expected: required,
                actual: self.evidence_type,
            });
        }
        check_len("dedup_key", &self.dedup_key, 1)?;
        check_len("source_time_raw", &self.source_time_raw, 1)?;
        for (field, value) in [
            ("asset_id", &self.asset_id),
            ("session_id", &self.session_id),
            ("command_id", &self.command_id),
        ] {
            if let Some(v) = value {
                check_len(field, v, 1)?;
            }
        }
        if let Some(net) = &self.network {
            for (field, ip) in [("network.src_ip", &net.src_ip), ("network.dst_ip", &net.dst_ip)] {
                if let Some(ip) = ip {
                    IpAddr::from_str(ip).map_err(|_| ValidationError::InvalidIp {
                        field,
                        value: ip.clone(),
                    })?;
                }
            }
            if let Some(cid) = &net.community_id {
                check_len("network.community_id", cid, 1)?;
            }
        }
        let data_len = serde_json::to_vec(&self.data).map(|v| v.len()).unwrap_or(usize::MAX);
        if data_len > MAX_DATA_BYTES {
            return Err(ValidationError::TooLarge {
                field: "data",
                limit: MAX_DATA_BYTES,
                actual: data_len,
            });
        }
        Ok(())
    }
}

fn check_len(field: &'static str, value: &str, min: usize) -> Result<(), ValidationError> {
    let len = value.len();
    if len < min || len > MAX_ID_LEN {
        return Err(ValidationError::BadLength { field, len, max: MAX_ID_LEN });
    }
    Ok(())
}

/// Where an ingested record came from; supplied by the ingestion pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestOrigin {
    pub source: EventSource,
    pub raw_event_ref: String,
    pub adapter_version: String,
    pub source_file: Option<String>,
    pub source_offset: Option<u64>,
}

impl NormalizedEvent {
    /// Assigns storage identity and provenance. Call only after [`Self::validate`] passed.
    pub fn into_canonical(self, id: String, origin: IngestOrigin, ingested_at: DateTime<Utc>) -> CanonicalEvent {
        let IngestOrigin { source, raw_event_ref, adapter_version, source_file, source_offset } = origin;
        CanonicalEvent {
            id,
            schema_version: SCHEMA_VERSION.to_owned(),
            timestamp: self.timestamp,
            source_time_raw: self.source_time_raw,
            ingested_at,
            source,
            event_type: self.event_type,
            evidence_type: self.evidence_type,
            asset_id: self.asset_id,
            session_id: self.session_id,
            command_id: self.command_id,
            network: self.network,
            process: self.process,
            rule: self.rule,
            data: self.data,
            quality: self.quality,
            provenance: Provenance {
                raw_event_ref,
                adapter_version,
                source_file,
                source_offset,
                dedup_key: self.dedup_key,
            },
        }
    }
}

/// A stored event, as served by the API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalEvent {
    pub id: String,
    pub schema_version: String,
    pub timestamp: DateTime<Utc>,
    pub source_time_raw: String,
    pub ingested_at: DateTime<Utc>,
    pub source: EventSource,
    pub event_type: EventType,
    pub evidence_type: EvidenceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleInfo>,
    #[serde(default)]
    pub data: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub quality: Map<String, Value>,
    pub provenance: Provenance,
}

impl CanonicalEvent {
    pub fn community_id(&self) -> Option<&str> {
        self.network.as_ref().and_then(|n| n.community_id.as_deref())
    }

    pub fn has_quality_flags(&self) -> bool {
        !self.quality.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(event_type: EventType, evidence_type: EvidenceType) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: Utc::now(),
            source_time_raw: "2026-12-04T06:00:00Z".into(),
            event_type,
            evidence_type,
            asset_id: None,
            session_id: Some("s1".into()),
            command_id: None,
            network: None,
            process: None,
            rule: None,
            data: Map::new(),
            quality: Map::new(),
            dedup_key: "sha256:abc".into(),
        }
    }

    #[test]
    fn into_canonical_keeps_fields_and_sets_provenance() {
        let n = sample(EventType::CommandObservation, EvidenceType::Observed);
        let ts = n.timestamp;
        let src = EventSource { sensor: SensorKind::Blackspider, sensor_id: "bs-01".into() };
        let origin = IngestOrigin {
            source: src,
            raw_event_ref: "raw_1".into(),
            adapter_version: "1.0.0".into(),
            source_file: Some("f.jsonl".into()),
            source_offset: Some(7),
        };
        let c = n.into_canonical("evt_1".into(), origin, ts);
        assert_eq!(c.schema_version, SCHEMA_VERSION);
        assert_eq!(c.timestamp, ts);
        assert_eq!(c.session_id.as_deref(), Some("s1"));
        assert_eq!(c.provenance.raw_event_ref, "raw_1");
        assert_eq!(c.provenance.source_offset, Some(7));
        assert_eq!(c.provenance.dedup_key, "sha256:abc");
    }

    #[test]
    fn prediction_cannot_be_stored_as_observed() {
        let ev = sample(EventType::TacticPrediction, EvidenceType::Observed);
        assert!(matches!(ev.validate(), Err(ValidationError::EvidenceTypeMismatch { .. })));
    }

    #[test]
    fn observation_cannot_claim_to_be_predicted() {
        let ev = sample(EventType::CommandObservation, EvidenceType::Predicted);
        assert!(ev.validate().is_err());
    }

    #[test]
    fn valid_event_passes() {
        assert!(sample(EventType::CommandObservation, EvidenceType::Observed).validate().is_ok());
        assert!(sample(EventType::BehaviorDetection, EvidenceType::Inferred).validate().is_ok());
    }

    #[test]
    fn bad_ip_is_rejected() {
        let mut ev = sample(EventType::NetworkAttempt, EvidenceType::Observed);
        ev.network = Some(NetworkInfo { dst_ip: Some("not-an-ip".into()), ..Default::default() });
        assert!(matches!(ev.validate(), Err(ValidationError::InvalidIp { .. })));
    }

    #[test]
    fn oversized_data_is_rejected() {
        let mut ev = sample(EventType::HostState, EvidenceType::Observed);
        ev.data.insert("blob".into(), Value::String("x".repeat(MAX_DATA_BYTES + 1)));
        assert!(matches!(ev.validate(), Err(ValidationError::TooLarge { .. })));
    }

    #[test]
    fn enum_round_trips_through_text() {
        for t in EventType::ALL {
            assert_eq!(EventType::from_str(t.as_str()).ok(), Some(*t));
            let json = serde_json::to_string(t).ok();
            assert_eq!(json, Some(format!("\"{}\"", t.as_str())));
        }
        assert!(SensorKind::from_str("misp").is_err());
    }
}
