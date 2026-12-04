//! Suricata EVE JSON → PHANTOM schema v1, via `phantom_ingestion::Adapter`.
//!
//! | EVE `event_type`            | Result                                                   |
//! |-----------------------------|----------------------------------------------------------|
//! | `alert`                     | `ids_alert` (observed: the rule fired)                   |
//! | `flow`                      | `network_flow`                                           |
//! | `dns`, `http`, `tls`, `ssh` | `protocol_record`, `data.protocol` set                   |
//! | `anomaly`                   | `protocol_record`, `data.protocol = "anomaly"`           |
//! | `stats`                     | no event (`Ok(vec![])`); health via `observe_health`     |
//! | anything else               | quarantined: not enabled in PHANTOM's eve-log config     |
//!
//! Dedup keys use `phantom_domain::fingerprint`:
//! alert `[flow_id, signature_id, timestamp]`, flow `[flow_id, "flow"]`, everything
//! else (and alerts without `flow_id`) the canonical JSON of the record.
//!
//! The rule name is Suricata's (or the rule author's) interpretation and is kept
//! verbatim in `rule.name`. Oversized `data` is not truncated: the pipeline's
//! `NormalizedEvent::validate` quarantines the record and the raw line is kept.

use phantom_domain::fingerprint::{dedup_key, dedup_key_from_record};
use phantom_domain::{EventType, EvidenceType, NetworkInfo, NormalizedEvent, RuleInfo, SensorKind};
use phantom_ingestion::{Adapter, HealthObservation, NormalizeError, RawRecord};
use phantom_sensor_util::fields::*;
use phantom_sensor_util::time::parse_sensor_time;
use serde_json::{Map, Value, json};

pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
const PROTOCOLS: [&str; 5] = ["dns", "http", "tls", "ssh", "anomaly"];

#[derive(Debug, Clone, Copy, Default)]
pub struct SuricataAdapter;

impl Adapter for SuricataAdapter {
    fn sensor(&self) -> SensorKind {
        SensorKind::Suricata
    }

    fn version(&self) -> &'static str {
        ADAPTER_VERSION
    }

    fn normalize(&self, record: &RawRecord<'_>) -> Result<Vec<NormalizedEvent>, NormalizeError> {
        let rec = as_object(record.payload)?;
        let eve_type = req_str(rec, "event_type")?;
        let ts_raw = req_str(rec, "timestamp")?;
        let timestamp = parse_sensor_time("timestamp", ts_raw)?;
        if eve_type == "stats" {
            req_obj(rec, "stats")?; // a stats line without stats is malformed
            return Ok(vec![]);
        }

        let network = NetworkInfo {
            src_ip: opt_ip(rec, "src_ip")?,
            src_port: opt_port(rec, "src_port")?,
            dst_ip: opt_ip(rec, "dest_ip")?,
            dst_port: opt_port(rec, "dest_port")?,
            proto: opt_str(rec, "proto")?.map(str::to_ascii_lowercase),
            community_id: opt_str(rec, "community_id")?.map(str::to_owned),
        };
        let flow_id = opt_u64(rec, "flow_id")?;
        let mut data = Map::new();
        if let Some(f) = flow_id {
            // The schema's network object has no flow_id field.
            data.insert("flow_id".into(), json!(f));
        }
        for k in ["app_proto", "in_iface", "tx_id", "direction"] {
            copy_if_present(rec, k, &mut data);
        }

        let (event_type, rule, key) = match eve_type {
            "alert" => {
                let alert = req_obj(rec, "alert")?;
                let sid = opt_u64(alert, "signature_id")?
                    .ok_or(NormalizeError::MissingField("alert.signature_id"))?;
                let signature = opt_str(alert, "signature")?
                    .ok_or(NormalizeError::MissingField("alert.signature"))?;
                let severity = opt_u64(alert, "severity")?;
                for k in ["gid", "category", "action", "metadata"] {
                    if let Some(v) = alert.get(k).filter(|v| !v.is_null()) {
                        data.insert(format!("alert_{k}"), v.clone());
                    }
                }
                if severity.is_some() {
                    data.insert("severity_scale".into(), json!("suricata: 1 is highest"));
                }
                let rule = RuleInfo {
                    id: Some(sid.to_string()),
                    name: Some(signature.to_owned()),
                    version: opt_u64(alert, "rev")?.map(|r| r.to_string()),
                    severity: severity.map(|s| s.to_string()),
                    author_source: None,
                };
                let key = match flow_id {
                    Some(f) => dedup_key(
                        SensorKind::Suricata,
                        &[&f.to_string(), &sid.to_string(), ts_raw],
                    ),
                    None => dedup_key_from_record(SensorKind::Suricata, record.payload),
                };
                (EventType::IdsAlert, Some(rule), key)
            }
            "flow" => {
                let flow = req_obj(rec, "flow")?;
                let f = flow_id.ok_or(NormalizeError::MissingField("flow_id"))?;
                data.insert("flow".into(), Value::Object(flow.clone()));
                (
                    EventType::NetworkFlow,
                    None,
                    dedup_key(SensorKind::Suricata, &[&f.to_string(), "flow"]),
                )
            }
            t if PROTOCOLS.contains(&t) => {
                let body = rec
                    .get(t)
                    .and_then(Value::as_object)
                    .ok_or(NormalizeError::MissingField("protocol object"))?;
                data.insert("protocol".into(), json!(t));
                data.insert(t.to_owned(), Value::Object(body.clone()));
                (
                    EventType::ProtocolRecord,
                    None,
                    dedup_key_from_record(SensorKind::Suricata, record.payload),
                )
            }
            other => {
                return Err(NormalizeError::Unsupported(format!(
                    "Suricata event_type {other:?} is not enabled in PHANTOM's eve-log config"
                )));
            }
        };

        Ok(vec![NormalizedEvent {
            timestamp,
            source_time_raw: ts_raw.to_owned(),
            event_type,
            evidence_type: EvidenceType::Observed,
            asset_id: None,
            session_id: None,
            command_id: None,
            network: (network != NetworkInfo::default()).then_some(network),
            process: None,
            rule,
            data,
            quality: Map::new(),
            dedup_key: key,
        }])
    }

    /// `stats` lines: capture drops mean missing evidence, so drops > 0 is degraded.
    fn observe_health(&self, record: &RawRecord<'_>) -> Option<HealthObservation> {
        let rec = record.payload.as_object()?;
        if rec.get("event_type")?.as_str()? != "stats" {
            return None;
        }
        let observed_at = parse_sensor_time("timestamp", rec.get("timestamp")?.as_str()?).ok()?;
        let stats = rec.get("stats")?.as_object()?;
        let capture = stats.get("capture").and_then(Value::as_object);
        let capture_drops = capture
            .and_then(|c| c.get("kernel_drops"))
            .and_then(Value::as_u64);
        let mut details = Map::new();
        copy_if_present(stats, "uptime", &mut details);
        if let Some(c) = capture {
            copy_if_present(c, "kernel_packets", &mut details);
        }
        Some(HealthObservation {
            observed_at,
            capture_drops,
            degraded: capture_drops.is_some_and(|d| d > 0),
            details,
        })
    }
}
