//! Zeek JSON logs -> PHANTOM schema v1, via `phantom_ingestion::Adapter`.
//!
//! | Zeek log           | Result                                                         |
//! |--------------------|----------------------------------------------------------------|
//! | `conn.log`         | `network_flow` (`observed`), dedup `[uid]`                     |
//! | `dns.log`          | `protocol_record` (`data.protocol = "dns"`), `[uid, "dns", ts]`|
//! | `http.log`         | `protocol_record` (`data.protocol = "http"`), `[uid, "http", ts]`|
//! | `ssl.log`          | `protocol_record` (`data.protocol = "tls"`), `[uid, "tls", ts]`|
//! | `ssh.log`          | `protocol_record` (`data.protocol = "ssh"`), `[uid, "ssh", ts]`; `auth_success` labeled heuristic |
//! | `notice.log`       | `ids_alert`, canonical JSON dedup                              |
//! | `capture_loss.log` | no event (`Ok(vec![])`); health via `observe_health`           |
//!
//! Reference: `docs/sensors/zeek.md` and `docs/reference/event-schema.md`.

use std::path::Path;

use chrono::{DateTime, Utc};
use phantom_domain::fingerprint::{dedup_key, dedup_key_from_record};
use phantom_domain::{EventType, EvidenceType, NetworkInfo, NormalizedEvent, RuleInfo, SensorKind};
use phantom_ingestion::adapter::{parse_timestamp, raw_time_text};
use phantom_ingestion::{Adapter, HealthObservation, NormalizeError, RawRecord};
use phantom_sensor_util::fields::{
    Obj, as_object, copy_if_present, opt_ip, opt_port, opt_str, opt_u64, req_str,
};
use phantom_sensor_util::time::parse_sensor_time;
use serde_json::{Map, json};

pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Supported Zeek JSON log types consumed by PHANTOM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeekLogKind {
    Conn,
    Dns,
    Http,
    Ssl,
    Ssh,
    Notice,
    CaptureLoss,
}

impl ZeekLogKind {
    /// Infers log kind from an active or rotated Zeek filename (`conn.log`,
    /// `conn.2026-12-04-06-00-00.log`, `conn-20261204.log`, `capture_loss.log`).
    pub fn from_source_file(path: &str) -> Option<Self> {
        let name = Path::new(path).file_name()?.to_str()?;
        let stem = name.split(['.', '-']).next()?.to_ascii_lowercase();
        match stem.as_str() {
            "conn" => Some(Self::Conn),
            "dns" => Some(Self::Dns),
            "http" => Some(Self::Http),
            "ssl" => Some(Self::Ssl),
            "ssh" => Some(Self::Ssh),
            "notice" => Some(Self::Notice),
            "capture_loss" => Some(Self::CaptureLoss),
            _ => None,
        }
    }

    fn infer_from_fields(rec: &Obj) -> Option<Self> {
        if rec.contains_key("percent_lost") {
            Some(Self::CaptureLoss)
        } else if rec.contains_key("note") && rec.contains_key("msg") {
            Some(Self::Notice)
        } else if rec.contains_key("query") {
            Some(Self::Dns)
        } else if rec.contains_key("uri") || rec.contains_key("method") {
            Some(Self::Http)
        } else if rec.contains_key("server_name") || rec.contains_key("cipher") {
            Some(Self::Ssl)
        } else if rec.contains_key("auth_attempts") || rec.contains_key("auth_success") {
            Some(Self::Ssh)
        } else if rec.contains_key("conn_state") || rec.contains_key("duration") {
            Some(Self::Conn)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ZeekAdapter;

fn invalid(field: &'static str, reason: impl Into<String>) -> NormalizeError {
    NormalizeError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn req_nonempty_str<'a>(rec: &'a Obj, key: &'static str) -> Result<&'a str, NormalizeError> {
    let val = req_str(rec, key)?.trim();
    if val.is_empty() {
        return Err(invalid(key, "must not be empty"));
    }
    Ok(val)
}

fn parse_zeek_time(rec: &Obj) -> Result<(DateTime<Utc>, String), NormalizeError> {
    let ts_val = rec.get("ts").ok_or(NormalizeError::MissingField("ts"))?;
    let raw = raw_time_text(ts_val);
    if raw.trim().is_empty() {
        return Err(invalid("ts", "empty timestamp"));
    }
    match parse_timestamp("ts", ts_val) {
        Ok(dt) => Ok((dt, raw)),
        Err(first_err) => {
            if let Some(s) = ts_val.as_str()
                && let Ok(dt) = parse_sensor_time("ts", s)
            {
                return Ok((dt, raw));
            }
            Err(first_err)
        }
    }
}

fn parse_capture_loss_fields(rec: &Obj) -> Result<(f64, Option<u64>), NormalizeError> {
    let val = rec
        .get("percent_lost")
        .ok_or(NormalizeError::MissingField("percent_lost"))?;
    let percent_lost = val
        .as_f64()
        .ok_or_else(|| invalid("percent_lost", "expected finite number"))?;
    if !percent_lost.is_finite() || percent_lost < 0.0 {
        return Err(invalid("percent_lost", "must be finite and non-negative"));
    }
    let gaps = opt_u64(rec, "gaps")?;
    Ok((percent_lost, gaps))
}

fn extract_network(rec: &Obj, kind: ZeekLogKind) -> Result<Option<NetworkInfo>, NormalizeError> {
    let mut src_ip = opt_ip(rec, "id.orig_h")?;
    let src_port = opt_port(rec, "id.orig_p")?;
    let mut dst_ip = opt_ip(rec, "id.resp_h")?;
    let mut dst_port = opt_port(rec, "id.resp_p")?;

    if kind == ZeekLogKind::Notice {
        if src_ip.is_none() {
            src_ip = opt_ip(rec, "src")?;
        }
        if dst_ip.is_none() {
            dst_ip = opt_ip(rec, "dst")?;
        }
        if dst_port.is_none() {
            dst_port = opt_port(rec, "p")?;
        }
    }

    let proto = opt_str(rec, "proto")?.map(str::to_ascii_lowercase);
    let community_id = opt_str(rec, "community_id")?
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let net = NetworkInfo {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        proto,
        community_id,
    };
    Ok((net != NetworkInfo::default()).then_some(net))
}

fn resolve_kind(record: &RawRecord<'_>, rec: &Obj) -> Result<ZeekLogKind, NormalizeError> {
    if let Some(kind) = ZeekLogKind::from_source_file(record.source_file) {
        return Ok(kind);
    }
    ZeekLogKind::infer_from_fields(rec).ok_or_else(|| {
        NormalizeError::Unsupported(format!(
            "cannot determine Zeek log kind from file {:?} or record fields",
            record.source_file
        ))
    })
}

impl Adapter for ZeekAdapter {
    fn sensor(&self) -> SensorKind {
        SensorKind::Zeek
    }

    fn version(&self) -> &'static str {
        ADAPTER_VERSION
    }

    fn normalize(&self, record: &RawRecord<'_>) -> Result<Vec<NormalizedEvent>, NormalizeError> {
        let rec = as_object(record.payload)?;
        let kind = resolve_kind(record, rec)?;
        let (timestamp, source_time_raw) = parse_zeek_time(rec)?;

        if kind == ZeekLogKind::CaptureLoss {
            // Validate required capture_loss fields so malformed lines are quarantined.
            parse_capture_loss_fields(rec)?;
            return Ok(vec![]);
        }

        let network = extract_network(rec, kind)?;
        let mut data = Map::new();

        let (event_type, rule, key) = match kind {
            ZeekLogKind::Conn => {
                let uid = req_nonempty_str(rec, "uid")?;
                data.insert("uid".into(), json!(uid));
                for k in [
                    "service",
                    "duration",
                    "orig_bytes",
                    "resp_bytes",
                    "conn_state",
                    "local_orig",
                    "local_resp",
                    "missed_bytes",
                    "history",
                    "orig_pkts",
                    "resp_pkts",
                ] {
                    copy_if_present(rec, k, &mut data);
                }
                (
                    EventType::NetworkFlow,
                    None,
                    dedup_key(SensorKind::Zeek, &[uid]),
                )
            }
            ZeekLogKind::Dns => {
                let uid = req_nonempty_str(rec, "uid")?;
                data.insert("protocol".into(), json!("dns"));
                data.insert("uid".into(), json!(uid));
                for k in [
                    "query",
                    "qtype_name",
                    "qtype",
                    "rcode_name",
                    "answers",
                    "TTLs",
                    "rejected",
                ] {
                    copy_if_present(rec, k, &mut data);
                }
                (
                    EventType::ProtocolRecord,
                    None,
                    dedup_key(SensorKind::Zeek, &[uid, "dns", &source_time_raw]),
                )
            }
            ZeekLogKind::Http => {
                let uid = req_nonempty_str(rec, "uid")?;
                data.insert("protocol".into(), json!("http"));
                data.insert("uid".into(), json!(uid));
                for k in [
                    "method",
                    "host",
                    "uri",
                    "user_agent",
                    "status_code",
                    "status_msg",
                    "request_body_len",
                    "response_body_len",
                ] {
                    copy_if_present(rec, k, &mut data);
                }
                (
                    EventType::ProtocolRecord,
                    None,
                    dedup_key(SensorKind::Zeek, &[uid, "http", &source_time_raw]),
                )
            }
            ZeekLogKind::Ssl => {
                let uid = req_nonempty_str(rec, "uid")?;
                data.insert("protocol".into(), json!("tls"));
                data.insert("uid".into(), json!(uid));
                for k in [
                    "server_name",
                    "version",
                    "cipher",
                    "curve",
                    "established",
                    "resumed",
                    "validation_status",
                ] {
                    copy_if_present(rec, k, &mut data);
                }
                (
                    EventType::ProtocolRecord,
                    None,
                    dedup_key(SensorKind::Zeek, &[uid, "tls", &source_time_raw]),
                )
            }
            ZeekLogKind::Ssh => {
                let uid = req_nonempty_str(rec, "uid")?;
                data.insert("protocol".into(), json!("ssh"));
                data.insert("uid".into(), json!(uid));
                for k in [
                    "client",
                    "server",
                    "version",
                    "direction",
                    "auth_attempts",
                    "cipher_alg",
                    "mac_alg",
                    "compression_alg",
                    "kex_alg",
                    "host_key_alg",
                ] {
                    copy_if_present(rec, k, &mut data);
                }
                if let Some(auth_success) = rec.get("auth_success").filter(|v| !v.is_null()) {
                    // Per docs/sensors/zeek.md: auth_success is Zeek's heuristic guess from
                    // encrypted SSH packet sizes; BlackSpider auth_events.jsonl is authoritative.
                    data.insert("auth_success_heuristic".into(), auth_success.clone());
                    data.insert(
                        "auth_success_note".into(),
                        json!(
                            "Heuristic guess from encrypted SSH traffic; BlackSpider auth_events.jsonl is authoritative"
                        ),
                    );
                }
                (
                    EventType::ProtocolRecord,
                    None,
                    dedup_key(SensorKind::Zeek, &[uid, "ssh", &source_time_raw]),
                )
            }
            ZeekLogKind::Notice => {
                let note = req_nonempty_str(rec, "note")?;
                let msg = req_nonempty_str(rec, "msg")?;
                data.insert("note".into(), json!(note));
                data.insert("msg".into(), json!(msg));
                for k in ["uid", "sub", "src", "dst", "p", "actions"] {
                    copy_if_present(rec, k, &mut data);
                }
                let rule = RuleInfo {
                    id: Some(note.to_owned()),
                    name: Some(msg.to_owned()),
                    version: None,
                    severity: None,
                    author_source: Some("zeek_notice".to_owned()),
                };
                (
                    EventType::IdsAlert,
                    Some(rule),
                    dedup_key_from_record(SensorKind::Zeek, record.payload),
                )
            }
            ZeekLogKind::CaptureLoss => unreachable!("handled above"),
        };

        Ok(vec![NormalizedEvent {
            timestamp,
            source_time_raw,
            event_type,
            evidence_type: EvidenceType::Observed,
            asset_id: None,
            session_id: None,
            command_id: None,
            network,
            process: None,
            rule,
            data,
            quality: Map::new(),
            dedup_key: key,
        }])
    }

    fn observe_health(&self, record: &RawRecord<'_>) -> Option<HealthObservation> {
        let rec = record.payload.as_object()?;
        let is_capture_loss = ZeekLogKind::from_source_file(record.source_file)
            == Some(ZeekLogKind::CaptureLoss)
            || rec.contains_key("percent_lost");
        if !is_capture_loss {
            return None;
        }
        let (observed_at, _) = parse_zeek_time(rec).ok()?;
        let (percent_lost, gaps) = parse_capture_loss_fields(rec).ok()?;

        let mut details = Map::new();
        details.insert("percent_lost".into(), json!(percent_lost));
        for k in ["ts_delta", "peer", "gaps", "acks"] {
            copy_if_present(rec, k, &mut details);
        }

        Some(HealthObservation {
            observed_at,
            capture_drops: gaps,
            degraded: percent_lost > 0.0 || gaps.is_some_and(|g| g > 0),
            details,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_ingestion::{LineOutcome, TailLine, process_line};

    fn line(text: &str) -> TailLine {
        TailLine {
            offset: 0,
            text: text.to_owned(),
            oversized: false,
        }
    }

    #[test]
    fn epoch_and_iso_timestamps_preserve_fractional_precision() {
        // 1796364002.105001 preserves microsecond digits through f64 without float-multiply noise;
        // sub-microsecond nanoseconds (9 fractional digits) are preserved in ISO-8601 string form
        // matching `sensors/zeek/deploy/site/local.zeek` (`JSON::TS_ISO8601`).
        let out_epoch = process_line(
            &ZeekAdapter,
            "zeek-01",
            "conn.log",
            &line(r#"{"ts":1796364002.105001,"uid":"Cprec1"}"#),
        );
        let LineOutcome::Accepted { events, .. } = out_epoch else {
            panic!("expected accepted");
        };
        assert_eq!(events[0].timestamp.timestamp(), 1_796_364_002);
        assert_eq!(events[0].timestamp.timestamp_subsec_nanos(), 105_001_000);

        let out_iso = process_line(
            &ZeekAdapter,
            "zeek-01",
            "conn.log",
            &line(r#"{"ts":"2026-12-04T06:00:02.105000123Z","uid":"Cprec2"}"#),
        );
        let LineOutcome::Accepted {
            events: iso_events, ..
        } = out_iso
        else {
            panic!("expected accepted");
        };
        assert_eq!(iso_events[0].timestamp.timestamp(), 1_796_364_002);
        assert_eq!(
            iso_events[0].timestamp.timestamp_subsec_nanos(),
            105_000_123
        );
    }

    #[test]
    fn rejects_invalid_ip_and_out_of_range_port_instead_of_dropping() {
        let bad_ip = process_line(
            &ZeekAdapter,
            "zeek-01",
            "conn.log",
            &line(r#"{"ts":"2026-12-04T06:00:02Z","uid":"C1","id.orig_h":"999.1.1.1"}"#),
        );
        assert!(matches!(bad_ip, LineOutcome::Quarantined { .. }));

        let bad_port = process_line(
            &ZeekAdapter,
            "zeek-01",
            "conn.log",
            &line(r#"{"ts":"2026-12-04T06:00:02Z","uid":"C2","id.resp_p":70000}"#),
        );
        assert!(matches!(bad_port, LineOutcome::Quarantined { .. }));
    }

    #[test]
    fn infers_rotated_filenames_and_rejects_unknown_log_types() {
        assert_eq!(
            ZeekLogKind::from_source_file("/logs/conn.2026-12-04-06-00-00.log"),
            Some(ZeekLogKind::Conn)
        );
        assert_eq!(
            ZeekLogKind::from_source_file("/logs/capture_loss.log-20261204"),
            Some(ZeekLogKind::CaptureLoss)
        );
        let bad = process_line(
            &ZeekAdapter,
            "zeek-01",
            "weird.log",
            &line(r#"{"ts":"2026-12-04T06:00:02Z","foo":"bar"}"#),
        );
        assert!(matches!(bad, LineOutcome::Quarantined { .. }));
    }
}
