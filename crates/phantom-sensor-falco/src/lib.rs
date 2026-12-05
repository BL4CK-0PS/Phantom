//! Falco JSON runtime telemetry adapter for PHANTOM.
//!
//! Reads line-delimited JSON objects written by Falco (`file_output` with
//! `json_output: true` and `time_format_iso_8601: true` at `/var/log/falco/events.json`).
//!
//! Mapping contract (`docs/sensors/falco.md`):
//! * `sensor` -> `SensorKind::Falco`
//! * `event_type` -> `EventType::RuntimeAlert`, `evidence_type` -> `EvidenceType::Observed`
//! * `rule` / `priority` -> `RuleInfo { name, severity }`
//! * `tags` -> `data.tags` (MITRE ATT&CK / custom tags preserved for P3)
//! * `output_fields["proc.*"]`, `["container.id"]` -> `ProcessInfo` (`"host"` kept in raw fields, not `container_id`)
//! * `output_fields["fd.*"]` -> `NetworkInfo` when valid socket endpoints are present
//! * `dedup_key` -> `dedup_key(SensorKind::Falco, &[time, rule, canonical_json(output_fields)])`
//!
//! Falco is strictly a passive detection and telemetry source; no automated
//! response actions are triggered from this crate.

use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use phantom_domain::fingerprint::{canonical_json, dedup_key};
use phantom_domain::{
    EventType, EvidenceType, NetworkInfo, NormalizedEvent, ProcessInfo, RuleInfo, SensorKind,
};
use phantom_ingestion::{Adapter, HealthObservation, NormalizeError, RawRecord};
use phantom_sensor_util::fields::{Obj, as_object, opt_str, req_obj, req_str, string_list};
use phantom_sensor_util::time::parse_sensor_time;
use serde_json::{Map, Value, json};

pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

const VALID_PRIORITIES: [&str; 9] = [
    "Emergency",
    "Alert",
    "Critical",
    "Error",
    "Warning",
    "Notice",
    "Informational",
    "Info",
    "Debug",
];

#[derive(Debug, Clone, Copy, Default)]
pub struct FalcoAdapter;

fn invalid(field: &'static str, reason: impl Into<String>) -> NormalizeError {
    NormalizeError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn opt_nonempty_str<'a>(
    row: &'a Obj,
    key: &'static str,
) -> Result<Option<&'a str>, NormalizeError> {
    Ok(opt_str(row, key)?.map(str::trim).filter(|s| !s.is_empty()))
}

fn parse_priority(raw: &str) -> Result<String, NormalizeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid("priority", "empty Falco priority"));
    }
    VALID_PRIORITIES
        .iter()
        .find(|p| p.eq_ignore_ascii_case(trimmed))
        .map(|_| trimmed.to_owned())
        .ok_or_else(|| invalid("priority", format!("unknown Falco priority {trimmed:?}")))
}

fn parse_i64_field(row: &Obj, key: &'static str) -> Result<Option<i64>, NormalizeError> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid(key, "expected a signed 64-bit integer")),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<i64>()
                    .map(Some)
                    .map_err(|_| invalid(key, "expected an integer"))
            }
        }
        Some(_) => Err(invalid(key, "expected an integer or decimal string")),
    }
}

fn parse_u64_field(row: &Obj, key: &'static str) -> Result<Option<u64>, NormalizeError> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(key, "expected a non-negative integer")),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|_| invalid(key, "expected a non-negative integer"))
            }
        }
        Some(_) => Err(invalid(key, "expected a non-negative integer")),
    }
}

fn parse_u16_field(row: &Obj, key: &'static str) -> Result<Option<u16>, NormalizeError> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .map(Some)
            .ok_or_else(|| invalid(key, "not a valid TCP/UDP port")),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u16>()
                    .map(Some)
                    .map_err(|_| invalid(key, "not a valid TCP/UDP port"))
            }
        }
        Some(_) => Err(invalid(key, "not a valid TCP/UDP port")),
    }
}

fn parse_ip_field(row: &Obj, key: &'static str) -> Result<Option<String>, NormalizeError> {
    match opt_nonempty_str(row, key)? {
        None => Ok(None),
        Some(s) => IpAddr::from_str(s)
            .map(|ip| Some(ip.to_string()))
            .map_err(|_| invalid(key, format!("{s:?} is not an IP address"))),
    }
}

fn first_str<'a>(
    fields: &'a Obj,
    keys: &[&'static str],
) -> Result<Option<&'a str>, NormalizeError> {
    for key in keys {
        if let Some(v) = opt_nonempty_str(fields, key)? {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

fn first_ip(fields: &Obj, keys: &[&'static str]) -> Result<Option<String>, NormalizeError> {
    for key in keys {
        if let Some(ip) = parse_ip_field(fields, key)? {
            return Ok(Some(ip));
        }
    }
    Ok(None)
}

fn first_port(fields: &Obj, keys: &[&'static str]) -> Result<Option<u16>, NormalizeError> {
    for key in keys {
        if let Some(p) = parse_u16_field(fields, key)? {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

fn extract_process(fields: &Obj) -> Result<Option<ProcessInfo>, NormalizeError> {
    let pid = parse_i64_field(fields, "proc.pid")?;
    let name = opt_nonempty_str(fields, "proc.name")?.map(str::to_owned);
    let exe = first_str(fields, &["proc.exepath", "proc.exe"])?.map(str::to_owned);
    let cmdline = opt_nonempty_str(fields, "proc.cmdline")?.map(str::to_owned);
    let container_id = opt_nonempty_str(fields, "container.id")?
        .filter(|id| !id.eq_ignore_ascii_case("host"))
        .map(str::to_owned);

    if pid.is_none()
        && name.is_none()
        && exe.is_none()
        && cmdline.is_none()
        && container_id.is_none()
    {
        return Ok(None);
    }

    Ok(Some(ProcessInfo {
        pid,
        name,
        exe,
        cmdline,
        guid: None,
        container_id,
    }))
}

fn extract_network(rec: &Obj, fields: &Obj) -> Result<Option<NetworkInfo>, NormalizeError> {
    let src_ip = first_ip(fields, &["fd.cip", "fd.sip"])?;
    let src_port = first_port(fields, &["fd.cport", "fd.sport"])?;
    let dst_ip = first_ip(fields, &["fd.rip", "fd.dip"])?;
    let dst_port = first_port(fields, &["fd.rport", "fd.dport"])?;
    let proto = opt_nonempty_str(fields, "fd.l4proto")?.map(str::to_ascii_lowercase);
    let community_id = first_str(fields, &["network.community_id", "community_id"])?
        .or(opt_nonempty_str(rec, "community_id")?)
        .map(str::to_owned);

    if src_ip.is_none()
        && src_port.is_none()
        && dst_ip.is_none()
        && dst_port.is_none()
        && proto.is_none()
        && community_id.is_none()
    {
        return Ok(None);
    }

    Ok(Some(NetworkInfo {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        proto,
        community_id,
    }))
}

fn parse_event_time(rec: &Obj) -> Result<(DateTime<Utc>, String), NormalizeError> {
    let time_raw = req_str(rec, "time")?.trim();
    if time_raw.is_empty() {
        return Err(invalid("time", "empty timestamp"));
    }
    let ts = parse_sensor_time("time", time_raw)?;
    Ok((ts, time_raw.to_owned()))
}

impl Adapter for FalcoAdapter {
    fn sensor(&self) -> SensorKind {
        SensorKind::Falco
    }

    fn version(&self) -> &'static str {
        ADAPTER_VERSION
    }

    fn normalize(&self, record: &RawRecord<'_>) -> Result<Vec<NormalizedEvent>, NormalizeError> {
        let rec = as_object(record.payload)?;

        if let Some(src) = opt_nonempty_str(rec, "source")?
            && !src.eq_ignore_ascii_case("syscall")
        {
            return Err(NormalizeError::Unsupported(format!(
                "unsupported falco event source {src:?}; only \"syscall\" runtime telemetry is supported"
            )));
        }

        let (timestamp, source_time_raw) = parse_event_time(rec)?;
        let rule_name = req_str(rec, "rule")?.trim();
        if rule_name.is_empty() {
            return Err(invalid("rule", "empty rule name"));
        }
        let severity = parse_priority(req_str(rec, "priority")?)?;
        let output_fields = req_obj(rec, "output_fields")?;
        let tags = string_list(rec, "tags")?;
        let falco_source = opt_nonempty_str(rec, "source")?;
        let hostname = opt_nonempty_str(rec, "hostname")?;
        let output = opt_nonempty_str(rec, "output")?;

        let process = extract_process(output_fields)?;
        let network = extract_network(rec, output_fields)?;

        let mut data = Map::new();
        if let Some(host) = hostname {
            data.insert("hostname".into(), json!(host));
        }
        if let Some(src) = falco_source {
            data.insert("falco_source".into(), json!(src));
        }
        if let Some(msg) = output {
            data.insert("output".into(), json!(msg));
        }
        if !tags.is_empty() {
            data.insert("tags".into(), json!(tags));
        }
        if let Some(cname) = opt_nonempty_str(output_fields, "container.name")?
            && !cname.eq_ignore_ascii_case("host")
        {
            data.insert("container_name".into(), json!(cname));
        }
        if let Some(image) = opt_nonempty_str(output_fields, "container.image.repository")? {
            data.insert("container_image".into(), json!(image));
        }
        data.insert("output_fields".into(), Value::Object(output_fields.clone()));

        let canonical_fields = canonical_json(&Value::Object(output_fields.clone()));
        let key = dedup_key(
            SensorKind::Falco,
            &[&source_time_raw, rule_name, &canonical_fields],
        );

        let ev = NormalizedEvent {
            timestamp,
            source_time_raw,
            event_type: EventType::RuntimeAlert,
            evidence_type: EvidenceType::Observed,
            // Hostname-to-asset resolution belongs to the backend asset registry.
            asset_id: None,
            session_id: None,
            command_id: None,
            network,
            process,
            rule: Some(RuleInfo {
                id: None,
                name: Some(rule_name.to_owned()),
                version: None,
                severity: Some(severity),
                author_source: None,
            }),
            data,
            quality: Map::new(),
            dedup_key: key,
        };

        Ok(vec![ev])
    }

    fn observe_health(&self, record: &RawRecord<'_>) -> Option<HealthObservation> {
        let rec = record.payload.as_object()?;
        let observed_at = parse_event_time(rec)
            .ok()
            .map(|(ts, _)| ts)
            .unwrap_or_else(Utc::now);
        let rule_name = rec.get("rule").and_then(Value::as_str);
        let priority = rec.get("priority").and_then(Value::as_str);
        let hostname = rec.get("hostname").and_then(Value::as_str);
        let source = rec.get("source").and_then(Value::as_str);
        let capture_drops = rec
            .get("output_fields")
            .and_then(Value::as_object)
            .and_then(|f| parse_u64_field(f, "n_drops").ok().flatten());
        let degraded = capture_drops.is_some_and(|d| d > 0);

        let mut details = Map::new();
        if let Some(r) = rule_name {
            details.insert("rule".into(), json!(r));
        }
        if let Some(p) = priority {
            details.insert("priority".into(), json!(p));
        }
        if let Some(h) = hostname {
            details.insert("hostname".into(), json!(h));
        }
        if let Some(s) = source {
            details.insert("falco_source".into(), json!(s));
        }

        Some(HealthObservation {
            observed_at,
            capture_drops,
            degraded,
            details,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use phantom_correlation::{CorrelationConfig, find_links, plan_assignments};
    use phantom_domain::investigation::CorrelationMethod;
    use phantom_domain::{EventSource, IngestOrigin};
    use phantom_ingestion::{LineOutcome, TailLine, process_line};

    use super::*;

    fn tail(offset: u64, text: &str) -> TailLine {
        TailLine {
            offset,
            text: text.to_owned(),
            oversized: false,
        }
    }

    fn first_line(content: &str) -> &str {
        content
            .lines()
            .find(|l| !l.trim().is_empty())
            .expect("fixture line")
    }

    fn fixture(name: &str) -> String {
        let p = format!(
            "{}/../../tests/fixtures/falco/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    #[test]
    fn normalizes_shell_and_sensitive_file_fixtures() {
        let adapter = FalcoAdapter;
        let shell = fixture("shell-non-honeypot.jsonl");
        let shell_line = tail(0, first_line(&shell));
        let LineOutcome::Accepted { events, .. } =
            process_line(&adapter, "falco-01", "events.json", &shell_line)
        else {
            panic!("shell fixture should be accepted");
        };
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.event_type, EventType::RuntimeAlert);
        assert_eq!(ev.evidence_type, EvidenceType::Observed);
        assert_eq!(ev.source_time_raw, "2026-12-04T06:05:12.345678901Z");
        assert_eq!(
            ev.rule.as_ref().and_then(|r| r.name.as_deref()),
            Some("Terminal shell in container")
        );
        assert_eq!(
            ev.rule.as_ref().and_then(|r| r.severity.as_deref()),
            Some("Notice")
        );
        assert_eq!(ev.process.as_ref().and_then(|p| p.pid), Some(18421));
        assert_eq!(
            ev.process.as_ref().and_then(|p| p.name.as_deref()),
            Some("sh")
        );
        assert_eq!(
            ev.process.as_ref().and_then(|p| p.exe.as_deref()),
            Some("/bin/sh")
        );
        assert_eq!(
            ev.process.as_ref().and_then(|p| p.cmdline.as_deref()),
            Some("sh -i")
        );
        assert_eq!(
            ev.process.as_ref().and_then(|p| p.container_id.as_deref()),
            Some("8f3c2a1b4e5d")
        );
        assert_eq!(ev.data["container_name"], json!("comm-agent"));
        assert_eq!(ev.data["hostname"], json!("lab-vm-01"));
        assert!(
            ev.data["tags"]
                .as_array()
                .is_some_and(|t| t.contains(&json!("T1059")))
        );
        assert!(ev.validate().is_ok());

        let file_read = fixture("sensitive-file-read.jsonl");
        let file_line = tail(0, first_line(&file_read));
        let LineOutcome::Accepted {
            events: file_events,
            ..
        } = process_line(&adapter, "falco-01", "events.json", &file_line)
        else {
            panic!("sensitive file fixture should be accepted");
        };
        assert_eq!(
            file_events[0]
                .rule
                .as_ref()
                .and_then(|r| r.severity.as_deref()),
            Some("Warning")
        );
        assert_eq!(
            file_events[0].data["output_fields"]["fd.name"],
            json!("/etc/shadow")
        );
        assert!(file_events[0].validate().is_ok());
    }

    #[test]
    fn host_container_id_is_not_stored_as_container_id() {
        let adapter = FalcoAdapter;
        let payload = json!({
            "hostname": "lab-vm-01",
            "output": "Host sudo usage",
            "priority": "Notice",
            "rule": "User ran sudo",
            "source": "syscall",
            "tags": ["host"],
            "time": "2026-12-04T06:08:00Z",
            "output_fields": {
                "container.id": "host",
                "container.name": "host",
                "proc.name": "sudo",
                "proc.pid": 9001
            }
        });
        let rec = RawRecord {
            sensor_id: "falco-01",
            source_file: "events.json",
            source_offset: 0,
            payload: &payload,
        };
        let events = adapter.normalize(&rec).expect("host event valid");
        assert_eq!(
            events[0]
                .process
                .as_ref()
                .and_then(|p| p.container_id.as_deref()),
            None
        );
        assert_eq!(
            events[0].data["output_fields"]["container.id"],
            json!("host")
        );
        assert!(events[0].data.get("container_name").is_none());
    }

    #[test]
    fn deduplicates_regardless_of_output_fields_key_order() {
        let adapter = FalcoAdapter;
        let dup = fixture("duplicate.jsonl");
        let lines: Vec<_> = dup.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 2);

        let LineOutcome::Accepted { events: e1, .. } =
            process_line(&adapter, "falco-01", "events.json", &tail(0, lines[0]))
        else {
            panic!("line 0 accepted");
        };
        let LineOutcome::Accepted { events: e2, .. } =
            process_line(&adapter, "falco-01", "events.json", &tail(1, lines[1]))
        else {
            panic!("line 1 accepted");
        };
        assert_eq!(e1[0].dedup_key, e2[0].dedup_key);
    }

    #[test]
    fn quarantines_unsupported_and_malformed_lines() {
        let adapter = FalcoAdapter;
        for fname in ["unsupported.jsonl", "malformed.jsonl"] {
            let content = fixture(fname);
            for (idx, line) in content.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                assert!(
                    matches!(
                        process_line(&adapter, "falco-01", "events.json", &tail(idx as u64, line)),
                        LineOutcome::Quarantined { .. }
                    ),
                    "{fname} line {idx} must be quarantined"
                );
            }
        }
    }

    #[test]
    fn falco_outbound_alert_correlates_and_seeds_investigation() {
        let adapter = FalcoAdapter;
        let content = fixture("outbound-connection.jsonl");
        let line = tail(0, first_line(&content));
        let LineOutcome::Accepted { events, .. } =
            process_line(&adapter, "falco-01", "events.json", &line)
        else {
            panic!("outbound fixture must be accepted");
        };
        assert_eq!(
            events[0].network.as_ref().and_then(|n| n.dst_ip.as_deref()),
            Some("198.51.100.9")
        );
        assert_eq!(
            events[0].network.as_ref().and_then(|n| n.dst_port),
            Some(443)
        );
        assert_eq!(
            events[0].network.as_ref().and_then(|n| n.proto.as_deref()),
            Some("tcp")
        );

        let falco_ts = events[0].timestamp;
        let falco_canonical = events[0].clone().into_canonical(
            "evt_falco_1".into(),
            IngestOrigin {
                source: EventSource {
                    sensor: SensorKind::Falco,
                    sensor_id: "falco-01".into(),
                },
                raw_event_ref: "raw_falco_1".into(),
                adapter_version: adapter.version().into(),
                source_file: Some("events.json".into()),
                source_offset: Some(0),
            },
            falco_ts,
        );

        let suricata_flow = phantom_domain::CanonicalEvent {
            id: "evt_suricata_flow_1".into(),
            schema_version: "1.0".into(),
            timestamp: falco_ts + chrono::Duration::seconds(1),
            source_time_raw: "2026-12-04T06:06:02.000000+0000".into(),
            ingested_at: falco_ts,
            source: EventSource {
                sensor: SensorKind::Suricata,
                sensor_id: "suricata-01".into(),
            },
            event_type: EventType::NetworkAttempt,
            evidence_type: EvidenceType::Observed,
            asset_id: None,
            session_id: None,
            command_id: None,
            network: Some(NetworkInfo {
                src_ip: Some("172.30.99.10".into()),
                src_port: Some(49152),
                dst_ip: Some("198.51.100.9".into()),
                dst_port: Some(443),
                proto: Some("tcp".into()),
                community_id: None,
            }),
            process: None,
            rule: None,
            data: Map::new(),
            quality: Map::new(),
            provenance: phantom_domain::Provenance {
                raw_event_ref: "raw_suricata_1".into(),
                adapter_version: "1.0.0".into(),
                source_file: Some("eve.json".into()),
                source_offset: Some(12),
                dedup_key: "sha256:suricata".into(),
            },
        };

        let new_events = vec![falco_canonical, suricata_flow];
        let links = find_links(&new_events, &[], &CorrelationConfig::default());
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].method, CorrelationMethod::DestinationTimeWindow);

        let empty = HashMap::new();
        let plan = plan_assignments(&new_events, &[], &links, &empty, &empty);
        assert_eq!(plan.new_investigations.len(), 1);
        assert_eq!(plan.attachments.len(), 2);
        assert_eq!(plan.links.len(), 1);
    }

    #[test]
    fn observe_health_extracts_metadata_and_drops() {
        let adapter = FalcoAdapter;
        let payload = json!({
            "hostname": "lab-vm-01",
            "priority": "Notice",
            "rule": "Terminal shell in container",
            "source": "syscall",
            "time": "2026-12-04T06:05:12Z",
            "output_fields": {"n_drops": 3}
        });
        let rec = RawRecord {
            sensor_id: "falco-01",
            source_file: "events.json",
            source_offset: 0,
            payload: &payload,
        };
        let obs = adapter.observe_health(&rec).expect("health");
        assert!(obs.degraded);
        assert_eq!(obs.capture_drops, Some(3));
        assert_eq!(obs.details.get("hostname"), Some(&json!("lab-vm-01")));
    }
}
