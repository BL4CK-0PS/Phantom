//! osquery host-state JSON log adapter and controller verification for PHANTOM.
//!
//! Reads line-delimited JSON objects written by `osqueryd` (`filesystem` logger
//! plugin, `/var/log/osquery/osqueryd.results.log`), supporting both:
//! * Differential results (`action`: `"added"` | `"removed"`, `columns`: `{...}`)
//! * Snapshot results (`action`: `"snapshot"` or omitted with `snapshot`: `[{...}, ...]`)
//!
//! Valid rows map to `EventType::HostState` with `EvidenceType::Observed`.
//! Empty snapshots return `Ok(vec![])`. Failed query records, invalid actions,
//! missing timestamps/identifiers, and malformed rows return `NormalizeError`
//! so the ingestion pipeline quarantines the raw line intact.

pub mod verify;

use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use phantom_domain::fingerprint::{canonical_json, dedup_key, sha256_hex};
use phantom_domain::{
    EventType, EvidenceType, NetworkInfo, NormalizedEvent, ProcessInfo, SensorKind,
};
use phantom_ingestion::{Adapter, HealthObservation, NormalizeError, RawRecord};
use phantom_sensor_util::fields::{Obj, as_object, opt_obj, opt_str, req_str};
use phantom_sensor_util::time::parse_sensor_time;
use serde_json::{Map, Value, json};

pub use verify::{
    DecoyExpectation, FixedQueryId, OsqueryQueryRunner, OsqueryVerificationOutcome,
    OsqueryVerifier, OsqueryVerifierConfig, QueryObservation, SystemOsqueryRunner,
    VerificationStatus,
};

pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Required and well-known scheduled query categories in PHANTOM's osquery config.
pub const SCHEDULED_QUERIES: [&str; 3] = ["listening_ports", "processes", "iptables"];

#[derive(Debug, Clone, Copy, Default)]
pub struct OsqueryAdapter;

fn invalid(field: &'static str, reason: impl Into<String>) -> NormalizeError {
    NormalizeError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn parse_osquery_time(rec: &Obj) -> Result<(DateTime<Utc>, String), NormalizeError> {
    if let Some(unix_val) = rec.get("unixTime").filter(|v| !v.is_null()) {
        let secs_i64 = match unix_val {
            Value::Number(n) => n
                .as_i64()
                .ok_or_else(|| invalid("unixTime", "expected integer epoch seconds"))?,
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(invalid("unixTime", "empty timestamp"));
                }
                trimmed
                    .parse::<i64>()
                    .map_err(|_| invalid("unixTime", "expected integer epoch seconds"))?
            }
            _ => return Err(invalid("unixTime", "expected integer or numeric string")),
        };
        if secs_i64 <= 0 {
            return Err(invalid(
                "unixTime",
                "timestamp must be positive Unix epoch seconds",
            ));
        }
        let dt = DateTime::<Utc>::from_timestamp(secs_i64, 0)
            .ok_or_else(|| invalid("unixTime", "epoch timestamp out of UTC range"))?;
        return Ok((dt, secs_i64.to_string()));
    }

    if let Some(cal) = opt_str(rec, "calendarTime")? {
        let dt = parse_sensor_time("calendarTime", cal)?;
        return Ok((dt, cal.to_owned()));
    }

    Err(NormalizeError::MissingField("unixTime"))
}

fn parse_i64_field(row: &Obj, key: &'static str) -> Result<Option<i64>, NormalizeError> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid(key, "expected an integer")),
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

fn opt_nonempty_str<'a>(
    row: &'a Obj,
    key: &'static str,
) -> Result<Option<&'a str>, NormalizeError> {
    Ok(opt_str(row, key)?.map(str::trim).filter(|s| !s.is_empty()))
}

fn opt_u16_str_or_num(row: &Obj, key: &'static str) -> Result<Option<u16>, NormalizeError> {
    match row.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or_else(|| invalid(key, "not a valid TCP/UDP port"))?;
            Ok(Some(v))
        }
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            // iptables port ranges like "1000:2000" stay in `data` instead of failing network extraction.
            if trimmed.contains(':') {
                return Ok(None);
            }
            let v = trimmed
                .parse::<u16>()
                .map_err(|_| invalid(key, "not a valid TCP/UDP port"))?;
            Ok(Some(v))
        }
        Some(_) => Err(invalid(key, "not a valid TCP/UDP port")),
    }
}

fn opt_bare_ip(row: &Obj, key: &'static str) -> Result<Option<String>, NormalizeError> {
    match opt_nonempty_str(row, key)? {
        None => Ok(None),
        Some(s) => {
            // CIDR strings (e.g. from iptables rules) remain in `data` because NormalizedEvent::validate
            // requires bare IpAddr values in NetworkInfo.
            if s.contains('/') {
                return Ok(None);
            }
            IpAddr::from_str(s)
                .map(|ip| Some(ip.to_string()))
                .map_err(|_| invalid(key, "not an IP address"))
        }
    }
}

fn normalize_protocol(row: &Obj) -> Result<Option<String>, NormalizeError> {
    match row.get("protocol") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let proto = match n.as_u64() {
                Some(6) => "tcp".to_owned(),
                Some(17) => "udp".to_owned(),
                Some(1) => "icmp".to_owned(),
                Some(58) => "ipv6-icmp".to_owned(),
                Some(other) => other.to_string(),
                None => return Err(invalid("protocol", "expected non-negative protocol number")),
            };
            Ok(Some(proto))
        }
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let mapped = match trimmed.to_ascii_lowercase().as_str() {
                "6" | "tcp" => "tcp".to_owned(),
                "17" | "udp" => "udp".to_owned(),
                "1" | "icmp" => "icmp".to_owned(),
                "58" | "ipv6-icmp" => "ipv6-icmp".to_owned(),
                other => other.to_owned(),
            };
            Ok(Some(mapped))
        }
        Some(_) => Err(invalid("protocol", "expected protocol number or name")),
    }
}

fn extract_process(row: &Obj) -> Result<Option<ProcessInfo>, NormalizeError> {
    let pid = parse_i64_field(row, "pid")?;
    let name = opt_nonempty_str(row, "process_name")?
        .or(opt_nonempty_str(row, "name")?)
        .map(str::to_owned);
    let exe = opt_nonempty_str(row, "process_path")?
        .or(opt_nonempty_str(row, "path")?)
        .map(str::to_owned);
    let cmdline = opt_nonempty_str(row, "process_cmdline")?
        .or(opt_nonempty_str(row, "cmdline")?)
        .map(str::to_owned);

    if pid.is_none() && name.is_none() && exe.is_none() && cmdline.is_none() {
        return Ok(None);
    }

    Ok(Some(ProcessInfo {
        pid,
        name,
        exe,
        cmdline,
        guid: None,
        container_id: None,
    }))
}

fn extract_network(row: &Obj) -> Result<Option<NetworkInfo>, NormalizeError> {
    let src_ip = opt_bare_ip(row, "src_ip")?.or(opt_bare_ip(row, "address")?);
    let src_port = opt_u16_str_or_num(row, "src_port")?.or(opt_u16_str_or_num(row, "port")?);
    let dst_ip = opt_bare_ip(row, "dst_ip")?;
    let dst_port = opt_u16_str_or_num(row, "dst_port")?;
    let proto = normalize_protocol(row)?;

    if src_ip.is_none()
        && src_port.is_none()
        && dst_ip.is_none()
        && dst_port.is_none()
        && proto.is_none()
    {
        return Ok(None);
    }

    Ok(Some(NetworkInfo {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        proto,
        community_id: None,
    }))
}

fn check_not_failed_query(rec: &Obj) -> Result<(), NormalizeError> {
    if let Some(err) = opt_nonempty_str(rec, "error")? {
        return Err(invalid(
            "error",
            format!("osquery query execution error: {err}"),
        ));
    }
    if let Some(status) = rec.get("status").filter(|v| !v.is_null()) {
        match status {
            Value::Number(n) if n.as_i64() == Some(0) => {}
            Value::String(s) if s.eq_ignore_ascii_case("ok") || s == "0" => {}
            Value::Number(n) => {
                return Err(invalid(
                    "status",
                    format!("osquery query failed with status {n}"),
                ));
            }
            Value::String(s) => {
                return Err(invalid(
                    "status",
                    format!("osquery query failed with status {s:?}"),
                ));
            }
            _ => return Err(invalid("status", "unexpected status field type")),
        }
    }
    Ok(())
}

fn row_to_event(
    query_name: &str,
    host_identifier: &str,
    action: &str,
    timestamp: DateTime<Utc>,
    source_time_raw: &str,
    rec: &Obj,
    row: &Obj,
) -> Result<NormalizedEvent, NormalizeError> {
    let process = extract_process(row)?;
    let network = extract_network(row)?;

    let mut data = Map::new();
    data.insert("query_name".into(), json!(query_name));
    data.insert("query_action".into(), json!(action));
    data.insert("host_identifier".into(), json!(host_identifier));
    if let Some(cal) = opt_str(rec, "calendarTime")? {
        data.insert("calendar_time".into(), json!(cal));
    }
    if let Some(counter) = rec.get("counter").filter(|v| !v.is_null()) {
        data.insert("counter".into(), counter.clone());
    }
    if let Some(decorations) = opt_obj(rec, "decorations")? {
        data.insert("decorations".into(), Value::Object(decorations.clone()));
    }
    data.insert("columns".into(), Value::Object(row.clone()));

    let mut quality = Map::new();
    if let Some(epoch) = rec.get("epoch").filter(|v| !v.is_null()) {
        quality.insert("epoch".into(), epoch.clone());
    }

    let row_canonical = canonical_json(&Value::Object(row.clone()));
    let row_hash = sha256_hex(row_canonical.as_bytes());
    let key = dedup_key(
        SensorKind::Osquery,
        &[
            query_name,
            host_identifier,
            source_time_raw,
            action,
            &row_hash,
        ],
    );

    Ok(NormalizedEvent {
        timestamp,
        source_time_raw: source_time_raw.to_owned(),
        event_type: EventType::HostState,
        evidence_type: EvidenceType::Observed,
        // Mapping hostIdentifier -> asset_id belongs exclusively to the backend asset registry.
        asset_id: None,
        session_id: None,
        command_id: None,
        network,
        process,
        rule: None,
        data,
        quality,
        dedup_key: key,
    })
}

impl Adapter for OsqueryAdapter {
    fn sensor(&self) -> SensorKind {
        SensorKind::Osquery
    }

    fn version(&self) -> &'static str {
        ADAPTER_VERSION
    }

    fn normalize(&self, record: &RawRecord<'_>) -> Result<Vec<NormalizedEvent>, NormalizeError> {
        let rec = as_object(record.payload)?;
        check_not_failed_query(rec)?;

        let query_name = req_str(rec, "name")?.trim();
        if query_name.is_empty() {
            return Err(invalid("name", "empty query name"));
        }
        let host_identifier = req_str(rec, "hostIdentifier")?.trim();
        if host_identifier.is_empty() {
            return Err(invalid("hostIdentifier", "empty host identifier"));
        }
        let (timestamp, source_time_raw) = parse_osquery_time(rec)?;

        let action = opt_str(rec, "action")?;
        let columns = rec.get("columns").filter(|v| !v.is_null());
        let snapshot = rec.get("snapshot").filter(|v| !v.is_null());

        if columns.is_some() && snapshot.is_some() {
            return Err(invalid(
                "record",
                "cannot contain both differential columns and snapshot array",
            ));
        }

        if let Some(snap_val) = snapshot {
            if let Some(act) = action
                && act != "snapshot"
            {
                return Err(invalid(
                    "action",
                    "snapshot records must have action=\"snapshot\" or omit action",
                ));
            }
            let rows = snap_val
                .as_array()
                .ok_or_else(|| invalid("snapshot", "expected an array of row objects"))?;
            let mut out = Vec::with_capacity(rows.len());
            for row_val in rows {
                let row = row_val.as_object().ok_or_else(|| {
                    invalid("snapshot", "each snapshot row must be a JSON object")
                })?;
                out.push(row_to_event(
                    query_name,
                    host_identifier,
                    "snapshot",
                    timestamp,
                    &source_time_raw,
                    rec,
                    row,
                )?);
            }
            return Ok(out);
        }

        if let Some(col_val) = columns {
            let act = action.ok_or(NormalizeError::MissingField("action"))?;
            if act != "added" && act != "removed" {
                return Err(invalid(
                    "action",
                    "differential records require action=\"added\" or \"removed\"",
                ));
            }
            let row = col_val
                .as_object()
                .ok_or_else(|| invalid("columns", "expected a JSON object"))?;
            return Ok(vec![row_to_event(
                query_name,
                host_identifier,
                act,
                timestamp,
                &source_time_raw,
                rec,
                row,
            )?]);
        }

        Err(NormalizeError::MissingField("columns|snapshot"))
    }

    fn observe_health(&self, record: &RawRecord<'_>) -> Option<HealthObservation> {
        let rec = record.payload.as_object()?;
        let observed_at = parse_osquery_time(rec)
            .ok()
            .map(|(t, _)| t)
            .unwrap_or_else(Utc::now);
        let degraded = check_not_failed_query(rec).is_err();
        let query_name = rec.get("name").and_then(Value::as_str);
        let host = rec.get("hostIdentifier").and_then(Value::as_str);
        let mut details = Map::new();
        if let Some(q) = query_name {
            details.insert("query_name".into(), json!(q));
        }
        if let Some(h) = host {
            details.insert("host_identifier".into(), json!(h));
        }
        if let Some(err) = rec.get("error").filter(|v| !v.is_null()) {
            details.insert("error".into(), err.clone());
        }
        if let Some(status) = rec.get("status").filter(|v| !v.is_null()) {
            details.insert("status".into(), status.clone());
        }
        if query_name == Some("osquery_info")
            && let Some(ver) = rec
                .get("columns")
                .and_then(Value::as_object)
                .and_then(|c| c.get("version"))
                .cloned()
        {
            details.insert("osquery_version".into(), ver);
        }
        Some(HealthObservation {
            observed_at,
            degraded,
            capture_drops: None,
            details,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_ingestion::{LineOutcome, TailLine, process_line};

    fn tail(offset: u64, text: &str) -> TailLine {
        TailLine {
            offset,
            text: text.to_owned(),
            oversized: false,
        }
    }

    fn fixture(name: &str) -> String {
        let p = format!(
            "{}/../../tests/fixtures/osquery/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    #[test]
    fn normalizes_differential_listening_ports_and_deduplicates() {
        let adapter = OsqueryAdapter;
        let content = fixture("listening-ports.jsonl");
        let mut events = Vec::new();
        for (idx, line) in content.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            let t = tail(idx as u64, line);
            match process_line(&adapter, "osquery-01", "osqueryd.results.log", &t) {
                LineOutcome::Accepted { events: evs, .. } => events.extend(evs),
                LineOutcome::Quarantined { reason, .. } => {
                    panic!("line {idx} quarantined: {reason}")
                }
            }
        }
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, EventType::HostState);
        assert_eq!(events[0].evidence_type, EvidenceType::Observed);
        assert_eq!(events[0].source_time_raw, "1796364001");
        assert_eq!(events[0].data["query_action"], json!("added"));
        assert_eq!(events[1].data["query_action"], json!("removed"));
        assert_ne!(events[0].dedup_key, events[1].dedup_key);

        // Replaying line 0 gives identical deterministic dedup_key.
        let first_line = tail(0, content.lines().next().expect("line"));
        let LineOutcome::Accepted { events: replay, .. } =
            process_line(&adapter, "osquery-01", "osqueryd.results.log", &first_line)
        else {
            panic!("expected accepted");
        };
        assert_eq!(replay[0].dedup_key, events[0].dedup_key);
    }

    #[test]
    fn normalizes_processes_snapshot_and_empty_snapshot() {
        let adapter = OsqueryAdapter;
        let snap = fixture("processes-snapshot.jsonl");
        let line = tail(
            0,
            snap.lines().find(|l| !l.trim().is_empty()).expect("line"),
        );
        let LineOutcome::Accepted { events, .. } =
            process_line(&adapter, "osquery-01", "osqueryd.results.log", &line)
        else {
            panic!("expected accepted");
        };
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].process.as_ref().and_then(|p| p.pid), Some(1420));
        assert_eq!(
            events[0].process.as_ref().and_then(|p| p.name.as_deref()),
            Some("sshd")
        );

        let empty = fixture("empty-snapshot.jsonl");
        let empty_line = tail(
            0,
            empty.lines().find(|l| !l.trim().is_empty()).expect("line"),
        );
        let LineOutcome::Accepted {
            events: empty_evs, ..
        } = process_line(&adapter, "osquery-01", "osqueryd.results.log", &empty_line)
        else {
            panic!("empty snapshot must be accepted with zero events");
        };
        assert!(empty_evs.is_empty());
    }

    #[test]
    fn normalizes_iptables_snapshot_keeping_cidr_in_data() {
        let adapter = OsqueryAdapter;
        let content = fixture("iptables-rules.jsonl");
        let line = tail(
            0,
            content
                .lines()
                .find(|l| !l.trim().is_empty())
                .expect("line"),
        );
        let LineOutcome::Accepted { events, .. } =
            process_line(&adapter, "osquery-01", "osqueryd.results.log", &line)
        else {
            panic!("expected accepted");
        };
        assert_eq!(events.len(), 2);
        assert!(events[0].validate().is_ok());
    }

    #[test]
    fn quarantines_failed_queries_and_malformed_lines() {
        let adapter = OsqueryAdapter;
        for fname in ["failed-query.jsonl", "malformed.jsonl"] {
            let content = fixture(fname);
            for (idx, line) in content.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                let t = tail(idx as u64, line);
                assert!(
                    matches!(
                        process_line(&adapter, "osquery-01", "osqueryd.results.log", &t),
                        LineOutcome::Quarantined { .. }
                    ),
                    "{fname} line {idx} should be quarantined"
                );
            }
        }
    }

    #[test]
    fn observe_health_reports_version_and_query_failures() {
        let adapter = OsqueryAdapter;
        let info_payload = json!({
            "name": "osquery_info",
            "hostIdentifier": "lab-vm-01",
            "unixTime": 1796364001,
            "action": "added",
            "columns": {"version": "5.14.1"}
        });
        let info_rec = RawRecord {
            sensor_id: "osquery-01",
            source_file: "osqueryd.results.log",
            source_offset: 0,
            payload: &info_payload,
        };
        let obs = adapter.observe_health(&info_rec).expect("health");
        assert!(!obs.degraded);
        assert_eq!(obs.details.get("osquery_version"), Some(&json!("5.14.1")));

        let err_payload = json!({
            "name": "iptables",
            "hostIdentifier": "lab-vm-01",
            "unixTime": 1796364010,
            "status": 1,
            "error": "no such table: iptables"
        });
        let err_rec = RawRecord {
            sensor_id: "osquery-01",
            source_file: "osqueryd.results.log",
            source_offset: 1,
            payload: &err_payload,
        };
        let err_obs = adapter.observe_health(&err_rec).expect("error health");
        assert!(err_obs.degraded);
        assert_eq!(
            err_obs.details.get("error"),
            Some(&json!("no such table: iptables"))
        );
    }
}
