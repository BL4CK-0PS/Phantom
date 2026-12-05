//! Sysmon XML (Sysmon for Linux via rsyslog JSON envelope, or Windows `<Event>`) -> PHANTOM schema v1.
//!
//! Input contract: a JSON object `{"raw": "<syslog-or-xml>", ...}` produced by
//! `sensors/sysmon/deploy/rsyslog-sysmon.conf` (optional `"program"`, `"host"`, `"timestamp"`).
//! Non-Sysmon syslog lines return `Ok(vec![])`; malformed XML, missing required fields,
//! invalid IPs/ports/timestamps, and unsupported Sysmon Event IDs return `Err(NormalizeError)`
//! so `phantom_ingestion::process_line` quarantines the raw envelope intact.
//!
//! Supported Event IDs:
//! - `1`: `process_start` (`ProcessGuid`, `ProcessId`, `Image`, `CommandLine`, `User`, `ParentProcessGuid`)
//! - `3`: `network_connection` (`ProcessGuid`, `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `Protocol`)
//! - `5`: `process_end` (`ProcessGuid`, `ProcessId`, `Image`)
//!
//! Dedup key: `dedup_key(SensorKind::Sysmon, &[Computer, EventRecordID])`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use phantom_domain::fingerprint::dedup_key;
use phantom_domain::{
    EventType, EvidenceType, NetworkInfo, NormalizedEvent, ProcessInfo, SensorKind,
};
use phantom_ingestion::{Adapter, HealthObservation, NormalizeError, RawRecord};
use phantom_sensor_util::fields::{as_object, opt_str, req_str};
use phantom_sensor_util::time::parse_sensor_time;
use quick_xml::Reader;
use quick_xml::events::Event as XmlEvent;
use serde_json::{Map, Value, json};

pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, Default)]
pub struct SysmonAdapter;

fn invalid(field: &'static str, reason: impl Into<String>) -> NormalizeError {
    NormalizeError::InvalidField {
        field,
        reason: reason.into(),
    }
}

enum ExtractedPayload<'a> {
    Xml(&'a str),
    NonSysmon,
}

fn is_sysmon_program(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "sysmon" || lower == "sysmonforlinux"
}

/// Checks whether a syslog prefix (before `<Event`) belongs to `sysmon` or `sysmonforlinux`
/// under either RFC 3164 (`host sysmon:` / `sysmon[pid]:`) or RFC 5424 (`<PRI>1 TS HOST sysmon ...`).
fn is_sysmon_syslog_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return false;
    }

    // RFC 5424: `<PRI>1 TIMESTAMP HOST APP-NAME PROCID MSGID [SD]`
    if trimmed.starts_with('<') {
        let mut tokens = trimmed.split_whitespace();
        if let Some(pri_ver) = tokens.next()
            && pri_ver.contains(">1")
        {
            let _ts = tokens.next();
            let _host = tokens.next();
            if let Some(app_name) = tokens.next() {
                return is_sysmon_program(app_name);
            }
        }
    }

    // RFC 3164 or bare `sysmon:` / `sysmon[123]:`
    let lower = trimmed.to_ascii_lowercase();
    lower.contains(" sysmon:")
        || lower.contains(" sysmon[")
        || lower.starts_with("sysmon:")
        || lower.starts_with("sysmon[")
        || lower.contains(" sysmonforlinux:")
        || lower.contains(" sysmonforlinux[")
        || lower.starts_with("sysmonforlinux:")
        || lower.starts_with("sysmonforlinux[")
}

/// Finds the start index of `<Event>` or `<Event ...>` (or `<?xml ...?>` preceding it),
/// avoiding false matches like `<EventData>` or `<EventFoo>`.
fn find_xml_start(s: &str) -> Option<usize> {
    if let Some(idx) = s.find("<?xml") {
        return Some(idx);
    }
    let mut search_from = 0usize;
    while let Some(rel) = s[search_from..].find("<Event") {
        let idx = search_from + rel;
        let after = s[idx + "<Event".len()..].chars().next();
        if matches!(after, Some('>' | ' ' | '\t' | '\r' | '\n')) {
            return Some(idx);
        }
        search_from = idx + "<Event".len();
    }
    None
}

fn extract_sysmon_xml<'a>(
    raw: &'a str,
    envelope_program: Option<&str>,
) -> Result<ExtractedPayload<'a>, NormalizeError> {
    if let Some(prog) = envelope_program.map(str::trim).filter(|s| !s.is_empty())
        && !is_sysmon_program(prog)
    {
        return Ok(ExtractedPayload::NonSysmon);
    }

    let cleaned = raw.trim_start_matches('\u{feff}').trim();
    if cleaned.is_empty() {
        return Err(invalid("raw", "empty Sysmon record"));
    }

    if cleaned.starts_with("<?xml")
        || cleaned.starts_with("<Event>")
        || cleaned.starts_with("<Event ")
        || cleaned.starts_with("<Event\t")
    {
        return Ok(ExtractedPayload::Xml(cleaned));
    }

    let Some(xml_start) = find_xml_start(cleaned) else {
        if envelope_program.is_some_and(is_sysmon_program) || is_sysmon_syslog_prefix(cleaned) {
            return Err(invalid(
                "raw",
                "sysmon syslog line missing <Event> XML body",
            ));
        }
        return Ok(ExtractedPayload::NonSysmon);
    };

    let prefix = &cleaned[..xml_start];
    if !is_sysmon_syslog_prefix(prefix) && !envelope_program.is_some_and(is_sysmon_program) {
        return Ok(ExtractedPayload::NonSysmon);
    }

    Ok(ExtractedPayload::Xml(&cleaned[xml_start..]))
}

#[derive(Debug, Default)]
struct ParsedSysmonEvent {
    event_id_raw: Option<String>,
    event_record_id: Option<String>,
    system_time: Option<String>,
    computer: Option<String>,
    event_data: HashMap<String, String>,
}

fn local_name_str(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    raw.rsplit(':').next().unwrap_or(&raw).to_owned()
}

fn parse_sysmon_xml(xml: &str) -> Result<ParsedSysmonEvent, NormalizeError> {
    let mut reader = Reader::from_str(xml);
    // Preserve whitespace inside CommandLine/Data values while trimming structural noise only via explicit trim where needed.
    reader.config_mut().trim_text(false);

    let mut out = ParsedSysmonEvent::default();
    let mut in_event = false;
    let mut in_system = false;
    let mut in_event_data = false;
    let mut current_system_tag: Option<String> = None;
    let mut current_data_name: Option<String> = None;
    let mut text_buf = String::new();
    let mut saw_event_end = false;

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) => {
                let tag = local_name_str(e.name().as_ref());
                match tag.as_str() {
                    "Event" => in_event = true,
                    "System" if in_event => in_system = true,
                    "EventData" if in_event => in_event_data = true,
                    "TimeCreated" if in_system => {
                        for attr in e.attributes().flatten() {
                            if local_name_str(attr.key.as_ref()) == "SystemTime" {
                                out.system_time =
                                    attr.unescape_value().ok().map(|s| s.into_owned());
                            }
                        }
                    }
                    "Data" if in_event_data => {
                        let mut name = None;
                        for attr in e.attributes().flatten() {
                            if local_name_str(attr.key.as_ref()) == "Name" {
                                name = attr.unescape_value().ok().map(|s| s.into_owned());
                            }
                        }
                        current_data_name = name;
                        text_buf.clear();
                    }
                    other if in_system => {
                        current_system_tag = Some(other.to_owned());
                        text_buf.clear();
                    }
                    _ => {}
                }
            }
            Ok(XmlEvent::Empty(e)) => {
                let tag = local_name_str(e.name().as_ref());
                if tag == "TimeCreated" && in_system {
                    for attr in e.attributes().flatten() {
                        if local_name_str(attr.key.as_ref()) == "SystemTime" {
                            out.system_time = attr.unescape_value().ok().map(|s| s.into_owned());
                        }
                    }
                } else if tag == "Data" && in_event_data {
                    for attr in e.attributes().flatten() {
                        if local_name_str(attr.key.as_ref()) == "Name"
                            && let Ok(name) = attr.unescape_value()
                        {
                            out.event_data.entry(name.into_owned()).or_default();
                        }
                    }
                }
            }
            Ok(XmlEvent::Text(t)) => {
                if current_system_tag.is_some() || current_data_name.is_some() {
                    let text = t
                        .unescape()
                        .map_err(|err| invalid("raw", format!("XML text unescape error: {err}")))?;
                    text_buf.push_str(&text);
                }
            }
            Ok(XmlEvent::CData(c)) => {
                if current_system_tag.is_some() || current_data_name.is_some() {
                    let text = c
                        .decode()
                        .map_err(|err| invalid("raw", format!("XML CDATA decode error: {err}")))?;
                    text_buf.push_str(&text);
                }
            }
            Ok(XmlEvent::End(e)) => {
                let tag = local_name_str(e.name().as_ref());
                match tag.as_str() {
                    "Event" => {
                        in_event = false;
                        saw_event_end = true;
                    }
                    "System" => in_system = false,
                    "EventData" => in_event_data = false,
                    "Data" => {
                        if let Some(name) = current_data_name.take() {
                            out.event_data.insert(name, text_buf.trim().to_owned());
                            text_buf.clear();
                        }
                    }
                    other if in_system && current_system_tag.as_deref() == Some(other) => {
                        let val = text_buf.trim().to_owned();
                        match other {
                            "EventID" => out.event_id_raw = Some(val),
                            "EventRecordID" => out.event_record_id = Some(val),
                            "Computer" => out.computer = Some(val),
                            _ => {}
                        }
                        current_system_tag = None;
                        text_buf.clear();
                    }
                    _ => {}
                }
            }
            Ok(XmlEvent::Eof) => break,
            Err(err) => return Err(invalid("raw", format!("invalid Sysmon XML: {err}"))),
            _ => {}
        }
    }

    if !saw_event_end {
        return Err(invalid("raw", "incomplete Sysmon <Event> XML document"));
    }
    Ok(out)
}

/// Parses Sysmon `UtcTime` (`YYYY-MM-DD HH:MM:SS(.f)` — always UTC per Sysmon spec)
/// or RFC 3339 / ISO 8601 `TimeCreated/@SystemTime`.
fn parse_sysmon_timestamp(
    doc: &ParsedSysmonEvent,
) -> Result<(DateTime<Utc>, String), NormalizeError> {
    if let Some(utc_time) = doc.event_data.get("UtcTime").filter(|s| !s.is_empty()) {
        if let Ok(dt) = parse_sensor_time("UtcTime", utc_time) {
            return Ok((dt, utc_time.clone()));
        }
        for fmt in [
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%dT%H:%M:%S",
        ] {
            if let Ok(naive) = NaiveDateTime::parse_from_str(utc_time.trim(), fmt) {
                return Ok((Utc.from_utc_datetime(&naive), utc_time.clone()));
            }
        }
        return Err(invalid(
            "UtcTime",
            format!("unrecognized Sysmon UtcTime {utc_time:?}"),
        ));
    }

    if let Some(sys_time) = doc.system_time.as_deref().filter(|s| !s.is_empty()) {
        let dt = parse_sensor_time("SystemTime", sys_time)?;
        return Ok((dt, sys_time.to_owned()));
    }

    Err(NormalizeError::MissingField("UtcTime"))
}

/// Extracts executable basename across both POSIX (`/`) and Windows (`\`) separators
/// regardless of the OS running `phantom-worker`.
fn executable_basename(path: &str) -> Option<String> {
    path.rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .map(str::to_owned)
}

fn opt_pid(doc: &ParsedSysmonEvent, key: &'static str) -> Result<Option<i64>, NormalizeError> {
    match doc.event_data.get(key).map(String::as_str) {
        None | Some("") | Some("-") => Ok(None),
        Some(s) => s
            .trim()
            .parse::<i64>()
            .map(Some)
            .map_err(|_| invalid(key, format!("invalid integer PID {s:?}"))),
    }
}

fn opt_port_str(doc: &ParsedSysmonEvent, key: &'static str) -> Result<Option<u16>, NormalizeError> {
    match doc.event_data.get(key).map(String::as_str) {
        None | Some("") | Some("-") => Ok(None),
        Some(s) => s
            .trim()
            .parse::<u16>()
            .map(Some)
            .map_err(|_| invalid(key, format!("invalid port number {s:?}"))),
    }
}

fn req_ip_str(doc: &ParsedSysmonEvent, key: &'static str) -> Result<String, NormalizeError> {
    let raw = doc
        .event_data
        .get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != "-")
        .ok_or(NormalizeError::MissingField(key))?;
    IpAddr::from_str(raw.trim())
        .map(|ip| ip.to_string())
        .map_err(|_| invalid(key, format!("invalid IP address {raw:?}")))
}

fn req_nonempty_data<'a>(
    doc: &'a ParsedSysmonEvent,
    key: &'static str,
) -> Result<&'a str, NormalizeError> {
    doc.event_data
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-")
        .ok_or(NormalizeError::MissingField(key))
}

fn opt_nonempty_data(doc: &ParsedSysmonEvent, key: &str) -> Option<String> {
    doc.event_data
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-")
        .map(str::to_owned)
}

fn insert_if_present(
    doc: &ParsedSysmonEvent,
    src_key: &str,
    dst_key: &str,
    dst: &mut Map<String, Value>,
) {
    if let Some(val) = opt_nonempty_data(doc, src_key) {
        dst.insert(dst_key.to_owned(), Value::String(val));
    }
}

struct ValidatedSysmonDoc {
    doc: ParsedSysmonEvent,
    event_id: u32,
    computer: String,
    record_id: String,
    timestamp: DateTime<Utc>,
    source_time_raw: String,
}

fn parse_validated_doc(
    record: &RawRecord<'_>,
) -> Result<Option<ValidatedSysmonDoc>, NormalizeError> {
    let obj = as_object(record.payload)?;
    let raw = req_str(obj, "raw")?;
    let envelope_program = opt_str(obj, "program")?;

    let xml = match extract_sysmon_xml(raw, envelope_program)? {
        ExtractedPayload::NonSysmon => return Ok(None),
        ExtractedPayload::Xml(xml) => xml,
    };

    let doc = parse_sysmon_xml(xml)?;
    let event_id_raw = doc
        .event_id_raw
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(NormalizeError::MissingField("System.EventID"))?;
    let event_id = event_id_raw.parse::<u32>().map_err(|_| {
        invalid(
            "System.EventID",
            format!("invalid EventID {event_id_raw:?}"),
        )
    })?;

    let computer = doc
        .computer
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(NormalizeError::MissingField("System.Computer"))?
        .to_owned();
    let record_id = doc
        .event_record_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(NormalizeError::MissingField("System.EventRecordID"))?
        .to_owned();

    let (timestamp, source_time_raw) = parse_sysmon_timestamp(&doc)?;
    Ok(Some(ValidatedSysmonDoc {
        doc,
        event_id,
        computer,
        record_id,
        timestamp,
        source_time_raw,
    }))
}

impl Adapter for SysmonAdapter {
    fn sensor(&self) -> SensorKind {
        SensorKind::Sysmon
    }

    fn version(&self) -> &'static str {
        ADAPTER_VERSION
    }

    fn normalize(&self, record: &RawRecord<'_>) -> Result<Vec<NormalizedEvent>, NormalizeError> {
        let Some(ValidatedSysmonDoc {
            doc,
            event_id,
            computer,
            record_id,
            timestamp,
            source_time_raw,
        }) = parse_validated_doc(record)?
        else {
            return Ok(vec![]);
        };

        let key = dedup_key(SensorKind::Sysmon, &[&computer, &record_id]);
        let guid = req_nonempty_data(&doc, "ProcessGuid")?.to_owned();
        let pid = opt_pid(&doc, "ProcessId")?;
        let exe = opt_nonempty_data(&doc, "Image");
        let name = exe.as_deref().and_then(executable_basename);

        let mut data = Map::new();
        data.insert("event_id".into(), json!(event_id));
        data.insert("computer".into(), json!(computer));
        data.insert("event_record_id".into(), json!(record_id));
        insert_if_present(&doc, "User", "user", &mut data);

        let (event_type, network, cmdline) = match event_id {
            1 => {
                insert_if_present(&doc, "ParentProcessGuid", "parent_process_guid", &mut data);
                insert_if_present(&doc, "ParentProcessId", "parent_pid", &mut data);
                insert_if_present(&doc, "ParentImage", "parent_image", &mut data);
                insert_if_present(&doc, "ParentCommandLine", "parent_command_line", &mut data);
                insert_if_present(&doc, "CurrentDirectory", "current_directory", &mut data);
                insert_if_present(&doc, "Hashes", "hashes", &mut data);
                (
                    EventType::ProcessStart,
                    None,
                    opt_nonempty_data(&doc, "CommandLine"),
                )
            }
            3 => {
                let src_ip = req_ip_str(&doc, "SourceIp")?;
                let dst_ip = req_ip_str(&doc, "DestinationIp")?;
                let src_port = opt_port_str(&doc, "SourcePort")?;
                let dst_port = opt_port_str(&doc, "DestinationPort")?;
                let proto = opt_nonempty_data(&doc, "Protocol").map(|s| s.to_ascii_lowercase());
                if let Some(initiated_raw) = opt_nonempty_data(&doc, "Initiated") {
                    let initiated =
                        initiated_raw
                            .to_ascii_lowercase()
                            .parse::<bool>()
                            .map_err(|_| {
                                invalid(
                                    "Initiated",
                                    format!("expected boolean, got {initiated_raw:?}"),
                                )
                            })?;
                    data.insert("initiated".into(), json!(initiated));
                }
                insert_if_present(&doc, "SourceHostname", "source_hostname", &mut data);
                insert_if_present(
                    &doc,
                    "DestinationHostname",
                    "destination_hostname",
                    &mut data,
                );
                (
                    EventType::NetworkConnection,
                    Some(NetworkInfo {
                        src_ip: Some(src_ip),
                        src_port,
                        dst_ip: Some(dst_ip),
                        dst_port,
                        proto,
                        community_id: None,
                    }),
                    None,
                )
            }
            5 => (EventType::ProcessEnd, None, None),
            other => {
                return Err(NormalizeError::Unsupported(format!(
                    "Sysmon EventID {other} is not mapped by PHANTOM"
                )));
            }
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
            process: Some(ProcessInfo {
                pid,
                name,
                exe,
                cmdline,
                guid: Some(guid),
                container_id: None,
            }),
            rule: None,
            data,
            quality: Map::new(),
            dedup_key: key,
        }])
    }

    fn observe_health(&self, record: &RawRecord<'_>) -> Option<HealthObservation> {
        let ValidatedSysmonDoc {
            event_id,
            computer,
            timestamp: observed_at,
            ..
        } = parse_validated_doc(record).ok()??;
        let mut details = Map::new();
        details.insert("computer".into(), json!(computer));
        details.insert("event_id".into(), json!(event_id));
        Some(HealthObservation {
            observed_at,
            capture_drops: None,
            degraded: false,
            details,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_ingestion::{LineOutcome, TailLine, process_line};

    fn line(payload: Value) -> TailLine {
        TailLine {
            offset: 0,
            text: payload.to_string(),
            oversized: false,
        }
    }

    #[test]
    fn handles_xml_declaration_bom_cdata_entities_and_windows_paths() {
        let raw_xml = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?><e:Event xmlns:e=\"http://schemas.microsoft.com/win/2004/08/events/event\"><e:System><e:EventID>1</e:EventID><e:EventRecordID>77</e:EventRecordID><e:Computer>WIN-SYNTH-01</e:Computer></e:System><e:EventData><e:Data Name=\"UtcTime\">2026-12-04 06:00:10.120</e:Data><e:Data Name=\"ProcessGuid\">{guid-1}</e:Data><e:Data Name=\"ProcessId\">4120</e:Data><e:Data Name=\"Image\">C:\\Windows\\System32\\curl.exe</e:Data><e:Data Name=\"CommandLine\"><![CDATA[curl.exe \"http://198.51.100.7/p\" &amp; whoami]]></e:Data><e:Data Name=\"ParentProcessGuid\">{guid-0}</e:Data></e:EventData></e:Event>";
        let out = process_line(
            &SysmonAdapter,
            "sysmon-win-01",
            "sysmon.json",
            &line(json!({ "program": "sysmon", "raw": raw_xml })),
        );
        let LineOutcome::Accepted { events, .. } = out else {
            panic!("expected accepted, got {out:?}");
        };
        assert_eq!(events.len(), 1);
        let p = events[0].process.as_ref().expect("process");
        assert_eq!(p.pid, Some(4120));
        assert_eq!(p.name.as_deref(), Some("curl.exe"));
        assert_eq!(p.exe.as_deref(), Some("C:\\Windows\\System32\\curl.exe"));
        assert_eq!(
            p.cmdline.as_deref(),
            Some("curl.exe \"http://198.51.100.7/p\" &amp; whoami")
        );
    }

    #[test]
    fn handles_rfc5424_and_entities_in_text_nodes() {
        let rfc5424 = "<134>1 2026-12-04T06:00:10Z lab-app-01 sysmon 412 - - <Event><System><EventID>1</EventID><EventRecordID>88</EventRecordID><Computer>lab-app-01</Computer></System><EventData><Data Name=\"UtcTime\">2026-12-04 06:00:10.120</Data><Data Name=\"ProcessGuid\">{guid-2}</e:Data><Data Name=\"ProcessId\">900</Data><Data Name=\"Image\">/bin/sh</Data><Data Name=\"CommandLine\">sh -c \"id &amp;&amp; whoami\"</Data></EventData></Event>";
        let fixed = rfc5424.replace("</e:Data>", "</Data>");
        let out = process_line(
            &SysmonAdapter,
            "sysmon-01",
            "sysmon.json",
            &line(json!({ "raw": fixed })),
        );
        let LineOutcome::Accepted { events, .. } = out else {
            panic!("expected accepted, got {out:?}");
        };
        assert_eq!(
            events[0]
                .process
                .as_ref()
                .and_then(|p| p.cmdline.as_deref()),
            Some("sh -c \"id && whoami\"")
        );
    }

    #[test]
    fn rejects_invalid_ip_and_unsupported_event_id() {
        let bad_ip = "<Event><System><EventID>3</EventID><EventRecordID>90</EventRecordID><Computer>lab-app-01</Computer></System><EventData><Data Name=\"UtcTime\">2026-12-04 06:00:10.120</Data><Data Name=\"ProcessGuid\">{guid-3}</Data><Data Name=\"SourceIp\">not-an-ip</Data><Data Name=\"DestinationIp\">198.51.100.7</Data></EventData></Event>";
        assert!(matches!(
            process_line(
                &SysmonAdapter,
                "sysmon-01",
                "sysmon.json",
                &line(json!({"raw": bad_ip}))
            ),
            LineOutcome::Quarantined { .. }
        ));

        let unsupported = "<Event><System><EventID>11</EventID><EventRecordID>91</EventRecordID><Computer>lab-app-01</Computer></System><EventData><Data Name=\"UtcTime\">2026-12-04 06:00:10.120</Data><Data Name=\"ProcessGuid\">{guid-3}</Data></EventData></Event>";
        assert!(matches!(
            process_line(
                &SysmonAdapter,
                "sysmon-01",
                "sysmon.json",
                &line(json!({"raw": unsupported}))
            ),
            LineOutcome::Quarantined { .. }
        ));
    }
}
