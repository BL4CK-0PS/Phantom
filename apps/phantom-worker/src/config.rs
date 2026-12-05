//! Worker configuration from environment variables. Secrets (the database URL) are
//! read from the environment only and never logged.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use phantom_domain::SensorKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    /// Lines are already schema-v1 normalized events (replay adapter).
    Canonical,
    /// Raw Suricata EVE JSON (`phantom-sensor-suricata`). REVIEW(Kishanth): added by Dharshan.
    SuricataEve,
    /// Raw Wazuh `alerts.json` (`phantom-sensor-wazuh`). REVIEW(Kishanth): added by Dharshan.
    WazuhAlerts,
    /// Raw osquery `osqueryd.results.log` (`phantom-sensor-osquery`).
    OsqueryResults,
    /// Raw Falco `events.json` (`phantom-sensor-falco`).
    FalcoJson,
    /// Raw Zeek JSON logs (`conn`, `dns`, `http`, `ssl`, `ssh`, `notice`) (`phantom-sensor-zeek`).
    ZeekJson,
    /// Periodic Zeek `capture_loss.log` health feed (`phantom-sensor-zeek`).
    ZeekCaptureLoss,
    /// Sysmon XML wrapped in rsyslog JSON envelope (`phantom-sensor-sysmon`).
    SysmonJson,
}

impl SourceFormat {
    pub const SUPPORTED: &'static str =
        "canonical, suricata-eve, wazuh-alerts, osquery-results, falco-json, zeek-json, zeek-capture-loss, sysmon-json";

    fn parse(s: &str) -> Option<Self> {
        match s {
            "canonical" => Some(SourceFormat::Canonical),
            "suricata-eve" => Some(SourceFormat::SuricataEve),
            "wazuh-alerts" => Some(SourceFormat::WazuhAlerts),
            "osquery-results" => Some(SourceFormat::OsqueryResults),
            "falco-json" => Some(SourceFormat::FalcoJson),
            "zeek-json" => Some(SourceFormat::ZeekJson),
            "zeek-capture-loss" => Some(SourceFormat::ZeekCaptureLoss),
            "sysmon-json" => Some(SourceFormat::SysmonJson),
            _ => None,
        }
    }

    /// A raw sensor format may only be read as that sensor, so a misconfigured
    /// source cannot store one sensor's evidence under another's name.
    fn allowed_for(self, kind: SensorKind) -> bool {
        match self {
            SourceFormat::Canonical => true,
            SourceFormat::SuricataEve => kind == SensorKind::Suricata,
            SourceFormat::WazuhAlerts => kind == SensorKind::Wazuh,
            SourceFormat::OsqueryResults => kind == SensorKind::Osquery,
            SourceFormat::FalcoJson => kind == SensorKind::Falco,
            SourceFormat::ZeekJson | SourceFormat::ZeekCaptureLoss => kind == SensorKind::Zeek,
            SourceFormat::SysmonJson => kind == SensorKind::Sysmon,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceConfig {
    pub sensor_id: String,
    pub kind: SensorKind,
    pub format: SourceFormat,
    pub path: PathBuf,
}

pub struct WorkerConfig {
    pub database_url: String,
    pub sources: Vec<SourceConfig>,
    pub interval: Duration,
}

impl std::fmt::Debug for WorkerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerConfig")
            .field("database_url", &"<redacted>")
            .field("sources", &self.sources)
            .field("interval", &self.interval)
            .finish()
    }
}

fn valid_sensor_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Parses `PHANTOM_SOURCES`: entries `<sensor_id>=<kind>:<format>:<path>` separated by `;`.
/// The path may itself contain `:` (Windows drive letters).
pub fn parse_sources(spec: &str) -> Result<Vec<SourceConfig>, String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in spec.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let (sensor_id, rest) =
            entry.split_once('=').ok_or_else(|| format!("source {entry:?}: expected <sensor_id>=<kind>:<format>:<path>"))?;
        let sensor_id = sensor_id.trim();
        if !valid_sensor_id(sensor_id) {
            return Err(format!("source {entry:?}: sensor id must match [a-z0-9_-]{{1,64}}"));
        }
        let mut parts = rest.splitn(3, ':');
        let (Some(kind), Some(format), Some(path)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(format!("source {entry:?}: expected <sensor_id>=<kind>:<format>:<path>"));
        };
        let kind = SensorKind::from_str(kind.trim()).map_err(|_| format!("source {entry:?}: unknown sensor kind {kind:?}"))?;
        let format = SourceFormat::parse(format.trim())
            .ok_or_else(|| format!("source {entry:?}: unknown format {format:?}; supported: {}", SourceFormat::SUPPORTED))?;
        if !format.allowed_for(kind) {
            return Err(format!("source {entry:?}: format cannot be read as sensor kind {kind}"));
        }
        let path = PathBuf::from(path.trim());
        if path.as_os_str().is_empty() {
            return Err(format!("source {entry:?}: empty path"));
        }
        if !seen.insert((sensor_id.to_owned(), path.clone())) {
            return Err(format!("source {entry:?} is listed twice"));
        }
        out.push(SourceConfig { sensor_id: sensor_id.to_owned(), kind, format, path });
    }
    Ok(out)
}

pub fn from_env() -> Result<WorkerConfig, String> {
    let database_url = std::env::var("PHANTOM_DATABASE_URL").map_err(|_| "PHANTOM_DATABASE_URL is not set".to_owned())?;
    let sources = parse_sources(&std::env::var("PHANTOM_SOURCES").unwrap_or_default())?;
    let interval_ms = match std::env::var("PHANTOM_WORKER_INTERVAL_MS") {
        Ok(v) => v.parse::<u64>().map_err(|_| format!("PHANTOM_WORKER_INTERVAL_MS must be a number, got {v:?}"))?,
        Err(_) => 1000,
    };
    Ok(WorkerConfig { database_url, sources, interval: Duration::from_millis(interval_ms.clamp(100, 60_000)) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sources_including_windows_paths() {
        let s = parse_sources("suricata-01=suricata:canonical:/var/log/eve.jsonl; zeek-01=zeek:canonical:C:\\logs\\zeek.jsonl;")
            .expect("valid");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].kind, SensorKind::Suricata);
        assert_eq!(s[1].path, PathBuf::from("C:\\logs\\zeek.jsonl"));
    }

    #[test]
    fn empty_spec_means_no_sources() {
        assert_eq!(parse_sources("  ").expect("valid"), vec![]);
    }

    #[test]
    fn bad_sources_are_reported() {
        assert!(parse_sources("x=suricata:canonical").is_err(), "missing path");
        assert!(parse_sources("x=nmap:canonical:/a").is_err(), "unknown kind");
        assert!(parse_sources("x=zeek:pcap:/a").is_err(), "unknown format");
        assert!(parse_sources("Bad Id=zeek:canonical:/a").is_err(), "bad sensor id");
        assert!(parse_sources("x=zeek:canonical:/a;x=zeek:canonical:/a").is_err(), "duplicate");
    }

    #[test]
    fn raw_sensor_formats_are_locked_to_their_sensor() {
        let s = parse_sources("suricata-01=suricata:suricata-eve:/var/log/suricata/eve.json;wazuh-01=wazuh:wazuh-alerts:/var/ossec/logs/alerts/alerts.json;osquery-01=osquery:osquery-results:/var/log/osquery/osqueryd.results.log;falco-01=falco:falco-json:/var/log/falco/events.json")
            .expect("valid");
        assert_eq!(s[0].format, SourceFormat::SuricataEve);
        assert_eq!(s[1].format, SourceFormat::WazuhAlerts);
        assert_eq!(s[2].format, SourceFormat::OsqueryResults);
        assert_eq!(s[3].format, SourceFormat::FalcoJson);
        assert!(parse_sources("x=zeek:suricata-eve:/a").is_err(), "EVE read as zeek");
        assert!(parse_sources("x=suricata:wazuh-alerts:/a").is_err(), "alerts read as suricata");
        assert!(parse_sources("x=wazuh:osquery-results:/a").is_err(), "osquery read as wazuh");
        assert!(parse_sources("x=wazuh:falco-json:/a").is_err(), "falco read as wazuh");
        assert!(parse_sources("x=suricata:zeek-json:/a").is_err(), "zeek read as suricata");
        assert!(parse_sources("x=wazuh:sysmon-json:/a").is_err(), "sysmon read as wazuh");

        let zeek_sysmon = parse_sources(
            "zeek-conn=zeek:zeek-json:/logs/conn.log;zeek-loss=zeek:zeek-capture-loss:/logs/capture_loss.log;sysmon-lab-01=sysmon:sysmon-json:/var/log/phantom/sysmon.jsonl",
        )
        .expect("valid zeek and sysmon");
        assert_eq!(zeek_sysmon[0].format, SourceFormat::ZeekJson);
        assert_eq!(zeek_sysmon[1].format, SourceFormat::ZeekCaptureLoss);
        assert_eq!(zeek_sysmon[2].format, SourceFormat::SysmonJson);
    }

    #[test]
    fn debug_output_hides_database_url() {
        let c = WorkerConfig { database_url: "postgres://u:secret@h/db".into(), sources: vec![], interval: Duration::from_secs(1) };
        assert!(!format!("{c:?}").contains("secret"));
    }
}
