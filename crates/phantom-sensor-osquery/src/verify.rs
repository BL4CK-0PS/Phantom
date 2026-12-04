//! Controller action verification backed by fixed read-only osquery queries.
//!
//! Maps verification results directly onto `phantom_controller::Verification`:
//! * `verified`    -> `Verification::Confirmed` (`ExecutionStatus::Success`)
//! * `failed`      -> `Verification::Mismatch`  (`ExecutionStatus::Failed`)
//! * `uncertain`   -> `Verification::Unknown`   (`ExecutionStatus::Uncertain`)
//! * `unsupported` -> `Verification::Unknown`   (`ExecutionStatus::Uncertain`) with `"status": "unsupported"`
//!
//! Safety guarantees:
//! * SQL statements come strictly from [`FixedQueryId::sql`]; action fields are never interpolated.
//! * Exit code 0 or empty rows never count as proof of state change.
//! * Stale, host-mismatched, or failed query results never produce `Confirmed`.
//! * Unsupported `iptables` visibility (e.g. `nf_tables`-only hosts) produces `Unknown`
//!   (`"unsupported"`), never `Confirmed`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use phantom_controller::{ActionVerifier, Verification};
use phantom_domain::policy::{ActionKind, ResolvedAction};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const ENV_VERIFIER_CONFIG: &str = "PHANTOM_OSQUERY_VERIFIER_CONFIG";
pub const DEFAULT_MAX_AGE_SECS: i64 = 120;
const MAX_FUTURE_SKEW_SECS: i64 = 60;

/// Fixed verification query identifiers (docs/sensors/osquery.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixedQueryId {
    Listening,
    Processes,
    Iptables,
}

impl FixedQueryId {
    pub fn as_str(self) -> &'static str {
        match self {
            FixedQueryId::Listening => "listening",
            FixedQueryId::Processes => "processes",
            FixedQueryId::Iptables => "iptables",
        }
    }

    pub fn sql(self) -> &'static str {
        match self {
            FixedQueryId::Listening => {
                "SELECT lp.port, lp.address, lp.protocol, lp.family, lp.pid, lp.net_namespace, p.name AS process_name, p.path AS process_path FROM listening_ports AS lp LEFT JOIN processes AS p ON lp.pid = p.pid WHERE lp.port > 0;"
            }
            FixedQueryId::Processes => {
                "SELECT pid, name, path, cmdline, state, uid, on_disk FROM processes;"
            }
            FixedQueryId::Iptables => {
                "SELECT filter_name, chain, policy, target, protocol, src_ip, dst_ip, src_port, dst_port FROM iptables;"
            }
        }
    }
}

/// Semantic outcome recorded inside `Verification` detail JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    Failed,
    Uncertain,
    Unsupported,
}

/// Structured audit payload embedded in `Verification::{Confirmed, Mismatch, Unknown}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OsqueryVerificationOutcome {
    pub status: VerificationStatus,
    pub action: String,
    pub action_id: String,
    pub query_id: FixedQueryId,
    pub host: String,
    pub observed_at: Option<DateTime<Utc>>,
    pub expected: Value,
    pub observed: Value,
    pub reason: String,
}

impl OsqueryVerificationOutcome {
    pub fn into_verification(self) -> Verification {
        let payload = serde_json::to_value(&self)
            .unwrap_or_else(|e| json!({"status": "uncertain", "reason": e.to_string()}));
        match self.status {
            VerificationStatus::Verified => Verification::Confirmed(payload),
            VerificationStatus::Failed => Verification::Mismatch(payload),
            VerificationStatus::Uncertain | VerificationStatus::Unsupported => {
                Verification::Unknown(payload)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct QueryObservation {
    pub host: String,
    pub query_id: FixedQueryId,
    pub observed_at: DateTime<Utc>,
    pub rows: Vec<Map<String, Value>>,
    pub error: Option<String>,
    pub unsupported_reason: Option<String>,
}

/// Source of read-only osquery verification observations.
pub trait OsqueryQueryRunner: Send + Sync {
    fn query(&self, id: FixedQueryId) -> QueryObservation;
}

/// Live Linux runner invoking `osqueryi --json <fixed SQL>` without a shell.
#[derive(Debug, Clone)]
pub struct SystemOsqueryRunner {
    pub program: String,
    pub host: String,
}

impl Default for SystemOsqueryRunner {
    fn default() -> Self {
        let host = std::env::var("HOSTNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "localhost".into());
        Self {
            program: "osqueryi".into(),
            host,
        }
    }
}

fn looks_unsupported_iptables(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such table: iptables")
        || lower.contains("nf_tables")
        || lower.contains("nftables")
        || lower.contains("iptables table unsupported")
}

impl OsqueryQueryRunner for SystemOsqueryRunner {
    fn query(&self, id: FixedQueryId) -> QueryObservation {
        let observed_at = Utc::now();
        let output = match Command::new(&self.program)
            .arg("--json")
            .arg(id.sql())
            .output()
        {
            Ok(out) => out,
            Err(e) => {
                return QueryObservation {
                    host: self.host.clone(),
                    query_id: id,
                    observed_at,
                    rows: Vec::new(),
                    error: Some(format!("failed to execute {}: {e}", self.program)),
                    unsupported_reason: (e.kind() == std::io::ErrorKind::NotFound)
                        .then(|| format!("{} binary not available on host", self.program)),
                };
            }
        };

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if id == FixedQueryId::Iptables && looks_unsupported_iptables(&stderr) {
            return QueryObservation {
                host: self.host.clone(),
                query_id: id,
                observed_at,
                rows: Vec::new(),
                error: Some(stderr.clone()),
                unsupported_reason: Some(format!("osquery iptables table unavailable: {stderr}")),
            };
        }

        if !output.status.success() {
            return QueryObservation {
                host: self.host.clone(),
                query_id: id,
                observed_at,
                rows: Vec::new(),
                error: Some(format!(
                    "{} exited with {}: {}",
                    self.program,
                    output.status,
                    if stderr.is_empty() {
                        "no stderr"
                    } else {
                        &stderr
                    }
                )),
                unsupported_reason: None,
            };
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let parsed: Result<Vec<Map<String, Value>>, _> = serde_json::from_str(stdout.trim());
        match parsed {
            Ok(rows) => QueryObservation {
                host: self.host.clone(),
                query_id: id,
                observed_at,
                rows,
                error: None,
                unsupported_reason: None,
            },
            Err(e) => QueryObservation {
                host: self.host.clone(),
                query_id: id,
                observed_at,
                rows: Vec::new(),
                error: Some(format!("invalid JSON from {}: {e}", self.program)),
                unsupported_reason: None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoyExpectation {
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub process_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsqueryVerifierConfig {
    #[serde(default)]
    pub expected_host: Option<String>,
    #[serde(default = "default_max_age_secs")]
    pub max_age_secs: i64,
    #[serde(default)]
    pub verify_firewall_profiles: bool,
    #[serde(default)]
    pub decoys: BTreeMap<String, DecoyExpectation>,
    #[serde(default)]
    pub decoy_profiles: BTreeMap<String, DecoyExpectation>,
}

fn default_max_age_secs() -> i64 {
    DEFAULT_MAX_AGE_SECS
}

impl Default for OsqueryVerifierConfig {
    fn default() -> Self {
        Self {
            expected_host: None,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verify_firewall_profiles: true,
            decoys: BTreeMap::new(),
            decoy_profiles: BTreeMap::new(),
        }
    }
}

impl OsqueryVerifierConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| {
            format!(
                "cannot read osquery verifier config {}: {e}",
                path.display()
            )
        })?;
        let cfg: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid osquery verifier config {}: {e}", path.display()))?;
        if cfg.max_age_secs <= 0 || cfg.max_age_secs > 3600 {
            return Err("max_age_secs must be between 1 and 3600".into());
        }
        Ok(cfg)
    }
}

type ClockFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Controller `ActionVerifier` backed by fixed osquery queries.
pub struct OsqueryVerifier<R: OsqueryQueryRunner> {
    cfg: OsqueryVerifierConfig,
    runner: Arc<R>,
    now: ClockFn,
}

impl<R: OsqueryQueryRunner> OsqueryVerifier<R> {
    pub fn new(cfg: OsqueryVerifierConfig, runner: R) -> Self {
        Self {
            cfg,
            runner: Arc::new(runner),
            now: Arc::new(Utc::now),
        }
    }

    pub fn with_clock(
        cfg: OsqueryVerifierConfig,
        runner: Arc<R>,
        now: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
    ) -> Self {
        Self {
            cfg,
            runner,
            now: Arc::new(now),
        }
    }

    fn action_id(action: &ResolvedAction, receipt: &Value) -> String {
        if let Some(id) = receipt.get("action_id").and_then(Value::as_str)
            && !id.trim().is_empty()
        {
            return id.to_owned();
        }
        format!("{}:{}", action.kind().as_str(), action.target_ref())
    }

    fn receipt_executed_at(receipt: &Value) -> Option<DateTime<Utc>> {
        let raw = receipt.get("executed_at")?;
        match raw {
            Value::String(s) => DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|t| t.with_timezone(&Utc)),
            Value::Number(n) => n
                .as_i64()
                .and_then(|s| DateTime::<Utc>::from_timestamp(s, 0)),
            _ => None,
        }
    }

    fn validate_observation(
        &self,
        action: &ResolvedAction,
        receipt: &Value,
        obs: &QueryObservation,
        expected: &Value,
    ) -> Option<OsqueryVerificationOutcome> {
        let action_name = action.kind().as_str().to_owned();
        let action_id = Self::action_id(action, receipt);

        if let Some(reason) = &obs.unsupported_reason {
            return Some(OsqueryVerificationOutcome {
                status: VerificationStatus::Unsupported,
                action: action_name,
                action_id,
                query_id: obs.query_id,
                host: obs.host.clone(),
                observed_at: Some(obs.observed_at),
                expected: expected.clone(),
                observed: json!({"row_count": obs.rows.len(), "error": obs.error}),
                reason: reason.clone(),
            });
        }

        if let Some(err) = &obs.error {
            return Some(OsqueryVerificationOutcome {
                status: VerificationStatus::Uncertain,
                action: action_name,
                action_id,
                query_id: obs.query_id,
                host: obs.host.clone(),
                observed_at: Some(obs.observed_at),
                expected: expected.clone(),
                observed: json!({"row_count": obs.rows.len(), "error": err}),
                reason: format!("osquery query failed: {err}"),
            });
        }

        if let Some(expected_host) = &self.cfg.expected_host
            && &obs.host != expected_host
        {
            return Some(OsqueryVerificationOutcome {
                status: VerificationStatus::Uncertain,
                action: action_name,
                action_id,
                query_id: obs.query_id,
                host: obs.host.clone(),
                observed_at: Some(obs.observed_at),
                expected: expected.clone(),
                observed: json!({"observed_host": obs.host}),
                reason: format!(
                    "observation host {:?} does not match expected host {:?}",
                    obs.host, expected_host
                ),
            });
        }

        let now = (self.now)();
        let age = now - obs.observed_at;
        if age > Duration::seconds(self.cfg.max_age_secs) {
            return Some(OsqueryVerificationOutcome {
                status: VerificationStatus::Uncertain,
                action: action_name,
                action_id,
                query_id: obs.query_id,
                host: obs.host.clone(),
                observed_at: Some(obs.observed_at),
                expected: expected.clone(),
                observed: json!({"age_secs": age.num_seconds(), "max_age_secs": self.cfg.max_age_secs}),
                reason: format!(
                    "stale osquery observation ({}s old, max {}s)",
                    age.num_seconds(),
                    self.cfg.max_age_secs
                ),
            });
        }
        if obs.observed_at - now > Duration::seconds(MAX_FUTURE_SKEW_SECS) {
            return Some(OsqueryVerificationOutcome {
                status: VerificationStatus::Uncertain,
                action: action_name,
                action_id,
                query_id: obs.query_id,
                host: obs.host.clone(),
                observed_at: Some(obs.observed_at),
                expected: expected.clone(),
                observed: json!({"observed_at": obs.observed_at, "now": now}),
                reason: "osquery observation timestamp exceeds allowed future skew".into(),
            });
        }
        if let Some(exec_at) = Self::receipt_executed_at(receipt)
            && obs.observed_at < exec_at
        {
            return Some(OsqueryVerificationOutcome {
                status: VerificationStatus::Uncertain,
                action: action_name,
                action_id,
                query_id: obs.query_id,
                host: obs.host.clone(),
                observed_at: Some(obs.observed_at),
                expected: expected.clone(),
                observed: json!({"observed_at": obs.observed_at, "executed_at": exec_at}),
                reason: "osquery observation predates action execution timestamp".into(),
            });
        }

        None
    }

    fn row_str<'a>(row: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
        row.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    fn row_u16(row: &Map<String, Value>, key: &str) -> Option<u16> {
        match row.get(key)? {
            Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
            Value::String(s) => s.trim().parse::<u16>().ok(),
            _ => None,
        }
    }

    fn matches_protocol(row: &Map<String, Value>, expected: &str) -> bool {
        let Some(raw) = row.get("protocol") else {
            return false;
        };
        let norm = match raw {
            Value::Number(n) => match n.as_u64() {
                Some(6) => "tcp",
                Some(17) => "udp",
                Some(1) => "icmp",
                _ => return false,
            },
            Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "6" | "tcp" => "tcp",
                "17" | "udp" => "udp",
                "1" | "icmp" => "icmp",
                other => return other == expected.to_ascii_lowercase(),
            },
            _ => return false,
        };
        norm.eq_ignore_ascii_case(expected)
    }

    fn verify_decoy_expectation(
        &self,
        action: &ResolvedAction,
        receipt: &Value,
        expectation: &DecoyExpectation,
    ) -> OsqueryVerificationOutcome {
        let action_name = action.kind().as_str().to_owned();
        let action_id = Self::action_id(action, receipt);
        let expected_json = serde_json::to_value(expectation).unwrap_or(Value::Null);

        if let Some(port) = expectation.port {
            let obs = self.runner.query(FixedQueryId::Listening);
            if let Some(early) = self.validate_observation(action, receipt, &obs, &expected_json) {
                return early;
            }
            if obs.rows.is_empty() {
                return OsqueryVerificationOutcome {
                    status: VerificationStatus::Uncertain,
                    action: action_name,
                    action_id,
                    query_id: FixedQueryId::Listening,
                    host: obs.host,
                    observed_at: Some(obs.observed_at),
                    expected: expected_json,
                    observed: json!({"listening_count": 0}),
                    reason: "listening_ports query returned 0 rows; cannot confirm host socket visibility".into(),
                };
            }
            let matched: Vec<&Map<String, Value>> = obs
                .rows
                .iter()
                .filter(|r| {
                    Self::row_u16(r, "port") == Some(port)
                        && expectation
                            .protocol
                            .as_deref()
                            .is_none_or(|p| Self::matches_protocol(r, p))
                        && expectation.process_name.as_deref().is_none_or(|pn| {
                            Self::row_str(r, "process_name") == Some(pn)
                                || Self::row_str(r, "name") == Some(pn)
                        })
                        && expectation.process_path.as_deref().is_none_or(|pp| {
                            Self::row_str(r, "process_path") == Some(pp)
                                || Self::row_str(r, "path") == Some(pp)
                        })
                })
                .collect();

            if !matched.is_empty() {
                return OsqueryVerificationOutcome {
                    status: VerificationStatus::Verified,
                    action: action_name,
                    action_id,
                    query_id: FixedQueryId::Listening,
                    host: obs.host,
                    observed_at: Some(obs.observed_at),
                    expected: expected_json,
                    observed: json!({"matched_listeners": matched}),
                    reason: format!("observed active listener on port {port}"),
                };
            }

            return OsqueryVerificationOutcome {
                status: VerificationStatus::Failed,
                action: action_name,
                action_id,
                query_id: FixedQueryId::Listening,
                host: obs.host,
                observed_at: Some(obs.observed_at),
                expected: expected_json,
                observed: json!({"listening_count": obs.rows.len()}),
                reason: format!("expected listener on port {port} not found in listening_ports"),
            };
        }

        if expectation.process_name.is_some() || expectation.process_path.is_some() {
            let obs = self.runner.query(FixedQueryId::Processes);
            if let Some(early) = self.validate_observation(action, receipt, &obs, &expected_json) {
                return early;
            }
            if obs.rows.is_empty() {
                return OsqueryVerificationOutcome {
                    status: VerificationStatus::Uncertain,
                    action: action_name,
                    action_id,
                    query_id: FixedQueryId::Processes,
                    host: obs.host,
                    observed_at: Some(obs.observed_at),
                    expected: expected_json,
                    observed: json!({"process_count": 0}),
                    reason: "processes query returned 0 rows; process visibility unavailable"
                        .into(),
                };
            }
            let matched: Vec<&Map<String, Value>> = obs
                .rows
                .iter()
                .filter(|r| {
                    expectation
                        .process_name
                        .as_deref()
                        .is_none_or(|pn| Self::row_str(r, "name") == Some(pn))
                        && expectation
                            .process_path
                            .as_deref()
                            .is_none_or(|pp| Self::row_str(r, "path") == Some(pp))
                })
                .collect();
            if !matched.is_empty() {
                return OsqueryVerificationOutcome {
                    status: VerificationStatus::Verified,
                    action: action_name,
                    action_id,
                    query_id: FixedQueryId::Processes,
                    host: obs.host,
                    observed_at: Some(obs.observed_at),
                    expected: expected_json,
                    observed: json!({"matched_processes": matched}),
                    reason: "observed expected process running on host".into(),
                };
            }
            return OsqueryVerificationOutcome {
                status: VerificationStatus::Failed,
                action: action_name,
                action_id,
                query_id: FixedQueryId::Processes,
                host: obs.host,
                observed_at: Some(obs.observed_at),
                expected: expected_json,
                observed: json!({"process_count": obs.rows.len()}),
                reason: "expected process not present in processes snapshot".into(),
            };
        }

        OsqueryVerificationOutcome {
            status: VerificationStatus::Uncertain,
            action: action_name,
            action_id,
            query_id: FixedQueryId::Listening,
            host: String::new(),
            observed_at: None,
            expected: expected_json,
            observed: Value::Null,
            reason: "no port or process expectation defined for decoy verification".into(),
        }
    }

    fn verify_firewall_profile(
        &self,
        action: &ResolvedAction,
        receipt: &Value,
        asset_id: &str,
        profile_id: &str,
        profile_version: i32,
    ) -> OsqueryVerificationOutcome {
        let action_name = action.kind().as_str().to_owned();
        let action_id = Self::action_id(action, receipt);

        let chain = receipt
            .get("chain")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let expected_address = receipt
            .get("address")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let expected_rules_count = receipt.get("rules").and_then(Value::as_array).map(Vec::len);

        let expected_json = json!({
            "asset_id": asset_id,
            "profile_id": profile_id,
            "profile_version": profile_version,
            "chain": chain,
            "address": expected_address,
            "rules_count": expected_rules_count,
        });

        let Some(chain_name) = chain else {
            return OsqueryVerificationOutcome {
                status: VerificationStatus::Uncertain,
                action: action_name,
                action_id,
                query_id: FixedQueryId::Iptables,
                host: String::new(),
                observed_at: None,
                expected: expected_json,
                observed: json!({"receipt": receipt}),
                reason: "execution receipt does not include expected firewall chain".into(),
            };
        };

        let obs = self.runner.query(FixedQueryId::Iptables);
        if let Some(early) = self.validate_observation(action, receipt, &obs, &expected_json) {
            return early;
        }

        // Critical safety check: an empty osquery iptables result may indicate nftables-native kernel
        // tables where legacy /proc/net/ip_tables_names is blind. Never infer success from empty rows.
        if obs.rows.is_empty() {
            return OsqueryVerificationOutcome {
                status: VerificationStatus::Unsupported,
                action: action_name,
                action_id,
                query_id: FixedQueryId::Iptables,
                host: obs.host,
                observed_at: Some(obs.observed_at),
                expected: expected_json,
                observed: json!({"iptables_row_count": 0}),
                reason: "osquery iptables table returned 0 rows (host may use nftables without legacy iptables visibility)".into(),
            };
        }

        let has_hook_jump = obs.rows.iter().any(|r| {
            Self::row_str(r, "chain") == Some("DOCKER-USER")
                && Self::row_str(r, "target") == Some("PHANTOM_PROFILE")
        });
        let dispatch_rows: Vec<&Map<String, Value>> = obs
            .rows
            .iter()
            .filter(|r| {
                Self::row_str(r, "chain") == Some("PHANTOM_PROFILE")
                    && Self::row_str(r, "target") == Some(chain_name)
                    && expected_address.is_none_or(|addr| {
                        Self::row_str(r, "src_ip") == Some(addr)
                            || Self::row_str(r, "dst_ip") == Some(addr)
                    })
            })
            .collect();
        let chain_rows: Vec<&Map<String, Value>> = obs
            .rows
            .iter()
            .filter(|r| Self::row_str(r, "chain") == Some(chain_name))
            .collect();

        let rules_ok = match expected_rules_count {
            Some(expected_len) => chain_rows.len() == expected_len && expected_len > 0,
            None => !chain_rows.is_empty(),
        };

        if has_hook_jump && !dispatch_rows.is_empty() && rules_ok {
            return OsqueryVerificationOutcome {
                status: VerificationStatus::Verified,
                action: action_name,
                action_id,
                query_id: FixedQueryId::Iptables,
                host: obs.host,
                observed_at: Some(obs.observed_at),
                expected: expected_json,
                observed: json!({
                    "docker_user_hook": true,
                    "dispatch_jumps": dispatch_rows.len(),
                    "chain_rules": chain_rows.len(),
                }),
                reason: format!(
                    "verified DOCKER-USER -> PHANTOM_PROFILE -> {chain_name} with {} rules via osquery",
                    chain_rows.len()
                ),
            };
        }

        OsqueryVerificationOutcome {
            status: VerificationStatus::Failed,
            action: action_name,
            action_id,
            query_id: FixedQueryId::Iptables,
            host: obs.host,
            observed_at: Some(obs.observed_at),
            expected: expected_json,
            observed: json!({
                "total_iptables_rows": obs.rows.len(),
                "docker_user_hook": has_hook_jump,
                "dispatch_jumps": dispatch_rows.len(),
                "chain_rules": chain_rows.len(),
            }),
            reason: format!(
                "iptables state contradicts expected profile chain {chain_name}: hook={has_hook_jump}, dispatch_jumps={}, chain_rules={}",
                dispatch_rows.len(),
                chain_rows.len()
            ),
        }
    }
}

impl<R: OsqueryQueryRunner> ActionVerifier for OsqueryVerifier<R> {
    fn supports(&self, kind: ActionKind) -> bool {
        match kind {
            ActionKind::ActivateDecoy | ActionKind::SwitchDecoyProfile => true,
            ActionKind::ApplyFirewallProfile => self.cfg.verify_firewall_profiles,
            ActionKind::IncreaseMonitoring | ActionKind::PreserveEvidence => false,
        }
    }

    fn verify(&self, action: &ResolvedAction, receipt: &Value) -> Verification {
        match action {
            ResolvedAction::ActivateDecoy { asset_id } => {
                let expectation = self.cfg.decoys.get(asset_id).cloned().or_else(|| {
                    let port = receipt
                        .get("port")
                        .and_then(|v| v.as_u64())
                        .and_then(|p| u16::try_from(p).ok());
                    let process_name = receipt
                        .get("process_name")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    (port.is_some() || process_name.is_some()).then_some(DecoyExpectation {
                        port,
                        protocol: receipt
                            .get("protocol")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        process_name,
                        process_path: receipt
                            .get("process_path")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    })
                });
                match expectation {
                    Some(exp) => self
                        .verify_decoy_expectation(action, receipt, &exp)
                        .into_verification(),
                    None => OsqueryVerificationOutcome {
                        status: VerificationStatus::Uncertain,
                        action: action.kind().as_str().into(),
                        action_id: Self::action_id(action, receipt),
                        query_id: FixedQueryId::Listening,
                        host: String::new(),
                        observed_at: None,
                        expected: json!({"asset_id": asset_id}),
                        observed: Value::Null,
                        reason: format!(
                            "no decoy expectation configured or present in receipt for {asset_id}"
                        ),
                    }
                    .into_verification(),
                }
            }
            ResolvedAction::SwitchDecoyProfile { asset_id, profile } => {
                match self.cfg.decoy_profiles.get(profile) {
                    Some(exp) => self
                        .verify_decoy_expectation(action, receipt, exp)
                        .into_verification(),
                    None => OsqueryVerificationOutcome {
                        status: VerificationStatus::Uncertain,
                        action: action.kind().as_str().into(),
                        action_id: Self::action_id(action, receipt),
                        query_id: FixedQueryId::Processes,
                        host: String::new(),
                        observed_at: None,
                        expected: json!({"asset_id": asset_id, "profile": profile}),
                        observed: Value::Null,
                        reason: format!(
                            "no decoy profile expectation configured for profile {profile:?}"
                        ),
                    }
                    .into_verification(),
                }
            }
            ResolvedAction::ApplyFirewallProfile {
                asset_id,
                profile_id,
                profile_version,
            } => {
                if !self.cfg.verify_firewall_profiles {
                    return OsqueryVerificationOutcome {
                        status: VerificationStatus::Unsupported,
                        action: action.kind().as_str().into(),
                        action_id: Self::action_id(action, receipt),
                        query_id: FixedQueryId::Iptables,
                        host: String::new(),
                        observed_at: None,
                        expected: json!({"asset_id": asset_id, "profile_id": profile_id}),
                        observed: Value::Null,
                        reason: "osquery firewall verification disabled in verifier configuration"
                            .into(),
                    }
                    .into_verification();
                }
                self.verify_firewall_profile(
                    action,
                    receipt,
                    asset_id,
                    profile_id,
                    *profile_version,
                )
                .into_verification()
            }
            ResolvedAction::IncreaseMonitoring { .. } | ResolvedAction::PreserveEvidence { .. } => {
                OsqueryVerificationOutcome {
                    status: VerificationStatus::Unsupported,
                    action: action.kind().as_str().into(),
                    action_id: Self::action_id(action, receipt),
                    query_id: FixedQueryId::Processes,
                    host: String::new(),
                    observed_at: None,
                    expected: Value::Null,
                    observed: Value::Null,
                    reason: format!(
                        "osquery verifier does not support {}",
                        action.kind().as_str()
                    ),
                }
                .into_verification()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use phantom_controller::{ActionExecutor, ExecError, ExecutionOutcome};
    use phantom_domain::policy::ExecutionStatus;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MockRunner {
        responses: Mutex<HashMap<&'static str, QueryObservation>>,
    }

    impl MockRunner {
        fn new(obs: Vec<QueryObservation>) -> Self {
            let mut m = HashMap::new();
            for o in obs {
                m.insert(o.query_id.as_str(), o);
            }
            Self {
                responses: Mutex::new(m),
            }
        }
    }

    impl OsqueryQueryRunner for MockRunner {
        fn query(&self, id: FixedQueryId) -> QueryObservation {
            self.responses
                .lock()
                .ok()
                .and_then(|g| g.get(id.as_str()).cloned())
                .unwrap_or(QueryObservation {
                    host: "lab-vm-01".into(),
                    query_id: id,
                    observed_at: fixed_now(),
                    rows: Vec::new(),
                    error: Some("no mock response".into()),
                    unsupported_reason: None,
                })
        }
    }

    struct StubExecutor(Value);
    impl ActionExecutor for StubExecutor {
        fn supports(&self, _: ActionKind) -> bool {
            true
        }
        fn execute(&self, _: &ResolvedAction) -> Result<Value, ExecError> {
            Ok(self.0.clone())
        }
    }

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 4, 6, 0, 30)
            .single()
            .expect("valid")
    }

    fn load_verification_fixture(name: &str) -> QueryObservation {
        let p = format!(
            "{}/../../tests/fixtures/osquery/verification-results.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
        let all: Value = serde_json::from_str(&raw).expect("valid verification fixture");
        let entry = &all[name];
        let query_id: FixedQueryId =
            serde_json::from_value(entry["query_id"].clone()).expect("query_id");
        let observed_at =
            DateTime::parse_from_rfc3339(entry["observed_at"].as_str().expect("observed_at"))
                .expect("timestamp")
                .with_timezone(&Utc);
        let rows: Vec<Map<String, Value>> =
            serde_json::from_value(entry["rows"].clone()).expect("rows");
        QueryObservation {
            host: entry["host"].as_str().expect("host").into(),
            query_id,
            observed_at,
            rows,
            error: entry["error"].as_str().map(str::to_owned),
            unsupported_reason: entry["unsupported_reason"].as_str().map(str::to_owned),
        }
    }

    #[test]
    fn supports_only_inspectable_actions() {
        let v = OsqueryVerifier::new(OsqueryVerifierConfig::default(), MockRunner::new(vec![]));
        assert!(v.supports(ActionKind::ActivateDecoy));
        assert!(v.supports(ActionKind::SwitchDecoyProfile));
        assert!(v.supports(ActionKind::ApplyFirewallProfile));
        assert!(!v.supports(ActionKind::IncreaseMonitoring));
        assert!(!v.supports(ActionKind::PreserveEvidence));
    }

    #[test]
    fn firewall_verified_confirmed_and_failed_mismatch() {
        let ok_obs = load_verification_fixture("iptables_verified");
        let verifier = OsqueryVerifier::with_clock(
            OsqueryVerifierConfig::default(),
            Arc::new(MockRunner::new(vec![ok_obs])),
            fixed_now,
        );
        let action = ResolvedAction::ApplyFirewallProfile {
            asset_id: "ast_decoy_ssh".into(),
            profile_id: "isolate-host".into(),
            profile_version: 1,
        };
        let receipt = json!({
            "asset_id": "ast_decoy_ssh",
            "address": "172.30.99.10",
            "chain": "PHP_decoy_ssh_A",
            "rules": ["-s 172.30.99.10 -j DROP", "-d 172.30.99.10 -j DROP"]
        });
        let outcome: ExecutionOutcome =
            phantom_controller::run(&action, &[&StubExecutor(receipt.clone())], &[&verifier]);
        assert_eq!(outcome.status, ExecutionStatus::Success);
        assert_eq!(outcome.verification_result["detail"]["status"], "verified");

        let bad_obs = load_verification_fixture("iptables_missing_chain");
        let bad_verifier = OsqueryVerifier::with_clock(
            OsqueryVerifierConfig::default(),
            Arc::new(MockRunner::new(vec![bad_obs])),
            fixed_now,
        );
        let outcome = phantom_controller::run(&action, &[&StubExecutor(receipt)], &[&bad_verifier]);
        assert_eq!(outcome.status, ExecutionStatus::Failed);
        assert_eq!(outcome.verification_result["detail"]["status"], "failed");
    }

    #[test]
    fn empty_or_unavailable_iptables_never_verifies() {
        for case in ["iptables_empty_nftables", "iptables_unsupported_error"] {
            let obs = load_verification_fixture(case);
            let verifier = OsqueryVerifier::with_clock(
                OsqueryVerifierConfig::default(),
                Arc::new(MockRunner::new(vec![obs])),
                fixed_now,
            );
            let action = ResolvedAction::ApplyFirewallProfile {
                asset_id: "ast_decoy_ssh".into(),
                profile_id: "isolate-host".into(),
                profile_version: 1,
            };
            let receipt = json!({
                "address": "172.30.99.10",
                "chain": "PHP_decoy_ssh_A",
                "rules": ["-s 172.30.99.10 -j DROP"]
            });
            let outcome = phantom_controller::run(&action, &[&StubExecutor(receipt)], &[&verifier]);
            assert_eq!(outcome.status, ExecutionStatus::Uncertain, "{case}");
            assert_eq!(
                outcome.verification_result["detail"]["status"], "unsupported",
                "{case}"
            );
        }
    }

    #[test]
    fn stale_observation_produces_uncertain() {
        let mut stale = load_verification_fixture("listening_decoy_verified");
        stale.observed_at = fixed_now() - Duration::seconds(600);
        let mut cfg = OsqueryVerifierConfig::default();
        cfg.decoys.insert(
            "ast_decoy_ssh".into(),
            DecoyExpectation {
                port: Some(2222),
                protocol: Some("tcp".into()),
                process_name: Some("cowrie".into()),
                process_path: None,
            },
        );
        let verifier =
            OsqueryVerifier::with_clock(cfg, Arc::new(MockRunner::new(vec![stale])), fixed_now);
        let action = ResolvedAction::ActivateDecoy {
            asset_id: "ast_decoy_ssh".into(),
        };
        let Verification::Unknown(detail) = verifier.verify(&action, &json!({})) else {
            panic!("stale observation must return Unknown/uncertain");
        };
        assert_eq!(detail["status"], "uncertain");
    }

    #[test]
    fn listening_decoy_verified_and_missing_port_failed() {
        let ok_obs = load_verification_fixture("listening_decoy_verified");
        let mut cfg = OsqueryVerifierConfig::default();
        cfg.decoys.insert(
            "ast_decoy_ssh".into(),
            DecoyExpectation {
                port: Some(2222),
                protocol: Some("tcp".into()),
                process_name: Some("sshd".into()),
                process_path: None,
            },
        );
        let verifier = OsqueryVerifier::with_clock(
            cfg.clone(),
            Arc::new(MockRunner::new(vec![ok_obs])),
            fixed_now,
        );
        let action = ResolvedAction::ActivateDecoy {
            asset_id: "ast_decoy_ssh".into(),
        };
        let Verification::Confirmed(detail) = verifier.verify(&action, &json!({})) else {
            panic!("expected Confirmed");
        };
        assert_eq!(detail["status"], "verified");

        cfg.decoys.insert(
            "ast_decoy_ssh".into(),
            DecoyExpectation {
                port: Some(9999),
                protocol: Some("tcp".into()),
                process_name: None,
                process_path: None,
            },
        );
        let miss_verifier = OsqueryVerifier::with_clock(
            cfg,
            Arc::new(MockRunner::new(vec![load_verification_fixture(
                "listening_decoy_verified",
            )])),
            fixed_now,
        );
        let Verification::Mismatch(detail) = miss_verifier.verify(&action, &json!({})) else {
            panic!("expected Mismatch");
        };
        assert_eq!(detail["status"], "failed");
    }

    #[test]
    fn host_mismatch_and_predating_observation_return_uncertain() {
        let obs = load_verification_fixture("listening_decoy_verified");
        let mut cfg = OsqueryVerifierConfig {
            expected_host: Some("other-host".into()),
            ..Default::default()
        };
        cfg.decoys.insert(
            "ast_decoy_ssh".into(),
            DecoyExpectation {
                port: Some(2222),
                protocol: Some("tcp".into()),
                process_name: None,
                process_path: None,
            },
        );
        let verifier = OsqueryVerifier::with_clock(
            cfg.clone(),
            Arc::new(MockRunner::new(vec![obs.clone()])),
            fixed_now,
        );
        let action = ResolvedAction::ActivateDecoy {
            asset_id: "ast_decoy_ssh".into(),
        };
        let Verification::Unknown(detail) = verifier.verify(&action, &json!({})) else {
            panic!("expected Unknown on host mismatch");
        };
        assert_eq!(detail["status"], "uncertain");

        cfg.expected_host = Some("lab-vm-01".into());
        let verifier2 =
            OsqueryVerifier::with_clock(cfg, Arc::new(MockRunner::new(vec![obs])), fixed_now);
        let receipt_after = json!({"executed_at": "2026-12-04T06:00:28Z"});
        let Verification::Unknown(detail2) = verifier2.verify(&action, &receipt_after) else {
            panic!("expected Unknown when observation predates execution");
        };
        assert_eq!(detail2["status"], "uncertain");
    }

    #[test]
    fn switch_decoy_profile_verifies_process_and_missing_profile_is_uncertain() {
        let proc_obs = load_verification_fixture("processes_decoy_verified");
        let mut cfg = OsqueryVerifierConfig::default();
        cfg.decoy_profiles.insert(
            "high-interaction".into(),
            DecoyExpectation {
                port: None,
                protocol: None,
                process_name: Some("cowrie".into()),
                process_path: None,
            },
        );
        let verifier =
            OsqueryVerifier::with_clock(cfg, Arc::new(MockRunner::new(vec![proc_obs])), fixed_now);
        let ok_action = ResolvedAction::SwitchDecoyProfile {
            asset_id: "ast_decoy_ssh".into(),
            profile: "high-interaction".into(),
        };
        let Verification::Confirmed(detail) = verifier.verify(&ok_action, &json!({})) else {
            panic!("expected Confirmed");
        };
        assert_eq!(detail["status"], "verified");

        let unknown_action = ResolvedAction::SwitchDecoyProfile {
            asset_id: "ast_decoy_ssh".into(),
            profile: "unconfigured".into(),
        };
        let Verification::Unknown(detail2) = verifier.verify(&unknown_action, &json!({})) else {
            panic!("expected Unknown");
        };
        assert_eq!(detail2["status"], "uncertain");
    }
}
