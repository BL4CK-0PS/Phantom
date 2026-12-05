//! Request and response bodies of `/api/v1`. `docs/reference/api.md` must match.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use phantom_correlation::InvestigationGraph;
use phantom_domain::asset::Asset;
use phantom_domain::investigation::InvestigationStatus;
use phantom_domain::policy::{ActionSpec, PolicyCondition, PolicyExecution};
use phantom_domain::risk::{RiskAssessment, RiskLevel};
use phantom_domain::{CanonicalEvent, EvidenceType, SensorKind, SCHEMA_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const API_PREFIX: &str = "/api/v1";
/// Every state-changing request must send this header with value `1` (CSRF defense).
pub const CSRF_HEADER: &str = "x-phantom-csrf";
pub const DEFAULT_LIMIT: i64 = 50;
pub const MAX_LIMIT: i64 = 200;

/// A page of results. Pass `next_cursor` back as `cursor` for the next page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}

/// Stable values of `error.code`.
pub mod error_code {
    pub const BAD_REQUEST: &str = "bad_request";
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const FORBIDDEN: &str = "forbidden";
    pub const CSRF: &str = "csrf_header_missing";
    pub const NOT_FOUND: &str = "not_found";
    pub const CONFLICT: &str = "conflict";
    pub const RATE_LIMITED: &str = "rate_limited";
    pub const NOT_IMPLEMENTED: &str = "not_implemented";
    pub const INTERNAL: &str = "internal";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Analyst,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Analyst => "analyst",
            Role::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Role::Analyst, Role::Admin].into_iter().find(|r| r.as_str() == s)
    }

    /// Roles are ordered: admin can do everything analyst can.
    pub fn allows(self, required: Role) -> bool {
        self >= required
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest").field("username", &self.username).field("password", &"<redacted>").finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    pub id: String,
    pub username: String,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorStatus {
    Ok,
    Degraded,
    Down,
    /// No health record yet.
    Unknown,
}

impl SensorStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SensorStatus::Ok => "ok",
            SensorStatus::Degraded => "degraded",
            SensorStatus::Down => "down",
            SensorStatus::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [SensorStatus::Ok, SensorStatus::Degraded, SensorStatus::Down, SensorStatus::Unknown]
            .into_iter()
            .find(|v| v.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorSummary {
    pub id: String,
    pub kind: SensorKind,
    pub instance_name: Option<String>,
    pub adapter_version: Option<String>,
    pub status: SensorStatus,
    pub last_event_at: Option<DateTime<Utc>>,
    pub last_health_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorHealthRecord {
    pub sensor_id: String,
    pub observed_at: DateTime<Utc>,
    pub status: SensorStatus,
    pub last_event_at: Option<DateTime<Utc>>,
    pub capture_drops: Option<i64>,
    pub details: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigationSummary {
    pub id: String,
    pub title: String,
    pub status: InvestigationStatus,
    pub preserved: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub event_count: i64,
    /// Latest risk, if assessed. Risk and confidence are never combined.
    pub risk_score: Option<f64>,
    pub risk_level: Option<RiskLevel>,
    pub confidence: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DashboardOverview {
    pub events_last_24h: i64,
    pub quarantined_last_24h: i64,
    pub open_investigations: i64,
    pub actions_last_24h: i64,
    pub sensors: Vec<SensorSummary>,
    /// Open investigations, most recently updated first (at most 10).
    pub active_investigations: Vec<InvestigationSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub sensor_id: String,
    pub external_session_id: String,
    pub src_ip: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub asset_id: Option<String>,
    pub event_count: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRelationship {
    pub id: String,
    pub from_asset_id: String,
    pub to_asset_id: String,
    pub kind: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Enrichment {
    pub id: String,
    pub event_id: String,
    pub indicator: String,
    pub indicator_type: String,
    pub provider: String,
    pub matched: bool,
    pub misp_event_ids: Vec<String>,
    pub tags: Vec<String>,
    pub looked_up_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// What the UI needs to build an Arkime link. The API never proxies packet data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapRef {
    pub community_id: String,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub arkime_node: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirewallState {
    pub asset_id: String,
    pub profile_id: Option<String>,
    pub profile_version: Option<i32>,
    pub applied_by_execution_id: Option<String>,
    pub verified_at: Option<DateTime<Utc>>,
    pub verification: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentState {
    pub assets: Vec<Asset>,
    pub firewall: Vec<FirewallState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportEpistemicCounts {
    pub observed: usize,
    pub inferred: usize,
    pub predicted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummaryClaim {
    pub id: String,
    pub evidence_type: EvidenceType,
    pub claim: String,
    pub supporting_event_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Inputs used to assemble a grounded [`InvestigationReport`].
#[derive(Debug, Clone)]
pub struct ReportParts {
    pub investigation: InvestigationSummary,
    pub events: Vec<CanonicalEvent>,
    pub graph: InvestigationGraph,
    pub risk: Option<RiskAssessment>,
    pub enrichments: Vec<Enrichment>,
    pub executions: Vec<PolicyExecution>,
    pub sensors: Vec<SensorSummary>,
    pub quarantined_last_24h: i64,
    pub generated_at: DateTime<Utc>,
}

/// Grounded report returned by `GET /api/v1/reports`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigationReport {
    pub schema_version: String,
    pub generated_at: DateTime<Utc>,
    pub investigation: InvestigationSummary,
    pub epistemic_counts: ReportEpistemicCounts,
    pub summary_claims: Vec<ReportSummaryClaim>,
    pub events: Vec<CanonicalEvent>,
    pub graph: InvestigationGraph,
    pub risk: Option<RiskAssessment>,
    pub enrichments: Vec<Enrichment>,
    pub executions: Vec<PolicyExecution>,
    pub sensors: Vec<SensorSummary>,
    pub quarantined_last_24h: i64,
}

impl InvestigationReport {
    /// Builds a grounded report without promoting inferred/predicted events to observed facts.
    pub fn from_parts(parts: ReportParts) -> Self {
        let mut observed_ids = Vec::new();
        let mut observed_sensors = BTreeSet::new();
        let mut inferred_events = Vec::new();
        let mut predicted_events = Vec::new();

        for event in &parts.events {
            match event.evidence_type {
                EvidenceType::Observed => {
                    observed_ids.push(event.id.clone());
                    observed_sensors.insert(event.source.sensor.as_str().to_string());
                }
                EvidenceType::Inferred => inferred_events.push(event),
                EvidenceType::Predicted => predicted_events.push(event),
            }
        }

        let epistemic_counts = ReportEpistemicCounts {
            observed: observed_ids.len(),
            inferred: inferred_events.len(),
            predicted: predicted_events.len(),
        };

        let mut summary_claims = Vec::new();
        if !observed_ids.is_empty() {
            let sensor_list = observed_sensors.into_iter().collect::<Vec<_>>().join(", ");
            summary_claims.push(ReportSummaryClaim {
                id: "rep-observed".into(),
                evidence_type: EvidenceType::Observed,
                claim: format!(
                    "{} observed event(s) recorded across sensor(s): {}.",
                    observed_ids.len(),
                    sensor_list
                ),
                supporting_event_ids: observed_ids,
                note: None,
            });
        }
        for event in inferred_events {
            let label = event
                .rule
                .as_ref()
                .and_then(|rule| rule.name.as_deref())
                .unwrap_or(event.event_type.as_str());
            summary_claims.push(ReportSummaryClaim {
                id: format!("rep-inferred-{}", event.id),
                evidence_type: EvidenceType::Inferred,
                claim: format!("{} flagged: {}", event.source.sensor.as_str(), label),
                supporting_event_ids: vec![event.id.clone()],
                note: Some("Rule-based inference derived from underlying observations.".into()),
            });
        }
        for event in predicted_events {
            let tactic = event
                .data
                .get("tactic")
                .and_then(Value::as_str)
                .unwrap_or("follow-on behaviour");
            summary_claims.push(ReportSummaryClaim {
                id: format!("rep-predicted-{}", event.id),
                evidence_type: EvidenceType::Predicted,
                claim: format!("Model predicted possible tactic: {tactic}."),
                supporting_event_ids: vec![event.id.clone()],
                note: Some("Model output only — not an observed fact.".into()),
            });
        }

        Self {
            schema_version: SCHEMA_VERSION.into(),
            generated_at: parts.generated_at,
            investigation: parts.investigation,
            epistemic_counts,
            summary_claims,
            events: parts.events,
            graph: parts.graph,
            risk: parts.risk,
            enrichments: parts.enrichments,
            executions: parts.executions,
            sensors: parts.sensors,
            quarantined_last_24h: parts.quarantined_last_24h,
        }
    }
}

/// One WebSocket message, also returned by `GET /notifications`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    pub seq: i64,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "ref")]
    pub reference: Map<String, Value>,
    pub at: DateTime<Utc>,
}

/// WebSocket `type` values.
pub mod notification_kind {
    pub const EVENT_INGESTED: &str = "event.ingested";
    pub const INVESTIGATION_CREATED: &str = "investigation.created";
    pub const INVESTIGATION_UPDATED: &str = "investigation.updated";
    pub const EVIDENCE_LINKED: &str = "evidence.linked";
    pub const RISK_UPDATED: &str = "risk.updated";
    pub const SENSOR_HEALTH_CHANGED: &str = "sensor.health_changed";
    pub const POLICY_TRIGGERED: &str = "policy.triggered";
    pub const ACTION_COMPLETED: &str = "action.completed";
    pub const ACTION_FAILED: &str = "action.failed";
}

/// `POST /policies`. Without `id` it creates policy version 1; with `id` it adds the
/// next version of that policy. Versions are never edited in place.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyCreateRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub condition: PolicyCondition,
    pub action: ActionSpec,
    pub cooldown_secs: i64,
    pub max_executions: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

pub const MAX_COOLDOWN_SECS: i64 = 7 * 24 * 3600;
pub const MAX_POLICY_EXECUTIONS: i32 = 1000;

impl PolicyCreateRequest {
    pub fn validate(&self) -> Result<(), String> {
        let name_len = self.name.trim().chars().count();
        if name_len == 0 || name_len > 128 {
            return Err("name must be 1 to 128 characters".into());
        }
        if !(0..=MAX_COOLDOWN_SECS).contains(&self.cooldown_secs) {
            return Err(format!("cooldown_secs must be between 0 and {MAX_COOLDOWN_SECS}"));
        }
        if !(1..=MAX_POLICY_EXECUTIONS).contains(&self.max_executions) {
            return Err(format!("max_executions must be between 1 and {MAX_POLICY_EXECUTIONS}"));
        }
        if let Some(c) = self.condition.min_confidence
            && !(0.0..=1.0).contains(&c)
        {
            return Err("condition.min_confidence must be between 0 and 1".into());
        }
        if self.condition.min_risk_level.is_none()
            && self.condition.min_confidence.is_none()
            && self.condition.requires_event_types.is_empty()
        {
            return Err("condition must set at least one of min_risk_level, min_confidence, requires_event_types".into());
        }
        if let Some(id) = &self.id
            && (!id.starts_with("pol_") || id.len() > 64)
        {
            return Err("id must be an existing policy id".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_domain::policy::TargetSelector;

    fn req() -> PolicyCreateRequest {
        PolicyCreateRequest {
            id: None,
            name: "Isolate on high risk".into(),
            condition: PolicyCondition { min_risk_level: Some(RiskLevel::High), ..Default::default() },
            action: ActionSpec::ApplyFirewallProfile {
                target: TargetSelector::InvestigationAsset,
                profile_id: "isolate-host".into(),
                profile_version: 1,
            },
            cooldown_secs: 300,
            max_executions: 3,
            enabled: true,
        }
    }

    #[test]
    fn valid_policy_request_passes() {
        assert_eq!(req().validate(), Ok(()));
    }

    #[test]
    fn policy_request_limits_are_enforced() {
        let mut r = req();
        r.name = " ".into();
        assert!(r.validate().is_err());
        let mut r = req();
        r.cooldown_secs = -1;
        assert!(r.validate().is_err());
        let mut r = req();
        r.max_executions = 0;
        assert!(r.validate().is_err());
        let mut r = req();
        r.condition.min_confidence = Some(1.5);
        assert!(r.validate().is_err());
        let mut r = req();
        r.condition = PolicyCondition::default();
        assert!(r.validate().is_err(), "an always-true policy is refused");
    }

    #[test]
    fn shell_actions_cannot_be_expressed() {
        let body = serde_json::json!({
            "name": "x", "condition": {"min_risk_level": "high"},
            "action": {"type": "run_shell", "command": "rm -rf /"},
            "cooldown_secs": 0, "max_executions": 1
        });
        assert!(serde_json::from_value::<PolicyCreateRequest>(body).is_err());
    }

    #[test]
    fn login_request_debug_hides_password() {
        let r = LoginRequest { username: "ana".into(), password: "hunter2".into() };
        assert!(!format!("{r:?}").contains("hunter2"));
    }

    #[test]
    fn roles_are_ordered() {
        assert!(Role::Admin.allows(Role::Analyst));
        assert!(!Role::Analyst.allows(Role::Admin));
        assert_eq!(Role::parse("admin"), Some(Role::Admin));
        assert_eq!(Role::parse("root"), None);
    }

    #[test]
    fn notification_uses_type_and_ref_keys() {
        let n = Notification {
            seq: 1,
            kind: notification_kind::RISK_UPDATED.into(),
            reference: Map::from_iter([("investigation_id".to_string(), Value::from("inv_1"))]),
            at: DateTime::from_timestamp(0, 0).unwrap_or_default(),
        };
        let v = serde_json::to_value(&n).unwrap_or_default();
        assert_eq!(v["type"], "risk.updated");
        assert_eq!(v["ref"]["investigation_id"], "inv_1");
    }

    #[test]
    fn report_builder_keeps_observed_inferred_and_predicted_separate() {
        let mut events = crate::mock::sample_events();
        let mut inferred = events[1].clone();
        inferred.id = "evt_01JF999".into();
        inferred.event_type = phantom_domain::EventType::BehaviorDetection;
        inferred.evidence_type = EvidenceType::Inferred;
        events.push(inferred);
        let graph = phantom_correlation::build_graph(&events, &[]);
        let summary = InvestigationSummary {
            id: "inv_01".into(),
            title: "Sample".into(),
            status: InvestigationStatus::Open,
            preserved: false,
            created_at: events[0].timestamp,
            updated_at: events[0].timestamp,
            event_count: i64::try_from(events.len()).unwrap_or(0),
            risk_score: Some(72.0),
            risk_level: Some(RiskLevel::High),
            confidence: Some(0.74),
        };
        let report = InvestigationReport::from_parts(ReportParts {
            investigation: summary,
            events,
            graph,
            risk: None,
            enrichments: Vec::new(),
            executions: Vec::new(),
            sensors: Vec::new(),
            quarantined_last_24h: 1,
            generated_at: DateTime::from_timestamp(1_796_364_060, 0).unwrap_or_default(),
        });
        assert_eq!(report.epistemic_counts.observed, 4);
        assert_eq!(report.epistemic_counts.inferred, 1);
        assert_eq!(report.epistemic_counts.predicted, 1);
        assert!(report
            .summary_claims
            .iter()
            .any(|c| c.evidence_type == EvidenceType::Predicted
                && c.note.as_deref() == Some("Model output only — not an observed fact.")));
    }
}
