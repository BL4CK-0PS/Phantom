//! Policy and action types for the bounded controller (architecture §5.7).
//! The logic lives in `phantom-controller`; these are the shared shapes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::event::EventType;
use crate::risk::RiskLevel;

/// Which synthetic asset an action targets. Never a free-form address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TargetSelector {
    /// A fixed asset from the asset registry.
    Asset { asset_id: String },
    /// The single asset the investigation's events name. Rejected if there is not exactly one.
    InvestigationAsset,
}

/// The typed allowlist of actions. Adding a variant is a reviewed code change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionSpec {
    ActivateDecoy { target: TargetSelector },
    SwitchDecoyProfile { target: TargetSelector, profile: String },
    IncreaseMonitoring { target: TargetSelector },
    ApplyFirewallProfile { target: TargetSelector, profile_id: String, profile_version: i32 },
    PreserveEvidence,
}

impl ActionSpec {
    pub fn kind(&self) -> ActionKind {
        match self {
            ActionSpec::ActivateDecoy { .. } => ActionKind::ActivateDecoy,
            ActionSpec::SwitchDecoyProfile { .. } => ActionKind::SwitchDecoyProfile,
            ActionSpec::IncreaseMonitoring { .. } => ActionKind::IncreaseMonitoring,
            ActionSpec::ApplyFirewallProfile { .. } => ActionKind::ApplyFirewallProfile,
            ActionSpec::PreserveEvidence => ActionKind::PreserveEvidence,
        }
    }

    pub fn target(&self) -> Option<&TargetSelector> {
        match self {
            ActionSpec::ActivateDecoy { target }
            | ActionSpec::SwitchDecoyProfile { target, .. }
            | ActionSpec::IncreaseMonitoring { target }
            | ActionSpec::ApplyFirewallProfile { target, .. } => Some(target),
            ActionSpec::PreserveEvidence => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    ActivateDecoy,
    SwitchDecoyProfile,
    IncreaseMonitoring,
    ApplyFirewallProfile,
    PreserveEvidence,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::ActivateDecoy => "activate_decoy",
            ActionKind::SwitchDecoyProfile => "switch_decoy_profile",
            ActionKind::IncreaseMonitoring => "increase_monitoring",
            ActionKind::ApplyFirewallProfile => "apply_firewall_profile",
            ActionKind::PreserveEvidence => "preserve_evidence",
        }
    }
}

/// An action with its target resolved against the asset registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResolvedAction {
    ActivateDecoy { asset_id: String },
    SwitchDecoyProfile { asset_id: String, profile: String },
    IncreaseMonitoring { asset_id: String },
    ApplyFirewallProfile { asset_id: String, profile_id: String, profile_version: i32 },
    PreserveEvidence { investigation_id: String },
}

impl ResolvedAction {
    pub fn kind(&self) -> ActionKind {
        match self {
            ResolvedAction::ActivateDecoy { .. } => ActionKind::ActivateDecoy,
            ResolvedAction::SwitchDecoyProfile { .. } => ActionKind::SwitchDecoyProfile,
            ResolvedAction::IncreaseMonitoring { .. } => ActionKind::IncreaseMonitoring,
            ResolvedAction::ApplyFirewallProfile { .. } => ActionKind::ApplyFirewallProfile,
            ResolvedAction::PreserveEvidence { .. } => ActionKind::PreserveEvidence,
        }
    }

    /// The asset or investigation the action changes; used in idempotency keys and audit.
    pub fn target_ref(&self) -> &str {
        match self {
            ResolvedAction::ActivateDecoy { asset_id }
            | ResolvedAction::SwitchDecoyProfile { asset_id, .. }
            | ResolvedAction::IncreaseMonitoring { asset_id }
            | ResolvedAction::ApplyFirewallProfile { asset_id, .. } => asset_id,
            ResolvedAction::PreserveEvidence { investigation_id } => investigation_id,
        }
    }
}

/// Typed conditions only: no expression language, no scripting.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PolicyCondition {
    #[serde(default)]
    pub min_risk_level: Option<RiskLevel>,
    #[serde(default)]
    pub min_confidence: Option<f64>,
    #[serde(default)]
    pub requires_event_types: Vec<EventType>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub version: i32,
    pub name: String,
    pub condition: PolicyCondition,
    pub action: ActionSpec,
    pub cooldown_secs: i64,
    pub max_executions: i32,
    pub enabled: bool,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Pending,
    Rejected,
    Executing,
    Success,
    Failed,
    Uncertain,
}

impl ExecutionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ExecutionStatus::Pending => "pending",
            ExecutionStatus::Rejected => "rejected",
            ExecutionStatus::Executing => "executing",
            ExecutionStatus::Success => "success",
            ExecutionStatus::Failed => "failed",
            ExecutionStatus::Uncertain => "uncertain",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            ExecutionStatus::Pending,
            ExecutionStatus::Rejected,
            ExecutionStatus::Executing,
            ExecutionStatus::Success,
            ExecutionStatus::Failed,
            ExecutionStatus::Uncertain,
        ]
        .into_iter()
        .find(|st| st.as_str() == s)
    }

    pub fn is_terminal(self) -> bool {
        !matches!(self, ExecutionStatus::Pending | ExecutionStatus::Executing)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyExecution {
    pub id: String,
    pub policy_id: String,
    pub policy_version: i32,
    pub investigation_id: String,
    pub idempotency_key: String,
    pub trigger_event_ids: Vec<String>,
    pub action: Option<ResolvedAction>,
    pub status: ExecutionStatus,
    pub safety_result: serde_json::Value,
    pub verification_result: serde_json::Value,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: String,
    pub at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_spec_json_is_tagged() {
        let spec = ActionSpec::ApplyFirewallProfile {
            target: TargetSelector::Asset { asset_id: "ast_1".into() },
            profile_id: "isolate-host".into(),
            profile_version: 1,
        };
        let json = serde_json::to_value(&spec).ok();
        assert_eq!(
            json,
            Some(serde_json::json!({
                "type": "apply_firewall_profile",
                "target": {"type": "asset", "asset_id": "ast_1"},
                "profile_id": "isolate-host",
                "profile_version": 1
            }))
        );
    }

    #[test]
    fn unknown_action_is_rejected_by_serde() {
        let bad = serde_json::json!({"type": "run_shell", "command": "rm -rf /"});
        assert!(serde_json::from_value::<ActionSpec>(bad).is_err());
    }

    #[test]
    fn status_round_trips() {
        for s in ["pending", "rejected", "executing", "success", "failed", "uncertain"] {
            assert_eq!(ExecutionStatus::parse(s).map(ExecutionStatus::as_str), Some(s));
        }
    }
}
