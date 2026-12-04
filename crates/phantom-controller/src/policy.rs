//! Policy evaluation and the safety guard (architecture §5.7).
//!
//! Loop prevention comes from three layers: one execution per
//! (policy, investigation, target) via the idempotency key, a per-target
//! cooldown, and a per-policy execution cap; plus a global rate limit.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use phantom_domain::asset::{Asset, AssetKind};
use phantom_domain::fingerprint::sha256_hex;
use phantom_domain::policy::{ActionKind, ActionSpec, ExecutionStatus, Policy, ResolvedAction, TargetSelector};
use phantom_domain::risk::RiskAssessment;
use phantom_domain::EventType;
use serde::{Deserialize, Serialize};

/// Maximum executions across all policies in any rolling minute.
pub const GLOBAL_EXECUTIONS_PER_MINUTE: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorExecution {
    pub policy_id: String,
    pub investigation_id: String,
    pub target_ref: String,
    pub status: ExecutionStatus,
    pub started_at: DateTime<Utc>,
}

pub struct PolicyContext<'a> {
    pub investigation_id: &'a str,
    pub risk: Option<&'a RiskAssessment>,
    pub event_types: &'a BTreeSet<EventType>,
    pub trigger_event_ids: &'a [String],
    /// Distinct asset IDs named by the investigation's events.
    pub investigation_assets: &'a BTreeSet<String>,
    pub assets: &'a [Asset],
    /// Approved firewall profiles as (id, version).
    pub firewall_profiles: &'a [(String, i32)],
    /// Prior executions of this policy, any investigation.
    pub history: &'a [PriorExecution],
    pub executions_last_minute: usize,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyReport {
    pub checks: Vec<SafetyCheck>,
}

impl SafetyReport {
    fn check(&mut self, name: &str, passed: bool, detail: impl Into<String>) -> bool {
        self.checks.push(SafetyCheck { name: name.into(), passed, detail: detail.into() });
        passed
    }

    pub fn passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedExecution {
    pub idempotency_key: String,
    pub action: ResolvedAction,
    pub safety: SafetyReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    /// The policy's condition did not hold. Not an action decision.
    NotMatched { reason: String },
    /// This policy already acted on this target for this investigation. Not a
    /// refusal and not recorded: re-running it would only repeat the action.
    AlreadyDone { execution_status: ExecutionStatus },
    /// The condition held but the safety guard refused.
    Rejected { reason: String, safety: SafetyReport },
    Execute(PlannedExecution),
}

pub fn evaluate(policy: &Policy, ctx: &PolicyContext<'_>) -> Decision {
    if let Some(reason) = unmet_condition(policy, ctx) {
        return Decision::NotMatched { reason };
    }

    let mut safety = SafetyReport::default();
    let reject = |reason: String, safety: SafetyReport| Decision::Rejected { reason, safety };

    let action = match resolve(&policy.action, ctx, &mut safety) {
        Ok(a) => a,
        Err(reason) => return reject(reason, safety),
    };
    let target_ref = action.target_ref().to_owned();

    // Checked before the limits, so a repeat is not reported as a refusal.
    if let Some(prev) = ctx.history.iter().find(|h| {
        h.investigation_id == ctx.investigation_id && h.target_ref == target_ref && h.status != ExecutionStatus::Rejected
    }) {
        return Decision::AlreadyDone { execution_status: prev.status };
    }

    if !safety.check(
        "global_rate_limit",
        ctx.executions_last_minute < GLOBAL_EXECUTIONS_PER_MINUTE,
        format!("{} executions in the last minute (limit {GLOBAL_EXECUTIONS_PER_MINUTE})", ctx.executions_last_minute),
    ) {
        return reject("global rate limit reached".into(), safety);
    }

    let counted = ctx.history.iter().filter(|h| h.status != ExecutionStatus::Rejected).count();
    if !safety.check(
        "max_executions",
        counted < usize::try_from(policy.max_executions).unwrap_or(0),
        format!("{counted} prior executions (limit {})", policy.max_executions),
    ) {
        return reject("policy execution limit reached".into(), safety);
    }

    let cooldown = Duration::seconds(policy.cooldown_secs.max(0));
    let last_on_target = ctx
        .history
        .iter()
        .filter(|h| h.target_ref == target_ref && h.status != ExecutionStatus::Rejected)
        .map(|h| h.started_at)
        .max();
    let cooling = last_on_target.is_some_and(|t| ctx.now - t < cooldown);
    if !safety.check(
        "cooldown",
        !cooling,
        match last_on_target {
            Some(t) => format!("last execution on {target_ref} at {t}; cooldown {}s", policy.cooldown_secs),
            None => format!("no prior execution on {target_ref}"),
        },
    ) {
        return reject("target is in cooldown".into(), safety);
    }

    let idempotency_key = format!(
        "sha256:{}",
        sha256_hex(
            format!(
                "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
                policy.id,
                policy.version,
                ctx.investigation_id,
                action.kind().as_str(),
                target_ref
            )
            .as_bytes()
        )
    );
    Decision::Execute(PlannedExecution { idempotency_key, action, safety })
}

fn unmet_condition(policy: &Policy, ctx: &PolicyContext<'_>) -> Option<String> {
    if !policy.enabled {
        return Some("policy disabled".into());
    }
    let cond = &policy.condition;
    if let Some(min) = cond.min_risk_level {
        match ctx.risk {
            Some(r) if r.level >= min => {}
            Some(r) => return Some(format!("risk {} below {}", r.level, min)),
            None => return Some("no risk assessment yet".into()),
        }
    }
    if let Some(min) = cond.min_confidence {
        match ctx.risk {
            Some(r) if r.confidence >= min => {}
            Some(r) => return Some(format!("confidence {:.2} below {min:.2}", r.confidence)),
            None => return Some("no risk assessment yet".into()),
        }
    }
    let missing: Vec<&str> = cond
        .requires_event_types
        .iter()
        .filter(|t| !ctx.event_types.contains(t))
        .map(|t| t.as_str())
        .collect();
    if !missing.is_empty() {
        return Some(format!("missing event types: {}", missing.join(", ")));
    }
    None
}

/// Resolves the target against the registry and runs the per-action safety checks.
fn resolve(spec: &ActionSpec, ctx: &PolicyContext<'_>, safety: &mut SafetyReport) -> Result<ResolvedAction, String> {
    if let ActionSpec::PreserveEvidence = spec {
        safety.check("target", true, "the investigation itself");
        return Ok(ResolvedAction::PreserveEvidence { investigation_id: ctx.investigation_id.to_owned() });
    }

    let asset_id = match spec.target() {
        Some(TargetSelector::Asset { asset_id }) => asset_id.clone(),
        Some(TargetSelector::InvestigationAsset) => {
            let n = ctx.investigation_assets.len();
            match ctx.investigation_assets.iter().next() {
                Some(id) if n == 1 => id.clone(),
                _ => {
                    safety.check("target_resolution", false, format!("investigation names {n} assets; exactly 1 required"));
                    return Err("target could not be resolved".into());
                }
            }
        }
        None => return Err("action has no target".into()),
    };

    let Some(asset) = ctx.assets.iter().find(|a| a.id == asset_id) else {
        safety.check("target_exists", false, format!("{asset_id} is not in the asset registry"));
        return Err("unknown target".into());
    };
    safety.check("target_exists", true, format!("{asset_id} found"));
    if !safety.check("target_synthetic", asset.synthetic, format!("{asset_id} synthetic={}", asset.synthetic)) {
        return Err("target is not a synthetic asset".into());
    }

    let kind = spec.kind();
    let allowed: &[AssetKind] = match kind {
        ActionKind::ActivateDecoy | ActionKind::SwitchDecoyProfile => &[AssetKind::Decoy],
        ActionKind::ApplyFirewallProfile => &[AssetKind::Host, AssetKind::Decoy],
        ActionKind::IncreaseMonitoring => &[AssetKind::Host, AssetKind::Service, AssetKind::Decoy],
        ActionKind::PreserveEvidence => &[],
    };
    if !safety.check(
        "target_kind",
        allowed.contains(&asset.kind),
        format!("{} may target {:?}; {asset_id} is {}", kind.as_str(), allowed, asset.kind.as_str()),
    ) {
        return Err("action not allowed on this kind of asset".into());
    }

    match spec {
        ActionSpec::ActivateDecoy { .. } => Ok(ResolvedAction::ActivateDecoy { asset_id }),
        ActionSpec::IncreaseMonitoring { .. } => Ok(ResolvedAction::IncreaseMonitoring { asset_id }),
        ActionSpec::SwitchDecoyProfile { profile, .. } => {
            let ok = is_safe_name(profile);
            if !safety.check("profile_name", ok, format!("profile {profile:?} must match [a-z0-9_-]{{1,64}}")) {
                return Err("invalid decoy profile name".into());
            }
            Ok(ResolvedAction::SwitchDecoyProfile { asset_id, profile: profile.clone() })
        }
        ActionSpec::ApplyFirewallProfile { profile_id, profile_version, .. } => {
            let approved = ctx.firewall_profiles.iter().any(|(id, v)| id == profile_id && v == profile_version);
            if !safety.check("firewall_profile_approved", approved, format!("{profile_id} v{profile_version}")) {
                return Err("firewall profile is not approved".into());
            }
            Ok(ResolvedAction::ApplyFirewallProfile {
                asset_id,
                profile_id: profile_id.clone(),
                profile_version: *profile_version,
            })
        }
        ActionSpec::PreserveEvidence => Err("unreachable".into()),
    }
}

fn is_safe_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_domain::policy::PolicyCondition;
    use phantom_domain::risk::{ConfidenceTier, RiskLevel};

    fn asset(id: &str, kind: AssetKind, synthetic: bool) -> Asset {
        Asset { id: id.into(), org_id: None, kind, name: id.into(), address: None, profile: None, state: None, synthetic }
    }

    fn risk(level: RiskLevel, confidence: f64) -> RiskAssessment {
        RiskAssessment {
            id: "rsk".into(),
            investigation_id: "inv_1".into(),
            score: 50.0,
            level,
            confidence,
            confidence_tier: ConfidenceTier::from_value(confidence),
            rules_version: "t".into(),
            contributions: vec![],
            confidence_factors: vec![],
            assessed_at: Utc::now(),
        }
    }

    fn policy(action: ActionSpec) -> Policy {
        Policy {
            id: "pol_1".into(),
            version: 1,
            name: "isolate on high risk".into(),
            condition: PolicyCondition { min_risk_level: Some(RiskLevel::High), min_confidence: None, requires_event_types: vec![] },
            action,
            cooldown_secs: 300,
            max_executions: 3,
            enabled: true,
            created_by: "usr_admin".into(),
            created_at: Utc::now(),
        }
    }

    fn firewall(target: TargetSelector) -> ActionSpec {
        ActionSpec::ApplyFirewallProfile { target, profile_id: "isolate-host".into(), profile_version: 1 }
    }

    struct Fixture {
        assets: Vec<Asset>,
        events: BTreeSet<EventType>,
        inv_assets: BTreeSet<String>,
        profiles: Vec<(String, i32)>,
        history: Vec<PriorExecution>,
        risk: RiskAssessment,
        per_minute: usize,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                assets: vec![asset("ast_decoy", AssetKind::Decoy, true), asset("ast_real", AssetKind::Host, false)],
                events: BTreeSet::from([EventType::NetworkAttempt]),
                inv_assets: BTreeSet::from(["ast_decoy".to_string()]),
                profiles: vec![("isolate-host".into(), 1)],
                history: vec![],
                risk: risk(RiskLevel::High, 0.8),
                per_minute: 0,
            }
        }

        fn ctx(&self) -> PolicyContext<'_> {
            PolicyContext {
                investigation_id: "inv_1",
                risk: Some(&self.risk),
                event_types: &self.events,
                trigger_event_ids: &[],
                investigation_assets: &self.inv_assets,
                assets: &self.assets,
                firewall_profiles: &self.profiles,
                history: &self.history,
                executions_last_minute: self.per_minute,
                now: Utc::now(),
            }
        }
    }

    #[test]
    fn executes_when_everything_checks_out() {
        let f = Fixture::new();
        match evaluate(&policy(firewall(TargetSelector::InvestigationAsset)), &f.ctx()) {
            Decision::Execute(p) => {
                assert_eq!(p.action.target_ref(), "ast_decoy");
                assert!(p.safety.passed());
                assert!(p.idempotency_key.starts_with("sha256:"));
            }
            other => panic!("expected execute, got {other:?}"),
        }
    }

    #[test]
    fn low_risk_does_not_match() {
        let mut f = Fixture::new();
        f.risk = risk(RiskLevel::Medium, 0.9);
        assert!(matches!(evaluate(&policy(firewall(TargetSelector::InvestigationAsset)), &f.ctx()), Decision::NotMatched { .. }));
    }

    #[test]
    fn non_synthetic_target_is_rejected() {
        let f = Fixture::new();
        let p = policy(firewall(TargetSelector::Asset { asset_id: "ast_real".into() }));
        assert!(matches!(evaluate(&p, &f.ctx()), Decision::Rejected { ref reason, .. } if reason.contains("synthetic")));
    }

    #[test]
    fn unknown_target_is_rejected() {
        let f = Fixture::new();
        let p = policy(firewall(TargetSelector::Asset { asset_id: "10.0.0.5".into() }));
        assert!(matches!(evaluate(&p, &f.ctx()), Decision::Rejected { .. }));
    }

    #[test]
    fn ambiguous_investigation_asset_is_rejected() {
        let mut f = Fixture::new();
        f.inv_assets.insert("ast_other".into());
        assert!(matches!(evaluate(&policy(firewall(TargetSelector::InvestigationAsset)), &f.ctx()), Decision::Rejected { .. }));
    }

    #[test]
    fn unapproved_firewall_profile_is_rejected() {
        let f = Fixture::new();
        let p = policy(ActionSpec::ApplyFirewallProfile {
            target: TargetSelector::InvestigationAsset,
            profile_id: "allow-all".into(),
            profile_version: 1,
        });
        assert!(matches!(evaluate(&p, &f.ctx()), Decision::Rejected { ref reason, .. } if reason.contains("not approved")));
    }

    #[test]
    fn decoy_actions_refuse_non_decoys() {
        let mut f = Fixture::new();
        f.assets.push(asset("ast_host", AssetKind::Host, true));
        let p = policy(ActionSpec::ActivateDecoy { target: TargetSelector::Asset { asset_id: "ast_host".into() } });
        assert!(matches!(evaluate(&p, &f.ctx()), Decision::Rejected { .. }));
    }

    #[test]
    fn hostile_profile_name_is_rejected() {
        let f = Fixture::new();
        let p = policy(ActionSpec::SwitchDecoyProfile {
            target: TargetSelector::InvestigationAsset,
            profile: "x; rm -rf /".into(),
        });
        assert!(matches!(evaluate(&p, &f.ctx()), Decision::Rejected { .. }));
    }

    #[test]
    fn cooldown_blocks_repeat_on_same_target() {
        let mut f = Fixture::new();
        f.history.push(PriorExecution {
            policy_id: "pol_1".into(),
            investigation_id: "inv_0".into(),
            target_ref: "ast_decoy".into(),
            status: ExecutionStatus::Success,
            started_at: Utc::now() - Duration::seconds(10),
        });
        assert!(matches!(evaluate(&policy(firewall(TargetSelector::InvestigationAsset)), &f.ctx()), Decision::Rejected { ref reason, .. } if reason.contains("cooldown")));
    }

    #[test]
    fn same_investigation_and_target_is_already_done_not_refused() {
        let mut f = Fixture::new();
        f.history.push(PriorExecution {
            policy_id: "pol_1".into(),
            investigation_id: "inv_1".into(),
            target_ref: "ast_decoy".into(),
            status: ExecutionStatus::Success,
            started_at: Utc::now() - Duration::seconds(10),
        });
        assert_eq!(
            evaluate(&policy(firewall(TargetSelector::InvestigationAsset)), &f.ctx()),
            Decision::AlreadyDone { execution_status: ExecutionStatus::Success }
        );
    }

    #[test]
    fn earlier_refusal_does_not_count_as_done() {
        let mut f = Fixture::new();
        f.history.push(PriorExecution {
            policy_id: "pol_1".into(),
            investigation_id: "inv_1".into(),
            target_ref: "ast_decoy".into(),
            status: ExecutionStatus::Rejected,
            started_at: Utc::now() - Duration::seconds(10),
        });
        assert!(matches!(evaluate(&policy(firewall(TargetSelector::InvestigationAsset)), &f.ctx()), Decision::Execute(_)));
    }

    #[test]
    fn execution_cap_stops_runaway_policies() {
        let mut f = Fixture::new();
        for i in 0..3 {
            f.history.push(PriorExecution {
                policy_id: "pol_1".into(),
                investigation_id: format!("inv_{i}"),
                target_ref: format!("ast_{i}"),
                status: ExecutionStatus::Failed,
                started_at: Utc::now() - Duration::hours(1),
            });
        }
        assert!(matches!(evaluate(&policy(firewall(TargetSelector::InvestigationAsset)), &f.ctx()), Decision::Rejected { ref reason, .. } if reason.contains("limit")));
    }

    #[test]
    fn global_rate_limit_applies() {
        let mut f = Fixture::new();
        f.per_minute = GLOBAL_EXECUTIONS_PER_MINUTE;
        assert!(matches!(evaluate(&policy(firewall(TargetSelector::InvestigationAsset)), &f.ctx()), Decision::Rejected { .. }));
    }

    #[test]
    fn idempotency_key_is_stable_per_investigation_and_target() {
        let f = Fixture::new();
        let p = policy(firewall(TargetSelector::InvestigationAsset));
        let key = |d: Decision| match d {
            Decision::Execute(p) => p.idempotency_key,
            other => panic!("{other:?}"),
        };
        assert_eq!(key(evaluate(&p, &f.ctx())), key(evaluate(&p, &f.ctx())));
    }

    #[test]
    fn preserve_evidence_targets_the_investigation() {
        let f = Fixture::new();
        match evaluate(&policy(ActionSpec::PreserveEvidence), &f.ctx()) {
            Decision::Execute(p) => assert_eq!(p.action, ResolvedAction::PreserveEvidence { investigation_id: "inv_1".into() }),
            other => panic!("{other:?}"),
        }
    }
}
