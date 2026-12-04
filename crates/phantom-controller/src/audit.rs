//! Audit record construction. Storage keeps `audit_records` append-only
//! (INSERT and SELECT only); this module only builds the records.

use chrono::{DateTime, Utc};
use phantom_domain::ids::{new_id, AUDIT};
use phantom_domain::policy::AuditRecord;
use serde_json::Value;

/// Actor names for records the system writes on its own behalf.
pub const ACTOR_CONTROLLER: &str = "system:controller";
pub const ACTOR_WORKER: &str = "system:worker";

/// Audit actions. Kept as constants so the API and UI filter on stable strings.
pub mod action {
    pub const POLICY_CREATED: &str = "policy.created";
    pub const POLICY_UPDATED: &str = "policy.updated";
    pub const POLICY_DISABLED: &str = "policy.disabled";
    pub const EXECUTION_REJECTED: &str = "execution.rejected";
    pub const EXECUTION_STARTED: &str = "execution.started";
    pub const EXECUTION_FINISHED: &str = "execution.finished";
    pub const INVESTIGATION_CLOSED: &str = "investigation.closed";
    pub const INVESTIGATION_REOPENED: &str = "investigation.reopened";
    pub const EVIDENCE_PRESERVED: &str = "evidence.preserved";
    pub const USER_LOGIN: &str = "user.login";
    pub const USER_LOGIN_FAILED: &str = "user.login_failed";
    pub const USER_LOGOUT: &str = "user.logout";
    pub const USER_CREATED: &str = "user.created";
}

pub fn record(actor: &str, action: &str, target: &str, details: Value, at: DateTime<Utc>) -> AuditRecord {
    AuditRecord {
        id: new_id(AUDIT),
        at,
        actor: actor.to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        details,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn record_has_prefixed_unique_id() {
        let now = Utc::now();
        let a = record(ACTOR_CONTROLLER, action::EXECUTION_STARTED, "exe_1", json!({}), now);
        let b = record(ACTOR_CONTROLLER, action::EXECUTION_STARTED, "exe_1", json!({}), now);
        assert!(a.id.starts_with("aud_"));
        assert_ne!(a.id, b.id);
        assert_eq!(a.action, "execution.started");
    }
}
