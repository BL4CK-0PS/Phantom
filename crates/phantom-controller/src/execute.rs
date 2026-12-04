//! Running an approved action and deciding its final status.
//!
//! An action is `success` only when a verifier confirms the expected state.
//! A missing executor is `failed`; a missing or inconclusive verifier is `uncertain`.

use phantom_domain::policy::{ActionKind, ExecutionStatus, ResolvedAction};
use serde_json::{json, Value};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct ExecError(pub String);

/// Performs an action. Implementations run fixed programs with validated arguments,
/// never shell strings (e.g. Dharshan's firewall executor).
pub trait ActionExecutor: Send + Sync {
    fn supports(&self, kind: ActionKind) -> bool;
    /// Returns a receipt describing what was done.
    fn execute(&self, action: &ResolvedAction) -> Result<Value, ExecError>;
}

#[derive(Debug, Clone, PartialEq)]
pub enum Verification {
    Confirmed(Value),
    Mismatch(Value),
    Unknown(Value),
}

/// Reads the resulting state back (e.g. Kesivarshni's osquery verification).
pub trait ActionVerifier: Send + Sync {
    fn supports(&self, kind: ActionKind) -> bool;
    fn verify(&self, action: &ResolvedAction, receipt: &Value) -> Verification;
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionOutcome {
    pub status: ExecutionStatus,
    pub receipt: Value,
    pub verification_result: Value,
}

pub fn run(
    action: &ResolvedAction,
    executors: &[&dyn ActionExecutor],
    verifiers: &[&dyn ActionVerifier],
) -> ExecutionOutcome {
    let kind = action.kind();
    let Some(executor) = executors.iter().find(|e| e.supports(kind)) else {
        return ExecutionOutcome {
            status: ExecutionStatus::Failed,
            receipt: Value::Null,
            verification_result: json!({"error": format!("no executor configured for {}", kind.as_str())}),
        };
    };
    let receipt = match executor.execute(action) {
        Ok(r) => r,
        Err(e) => {
            return ExecutionOutcome {
                status: ExecutionStatus::Failed,
                receipt: Value::Null,
                verification_result: json!({"error": e.0}),
            };
        }
    };
    let Some(verifier) = verifiers.iter().find(|v| v.supports(kind)) else {
        return ExecutionOutcome {
            status: ExecutionStatus::Uncertain,
            receipt,
            verification_result: json!({"result": "unverified", "reason": format!("no verifier configured for {}", kind.as_str())}),
        };
    };
    let (status, detail) = match verifier.verify(action, &receipt) {
        Verification::Confirmed(d) => (ExecutionStatus::Success, json!({"result": "confirmed", "detail": d})),
        Verification::Mismatch(d) => (ExecutionStatus::Failed, json!({"result": "mismatch", "detail": d})),
        Verification::Unknown(d) => (ExecutionStatus::Uncertain, json!({"result": "unknown", "detail": d})),
    };
    ExecutionOutcome { status, receipt, verification_result: detail }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OkExec;
    impl ActionExecutor for OkExec {
        fn supports(&self, k: ActionKind) -> bool {
            k == ActionKind::ActivateDecoy
        }
        fn execute(&self, _: &ResolvedAction) -> Result<Value, ExecError> {
            Ok(json!({"applied": true}))
        }
    }

    struct FailExec;
    impl ActionExecutor for FailExec {
        fn supports(&self, _: ActionKind) -> bool {
            true
        }
        fn execute(&self, _: &ResolvedAction) -> Result<Value, ExecError> {
            Err(ExecError("ufw exited 1".into()))
        }
    }

    struct FixedVerifier(Verification);
    impl ActionVerifier for FixedVerifier {
        fn supports(&self, _: ActionKind) -> bool {
            true
        }
        fn verify(&self, _: &ResolvedAction, _: &Value) -> Verification {
            self.0.clone()
        }
    }

    fn action() -> ResolvedAction {
        ResolvedAction::ActivateDecoy { asset_id: "ast_decoy".into() }
    }

    #[test]
    fn success_requires_confirmation() {
        let v = FixedVerifier(Verification::Confirmed(json!({"listening": true})));
        assert_eq!(run(&action(), &[&OkExec], &[&v]).status, ExecutionStatus::Success);
    }

    #[test]
    fn missing_verifier_is_uncertain_not_success() {
        assert_eq!(run(&action(), &[&OkExec], &[]).status, ExecutionStatus::Uncertain);
    }

    #[test]
    fn mismatch_is_failed() {
        let v = FixedVerifier(Verification::Mismatch(json!({"listening": false})));
        assert_eq!(run(&action(), &[&OkExec], &[&v]).status, ExecutionStatus::Failed);
    }

    #[test]
    fn unknown_verification_is_uncertain() {
        let v = FixedVerifier(Verification::Unknown(json!({})));
        assert_eq!(run(&action(), &[&OkExec], &[&v]).status, ExecutionStatus::Uncertain);
    }

    #[test]
    fn executor_error_is_failed() {
        let v = FixedVerifier(Verification::Confirmed(json!({})));
        let out = run(&action(), &[&FailExec], &[&v]);
        assert_eq!(out.status, ExecutionStatus::Failed);
        assert_eq!(out.verification_result["error"], "ufw exited 1");
    }

    #[test]
    fn missing_executor_is_failed() {
        let out = run(&ResolvedAction::IncreaseMonitoring { asset_id: "a".into() }, &[&OkExec], &[]);
        assert_eq!(out.status, ExecutionStatus::Failed);
    }
}
