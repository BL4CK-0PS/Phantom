//! Carrying out approved actions. `PreserveEvidence` is internal (a database flag);
//! every other action goes to an executor another component registers, such as the
//! firewall executor. With none registered the execution is recorded as failed.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use phantom_controller::{ActionExecutor, ActionVerifier, ExecutionOutcome};
use phantom_domain::policy::{ExecutionStatus, ResolvedAction};
use phantom_storage::{investigations, PgPool};
use serde_json::json;

use crate::WorkerError;

#[derive(Default, Clone)]
pub struct Executors {
    pub executors: Vec<Arc<dyn ActionExecutor>>,
    pub verifiers: Vec<Arc<dyn ActionVerifier>>,
}

pub async fn perform(
    pool: &PgPool,
    action: &ResolvedAction,
    registry: &Executors,
    now: DateTime<Utc>,
) -> Result<ExecutionOutcome, WorkerError> {
    if let ResolvedAction::PreserveEvidence { investigation_id } = action {
        return preserve(pool, investigation_id, now).await;
    }
    let action = action.clone();
    let registry = registry.clone();
    // Executors may run programs; keep them off the async runtime threads.
    let outcome = tokio::task::spawn_blocking(move || {
        let executors: Vec<&dyn ActionExecutor> = registry.executors.iter().map(|e| e.as_ref()).collect();
        let verifiers: Vec<&dyn ActionVerifier> = registry.verifiers.iter().map(|v| v.as_ref()).collect();
        phantom_controller::run(&action, &executors, &verifiers)
    })
    .await?;
    Ok(outcome)
}

/// Sets the flag, then reads it back: success only when the stored value confirms it.
async fn preserve(pool: &PgPool, investigation_id: &str, now: DateTime<Utc>) -> Result<ExecutionOutcome, WorkerError> {
    let written = investigations::preserve(pool, investigation_id, now).await?;
    let receipt = json!({ "preserved_written": written });
    let observed = investigations::is_preserved(pool, investigation_id).await?;
    let (status, verification) = match observed {
        Some(true) => (ExecutionStatus::Success, json!({"result": "confirmed", "detail": {"preserved": true}})),
        Some(false) => (ExecutionStatus::Failed, json!({"result": "mismatch", "detail": {"preserved": false}})),
        None => (ExecutionStatus::Failed, json!({"result": "mismatch", "detail": "investigation not found"})),
    };
    Ok(ExecutionOutcome { status, receipt, verification_result: verification })
}
