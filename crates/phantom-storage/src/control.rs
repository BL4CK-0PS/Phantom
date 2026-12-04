//! Policies, executions, audit records and the environment the controller acts on.

use chrono::{DateTime, Duration, Utc};
use phantom_api_contracts::{notification_kind, AssetRelationship, FirewallState, Page, PolicyCreateRequest};
use phantom_controller::audit::{action, record};
use phantom_controller::PriorExecution;
use phantom_domain::asset::{Asset, AssetKind};
use phantom_domain::ids::{new_id, EXECUTION, POLICY};
use phantom_domain::policy::{
    ActionSpec, AuditRecord, ExecutionStatus, Policy, PolicyCondition, PolicyExecution, ResolvedAction,
};
use serde_json::{json, Value};
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};

use crate::error::{corrupt, Result, StorageError};
use crate::notify::notify;
use crate::page::{into_page, TimeCursor};

// Policies -------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct PolicyRow {
    id: String,
    version: i32,
    name: String,
    condition: Json<PolicyCondition>,
    action: Json<ActionSpec>,
    cooldown_secs: i64,
    max_executions: i32,
    enabled: bool,
    created_by: String,
    created_at: DateTime<Utc>,
}

impl From<PolicyRow> for Policy {
    fn from(r: PolicyRow) -> Self {
        Policy {
            id: r.id,
            version: r.version,
            name: r.name,
            condition: r.condition.0,
            action: r.action.0,
            cooldown_secs: r.cooldown_secs,
            max_executions: r.max_executions,
            enabled: r.enabled,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

macro_rules! latest_policies {
    () => {
        "SELECT * FROM (
            SELECT DISTINCT ON (id) id, version, name, condition, action, cooldown_secs, max_executions,
                enabled, created_by, created_at
            FROM policies ORDER BY id, version DESC
         ) p "
    };
}

/// The latest version of every enabled policy.
pub async fn enabled_policies(pool: &PgPool) -> Result<Vec<Policy>> {
    let rows: Vec<PolicyRow> = sqlx::query_as(concat!(latest_policies!(), "WHERE p.enabled ORDER BY p.id"))
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(Policy::from).collect())
}

/// The latest version of every policy, newest first.
pub async fn list_policies(pool: &PgPool) -> Result<Page<Policy>> {
    let rows: Vec<PolicyRow> =
        sqlx::query_as(concat!(latest_policies!(), "ORDER BY p.created_at DESC, p.id DESC LIMIT 500"))
            .fetch_all(pool)
            .await?;
    Ok(Page { items: rows.into_iter().map(Policy::from).collect(), next_cursor: None })
}

/// Creates version 1 of a new policy, or the next version of `req.id`. Audited.
pub async fn create_policy(pool: &PgPool, req: &PolicyCreateRequest, actor: &str, now: DateTime<Utc>) -> Result<Policy> {
    let mut tx = pool.begin().await?;
    let (id, version) = match &req.id {
        None => (new_id(POLICY), 1),
        Some(id) => {
            // Lock the existing versions so concurrent edits get distinct numbers.
            let current: Option<i32> =
                sqlx::query_scalar("SELECT max(version) FROM (SELECT version FROM policies WHERE id = $1 FOR UPDATE) v")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
            let current = current.ok_or(StorageError::NotFound)?;
            (id.clone(), current + 1)
        }
    };
    let policy = Policy {
        id,
        version,
        name: req.name.trim().to_owned(),
        condition: req.condition.clone(),
        action: req.action.clone(),
        cooldown_secs: req.cooldown_secs,
        max_executions: req.max_executions,
        enabled: req.enabled,
        created_by: actor.to_owned(),
        created_at: now,
    };
    sqlx::query(
        "INSERT INTO policies (id, version, name, condition, action_type, action, cooldown_secs, max_executions,
            enabled, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(&policy.id)
    .bind(policy.version)
    .bind(&policy.name)
    .bind(Json(&policy.condition))
    .bind(policy.action.kind().as_str())
    .bind(Json(&policy.action))
    .bind(policy.cooldown_secs)
    .bind(policy.max_executions)
    .bind(policy.enabled)
    .bind(&policy.created_by)
    .bind(policy.created_at)
    .execute(&mut *tx)
    .await?;
    let audit_action = if version == 1 { action::POLICY_CREATED } else { action::POLICY_UPDATED };
    insert_audit(
        &mut tx,
        &record(actor, audit_action, &format!("{}@{}", policy.id, policy.version), serde_json::to_value(&policy)?, now),
    )
    .await?;
    tx.commit().await?;
    Ok(policy)
}

// Executions -----------------------------------------------------------------------

/// Executions of one policy (any version), for cooldown and cap checks.
pub async fn policy_history(pool: &PgPool, policy_id: &str) -> Result<Vec<PriorExecution>> {
    let rows: Vec<(String, String, Option<String>, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT policy_id, investigation_id, target_ref, status, started_at FROM policy_executions WHERE policy_id = $1",
    )
    .bind(policy_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(policy_id, investigation_id, target_ref, status, started_at)| {
            Ok(PriorExecution {
                policy_id,
                investigation_id,
                target_ref: target_ref.unwrap_or_default(),
                status: ExecutionStatus::parse(&status).ok_or_else(|| corrupt("execution status", &status))?,
                started_at,
            })
        })
        .collect()
}

/// Non-rejected executions started in the last `window` (global rate limit).
pub async fn executions_since(pool: &PgPool, now: DateTime<Utc>, window: Duration) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM policy_executions WHERE started_at > $1 AND status <> 'rejected'")
        .bind(now - window)
        .fetch_one(pool)
        .await?)
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewExecution<'a> {
    pub policy: &'a Policy,
    pub investigation_id: &'a str,
    pub idempotency_key: &'a str,
    pub trigger_event_ids: &'a [String],
    pub action: Option<&'a ResolvedAction>,
    /// `Executing` for an approved action, `Rejected` for a refused one.
    pub status: ExecutionStatus,
    pub safety_result: Value,
    pub actor: &'a str,
}

/// Records the start of an execution. `None` when the idempotency key was used
/// before: that action already ran (or was refused) and must not run again.
pub async fn begin_execution(pool: &PgPool, e: &NewExecution<'_>, now: DateTime<Utc>) -> Result<Option<String>> {
    let mut tx = pool.begin().await?;
    let finished = (e.status == ExecutionStatus::Rejected).then_some(now);
    let id: Option<String> = sqlx::query_scalar(
        "INSERT INTO policy_executions (id, policy_id, policy_version, investigation_id, idempotency_key,
            trigger_event_ids, action_type, target_ref, action, status, safety_result, started_at, finished_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (idempotency_key) DO NOTHING RETURNING id",
    )
    .bind(new_id(EXECUTION))
    .bind(&e.policy.id)
    .bind(e.policy.version)
    .bind(e.investigation_id)
    .bind(e.idempotency_key)
    .bind(e.trigger_event_ids)
    .bind(e.action.map(|a| a.kind().as_str()))
    .bind(e.action.map(ResolvedAction::target_ref))
    .bind(e.action.map(Json))
    .bind(e.status.as_str())
    .bind(&e.safety_result)
    .bind(now)
    .bind(finished)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else {
        return Ok(None);
    };
    let details = json!({
        "policy_id": e.policy.id, "policy_version": e.policy.version,
        "investigation_id": e.investigation_id, "action": e.action, "safety": e.safety_result,
    });
    let audit_action = if e.status == ExecutionStatus::Rejected { action::EXECUTION_REJECTED } else { action::EXECUTION_STARTED };
    insert_audit(&mut tx, &record(e.actor, audit_action, &id, details, now)).await?;
    if e.status != ExecutionStatus::Rejected {
        notify(&mut tx, notification_kind::POLICY_TRIGGERED, json!({ "execution_id": id })).await?;
    }
    tx.commit().await?;
    Ok(Some(id))
}

/// Records the final status. Only `success` comes from a confirmed verification.
pub async fn finish_execution(
    pool: &PgPool,
    id: &str,
    status: ExecutionStatus,
    receipt: &Value,
    verification: &Value,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<()> {
    if !status.is_terminal() {
        return Err(StorageError::Conflict(format!("{} is not a final status", status.as_str())));
    }
    let mut tx = pool.begin().await?;
    let r = sqlx::query(
        "UPDATE policy_executions SET status = $2, receipt = $3, verification_result = $4, finished_at = $5
         WHERE id = $1 AND status = 'executing'",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(receipt)
    .bind(verification)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() != 1 {
        return Err(StorageError::Conflict(format!("execution {id} is not executing")));
    }
    insert_audit(
        &mut tx,
        &record(actor, action::EXECUTION_FINISHED, id, json!({ "status": status.as_str(), "verification": verification }), now),
    )
    .await?;
    let kind = if status == ExecutionStatus::Success { notification_kind::ACTION_COMPLETED } else { notification_kind::ACTION_FAILED };
    notify(&mut tx, kind, json!({ "execution_id": id })).await?;
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct ExecutionRow {
    id: String,
    policy_id: String,
    policy_version: i32,
    investigation_id: String,
    idempotency_key: String,
    trigger_event_ids: Vec<String>,
    action: Option<Json<ResolvedAction>>,
    status: String,
    safety_result: Value,
    verification_result: Value,
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
}

/// Newest first.
pub async fn list_executions(pool: &PgPool, cursor: Option<&TimeCursor>, limit: i64) -> Result<Page<PolicyExecution>> {
    let rows: Vec<ExecutionRow> = sqlx::query_as(
        "SELECT id, policy_id, policy_version, investigation_id, idempotency_key, trigger_event_ids, action, status,
            safety_result, verification_result, started_at, finished_at
         FROM policy_executions
         WHERE ($1::timestamptz IS NULL OR (started_at, id) < ($1, $2))
         ORDER BY started_at DESC, id DESC LIMIT $3",
    )
    .bind(cursor.map(|c| c.at))
    .bind(cursor.map(|c| c.id.as_str()).unwrap_or(""))
    .bind(limit + 1)
    .fetch_all(pool)
    .await?;
    let items = rows
        .into_iter()
        .map(|r| {
            Ok(PolicyExecution {
                status: ExecutionStatus::parse(&r.status).ok_or_else(|| corrupt("execution status", &r.status))?,
                id: r.id,
                policy_id: r.policy_id,
                policy_version: r.policy_version,
                investigation_id: r.investigation_id,
                idempotency_key: r.idempotency_key,
                trigger_event_ids: r.trigger_event_ids,
                action: r.action.map(|j| j.0),
                safety_result: r.safety_result,
                verification_result: r.verification_result,
                started_at: r.started_at,
                finished_at: r.finished_at,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(into_page(items, limit, |e| TimeCursor { at: e.started_at, id: e.id.clone() }.encode()))
}

pub async fn count_executions_since(pool: &PgPool, since: DateTime<Utc>) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM policy_executions WHERE started_at >= $1 AND status <> 'rejected'")
        .bind(since)
        .fetch_one(pool)
        .await?)
}

// Audit ----------------------------------------------------------------------------

/// The only write path to `audit_records`; the table rejects UPDATE and DELETE.
pub(crate) async fn insert_audit(conn: &mut PgConnection, r: &AuditRecord) -> Result<()> {
    sqlx::query("INSERT INTO audit_records (id, at, actor, action, target, details) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(&r.id)
        .bind(r.at)
        .bind(&r.actor)
        .bind(&r.action)
        .bind(&r.target)
        .bind(&r.details)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

pub async fn audit(pool: &PgPool, r: &AuditRecord) -> Result<()> {
    let mut conn = pool.acquire().await?;
    insert_audit(&mut conn, r).await
}

pub async fn list_audit(pool: &PgPool, cursor: Option<&TimeCursor>, limit: i64) -> Result<Page<AuditRecord>> {
    let rows: Vec<(String, DateTime<Utc>, String, String, String, Value)> = sqlx::query_as(
        "SELECT id, at, actor, action, target, details FROM audit_records
         WHERE ($1::timestamptz IS NULL OR (at, id) < ($1, $2))
         ORDER BY at DESC, id DESC LIMIT $3",
    )
    .bind(cursor.map(|c| c.at))
    .bind(cursor.map(|c| c.id.as_str()).unwrap_or(""))
    .bind(limit + 1)
    .fetch_all(pool)
    .await?;
    let items = rows
        .into_iter()
        .map(|(id, at, actor, action, target, details)| AuditRecord { id, at, actor, action, target, details })
        .collect();
    Ok(into_page(items, limit, |r: &AuditRecord| TimeCursor { at: r.at, id: r.id.clone() }.encode()))
}

// Environment ----------------------------------------------------------------------

pub async fn assets(pool: &PgPool, kind: Option<AssetKind>) -> Result<Vec<Asset>> {
    let rows: Vec<(String, Option<String>, String, String, Option<String>, Option<String>, Option<String>, bool)> =
        sqlx::query_as(
            "SELECT id, org_id, kind, name, host(address), profile, state, synthetic FROM assets
             WHERE ($1::text IS NULL OR kind = $1) ORDER BY name, id",
        )
        .bind(kind.map(AssetKind::as_str))
        .fetch_all(pool)
        .await?;
    rows.into_iter()
        .map(|(id, org_id, kind, name, address, profile, state, synthetic)| {
            Ok(Asset {
                kind: AssetKind::parse(&kind).ok_or_else(|| corrupt("asset kind", &kind))?,
                id,
                org_id,
                name,
                address,
                profile,
                state,
                synthetic,
            })
        })
        .collect()
}

pub async fn asset_relationships(pool: &PgPool, asset_id: &str) -> Result<Vec<AssetRelationship>> {
    let rows: Vec<(String, String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, from_asset_id, to_asset_id, kind, created_at FROM asset_relationships
         WHERE from_asset_id = $1 OR to_asset_id = $1 ORDER BY created_at",
    )
    .bind(asset_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, from_asset_id, to_asset_id, kind, created_at)| AssetRelationship { id, from_asset_id, to_asset_id, kind, created_at })
        .collect())
}

/// Approved firewall profiles as `(id, version)`.
pub async fn firewall_profile_keys(pool: &PgPool) -> Result<Vec<(String, i32)>> {
    Ok(sqlx::query_as("SELECT id, version FROM firewall_profiles").fetch_all(pool).await?)
}

/// Records the firewall profile now in force on an asset. Call only after a
/// verifier confirmed it; `verification` is the verifier's result.
///
/// REVIEW(Kishanth): added by Dharshan (integration audit F10: no writer existed).
pub async fn record_firewall_state(
    pool: &PgPool,
    asset_id: &str,
    profile_id: &str,
    profile_version: i32,
    execution_id: &str,
    verified_at: DateTime<Utc>,
    verification: &serde_json::Value,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO firewall_state (asset_id, profile_id, profile_version, applied_by_execution_id, verified_at, verification)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (asset_id) DO UPDATE SET profile_id = EXCLUDED.profile_id, profile_version = EXCLUDED.profile_version,
           applied_by_execution_id = EXCLUDED.applied_by_execution_id, verified_at = EXCLUDED.verified_at,
           verification = EXCLUDED.verification",
    )
    .bind(asset_id)
    .bind(profile_id)
    .bind(profile_version)
    .bind(execution_id)
    .bind(verified_at)
    .bind(verification)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn firewall_state(pool: &PgPool) -> Result<Vec<FirewallState>> {
    let rows: Vec<(String, Option<String>, Option<i32>, Option<String>, Option<DateTime<Utc>>, Value)> = sqlx::query_as(
        "SELECT asset_id, profile_id, profile_version, applied_by_execution_id, verified_at, verification
         FROM firewall_state ORDER BY asset_id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(asset_id, profile_id, profile_version, applied_by_execution_id, verified_at, verification)| FirewallState {
            asset_id,
            profile_id,
            profile_version,
            applied_by_execution_id,
            verified_at,
            verification,
        })
        .collect())
}
