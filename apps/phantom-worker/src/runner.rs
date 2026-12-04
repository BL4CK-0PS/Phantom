//! One worker tick: ingest → correlate → assess risk → evaluate policies.
//! Each step reads its work queue from the database, so a crash at any point
//! resumes cleanly on restart.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use phantom_controller::{evaluate, Decision, PolicyContext};
use phantom_correlation::{find_links, plan_assignments, CorrelationConfig};
use phantom_domain::fingerprint::sha256_hex;
use phantom_domain::ids::{new_id, EVENT, RAW_EVENT};
use phantom_domain::policy::{ExecutionStatus, Policy};
use phantom_domain::{EventSource, IngestOrigin};
use phantom_ingestion::{process_line, read_new_lines, Adapter, Cursor, LineOutcome, ReplayAdapter};
use phantom_storage::ingest::{IngestBatch, IngestStats, RawEventInsert, SensorRegistration, StoredCursor};
use phantom_storage::{control, events, ingest, investigations, PgPool};
use serde_json::json;
use tracing::{info, warn};

use crate::actions::{perform, Executors};
use crate::config::{SourceConfig, SourceFormat};
use crate::WorkerError;

/// Bytes read from one source per batch.
pub const MAX_READ_BYTES: usize = 1 << 20;
/// Batches per source per tick, so one busy source cannot starve the others.
const MAX_BATCHES_PER_TICK: usize = 20;
/// Events correlated per pass.
const CORRELATION_BATCH: i64 = 500;
const MAX_CANDIDATES: i64 = 5000;
const ACTOR: &str = phantom_controller::audit::ACTOR_CONTROLLER;

pub struct Source {
    pub config: SourceConfig,
    pub adapter: Box<dyn Adapter>,
}

pub fn build_sources(configs: Vec<SourceConfig>) -> Vec<Source> {
    configs
        .into_iter()
        .map(|config| {
            let adapter: Box<dyn Adapter> = match config.format {
                SourceFormat::Canonical => Box::new(ReplayAdapter::new(config.kind)),
            };
            Source { config, adapter }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickReport {
    pub ingested: usize,
    pub quarantined: usize,
    pub duplicates: usize,
    pub correlated: usize,
    pub assessed: usize,
    pub executions: usize,
}

pub async fn tick(pool: &PgPool, sources: &[Source], registry: &Executors, now: DateTime<Utc>) -> Result<TickReport, WorkerError> {
    let mut report = TickReport::default();
    for source in sources {
        for _ in 0..MAX_BATCHES_PER_TICK {
            let Some(stats) = ingest_batch(pool, source, now).await? else { break };
            report.ingested += stats.inserted;
            report.quarantined += stats.quarantined;
            report.duplicates += stats.duplicates;
        }
    }
    loop {
        let n = correlate_batch(pool, now).await?;
        report.correlated += n;
        if n < usize::try_from(CORRELATION_BATCH).unwrap_or(usize::MAX) {
            break;
        }
    }
    let assessed = assess_dirty(pool, now).await?;
    report.assessed = assessed.len();
    report.executions = apply_policies(pool, &assessed, registry, now).await?;
    Ok(report)
}

/// Reads and commits one batch. `None` when there is nothing new.
pub async fn ingest_batch(pool: &PgPool, source: &Source, now: DateTime<Utc>) -> Result<Option<IngestStats>, WorkerError> {
    let cfg = &source.config;
    let source_file = cfg.path.to_string_lossy().into_owned();
    let stored = ingest::get_cursor(pool, &cfg.sensor_id, &source_file).await?;
    let cursor = stored
        .map(|c| Cursor { file_identity: c.file_identity, byte_offset: c.byte_offset })
        .unwrap_or_default();

    let path = cfg.path.clone();
    let start = cursor.clone();
    let read = tokio::task::spawn_blocking(move || read_new_lines(&path, &start, MAX_READ_BYTES)).await?;
    let batch = match read {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if let Some(reason) = batch.reset {
        warn!(sensor = %cfg.sensor_id, file = %source_file, ?reason, "source file reset; reading from the start");
    }
    if batch.lines.is_empty() && batch.next == cursor {
        return Ok(None);
    }

    let mut raws = Vec::with_capacity(batch.lines.len());
    let mut new_events = Vec::new();
    let mut adapter_version = source.adapter.version();
    for line in &batch.lines {
        let raw_id = new_id(RAW_EVENT);
        match process_line(source.adapter.as_ref(), &cfg.sensor_id, &source_file, line) {
            LineOutcome::Accepted { raw, events, adapter_version: v } => {
                adapter_version = v;
                for e in events {
                    let origin = IngestOrigin {
                        source: EventSource { sensor: cfg.kind, sensor_id: cfg.sensor_id.clone() },
                        raw_event_ref: raw_id.clone(),
                        adapter_version: v.to_owned(),
                        source_file: Some(source_file.clone()),
                        source_offset: Some(raw.source_offset),
                    };
                    new_events.push(e.into_canonical(new_id(EVENT), origin, now));
                }
                raws.push(RawEventInsert {
                    id: raw_id,
                    source_offset: raw.source_offset,
                    payload: raw.payload,
                    payload_sha256: raw.payload_sha256,
                    quarantine_reason: None,
                });
            }
            LineOutcome::Quarantined { raw, reason } => {
                warn!(sensor = %cfg.sensor_id, offset = raw.source_offset, %reason, "record quarantined");
                raws.push(RawEventInsert {
                    id: raw_id,
                    source_offset: raw.source_offset,
                    payload: raw.payload,
                    payload_sha256: raw.payload_sha256,
                    quarantine_reason: Some(reason),
                });
            }
        }
    }

    let sensor = SensorRegistration { id: &cfg.sensor_id, kind: cfg.kind, adapter_version };
    let commit = IngestBatch {
        source_file,
        cursor: StoredCursor { file_identity: batch.next.file_identity, byte_offset: batch.next.byte_offset },
        raws,
        events: new_events,
    };
    let stats = ingest::commit_batch(pool, sensor, &commit, now).await?;
    Ok(Some(stats))
}

/// Correlates one batch of uncorrelated events. Returns how many were processed.
pub async fn correlate_batch(pool: &PgPool, now: DateTime<Utc>) -> Result<usize, WorkerError> {
    let new = events::uncorrelated(pool, CORRELATION_BATCH).await?;
    if new.is_empty() {
        return Ok(0);
    }
    let cfg = CorrelationConfig::default();
    let existing = events::link_candidates(pool, &new, cfg.destination_window, MAX_CANDIDATES).await?;
    let links = find_links(&new, &existing, &cfg);

    let mut ids: Vec<String> = new.iter().chain(existing.iter()).map(|e| e.id.clone()).collect();
    ids.sort();
    ids.dedup();
    let membership = investigations::membership(pool, &ids).await?;
    let seeds: Vec<String> = new
        .iter()
        .flat_map(|e| {
            let mut keys = vec![format!("event:{}", e.id)];
            keys.extend(phantom_correlation::assign::session_seed_key(e));
            keys
        })
        .collect();
    let open = investigations::open_by_seed(pool, &seeds).await?;
    let plan = plan_assignments(&new, &existing, &links, &membership, &open);
    for link in &plan.cross_investigation_links {
        // Never merged automatically; surfaced for an analyst.
        info!(from = %link.from_event_id, to = %link.to_event_id, method = link.method.as_str(),
            "link between two investigations not applied");
    }
    let processed: Vec<String> = new.iter().map(|e| e.id.clone()).collect();
    investigations::apply_plan(pool, &plan, &processed, now).await?;
    Ok(processed.len())
}

/// Re-assesses every investigation whose evidence changed. Returns their IDs.
pub async fn assess_dirty(pool: &PgPool, now: DateTime<Utc>) -> Result<Vec<String>, WorkerError> {
    let ids = investigations::dirty(pool, 100).await?;
    for id in &ids {
        let evs = investigations::events(pool, id, 10_000).await?;
        let links = investigations::links(pool, id).await?;
        let assessment = phantom_risk::assess(id, &evs, &links, now);
        investigations::save_risk(pool, &assessment).await?;
    }
    Ok(ids)
}

/// Evaluates every enabled policy against the given investigations.
/// Returns the number of executions started (refusals not counted).
pub async fn apply_policies(
    pool: &PgPool,
    investigation_ids: &[String],
    registry: &Executors,
    now: DateTime<Utc>,
) -> Result<usize, WorkerError> {
    if investigation_ids.is_empty() {
        return Ok(0);
    }
    let policies = control::enabled_policies(pool).await?;
    if policies.is_empty() {
        return Ok(0);
    }
    let assets = control::assets(pool, None).await?;
    let profiles = control::firewall_profile_keys(pool).await?;
    let mut started = 0;

    for inv in investigation_ids {
        let risk = investigations::latest_risk(pool, inv).await?;
        let (event_types, inv_assets) = investigations::facts(pool, inv).await?;
        let trigger_ids: Vec<String> = risk
            .iter()
            .flat_map(|r| r.contributions.iter().flat_map(|c| c.event_ids.iter().cloned()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        for policy in &policies {
            let history = control::policy_history(pool, &policy.id).await?;
            let last_minute = control::executions_since(pool, now, Duration::minutes(1)).await?;
            let ctx = PolicyContext {
                investigation_id: inv,
                risk: risk.as_ref(),
                event_types: &event_types,
                trigger_event_ids: &trigger_ids,
                investigation_assets: &inv_assets,
                assets: &assets,
                firewall_profiles: &profiles,
                history: &history,
                executions_last_minute: usize::try_from(last_minute).unwrap_or(usize::MAX),
                now,
            };
            match evaluate(policy, &ctx) {
                Decision::NotMatched { .. } | Decision::AlreadyDone { .. } => {}
                Decision::Rejected { reason, safety } => {
                    record_rejection(pool, policy, inv, &trigger_ids, &reason, &safety, now).await?;
                }
                Decision::Execute(plan) => {
                    let new = control::NewExecution {
                        policy,
                        investigation_id: inv,
                        idempotency_key: &plan.idempotency_key,
                        trigger_event_ids: &trigger_ids,
                        action: Some(&plan.action),
                        status: ExecutionStatus::Executing,
                        safety_result: serde_json::to_value(&plan.safety)?,
                        actor: ACTOR,
                    };
                    let Some(execution_id) = control::begin_execution(pool, &new, now).await? else {
                        continue; // Already ran for this investigation and target.
                    };
                    started += 1;
                    let outcome = perform(pool, &plan.action, registry, now).await?;
                    info!(%execution_id, policy = %policy.id, status = outcome.status.as_str(), "action finished");
                    control::finish_execution(
                        pool,
                        &execution_id,
                        outcome.status,
                        &outcome.receipt,
                        &outcome.verification_result,
                        ACTOR,
                        Utc::now().max(now),
                    )
                    .await?;
                }
            }
        }
    }
    Ok(started)
}

/// A refusal is recorded once per (policy version, investigation, reason), so a
/// policy that keeps matching does not flood the audit log.
async fn record_rejection(
    pool: &PgPool,
    policy: &Policy,
    investigation_id: &str,
    trigger_ids: &[String],
    reason: &str,
    safety: &phantom_controller::SafetyReport,
    now: DateTime<Utc>,
) -> Result<(), WorkerError> {
    let key = format!(
        "sha256:{}",
        sha256_hex(format!("{}\u{1f}{}\u{1f}{investigation_id}\u{1f}rejected\u{1f}{reason}", policy.id, policy.version).as_bytes())
    );
    let new = control::NewExecution {
        policy,
        investigation_id,
        idempotency_key: &key,
        trigger_event_ids: trigger_ids,
        action: None,
        status: ExecutionStatus::Rejected,
        safety_result: json!({ "reason": reason, "checks": safety.checks }),
        actor: ACTOR,
    };
    if control::begin_execution(pool, &new, now).await?.is_some() {
        info!(policy = %policy.id, investigation = %investigation_id, %reason, "policy action refused by safety guard");
    }
    Ok(())
}

/// Runs ticks until `shutdown` resolves. Errors are logged and the loop continues.
pub async fn run(
    pool: PgPool,
    sources: Vec<Source>,
    registry: Executors,
    interval: StdDuration,
    shutdown: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    loop {
        match tick(&pool, &sources, &registry, Utc::now()).await {
            Ok(r) if r != TickReport::default() => info!(?r, "tick"),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "tick failed; retrying next interval"),
        }
        tokio::select! {
            () = &mut shutdown => {
                info!("shutting down");
                return;
            }
            () = tokio::time::sleep(interval) => {}
        }
    }
}
