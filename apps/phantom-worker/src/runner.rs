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
use phantom_api_contracts::{SensorHealthRecord, SensorStatus};
use phantom_ingestion::{
    process_line, read_following_rotation, Adapter, Cursor, HealthObservation, LineOutcome, RawRecord, ReplayAdapter,
};
use phantom_sensor_falco::FalcoAdapter;
use phantom_sensor_osquery::OsqueryAdapter;
use phantom_sensor_suricata::SuricataAdapter;
use phantom_sensor_sysmon::SysmonAdapter;
use phantom_sensor_wazuh::WazuhAdapter;
use phantom_sensor_zeek::ZeekAdapter;
use phantom_storage::ingest::{IngestBatch, IngestStats, RawEventInsert, SensorRegistration, StoredCursor};
use phantom_storage::{control, events, ingest, investigations, views, PgPool};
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
    /// Ingestion activity used for `sensor_health` (REVIEW(Kishanth): added by Dharshan).
    pub health: std::sync::Mutex<SourceHealth>,
}

pub fn build_sources(configs: Vec<SourceConfig>) -> Vec<Source> {
    configs
        .into_iter()
        .map(|config| {
            let adapter: Box<dyn Adapter> = match config.format {
                SourceFormat::Canonical => Box::new(ReplayAdapter::new(config.kind)),
                SourceFormat::SuricataEve => Box::new(SuricataAdapter),
                SourceFormat::WazuhAlerts => Box::new(WazuhAdapter::default()),
                SourceFormat::OsqueryResults => Box::new(OsqueryAdapter),
                SourceFormat::FalcoJson => Box::new(FalcoAdapter),
                SourceFormat::ZeekJson | SourceFormat::ZeekCaptureLoss => Box::new(ZeekAdapter),
                SourceFormat::SysmonJson => Box::new(SysmonAdapter),
            };
            Source { config, adapter, health: std::sync::Mutex::new(SourceHealth::default()) }
        })
        .collect()
}

/// A health row is written on every status change, and otherwise at most this often.
const HEALTH_RECORD_INTERVAL_SECS: i64 = 60;
/// No new data for this long means the source is stale.
pub const DEFAULT_STALE_SECS: i64 = 300;

/// What the worker has seen of one source. Health comes from ingestion activity,
/// never from a configuration or a file merely existing.
#[derive(Debug, Default, Clone)]
pub struct SourceHealth {
    /// When PHANTOM last read new lines (PHANTOM's clock).
    pub last_read_at: Option<DateTime<Utc>>,
    /// Latest event timestamp ingested (the sensor's clock).
    pub last_event_at: Option<DateTime<Utc>>,
    pub last_observation: Option<HealthObservation>,
    pub missing: bool,
    pub read_error: Option<String>,
    pub accepted_since_record: usize,
    pub quarantined_since_record: usize,
    pub last_recorded: Option<(DateTime<Utc>, SensorStatus)>,
    pub registered: bool,
}

/// Decides a source's status. `periodic` sources (Suricata writes `stats` every
/// 30 s) are down when silent; others (Wazuh writes only when a rule fires) are unknown.
pub fn assess_health(h: &SourceHealth, periodic: bool, stale_after: Duration, now: DateTime<Utc>) -> (SensorStatus, serde_json::Value) {
    if let Some(e) = &h.read_error {
        return (SensorStatus::Down, json!({ "reason": "read error", "error": e }));
    }
    if h.missing {
        return (SensorStatus::Down, json!({ "reason": "source file not found" }));
    }
    let counts = json!({ "accepted": h.accepted_since_record, "quarantined": h.quarantined_since_record });
    if h.last_observation.as_ref().is_some_and(|o| o.degraded) {
        return (SensorStatus::Degraded, json!({ "reason": "sensor reports degraded collection", "records": counts }));
    }
    if h.quarantined_since_record > 0 && h.accepted_since_record == 0 {
        return (SensorStatus::Degraded, json!({ "reason": "every recent record was quarantined", "records": counts }));
    }
    match h.last_read_at {
        Some(t) if now - t <= stale_after => (SensorStatus::Ok, json!({ "records": counts })),
        None => (SensorStatus::Unknown, json!({ "reason": "no records read yet" })),
        Some(_) if periodic => (SensorStatus::Down, json!({ "reason": format!("no data for over {} s from a sensor that reports periodically", stale_after.num_seconds()) })),
        Some(_) => (SensorStatus::Unknown, json!({ "reason": format!("quiet for over {} s; this sensor writes only when something happens", stale_after.num_seconds()) })),
    }
}

/// Writes `sensor_health` for each source when its status changed or the last row is old.
pub async fn record_health(pool: &PgPool, sources: &[Source], stale_after: Duration, now: DateTime<Utc>) -> Result<(), WorkerError> {
    for source in sources {
        let cfg = &source.config;
        let snapshot = match source.health.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let periodic = matches!(
            cfg.format,
            SourceFormat::SuricataEve | SourceFormat::ZeekCaptureLoss
        );
        let (status, mut details) = assess_health(&snapshot, periodic, stale_after, now);
        let due = match snapshot.last_recorded {
            None => true,
            Some((at, prev)) => prev != status || now - at >= Duration::seconds(HEALTH_RECORD_INTERVAL_SECS),
        };
        if !due {
            continue;
        }
        if !snapshot.registered {
            ingest::ensure_sensor(pool, SensorRegistration { id: &cfg.sensor_id, kind: cfg.kind, adapter_version: source.adapter.version() }).await?;
        }
        if let (Some(obj), Some(o)) = (details.as_object_mut(), &snapshot.last_observation) {
            obj.insert("sensor_reported".into(), json!({ "at": o.observed_at, "details": o.details }));
        }
        let record = SensorHealthRecord {
            sensor_id: cfg.sensor_id.clone(),
            observed_at: now,
            status,
            last_event_at: snapshot.last_event_at,
            capture_drops: snapshot.last_observation.as_ref().and_then(|o| o.capture_drops).map(|d| i64::try_from(d).unwrap_or(i64::MAX)),
            details,
        };
        views::record_sensor_health(pool, &record).await?;
        let mut g = match source.health.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.registered = true;
        g.last_recorded = Some((now, status));
        g.accepted_since_record = 0;
        g.quarantined_since_record = 0;
    }
    Ok(())
}

fn with_health<R>(source: &Source, f: impl FnOnce(&mut SourceHealth) -> R) -> R {
    match source.health.lock() {
        Ok(mut g) => f(&mut g),
        Err(p) => f(&mut p.into_inner()),
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickReport {
    pub ingested: usize,
    pub quarantined: usize,
    pub duplicates: usize,
    pub correlated: usize,
    pub assessed: usize,
    pub executions: usize,
    /// MISP enrichment rows written (Dharshan).
    pub enriched: usize,
    /// Arkime references recorded or widened (Dharshan).
    pub pcap_refs: usize,
}

pub async fn tick(pool: &PgPool, sources: &[Source], registry: &Executors, now: DateTime<Utc>) -> Result<TickReport, WorkerError> {
    tick_with_intel(pool, sources, registry, &crate::intel::IntelState::default(), now).await
}

/// [`tick`] plus MISP enrichment and Arkime references when configured.
/// REVIEW(Kishanth): added by Dharshan; `tick` keeps its signature and behaviour.
pub async fn tick_with_intel(
    pool: &PgPool,
    sources: &[Source],
    registry: &Executors,
    intel: &crate::intel::IntelState,
    now: DateTime<Utc>,
) -> Result<TickReport, WorkerError> {
    let mut report = TickReport::default();
    for source in sources {
        for _ in 0..MAX_BATCHES_PER_TICK {
            // A read error on one source is recorded as its health and does not stop
            // the others (REVIEW(Kishanth): previously it failed the whole tick).
            let stats = match ingest_batch(pool, source, now).await {
                Ok(Some(stats)) => stats,
                Ok(None) => break,
                Err(WorkerError::Io(e)) => {
                    warn!(sensor = %source.config.sensor_id, error = %e, "cannot read source");
                    with_health(source, |h| h.read_error = Some(e.to_string()));
                    break;
                }
                Err(e) => return Err(e),
            };
            report.ingested += stats.inserted;
            report.quarantined += stats.quarantined;
            report.duplicates += stats.duplicates;
        }
    }
    record_health(pool, sources, stale_after(), now).await?;
    loop {
        let n = correlate_batch(pool, now).await?;
        report.correlated += n;
        if n < usize::try_from(CORRELATION_BATCH).unwrap_or(usize::MAX) {
            break;
        }
    }
    // Context only: after ingestion, never feeding risk or policy.
    report.enriched = crate::intel::enrich(pool, intel, now).await?;
    report.pcap_refs = crate::intel::record_pcap_refs(pool, intel, now).await?;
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
    let read = tokio::task::spawn_blocking(move || read_following_rotation(&path, &start, MAX_READ_BYTES)).await?;
    let (batch, read_path) = match read {
        Ok(f) => {
            with_health(source, |h| {
                h.missing = false;
                h.read_error = None;
            });
            (f.batch, f.read_path.to_string_lossy().into_owned())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            with_health(source, |h| h.missing = true);
            return Ok(None);
        }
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
    let mut accepted = 0usize;
    let mut quarantined = 0usize;
    let mut latest_event: Option<DateTime<Utc>> = None;
    let mut observation: Option<HealthObservation> = None;
    for line in &batch.lines {
        let raw_id = new_id(RAW_EVENT);
        match process_line(source.adapter.as_ref(), &cfg.sensor_id, &source_file, line) {
            LineOutcome::Accepted { raw, events, adapter_version: v } => {
                adapter_version = v;
                accepted += 1;
                let record = RawRecord { sensor_id: &cfg.sensor_id, source_file: &read_path, source_offset: raw.source_offset, payload: &raw.payload };
                if let Some(o) = source.adapter.observe_health(&record) {
                    observation = Some(o);
                }
                for e in events {
                    latest_event = latest_event.max(Some(e.timestamp));
                    // The file actually read: the rotated copy when its remainder was drained.
                    let origin = IngestOrigin {
                        source: EventSource { sensor: cfg.kind, sensor_id: cfg.sensor_id.clone() },
                        raw_event_ref: raw_id.clone(),
                        adapter_version: v.to_owned(),
                        source_file: Some(read_path.clone()),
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
                quarantined += 1;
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
    with_health(source, |h| {
        h.registered = true;
        if accepted + quarantined > 0 {
            h.last_read_at = Some(now);
        }
        h.accepted_since_record += accepted;
        h.quarantined_since_record += quarantined;
        h.last_event_at = h.last_event_at.max(latest_event);
        if observation.is_some() {
            h.last_observation = observation;
        }
    });
    Ok(Some(stats))
}

/// `PHANTOM_SENSOR_STALE_SECS` (default 300, 30..=86400).
pub fn stale_after() -> Duration {
    let secs = std::env::var("PHANTOM_SENSOR_STALE_SECS").ok().and_then(|v| v.parse::<i64>().ok()).unwrap_or(DEFAULT_STALE_SECS);
    Duration::seconds(secs.clamp(30, 86_400))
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
                    // REVIEW(Kishanth): record the verified firewall state (Dharshan, audit F10).
                    if outcome.status == ExecutionStatus::Success
                        && let phantom_domain::policy::ResolvedAction::ApplyFirewallProfile { asset_id, profile_id, profile_version } =
                            &plan.action
                    {
                        control::record_firewall_state(
                            pool,
                            asset_id,
                            profile_id,
                            *profile_version,
                            &execution_id,
                            Utc::now().max(now),
                            &outcome.verification_result,
                        )
                        .await?;
                    }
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
    intel: crate::intel::IntelState,
    interval: StdDuration,
    shutdown: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    loop {
        match tick_with_intel(&pool, &sources, &registry, &intel, Utc::now()).await {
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
