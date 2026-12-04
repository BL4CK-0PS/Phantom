//! End-to-end worker test: JSONL files → ingest → correlate → risk → policy.
//! Needs PostgreSQL; ignored by default (see crates/phantom-storage/tests/db.rs).

use std::io::Write;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use phantom_api_contracts::mock::sample_events;
use phantom_api_contracts::PolicyCreateRequest;
use phantom_domain::policy::{ActionSpec, ExecutionStatus, PolicyCondition, TargetSelector};
use phantom_domain::risk::RiskLevel;
use phantom_domain::{CanonicalEvent, EventType, NormalizedEvent, SensorKind};
use phantom_storage::{control, investigations, PgPool};
use phantom_worker::actions::Executors;
use phantom_worker::config::{SourceConfig, SourceFormat};
use phantom_worker::runner::{build_sources, tick};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions};

async fn fresh_db() -> PgPool {
    let url = std::env::var("PHANTOM_TEST_DATABASE_URL").expect("set PHANTOM_TEST_DATABASE_URL to run DB tests");
    let opts: PgConnectOptions = url.parse().expect("valid URL");
    let mut admin = opts.connect().await.expect("connect");
    let name = phantom_domain::ids::new_id("phantom_test").to_ascii_lowercase();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut admin).await.expect("create db");
    let pool = PgPool::connect_with(opts.database(&name)).await.expect("connect test db");
    phantom_storage::migrate(&pool).await.expect("migrate");
    pool
}

fn line(e: &CanonicalEvent) -> String {
    let n = NormalizedEvent {
        timestamp: e.timestamp,
        source_time_raw: e.source_time_raw.clone(),
        event_type: e.event_type,
        evidence_type: e.evidence_type,
        asset_id: e.asset_id.clone(),
        session_id: e.session_id.clone(),
        command_id: e.command_id.clone(),
        network: e.network.clone(),
        process: e.process.clone(),
        rule: e.rule.clone(),
        data: e.data.clone(),
        quality: e.quality.clone(),
        dedup_key: e.provenance.dedup_key.clone(),
    };
    serde_json::to_string(&n).expect("serialize") + "\n"
}

fn append(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path).expect("open");
    f.write_all(text.as_bytes()).expect("write");
}

fn sources(dir: &Path) -> Vec<SourceConfig> {
    vec![
        SourceConfig {
            sensor_id: "blackspider-01".into(),
            kind: SensorKind::Blackspider,
            format: SourceFormat::Canonical,
            path: dir.join("blackspider.jsonl"),
        },
        SourceConfig {
            sensor_id: "suricata-01".into(),
            kind: SensorKind::Suricata,
            format: SourceFormat::Canonical,
            path: dir.join("suricata.jsonl"),
        },
    ]
}

fn policy(name: &str, action: ActionSpec) -> PolicyCreateRequest {
    PolicyCreateRequest {
        id: None,
        name: name.into(),
        condition: PolicyCondition { min_risk_level: Some(RiskLevel::Medium), ..Default::default() },
        action,
        cooldown_secs: 300,
        max_executions: 10,
        enabled: true,
    }
}

fn t0() -> DateTime<Utc> {
    DateTime::from_timestamp(1_796_364_100, 0).unwrap_or_default()
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn worked_example_end_to_end() {
    let pool = fresh_db().await;
    let dir = tempfile::tempdir().expect("tmp");
    for e in sample_events() {
        let file = if e.source.sensor == SensorKind::Blackspider { "blackspider.jsonl" } else { "suricata.jsonl" };
        append(&dir.path().join(file), &line(&e));
    }
    control::create_policy(&pool, &policy("Preserve evidence", ActionSpec::PreserveEvidence), "usr_admin", t0())
        .await
        .expect("policy 1");
    // Targets an asset that is not in the registry: the safety guard must refuse it.
    let isolate = ActionSpec::ApplyFirewallProfile {
        target: TargetSelector::InvestigationAsset,
        profile_id: "isolate-host".into(),
        profile_version: 1,
    };
    control::create_policy(&pool, &policy("Isolate", isolate), "usr_admin", t0()).await.expect("policy 2");

    let registry = Executors::default();
    let r1 = tick(&pool, &build_sources(sources(dir.path())), &registry, t0()).await.expect("tick 1");
    assert_eq!((r1.ingested, r1.quarantined, r1.correlated, r1.assessed), (5, 0, 5, 1), "{r1:?}");
    assert_eq!(r1.executions, 1, "preserve runs; isolate is refused");

    let inv = investigations::list(&pool, None, None, 10).await.expect("list");
    assert_eq!(inv.items.len(), 1);
    let inv = &inv.items[0];
    assert!(inv.preserved, "preserve action applied");
    assert_eq!(inv.risk_level, Some(RiskLevel::Medium));

    let execs = control::list_executions(&pool, None, 50).await.expect("executions").items;
    let mut statuses: Vec<ExecutionStatus> = execs.iter().map(|e| e.status).collect();
    statuses.sort_by_key(|s| s.as_str());
    assert_eq!(statuses, vec![ExecutionStatus::Rejected, ExecutionStatus::Success]);
    let success = execs.iter().find(|e| e.status == ExecutionStatus::Success).expect("success");
    assert_eq!(success.verification_result["result"], "confirmed", "success only after verification");
    let rejected = execs.iter().find(|e| e.status == ExecutionStatus::Rejected).expect("rejected");
    assert!(rejected.safety_result["reason"].as_str().unwrap_or_default().contains("target"), "{}", rejected.safety_result);

    // New activity in the same session plus one malformed line.
    let mut more = sample_events().into_iter().find(|e| e.event_type == EventType::CommandObservation).expect("cmd");
    more.timestamp += Duration::seconds(30);
    more.command_id = Some("s-7f3a-c2".into());
    more.provenance.dedup_key = "sha256:new-command".into();
    append(&dir.path().join("blackspider.jsonl"), &line(&more));
    append(&dir.path().join("blackspider.jsonl"), "{not json\n");

    let r2 = tick(&pool, &build_sources(sources(dir.path())), &registry, t0() + Duration::seconds(60)).await.expect("tick 2");
    assert_eq!((r2.ingested, r2.quarantined, r2.assessed), (1, 1, 1), "{r2:?}");
    assert_eq!(r2.executions, 0, "same policy, investigation and target never run twice");
    assert_eq!(control::list_executions(&pool, None, 50).await.expect("executions").items.len(), 2, "refusal not repeated");
    let inv_after = investigations::get(&pool, &inv.id).await.expect("get").expect("exists");
    assert_eq!(inv_after.event_count, 6, "new command joined the open investigation");

    // Restart: fresh adapters and readers resume from the stored cursors.
    let r3 = tick(&pool, &build_sources(sources(dir.path())), &registry, t0() + Duration::seconds(120)).await.expect("tick 3");
    assert_eq!((r3.ingested, r3.duplicates, r3.quarantined), (0, 0, 0), "{r3:?}");
}
