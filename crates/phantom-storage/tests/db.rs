//! Database tests. They need PostgreSQL and are ignored by default:
//!
//! ```text
//! PHANTOM_TEST_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/postgres \
//!   cargo test -p phantom-storage -- --ignored
//! ```
//!
//! Each test creates and migrates its own database, so tests never share state.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Duration, Utc};
use phantom_api_contracts::mock::sample_events;
use phantom_api_contracts::{PolicyCreateRequest, Role};
use phantom_correlation::{find_links, plan_assignments, CorrelationConfig};
use phantom_domain::investigation::InvestigationStatus;
use phantom_domain::policy::{ActionSpec, ExecutionStatus, PolicyCondition, ResolvedAction};
use phantom_domain::risk::RiskLevel;
use phantom_domain::{CanonicalEvent, EventType, EvidenceType, SensorKind};
use phantom_storage::ingest::{IngestBatch, RawEventInsert, SensorRegistration, StoredCursor};
use phantom_storage::{control, events, ingest, investigations, notify, users, PgPool, StorageError};
use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions};

async fn fresh_db() -> PgPool {
    let url = std::env::var("PHANTOM_TEST_DATABASE_URL").expect("set PHANTOM_TEST_DATABASE_URL to run DB tests");
    let opts: PgConnectOptions = url.parse().expect("valid URL");
    let mut admin = opts.connect().await.expect("connect");
    // Generated name, not input: safe to format into DDL.
    let name = phantom_domain::ids::new_id("phantom_test").to_ascii_lowercase();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut admin).await.expect("create db");
    let pool = PgPool::connect_with(opts.database(&name)).await.expect("connect test db");
    phantom_storage::migrate(&pool).await.expect("migrate");
    pool
}

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_796_364_100, 0).unwrap_or_default()
}

fn raw_for(e: &CanonicalEvent) -> RawEventInsert {
    RawEventInsert {
        id: e.provenance.raw_event_ref.clone(),
        source_offset: e.provenance.source_offset.unwrap_or(0),
        payload: json!({"id": e.id}),
        payload_sha256: format!("sha-{}", e.id),
        quarantine_reason: None,
    }
}

/// Ingests events grouped by sensor, as the worker does.
async fn ingest_all(pool: &PgPool, evs: &[CanonicalEvent]) {
    let mut by_sensor: HashMap<(String, SensorKind), Vec<CanonicalEvent>> = HashMap::new();
    for e in evs {
        by_sensor.entry((e.source.sensor_id.clone(), e.source.sensor)).or_default().push(e.clone());
    }
    for ((sensor_id, kind), group) in by_sensor {
        let batch = IngestBatch {
            source_file: format!("/logs/{sensor_id}.jsonl"),
            cursor: StoredCursor { file_identity: "id".into(), byte_offset: 100 },
            raws: group.iter().map(raw_for).collect(),
            events: group,
        };
        ingest::commit_batch(pool, SensorRegistration { id: &sensor_id, kind, adapter_version: "0.1.0" }, &batch, now())
            .await
            .expect("commit");
    }
}

/// One correlation pass, as the worker runs it.
async fn correlate(pool: &PgPool) {
    let new = events::uncorrelated(pool, 500).await.expect("queue");
    let cfg = CorrelationConfig::default();
    let existing = events::link_candidates(pool, &new, cfg.destination_window, 5000).await.expect("candidates");
    let links = find_links(&new, &existing, &cfg);
    let mut ids: Vec<String> = new.iter().chain(existing.iter()).map(|e| e.id.clone()).collect();
    ids.sort();
    ids.dedup();
    let membership = investigations::membership(pool, &ids).await.expect("membership");
    let seeds: Vec<String> = new
        .iter()
        .flat_map(|e| {
            let mut v = vec![format!("event:{}", e.id)];
            v.extend(phantom_correlation::assign::session_seed_key(e));
            v
        })
        .collect();
    let open = investigations::open_by_seed(pool, &seeds).await.expect("seeds");
    let plan = plan_assignments(&new, &existing, &links, &membership, &open);
    let processed: Vec<String> = new.iter().map(|e| e.id.clone()).collect();
    investigations::apply_plan(pool, &plan, &processed, now()).await.expect("apply");
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn audit_records_are_append_only() {
    let pool = fresh_db().await;
    let rec = phantom_controller::audit::record("usr_1", "user.login", "usr_1", json!({}), now());
    control::audit(&pool, &rec).await.expect("insert");
    let update = sqlx::query("UPDATE audit_records SET actor = 'x'").execute(&pool).await;
    let delete = sqlx::query("DELETE FROM audit_records").execute(&pool).await;
    let truncate = sqlx::query("TRUNCATE audit_records").execute(&pool).await;
    for r in [update, delete, truncate] {
        let msg = r.expect_err("must be refused").to_string();
        assert!(msg.contains("append-only"), "unexpected error: {msg}");
    }
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn ingest_dedups_quarantines_and_stores_cursor() {
    let pool = fresh_db().await;
    let evs: Vec<CanonicalEvent> =
        sample_events().into_iter().filter(|e| e.source.sensor == SensorKind::Blackspider).collect();
    assert_eq!(evs.len(), 4);
    let sensor = SensorRegistration { id: "blackspider-01", kind: SensorKind::Blackspider, adapter_version: "0.1.0" };
    let mut raws: Vec<RawEventInsert> = evs.iter().map(raw_for).collect();
    raws.push(RawEventInsert {
        id: "raw_bad".into(),
        source_offset: 9999,
        payload: json!("{not json"),
        payload_sha256: "sha-bad".into(),
        quarantine_reason: Some("invalid JSON".into()),
    });
    let batch = IngestBatch {
        source_file: "/logs/bs.jsonl".into(),
        cursor: StoredCursor { file_identity: "abc".into(), byte_offset: 4096 },
        raws,
        events: evs.clone(),
    };
    let stats = ingest::commit_batch(&pool, sensor, &batch, now()).await.expect("first commit");
    assert_eq!((stats.raw, stats.quarantined, stats.inserted, stats.duplicates), (5, 1, 4, 0));

    // The same records again (e.g. after a file replacement): new IDs, same dedup keys.
    let again: Vec<CanonicalEvent> = evs
        .iter()
        .map(|e| {
            let mut c = e.clone();
            c.id = format!("{}_dup", e.id);
            c.provenance.raw_event_ref = format!("{}_dup", e.provenance.raw_event_ref);
            c
        })
        .collect();
    let batch2 = IngestBatch {
        source_file: "/logs/bs.jsonl".into(),
        cursor: StoredCursor { file_identity: "abc".into(), byte_offset: 8192 },
        raws: again.iter().map(raw_for).collect(),
        events: again,
    };
    let stats2 = ingest::commit_batch(&pool, sensor, &batch2, now()).await.expect("second commit");
    assert_eq!((stats2.inserted, stats2.duplicates), (0, 4));

    let cursor = ingest::get_cursor(&pool, "blackspider-01", "/logs/bs.jsonl").await.expect("cursor");
    assert_eq!(cursor, Some(StoredCursor { file_identity: "abc".into(), byte_offset: 8192 }));

    let sessions = phantom_storage::views::sessions(&pool, None, 10).await.expect("sessions");
    assert_eq!(sessions.items.len(), 1);
    assert_eq!(sessions.items[0].event_count, 4);
    assert_eq!(sessions.items[0].src_ip.as_deref(), Some("203.0.113.50"));

    let notes = notify::after(&pool, 0, 100).await.expect("notifications");
    assert_eq!(notes.items.iter().filter(|n| n.kind == "event.ingested").count(), 4);

    let fetched = events::get(&pool, &evs[1].id).await.expect("get").expect("exists");
    assert_eq!(fetched, evs[1], "event round-trips unchanged");
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn sensor_cannot_change_kind() {
    let pool = fresh_db().await;
    let batch = IngestBatch {
        source_file: "f".into(),
        cursor: StoredCursor { file_identity: String::new(), byte_offset: 0 },
        raws: vec![],
        events: vec![],
    };
    let a = SensorRegistration { id: "s-01", kind: SensorKind::Zeek, adapter_version: "1" };
    let b = SensorRegistration { id: "s-01", kind: SensorKind::Suricata, adapter_version: "1" };
    ingest::commit_batch(&pool, a, &batch, now()).await.expect("register");
    let err = ingest::commit_batch(&pool, b, &batch, now()).await.expect_err("kind change refused");
    assert!(matches!(err, StorageError::Conflict(_)), "{err}");
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn database_refuses_prediction_stored_as_observation() {
    let pool = fresh_db().await;
    let mut e = sample_events().into_iter().find(|e| e.event_type == EventType::TacticPrediction).expect("prediction");
    e.evidence_type = EvidenceType::Observed;
    let batch = IngestBatch {
        source_file: "f".into(),
        cursor: StoredCursor { file_identity: "x".into(), byte_offset: 1 },
        raws: vec![raw_for(&e)],
        events: vec![e],
    };
    let sensor = SensorRegistration { id: "blackspider-01", kind: SensorKind::Blackspider, adapter_version: "1" };
    let err = ingest::commit_batch(&pool, sensor, &batch, now()).await.expect_err("check constraint");
    assert!(err.to_string().contains("check"), "{err}");
    // Nothing from the failed batch was kept, cursor included.
    assert_eq!(ingest::get_cursor(&pool, "blackspider-01", "f").await.expect("cursor"), None);
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn worked_example_correlates_into_one_investigation() {
    let pool = fresh_db().await;
    ingest_all(&pool, &sample_events()).await;
    correlate(&pool).await;

    let page = investigations::list(&pool, Some(InvestigationStatus::Open), None, 10).await.expect("list");
    assert_eq!(page.items.len(), 1, "one session, one investigation");
    let inv = &page.items[0];
    assert_eq!(inv.event_count, 5, "suricata alert pulled in by destination link");

    let links = investigations::links(&pool, &inv.id).await.expect("links");
    let methods: BTreeSet<&str> = links.iter().map(|l| l.method.as_str()).collect();
    assert!(methods.contains("same_command"), "{methods:?}");
    assert!(methods.contains("destination_time_window"), "{methods:?}");
    assert!(links.iter().filter(|l| !l.method.is_strong()).all(|l| l.limitations.is_some()));

    // Running correlation again changes nothing.
    correlate(&pool).await;
    let again = investigations::list(&pool, None, None, 10).await.expect("list");
    assert_eq!(again.items.len(), 1);
    assert_eq!(investigations::links(&pool, &inv.id).await.expect("links").len(), links.len());

    // Risk: dirty queue, save, read back, queue cleared.
    assert_eq!(investigations::dirty(&pool, 10).await.expect("dirty"), vec![inv.id.clone()]);
    let evs = investigations::events(&pool, &inv.id, 1000).await.expect("events");
    let risk = phantom_risk::assess(&inv.id, &evs, &links, now());
    investigations::save_risk(&pool, &risk).await.expect("save risk");
    assert!(investigations::dirty(&pool, 10).await.expect("dirty").is_empty());
    let stored = investigations::latest_risk(&pool, &inv.id).await.expect("risk").expect("exists");
    assert_eq!(stored.score, risk.score);
    assert_eq!(stored.contributions, risk.contributions);
    let summary = investigations::get(&pool, &inv.id).await.expect("get").expect("exists");
    assert_eq!(summary.risk_score, Some(risk.score));
    assert_eq!(summary.risk_level, Some(RiskLevel::Medium));
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn event_search_filters_and_paginates() {
    let pool = fresh_db().await;
    ingest_all(&pool, &sample_events()).await;

    let f = events::EventFilter { sensor: Some(SensorKind::Blackspider), ..Default::default() };
    let p1 = events::search(&pool, &f, None, 3).await.expect("page 1");
    assert_eq!(p1.items.len(), 3);
    let cursor = phantom_storage::TimeCursor::decode(p1.next_cursor.as_deref().expect("more")).expect("cursor");
    let p2 = events::search(&pool, &f, Some(&cursor), 3).await.expect("page 2");
    assert_eq!(p2.items.len(), 1);
    assert_eq!(p2.next_cursor, None);
    let all: BTreeSet<String> = p1.items.iter().chain(p2.items.iter()).map(|e| e.id.clone()).collect();
    assert_eq!(all.len(), 4, "no overlap between pages");

    let f = events::EventFilter { evidence_type: Some(EvidenceType::Predicted), ..Default::default() };
    let p = events::search(&pool, &f, None, 50).await.expect("predicted");
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.items[0].event_type, EventType::TacticPrediction);
}

fn policy_request(id: Option<String>) -> PolicyCreateRequest {
    PolicyCreateRequest {
        id,
        name: "Preserve on medium risk".into(),
        condition: PolicyCondition { min_risk_level: Some(RiskLevel::Medium), ..Default::default() },
        action: ActionSpec::PreserveEvidence,
        cooldown_secs: 60,
        max_executions: 5,
        enabled: true,
    }
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn policies_version_and_executions_are_idempotent() {
    let pool = fresh_db().await;
    let v1 = control::create_policy(&pool, &policy_request(None), "usr_admin", now()).await.expect("v1");
    let v2 = control::create_policy(&pool, &policy_request(Some(v1.id.clone())), "usr_admin", now()).await.expect("v2");
    assert_eq!((v1.version, v2.version), (1, 2));
    let missing = control::create_policy(&pool, &policy_request(Some("pol_missing".into())), "usr_admin", now()).await;
    assert!(matches!(missing, Err(StorageError::NotFound)));
    let enabled = control::enabled_policies(&pool).await.expect("enabled");
    assert_eq!(enabled.len(), 1);
    assert_eq!(enabled[0].version, 2);

    ingest_all(&pool, &sample_events()).await;
    correlate(&pool).await;
    let inv = investigations::list(&pool, None, None, 1).await.expect("list").items.remove(0);

    let action = ResolvedAction::PreserveEvidence { investigation_id: inv.id.clone() };
    let new = control::NewExecution {
        policy: &v2,
        investigation_id: &inv.id,
        idempotency_key: "sha256:test",
        trigger_event_ids: &[],
        action: Some(&action),
        status: ExecutionStatus::Executing,
        safety_result: json!({"checks": []}),
        actor: "system:controller",
    };
    let id = control::begin_execution(&pool, &new, now()).await.expect("begin").expect("first run");
    assert_eq!(control::begin_execution(&pool, &new, now()).await.expect("begin"), None, "same key never runs twice");

    assert_eq!(investigations::preserve(&pool, &inv.id, now()).await.expect("preserve"), Some(true));
    control::finish_execution(&pool, &id, ExecutionStatus::Success, &json!({}), &json!({"result": "confirmed"}), "system:controller", now())
        .await
        .expect("finish");
    let second_finish =
        control::finish_execution(&pool, &id, ExecutionStatus::Failed, &json!({}), &json!({}), "system:controller", now()).await;
    assert!(matches!(second_finish, Err(StorageError::Conflict(_))), "a finished execution is final");

    let history = control::policy_history(&pool, &v2.id).await.expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].status, ExecutionStatus::Success);
    assert_eq!(control::executions_since(&pool, now(), Duration::minutes(1)).await.expect("count"), 1);

    let audit = control::list_audit(&pool, None, 50).await.expect("audit");
    let actions: Vec<&str> = audit.items.iter().map(|a| a.action.as_str()).collect();
    for expected in ["policy.created", "policy.updated", "execution.started", "execution.finished"] {
        assert!(actions.contains(&expected), "missing {expected} in {actions:?}");
    }
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn users_are_unique_and_round_trip() {
    let pool = fresh_db().await;
    let id = users::create(&pool, "ana", "$argon2id$v=19$stub", Role::Admin, now()).await.expect("create");
    let dup = users::create(&pool, "ana", "$argon2id$v=19$stub", Role::Analyst, now()).await;
    assert!(matches!(dup, Err(StorageError::Conflict(_))));
    let u = users::by_username(&pool, "ana").await.expect("lookup").expect("exists");
    assert_eq!((u.id.as_str(), u.role, u.disabled), (id.as_str(), Role::Admin, false));
    assert!(!format!("{u:?}").contains("argon2"), "hash never appears in Debug output");
}
