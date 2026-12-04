//! A real policy run through the worker with Dharshan's firewall executor
//! registered: risk → policy → safety guard → executor → verifier → audit.
//! iptables is the in-memory model (mocked); PostgreSQL is real.
//! Needs PHANTOM_TEST_DATABASE_URL; ignored by default.

use std::io::Write;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use phantom_api_contracts::PolicyCreateRequest;
use phantom_api_contracts::mock::sample_events;
use phantom_domain::policy::{ActionSpec, ExecutionStatus, PolicyCondition, TargetSelector};
use phantom_domain::risk::RiskLevel;
use phantom_domain::{NormalizedEvent, SensorKind};
use phantom_firewall_executor::iptables::FakeIptables;
use phantom_firewall_executor::{ExecutorConfig, FirewallExecutor};
use phantom_storage::{PgPool, control};
use phantom_worker::actions::Executors;
use phantom_worker::config::{SourceConfig, SourceFormat};
use phantom_worker::runner::{build_sources, tick};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions};

async fn fresh_db() -> PgPool {
    let url = std::env::var("PHANTOM_TEST_DATABASE_URL")
        .expect("set PHANTOM_TEST_DATABASE_URL to run DB tests");
    let opts: PgConnectOptions = url.parse().expect("valid URL");
    let mut admin = opts.connect().await.expect("connect");
    let name = phantom_domain::ids::new_id("phantom_test").to_ascii_lowercase();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .expect("create db");
    let pool = PgPool::connect_with(opts.database(&name))
        .await
        .expect("connect test db");
    phantom_storage::migrate(&pool).await.expect("migrate");
    pool
}

const CFG: &str = r#"{"format_version": 1,
  "telemetry": [{"proto": "tcp", "cidr": "203.0.113.1/32", "port": 1514}],
  "assets": {"ast_decoy": {"address": "172.30.99.10", "target_kind": "container", "synthetic": true}},
  "profiles": [{"id": "isolate-host", "version": 1, "target_kind": "container",
    "rules": [{"direction": "egress", "action": "drop", "proto": "all"}]}]}"#;

fn t0() -> DateTime<Utc> {
    DateTime::from_timestamp(1_796_364_100, 0).unwrap_or_default()
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn firewall_policy_is_executed_verified_and_audited_once() {
    let pool = fresh_db().await;
    // No writer exists for assets or firewall_profiles yet (integration audit F10): seed them.
    sqlx::query("INSERT INTO assets (id, kind, name, address, synthetic) VALUES ('ast_decoy', 'decoy', 'decoy web', '172.30.99.10', true)")
        .execute(&pool).await.expect("asset");
    sqlx::query("INSERT INTO firewall_profiles (id, version, name, target_kind, rules, created_by) VALUES ('isolate-host', 1, 'Isolate host', 'container', '[]', 'usr_admin')")
        .execute(&pool).await.expect("profile");
    let spec = ActionSpec::ApplyFirewallProfile {
        target: TargetSelector::Asset {
            asset_id: "ast_decoy".into(),
        },
        profile_id: "isolate-host".into(),
        profile_version: 1,
    };
    let req = PolicyCreateRequest {
        id: None,
        name: "Isolate decoy".into(),
        condition: PolicyCondition {
            min_risk_level: Some(RiskLevel::Medium),
            ..Default::default()
        },
        action: spec,
        cooldown_secs: 300,
        max_executions: 10,
        enabled: true,
    };
    control::create_policy(&pool, &req, "usr_admin", t0())
        .await
        .expect("policy");

    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("bs.jsonl");
    let mut f = std::fs::File::create(&path).expect("file");
    for e in sample_events()
        .into_iter()
        .filter(|e| e.source.sensor == SensorKind::Blackspider)
    {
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
        writeln!(f, "{}", serde_json::to_string(&n).expect("json")).expect("write");
    }
    let sources = build_sources(vec![SourceConfig {
        sensor_id: "blackspider-01".into(),
        kind: SensorKind::Blackspider,
        format: SourceFormat::Canonical,
        path,
    }]);

    let fake = Arc::new(FakeIptables::with_docker_user());
    #[derive(Clone)]
    struct Shared(Arc<FakeIptables>);
    impl phantom_firewall_executor::CommandRunner for Shared {
        fn iptables(
            &self,
            a: &[String],
        ) -> Result<phantom_firewall_executor::iptables::RunOutput, String> {
            self.0.iptables(a)
        }
    }
    let exec = FirewallExecutor::new(
        ExecutorConfig::from_json(CFG).expect("cfg"),
        Shared(Arc::clone(&fake)),
    );
    let mut registry = Executors::default();
    registry.verifiers.push(Arc::new(exec.verifier()));
    registry.executors.push(Arc::new(exec));

    let r = tick(&pool, &sources, &registry, t0()).await.expect("tick");
    assert_eq!(r.executions, 1, "{r:?}");
    let execs = control::list_executions(&pool, None, 10)
        .await
        .expect("execs")
        .items;
    assert_eq!(execs.len(), 1);
    let e = &execs[0];
    assert_eq!(e.status, ExecutionStatus::Success, "{e:?}");
    assert_eq!(
        e.verification_result["result"], "confirmed",
        "success only after read-back"
    );
    assert_eq!(
        e.action,
        Some(
            phantom_domain::policy::ResolvedAction::ApplyFirewallProfile {
                asset_id: "ast_decoy".into(),
                profile_id: "isolate-host".into(),
                profile_version: 1
            }
        )
    );
    assert!(
        e.verification_result["detail"]["chain"]
            .as_str()
            .is_some_and(|c| c.starts_with("PHP_")),
        "{}",
        e.verification_result
    );
    assert!(
        fake.chains
            .lock()
            .expect("lock")
            .keys()
            .any(|k| k.starts_with("PHP_")),
        "rules really applied (in the model)"
    );

    let audit = control::list_audit(&pool, None, 50)
        .await
        .expect("audit")
        .items;
    for step in ["execution.started", "execution.finished"] {
        assert!(
            audit.iter().any(|a| a.target == e.id && a.action == step),
            "{step} not audited: {audit:?}"
        );
    }
    let finished = audit
        .iter()
        .find(|a| a.target == e.id && a.action == "execution.finished")
        .expect("finished");
    assert_eq!(finished.details["verification"]["result"], "confirmed");

    let fw = control::firewall_state(&pool)
        .await
        .expect("firewall state");
    assert_eq!(fw.len(), 1);
    assert_eq!(
        (
            fw[0].asset_id.as_str(),
            fw[0].profile_id.as_deref(),
            fw[0].profile_version
        ),
        ("ast_decoy", Some("isolate-host"), Some(1))
    );
    assert_eq!(
        fw[0].applied_by_execution_id.as_deref(),
        Some(e.id.as_str())
    );
    assert_eq!(fw[0].verification["result"], "confirmed");

    // Idempotency and cooldown: the next tick does not run it again.
    let r2 = tick(&pool, &sources, &registry, t0() + Duration::seconds(60))
        .await
        .expect("tick 2");
    assert_eq!(r2.executions, 0);
    assert_eq!(
        control::list_executions(&pool, None, 10)
            .await
            .expect("execs")
            .items
            .len(),
        1
    );
}
