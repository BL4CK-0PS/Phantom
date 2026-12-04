//! Raw Suricata and Wazuh logs through the real worker tick: adapter → pipeline →
//! PostgreSQL → correlation, plus rotation and sensor health.
//! Needs PostgreSQL (`PHANTOM_TEST_DATABASE_URL`); ignored by default like pipeline.rs.

use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{Duration, Utc};
use phantom_api_contracts::SensorStatus;
use phantom_domain::SensorKind;
use phantom_storage::{PgPool, views};
use phantom_worker::actions::Executors;
use phantom_worker::config::{SourceConfig, SourceFormat};
use phantom_worker::runner::{SourceHealth, assess_health, build_sources, tick};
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

fn fixture(rel: &str) -> String {
    let p = format!("{}/../../tests/fixtures/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn append(path: &Path, text: &str) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open");
    f.write_all(text.as_bytes()).expect("write");
}

fn src(id: &str, kind: SensorKind, format: SourceFormat, path: PathBuf) -> SourceConfig {
    SourceConfig {
        sensor_id: id.into(),
        kind,
        format,
        path,
    }
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.expect(sql)
}

async fn events_of(pool: &PgPool, sensor: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE sensor_id = $1")
        .bind(sensor)
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test]
#[ignore = "needs PostgreSQL: set PHANTOM_TEST_DATABASE_URL"]
async fn raw_sensor_logs_are_ingested_deduplicated_rotated_and_reported() {
    let pool = fresh_db().await;
    let dir = tempfile::tempdir().expect("tmp");
    let eve = dir.path().join("eve.json");
    let alerts = dir.path().join("alerts.json");
    let bad = dir.path().join("bad.json");
    append(&eve, &fixture("suricata/demo-eve.jsonl"));
    for f in [
        "ufw-block.jsonl",
        "syscheck.jsonl",
        "host-alert.jsonl",
        "egress-drop.jsonl",
        "malformed.jsonl",
    ] {
        append(&alerts, &fixture(&format!("wazuh/{f}")));
    }
    append(&bad, "{not json\n[1]\n");
    let sources = build_sources(vec![
        src(
            "suricata-01",
            SensorKind::Suricata,
            SourceFormat::SuricataEve,
            eve.clone(),
        ),
        src(
            "wazuh-01",
            SensorKind::Wazuh,
            SourceFormat::WazuhAlerts,
            alerts.clone(),
        ),
        src(
            "wazuh-02",
            SensorKind::Wazuh,
            SourceFormat::WazuhAlerts,
            bad,
        ),
        src(
            "suricata-02",
            SensorKind::Suricata,
            SourceFormat::SuricataEve,
            dir.path().join("missing-eve.json"),
        ),
    ]);
    let now = Utc::now();

    // 1. First tick: everything valid is stored, everything else quarantined with its raw line.
    let r = tick(&pool, &sources, &Executors::default(), now)
        .await
        .expect("tick");
    assert_eq!(
        events_of(&pool, "suricata-01").await,
        10,
        "4 alerts, 4 flows, ssh, dns; stats is not an event"
    );
    assert_eq!(
        events_of(&pool, "wazuh-01").await,
        4,
        "2 UFW blocks, 1 FIM, 1 host alert"
    );
    assert_eq!(
        r.quarantined,
        1 + 6 + 2,
        "egress-drop (ownership undecided) + 6 malformed + 2 bad lines"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM raw_events").await,
        11 + 11 + 2,
        "every line kept as raw evidence"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE event_type = 'firewall_block'"
        )
        .await,
        2
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM raw_events WHERE quarantine_reason LIKE '%BLACKSPIDER_EGRESS_DROP%'").await,
        1,
        "egress drop kept as raw, never stored as a second firewall_block"
    );
    let raw_src: String = sqlx::query_scalar("SELECT source_time_raw FROM events WHERE sensor_id = 'suricata-01' AND rule_id = '1000001'")
        .fetch_one(&pool)
        .await
        .expect("alert");
    assert_eq!(
        raw_src, "2026-12-04T06:00:01.250000+0000",
        "Suricata's +0000 time accepted and kept verbatim"
    );

    // 2. Re-reading: nothing new. Duplicated content: counted as duplicates, not stored.
    let r = tick(&pool, &sources, &Executors::default(), now)
        .await
        .expect("tick");
    assert_eq!((r.ingested, r.duplicates), (0, 0));
    append(&eve, &fixture("suricata/demo-eve.jsonl"));
    let r = tick(&pool, &sources, &Executors::default(), now)
        .await
        .expect("tick");
    assert_eq!((r.ingested, r.duplicates), (0, 10));
    assert_eq!(events_of(&pool, "suricata-01").await, 10);

    // 3. Rename rotation: lines written just before the rename are not lost.
    let stats_line = |uptime: u32| {
        format!(
            "{{\"timestamp\":\"2026-12-04T06:10:0{uptime}.000000+0000\",\"event_type\":\"stats\",\"stats\":{{\"uptime\":{uptime},\"capture\":{{\"kernel_packets\":100,\"kernel_drops\":0}}}}}}\n"
        )
    };
    let alert = |sid: u32, ts: &str| {
        format!(
            "{{\"timestamp\":\"{ts}\",\"flow_id\":{sid},\"event_type\":\"alert\",\"src_ip\":\"172.30.99.10\",\"src_port\":40{sid},\"dest_ip\":\"198.51.100.9\",\"dest_port\":443,\"proto\":\"TCP\",\"community_id\":\"1:AAAAAAAAAAAAAAAAAAAAAAAAAA{sid}=\",\"alert\":{{\"signature_id\":1000002,\"rev\":1,\"severity\":1,\"signature\":\"PHANTOM decoy outbound TCP attempt\"}}}}\n"
        )
    };
    append(&eve, &alert(1, "2026-12-04T06:10:01.000000+0000"));
    std::fs::rename(&eve, dir.path().join("eve.json.1")).expect("rotate");
    append(
        &dir.path().join("eve.json.1"),
        &alert(2, "2026-12-04T06:10:02.000000+0000"),
    ); // before SIGHUP
    append(
        &eve,
        &(alert(3, "2026-12-04T06:10:03.000000+0000") + &stats_line(4)),
    );
    tick(&pool, &sources, &Executors::default(), now)
        .await
        .expect("tick");
    tick(&pool, &sources, &Executors::default(), now)
        .await
        .expect("tick");
    assert_eq!(
        events_of(&pool, "suricata-01").await,
        13,
        "all three alerts around the rotation"
    );
    let rotated: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE source_file LIKE '%eve.json.1'")
            .fetch_one(&pool)
            .await
            .expect("q");
    assert_eq!(
        rotated, 2,
        "events drained from the rotated copy name it in provenance"
    );

    // 4. Health reached the backend, from activity rather than configuration.
    let status = |id: &'static str| {
        let pool = pool.clone();
        async move {
            views::sensor_health(&pool, id, 1)
                .await
                .expect("health")
                .first()
                .map(|r| r.status)
        }
    };
    assert_eq!(status("suricata-01").await, Some(SensorStatus::Ok));
    assert_eq!(status("wazuh-01").await, Some(SensorStatus::Ok));
    assert_eq!(
        status("wazuh-02").await,
        Some(SensorStatus::Degraded),
        "every record quarantined"
    );
    assert_eq!(
        status("suricata-02").await,
        Some(SensorStatus::Down),
        "file missing"
    );

    // 5. Investigations: records of one flow join their alert's investigation.
    let split: i64 = count(
        &pool,
        "SELECT count(*) FROM (SELECT e.community_id FROM events e JOIN investigation_events ie ON ie.event_id = e.id
           WHERE e.community_id IS NOT NULL GROUP BY e.community_id HAVING count(DISTINCT ie.investigation_id) > 1) s",
    )
    .await;
    assert_eq!(split, 0, "no flow is split across investigations");
    let investigations = count(&pool, "SELECT count(*) FROM investigations").await;
    let alert_flows = count(
        &pool,
        "SELECT count(DISTINCT community_id) FROM events WHERE event_type = 'ids_alert'",
    )
    .await;
    let fim = count(
        &pool,
        "SELECT count(*) FROM events WHERE event_type = 'file_integrity_change'",
    )
    .await;
    assert_eq!(
        investigations,
        alert_flows + fim,
        "one per alerted flow and per FIM change (standalone seeds); none for host alerts or blocks"
    );
}

#[test]
fn health_rules_cover_ok_degraded_down_unknown_and_stale() {
    let now = Utc::now();
    let stale = Duration::seconds(300);
    let fresh = SourceHealth {
        last_read_at: Some(now),
        accepted_since_record: 1,
        ..Default::default()
    };
    assert_eq!(assess_health(&fresh, true, stale, now).0, SensorStatus::Ok);
    assert_eq!(
        assess_health(&SourceHealth::default(), true, stale, now).0,
        SensorStatus::Unknown,
        "never read is not healthy"
    );
    let missing = SourceHealth {
        missing: true,
        ..fresh.clone()
    };
    assert_eq!(
        assess_health(&missing, true, stale, now).0,
        SensorStatus::Down
    );
    let err = SourceHealth {
        read_error: Some("permission denied".into()),
        ..fresh.clone()
    };
    assert_eq!(assess_health(&err, false, stale, now).0, SensorStatus::Down);
    let old = SourceHealth {
        last_read_at: Some(now - Duration::seconds(301)),
        ..Default::default()
    };
    assert_eq!(
        assess_health(&old, true, stale, now).0,
        SensorStatus::Down,
        "periodic sensor went silent"
    );
    assert_eq!(
        assess_health(&old, false, stale, now).0,
        SensorStatus::Unknown,
        "quiet sensor is not claimed down or ok"
    );
    let all_bad = SourceHealth {
        quarantined_since_record: 3,
        ..fresh.clone()
    };
    let all_bad = SourceHealth {
        accepted_since_record: 0,
        ..all_bad
    };
    assert_eq!(
        assess_health(&all_bad, true, stale, now).0,
        SensorStatus::Degraded
    );
}

#[test]
fn osquery_source_builds_and_processes_fixtures_without_affecting_other_sources() {
    let tail = |offset: u64, text: &str| phantom_ingestion::TailLine {
        offset,
        text: text.to_owned(),
        oversized: false,
    };
    let sources = build_sources(vec![
        src(
            "suricata-01",
            SensorKind::Suricata,
            SourceFormat::SuricataEve,
            PathBuf::from("/var/log/suricata/eve.json"),
        ),
        src(
            "osquery-01",
            SensorKind::Osquery,
            SourceFormat::OsqueryResults,
            PathBuf::from("/var/log/osquery/osqueryd.results.log"),
        ),
    ]);
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[1].config.kind, SensorKind::Osquery);

    let dup_lines: Vec<_> = fixture("osquery/duplicate.jsonl")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(dup_lines.len(), 2);
    let t0 = tail(0, &dup_lines[0]);
    let t1 = tail(1, &dup_lines[1]);
    let phantom_ingestion::LineOutcome::Accepted {
        raw: r1,
        events: e1,
        ..
    } = phantom_ingestion::process_line(
        sources[1].adapter.as_ref(),
        "osquery-01",
        "osqueryd.results.log",
        &t0,
    )
    else {
        panic!("expected accepted");
    };
    assert_eq!(r1.sensor_id, "osquery-01");
    assert_eq!(r1.source_file, "osqueryd.results.log");
    assert_eq!(r1.source_offset, 0);
    let phantom_ingestion::LineOutcome::Accepted { events: e2, .. } =
        phantom_ingestion::process_line(
            sources[1].adapter.as_ref(),
            "osquery-01",
            "osqueryd.results.log",
            &t1,
        )
    else {
        panic!("expected accepted");
    };
    assert_eq!(e1[0].dedup_key, e2[0].dedup_key);

    let unsup = fixture("osquery/iptables-unsupported.jsonl");
    let line = unsup.lines().find(|l| !l.trim().is_empty()).expect("line");
    let t_unsup = tail(0, line);
    assert!(matches!(
        phantom_ingestion::process_line(
            sources[1].adapter.as_ref(),
            "osquery-01",
            "osqueryd.results.log",
            &t_unsup,
        ),
        phantom_ingestion::LineOutcome::Quarantined { .. }
    ));
}

#[test]
fn falco_source_builds_and_processes_fixtures_without_affecting_other_sources() {
    let tail = |offset: u64, text: &str| phantom_ingestion::TailLine {
        offset,
        text: text.to_owned(),
        oversized: false,
    };
    let sources = build_sources(vec![
        src(
            "suricata-01",
            SensorKind::Suricata,
            SourceFormat::SuricataEve,
            PathBuf::from("/var/log/suricata/eve.json"),
        ),
        src(
            "osquery-01",
            SensorKind::Osquery,
            SourceFormat::OsqueryResults,
            PathBuf::from("/var/log/osquery/osqueryd.results.log"),
        ),
        src(
            "falco-01",
            SensorKind::Falco,
            SourceFormat::FalcoJson,
            PathBuf::from("/var/log/falco/events.json"),
        ),
    ]);
    assert_eq!(sources.len(), 3);
    assert_eq!(sources[2].config.kind, SensorKind::Falco);

    let shell = fixture("falco/shell-non-honeypot.jsonl");
    let shell_line = shell.lines().find(|l| !l.trim().is_empty()).expect("line");
    let t_shell = tail(0, shell_line);
    let phantom_ingestion::LineOutcome::Accepted {
        raw: r_shell,
        events: e_shell,
        ..
    } = phantom_ingestion::process_line(
        sources[2].adapter.as_ref(),
        "falco-01",
        "events.json",
        &t_shell,
    )
    else {
        panic!("expected accepted falco shell event");
    };
    assert_eq!(r_shell.sensor_id, "falco-01");
    assert_eq!(r_shell.source_file, "events.json");
    assert_eq!(r_shell.source_offset, 0);
    assert_eq!(e_shell.len(), 1);
    assert_eq!(
        e_shell[0].event_type,
        phantom_domain::EventType::RuntimeAlert
    );
    assert_eq!(
        e_shell[0].evidence_type,
        phantom_domain::EvidenceType::Observed
    );

    let dup_lines: Vec<_> = fixture("falco/duplicate.jsonl")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(dup_lines.len(), 2);
    let t0 = tail(0, &dup_lines[0]);
    let t1 = tail(1, &dup_lines[1]);
    let phantom_ingestion::LineOutcome::Accepted { events: d1, .. } =
        phantom_ingestion::process_line(
            sources[2].adapter.as_ref(),
            "falco-01",
            "events.json",
            &t0,
        )
    else {
        panic!("expected accepted");
    };
    let phantom_ingestion::LineOutcome::Accepted { events: d2, .. } =
        phantom_ingestion::process_line(
            sources[2].adapter.as_ref(),
            "falco-01",
            "events.json",
            &t1,
        )
    else {
        panic!("expected accepted");
    };
    assert_eq!(d1[0].dedup_key, d2[0].dedup_key);

    for bad_file in ["falco/unsupported.jsonl", "falco/malformed.jsonl"] {
        let content = fixture(bad_file);
        for (idx, bad_line) in content.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            let t_bad = tail(idx as u64, bad_line);
            assert!(
                matches!(
                    phantom_ingestion::process_line(
                        sources[2].adapter.as_ref(),
                        "falco-01",
                        "events.json",
                        &t_bad,
                    ),
                    phantom_ingestion::LineOutcome::Quarantined { .. }
                ),
                "{bad_file} line {idx} should be quarantined"
            );
        }
    }
}
