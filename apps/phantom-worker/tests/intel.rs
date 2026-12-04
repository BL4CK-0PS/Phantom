//! MISP enrichment and Arkime references through the real worker and PostgreSQL.
//! MISP itself is mocked (no live instance); storage, worker and Suricata input
//! (recorded from real Suricata 8.0.8) are real. Needs PHANTOM_TEST_DATABASE_URL.

use std::io::Write;
use std::sync::{Arc, Mutex};

use chrono::{Duration, Utc};
use phantom_arkime::ArkimeConfig;
use phantom_domain::SensorKind;
use phantom_misp::{Enrichment, Indicator, LookupResult, MispError};
use phantom_storage::{PgPool, events};
use phantom_worker::actions::Executors;
use phantom_worker::config::{SourceConfig, SourceFormat};
use phantom_worker::intel::{Enricher, IntelState};
use phantom_worker::runner::{build_sources, tick_with_intel};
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

/// Matches only 198.51.100.7; fails while `down` is set.
#[derive(Default)]
struct MockMisp {
    down: Mutex<bool>,
    calls: Mutex<Vec<String>>,
}

impl Enricher for MockMisp {
    fn lookup(&self, i: &Indicator) -> Result<LookupResult, MispError> {
        self.calls.lock().expect("lock").push(i.value().to_owned());
        if *self.down.lock().expect("lock") {
            return Err(MispError::Timeout);
        }
        let matched = i.value() == "198.51.100.7";
        let now = Utc::now();
        Ok(LookupResult {
            enrichment: Enrichment {
                indicator: i.value().to_owned(),
                indicator_type: i.kind(),
                provider: "misp",
                matched,
                misp_event_ids: if matched { vec!["88".into()] } else { vec![] },
                tags: if matched {
                    vec!["tlp:white".into()]
                } else {
                    vec![]
                },
                looked_up_at: now,
                expires_at: now + Duration::hours(1),
            },
            matches: vec![],
            from_cache: false,
        })
    }
}

async fn n(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.expect(sql)
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn misp_and_arkime_context_is_stored_beside_evidence_never_as_evidence() {
    let pool = fresh_db().await;
    let dir = tempfile::tempdir().expect("tmp");
    let eve = dir.path().join("eve.json");
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/suricata/demo-eve.jsonl"
    ))
    .expect("fixture");
    std::fs::File::create(&eve)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .expect("write");
    let sources = build_sources(vec![SourceConfig {
        sensor_id: "suricata-01".into(),
        kind: SensorKind::Suricata,
        format: SourceFormat::SuricataEve,
        path: eve,
    }]);
    let reg = Executors::default();
    let misp = Arc::new(MockMisp::default());
    *misp.down.lock().expect("lock") = true;
    let mut now = Utc::now();

    // 1. MISP down, Arkime not configured: evidence is ingested, nothing else written.
    let intel = IntelState::new(Some(misp.clone()), None);
    let r = tick_with_intel(&pool, &sources, &reg, &intel, now)
        .await
        .expect("tick");
    assert_eq!((r.ingested, r.enriched, r.pcap_refs), (10, 0, 0), "{r:?}");
    assert_eq!(
        n(&pool, "SELECT count(*) FROM enrichments").await,
        0,
        "failure records nothing"
    );
    assert_eq!(
        n(&pool, "SELECT count(*) FROM pcap_refs").await,
        0,
        "no Arkime configured, no references"
    );
    let investigations = n(&pool, "SELECT count(*) FROM investigations").await;
    let calls_while_down = misp.calls.lock().expect("lock").len();
    assert_eq!(
        calls_while_down, 1,
        "stops at the first failure and backs off"
    );

    // 2. Still inside the backoff: no lookups at all.
    now += Duration::seconds(30);
    tick_with_intel(&pool, &sources, &reg, &intel, now)
        .await
        .expect("tick");
    assert_eq!(misp.calls.lock().expect("lock").len(), calls_while_down);

    // 3. MISP back, after the backoff: the same events are enriched (none skipped).
    *misp.down.lock().expect("lock") = false;
    let mut total = 0;
    for _ in 0..10 {
        now += Duration::seconds(61);
        total += tick_with_intel(&pool, &sources, &reg, &intel, now)
            .await
            .expect("tick")
            .enriched;
    }
    let calls = misp.calls.lock().expect("lock").clone();
    assert!(
        calls.iter().all(|c| !c.starts_with("172.30.99.")),
        "lab addresses never sent to MISP: {calls:?}"
    );
    assert!(
        calls.contains(&"updates.example.com".to_owned()),
        "DNS names looked up as domains"
    );
    assert_eq!(
        n(&pool, "SELECT count(*) FROM enrichments").await as usize,
        total
    );
    assert_eq!(
        n(&pool, "SELECT count(*) FROM (SELECT event_id, indicator FROM enrichments GROUP BY 1, 2 HAVING count(*) > 1) d").await,
        0,
        "no duplicate enrichment rows"
    );
    let unenriched_public = n(
        &pool,
        "SELECT count(*) FROM events e WHERE e.dst_ip = '198.51.100.7' AND NOT EXISTS
           (SELECT 1 FROM enrichments en WHERE en.event_id = e.id AND en.indicator = '198.51.100.7')",
    )
    .await;
    assert_eq!(
        unenriched_public, 0,
        "every event towards 198.51.100.7 has its enrichment"
    );

    // Read back through the API's storage function; matched, with MISP source details.
    let ev_id: String = sqlx::query_scalar(
        "SELECT id FROM events WHERE dst_ip = '198.51.100.7' AND event_type = 'ids_alert' LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("alert");
    let en = events::enrichments(&pool, &ev_id).await.expect("read");
    let m = en
        .iter()
        .find(|e| e.indicator == "198.51.100.7")
        .expect("enrichment");
    assert!(
        m.matched && m.misp_event_ids == ["88"] && m.tags == ["tlp:white"] && m.provider == "misp"
    );

    // Context, not evidence: no new events, no new investigations.
    assert_eq!(n(&pool, "SELECT count(*) FROM events").await, 10);
    assert_eq!(
        n(&pool, "SELECT count(*) FROM investigations").await,
        investigations
    );

    // 4. Arkime configured: one reference per flow, found by the API lookup.
    let arkime = ArkimeConfig::new("https://arkime.lab.example:8005").expect("cfg");
    let intel = IntelState::new(None, Some(arkime));
    let r = tick_with_intel(&pool, &sources, &reg, &intel, now)
        .await
        .expect("tick");
    assert_eq!(r.pcap_refs, 10, "every event has a Community ID");
    let flows = n(&pool, "SELECT count(DISTINCT community_id) FROM events").await;
    assert_eq!(
        n(&pool, "SELECT count(*) FROM pcap_refs").await,
        flows,
        "widened per flow, not duplicated"
    );
    let all: Vec<String> = sqlx::query_scalar("SELECT id FROM events")
        .fetch_all(&pool)
        .await
        .expect("ids");
    for id in all {
        let e = events::get(&pool, &id).await.expect("get").expect("event");
        let p = events::pcap_for(&pool, &e)
            .await
            .expect("pcap")
            .expect("a reference covers every event");
        assert_eq!(Some(p.community_id.as_str()), e.community_id());
    }
    // Re-running does not grow the table.
    let again = IntelState::new(
        None,
        Some(ArkimeConfig::new("https://arkime.lab.example:8005").expect("cfg")),
    );
    tick_with_intel(&pool, &sources, &reg, &again, now)
        .await
        .expect("tick");
    assert_eq!(n(&pool, "SELECT count(*) FROM pcap_refs").await, flows);
}

#[test]
fn indicator_selection_rules() {
    use phantom_worker::intel::is_lookup_worthy;
    for ip in [
        "172.30.99.10",
        "10.1.2.3",
        "192.168.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(!is_lookup_worthy(ip.parse().expect(ip)), "{ip}");
    }
    for ip in ["198.51.100.7", "8.8.8.8", "2001:db8::1"] {
        assert!(is_lookup_worthy(ip.parse().expect(ip)), "{ip}");
    }
}

#[test]
fn internal_indicators_never_reach_misp_and_fim_hashes_do() {
    use phantom_misp::LookupScope;
    use phantom_worker::intel::indicators_in;
    let scope = LookupScope::new(["203.0.113.0/24"], ["lab.example.org"]).expect("scope");
    let mut e: phantom_domain::CanonicalEvent = serde_json::from_value(serde_json::json!({
        "schema_version": "1.0",
        "id": "evt_x",
        "timestamp": "2026-12-04T06:00:00Z",
        "source_time_raw": "2026-12-04T06:00:00Z",
        "ingested_at": "2026-12-04T06:00:01Z",
        "source": {"sensor": "suricata", "sensor_id": "suricata-01"},
        "event_type": "protocol_record",
        "evidence_type": "observed",
        "network": {"src_ip": "100.64.1.2", "dst_ip": "203.0.113.9"},
        "data": {"protocol": "dns", "dns": {"rrname": "decoy.lab.example.org"}},
        "provenance": {"raw_event_ref": "raw_x", "adapter_version": "0.1.0", "dedup_key": "sha256:x"}
    }))
    .expect("event");
    assert!(
        indicators_in(&e, &scope).is_empty(),
        "CGNAT, lab CIDR and lab domain are never sent"
    );

    e.event_type = phantom_domain::EventType::FileIntegrityChange;
    e.network = None;
    e.data = serde_json::json!({
        "syscheck": {"path": "/srv/decoy-share/a.txt", "md5_after": "d41d8cd98f00b204e9800998ecf8427e",
                     "sha256_after": "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"}
    })
    .as_object()
    .cloned()
    .expect("map");
    let got = indicators_in(&e, &scope);
    assert_eq!(got.len(), 1, "one lookup per file, strongest hash");
    assert_eq!(got[0].kind(), phantom_misp::IndicatorType::Sha256);
    assert_eq!(
        got[0].value(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}
