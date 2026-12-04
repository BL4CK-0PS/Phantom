//! Zeek JSON fixture tests through the real `phantom_ingestion` pipeline and rotation tailer.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;

use phantom_domain::fingerprint::dedup_key;
use phantom_domain::{EventType, EvidenceType, NormalizedEvent, SensorKind};
use phantom_ingestion::{
    Adapter, Cursor, LineOutcome, RawRecord, ResetReason, TailLine, identity_of, process_line,
    read_following_rotation,
};
use phantom_sensor_zeek::ZeekAdapter;
use serde_json::Value;

fn fixture_text(name: &str) -> String {
    let path = format!(
        "{}/../../tests/fixtures/zeek/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn to_lines(text: &str) -> Vec<TailLine> {
    let mut offset = 0u64;
    text.split_inclusive('\n')
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let line = TailLine {
                offset,
                text: l.trim_end_matches(['\r', '\n']).to_owned(),
                oversized: false,
            };
            offset += l.len() as u64;
            line
        })
        .collect()
}

fn run_file(fixture_name: &str, source_file: &str) -> Vec<LineOutcome> {
    let text = fixture_text(fixture_name);
    to_lines(&text)
        .iter()
        .map(|l| process_line(&ZeekAdapter, "zeek-01", source_file, l))
        .collect()
}

fn collect_events(outcomes: &[LineOutcome]) -> Vec<NormalizedEvent> {
    outcomes
        .iter()
        .flat_map(|o| match o {
            LineOutcome::Accepted { events, .. } => events.clone(),
            LineOutcome::Quarantined { .. } => vec![],
        })
        .collect()
}

#[test]
fn parses_all_seven_zeek_log_types_and_preserves_community_id() {
    let conn_events = collect_events(&run_file("conn.log", "conn.log"));
    assert_eq!(conn_events.len(), 2);
    assert_eq!(conn_events[0].event_type, EventType::NetworkFlow);
    assert_eq!(conn_events[0].evidence_type, EvidenceType::Observed);
    assert!(conn_events[0].validate().is_ok());
    let net = conn_events[0].network.as_ref().expect("network");
    assert_eq!(net.src_ip.as_deref(), Some("172.30.99.10"));
    assert_eq!(net.dst_ip.as_deref(), Some("198.51.100.7"));
    assert_eq!(net.dst_port, Some(80));
    assert_eq!(
        net.community_id.as_deref(),
        Some("1:LQU9qZlK+B5F3KDWNv6B9g==")
    );
    assert_eq!(
        conn_events[0].dedup_key,
        dedup_key(SensorKind::Zeek, &["CHhAvVGS1DHFjwGM9"])
    );

    let dns_events = collect_events(&run_file("dns.log", "dns.log"));
    assert_eq!(dns_events.len(), 1);
    assert_eq!(dns_events[0].event_type, EventType::ProtocolRecord);
    assert_eq!(dns_events[0].data["protocol"], "dns");
    assert_eq!(dns_events[0].data["query"], "payload.example.invalid");

    let http_events = collect_events(&run_file("http.log", "http.log"));
    assert_eq!(http_events.len(), 1);
    assert_eq!(http_events[0].data["protocol"], "http");
    assert_eq!(http_events[0].data["uri"], "/payload.sh");

    let ssl_events = collect_events(&run_file("ssl.log", "ssl.log"));
    assert_eq!(ssl_events.len(), 1);
    assert_eq!(ssl_events[0].data["protocol"], "tls");
    assert_eq!(ssl_events[0].data["server_name"], "cdn.example.invalid");

    let ssh_events = collect_events(&run_file("ssh.log", "ssh.log"));
    assert_eq!(ssh_events.len(), 1);
    assert_eq!(ssh_events[0].data["protocol"], "ssh");
    assert_eq!(ssh_events[0].data["auth_success_heuristic"], true);
    assert!(
        ssh_events[0].data["auth_success_note"]
            .as_str()
            .expect("note")
            .contains("Heuristic")
    );
    assert!(ssh_events[0].data.get("auth_success").is_none());

    let notice_events = collect_events(&run_file("notice.log", "notice.log"));
    assert_eq!(notice_events.len(), 1);
    assert_eq!(notice_events[0].event_type, EventType::IdsAlert);
    let rule = notice_events[0].rule.as_ref().expect("rule");
    assert_eq!(rule.id.as_deref(), Some("Scan::Port_Scan"));
    assert_eq!(rule.author_source.as_deref(), Some("zeek_notice"));
    assert_eq!(
        notice_events[0].network.as_ref().and_then(|n| n.dst_port),
        Some(443)
    );
}

#[test]
fn capture_loss_produces_no_events_and_reports_health_observation() {
    let outcomes = run_file("capture_loss.log", "capture_loss.log");
    assert_eq!(outcomes.len(), 2);
    for out in &outcomes {
        assert!(matches!(out, LineOutcome::Accepted { events, .. } if events.is_empty()));
    }

    let lines = to_lines(&fixture_text("capture_loss.log"));
    let p0: Value = serde_json::from_str(&lines[0].text).expect("json");
    let obs0 = ZeekAdapter
        .observe_health(&RawRecord {
            sensor_id: "zeek-01",
            source_file: "capture_loss.log",
            source_offset: 0,
            payload: &p0,
        })
        .expect("health observation");
    assert!(obs0.degraded);
    assert_eq!(obs0.capture_drops, Some(2));

    let p1: Value = serde_json::from_str(&lines[1].text).expect("json");
    let obs1 = ZeekAdapter
        .observe_health(&RawRecord {
            sensor_id: "zeek-01",
            source_file: "capture_loss.log",
            source_offset: lines[1].offset,
            payload: &p1,
        })
        .expect("health observation");
    assert!(!obs1.degraded);
    assert_eq!(obs1.capture_drops, Some(0));
}

#[test]
fn duplicates_share_dedup_key_and_malformed_lines_are_quarantined() {
    let dup_events = collect_events(&run_file("duplicate.jsonl", "conn.log"));
    assert_eq!(dup_events.len(), 2);
    let keys: HashSet<_> = dup_events.iter().map(|e| e.dedup_key.clone()).collect();
    assert_eq!(keys.len(), 1);

    let malformed = run_file("malformed.jsonl", "conn.log");
    assert!(!malformed.is_empty());
    for outcome in &malformed {
        assert!(
            matches!(outcome, LineOutcome::Quarantined { .. }),
            "expected quarantine, got {outcome:?}"
        );
    }
}

#[test]
fn zeek_rotation_drains_rotated_file_through_shared_tailer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let active = dir.path().join("conn.log");
    let line1 = "{\"ts\":\"2026-12-04T05:00:01Z\",\"uid\":\"Crot1\"}\n";
    let line2 = "{\"ts\":\"2026-12-04T05:00:02Z\",\"uid\":\"Crot2\"}\n";
    fs::write(&active, line1).expect("write active");

    let batch1 = read_following_rotation(&active, &Cursor::default(), 64 * 1024).expect("batch1");
    assert_eq!(batch1.batch.lines.len(), 1);
    assert_eq!(
        batch1.batch.next.file_identity,
        identity_of(&active).expect("id")
    );

    // Simulate Zeek rotation in the same directory: writer appends line2, renames conn.log,
    // and starts a fresh conn.log.
    {
        let mut f = File::options().append(true).open(&active).expect("open");
        f.write_all(line2.as_bytes()).expect("append");
    }
    let rotated = dir.path().join("conn.2026-12-04-05-00-00.log");
    fs::rename(&active, &rotated).expect("rename");
    let line3 = "{\"ts\":\"2026-12-04T06:00:01Z\",\"uid\":\"Cact1\"}\n";
    fs::write(&active, line3).expect("new active");

    // Next poll drains line2 from rotated file first.
    let batch2 = read_following_rotation(&active, &batch1.batch.next, 64 * 1024).expect("batch2");
    assert_eq!(batch2.read_path, rotated);
    assert_eq!(batch2.batch.lines.len(), 1);
    assert!(batch2.batch.lines[0].text.contains("Crot2"));

    // Following poll moves cleanly to the new active conn.log and reports Rotated.
    let batch3 = read_following_rotation(&active, &batch2.batch.next, 64 * 1024).expect("batch3");
    assert_eq!(batch3.read_path, active);
    assert_eq!(batch3.batch.reset, Some(ResetReason::Rotated));
    assert_eq!(batch3.batch.lines.len(), 1);
    assert!(batch3.batch.lines[0].text.contains("Cact1"));
}
