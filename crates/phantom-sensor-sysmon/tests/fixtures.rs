//! Sysmon JSON-envelope fixture tests through `phantom_ingestion::process_line`.

use std::collections::HashSet;
use std::fs;

use phantom_domain::fingerprint::dedup_key;
use phantom_domain::{EventType, EvidenceType, NormalizedEvent, SensorKind};
use phantom_ingestion::{Adapter, LineOutcome, RawRecord, TailLine, process_line};
use phantom_sensor_sysmon::SysmonAdapter;
use serde_json::Value;

fn fixture_lines(name: &str) -> Vec<TailLine> {
    let path = format!(
        "{}/../../tests/fixtures/sysmon/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut offset = 0u64;
    text.split_inclusive('\n')
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let tl = TailLine {
                offset,
                text: l.trim_end_matches(['\r', '\n']).to_owned(),
                oversized: false,
            };
            offset += l.len() as u64;
            tl
        })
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
fn parses_event_ids_1_3_5_and_ignores_non_sysmon_lines() {
    let lines = fixture_lines("sysmon.jsonl");
    let outcomes: Vec<_> = lines
        .iter()
        .map(|l| process_line(&SysmonAdapter, "sysmon-lab-app-01", "sysmon.jsonl", l))
        .collect();

    // 4 accepted lines: ID 1, ID 3, ID 5, and non-sysmon (0 events).
    assert_eq!(outcomes.len(), 4);
    for o in &outcomes {
        assert!(
            matches!(o, LineOutcome::Accepted { .. }),
            "unexpected {o:?}"
        );
    }

    let events = collect_events(&outcomes);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].event_type, EventType::ProcessStart);
    assert_eq!(events[1].event_type, EventType::NetworkConnection);
    assert_eq!(events[2].event_type, EventType::ProcessEnd);

    for ev in &events {
        assert_eq!(ev.evidence_type, EvidenceType::Observed);
        assert!(ev.validate().is_ok());
        assert_eq!(
            ev.process.as_ref().and_then(|p| p.guid.as_deref()),
            Some("{a1b2c3d4-0001-0001-0001-000000000101}")
        );
    }

    assert_eq!(
        events[0].dedup_key,
        dedup_key(SensorKind::Sysmon, &["lab-app-01", "1042"])
    );
    assert_eq!(
        events[0].data["parent_process_guid"],
        "{a1b2c3d4-0001-0001-0001-000000000050}"
    );
    assert_eq!(events[0].process.as_ref().and_then(|p| p.pid), Some(8421));
    assert_eq!(
        events[0].process.as_ref().and_then(|p| p.name.as_deref()),
        Some("curl")
    );

    let net = events[1].network.as_ref().expect("network");
    assert_eq!(net.src_ip.as_deref(), Some("172.30.99.20"));
    assert_eq!(net.src_port, Some(49152));
    assert_eq!(net.dst_ip.as_deref(), Some("198.51.100.7"));
    assert_eq!(net.dst_port, Some(80));
    assert_eq!(net.proto.as_deref(), Some("tcp"));

    // Health observation carries Computer and EventID.
    let payload0: Value = serde_json::from_str(&lines[0].text).expect("json");
    let obs = SysmonAdapter
        .observe_health(&RawRecord {
            sensor_id: "sysmon-lab-app-01",
            source_file: "sysmon.jsonl",
            source_offset: 0,
            payload: &payload0,
        })
        .expect("health observation");
    assert!(!obs.degraded);
    assert_eq!(obs.details["computer"], "lab-app-01");
}

#[test]
fn duplicates_share_dedup_key_and_malformed_lines_are_quarantined() {
    let dup_outcomes: Vec<_> = fixture_lines("duplicate.jsonl")
        .iter()
        .map(|l| process_line(&SysmonAdapter, "sysmon-lab-app-01", "sysmon.jsonl", l))
        .collect();
    let dup_events = collect_events(&dup_outcomes);
    assert_eq!(dup_events.len(), 2);
    let keys: HashSet<_> = dup_events.iter().map(|e| e.dedup_key.clone()).collect();
    assert_eq!(keys.len(), 1);

    let bad_outcomes: Vec<_> = fixture_lines("malformed.jsonl")
        .iter()
        .map(|l| process_line(&SysmonAdapter, "sysmon-lab-app-01", "sysmon.jsonl", l))
        .collect();
    assert!(!bad_outcomes.is_empty());
    for o in &bad_outcomes {
        assert!(
            matches!(o, LineOutcome::Quarantined { .. }),
            "expected quarantine, got {o:?}"
        );
    }
}
