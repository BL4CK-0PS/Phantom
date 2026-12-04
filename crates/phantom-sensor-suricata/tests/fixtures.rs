//! The adapter through the real pipeline (`phantom_ingestion::process_line`),
//! on EVE recorded from real Suricata 8.0.8 (tests/fixtures/suricata/README.md).

use std::collections::HashSet;

use phantom_domain::fingerprint::dedup_key;
use phantom_domain::{EventType, EvidenceType, NormalizedEvent, SensorKind};
use phantom_ingestion::{Adapter, LineOutcome, RawRecord, TailLine, process_line};
use phantom_sensor_suricata::SuricataAdapter;
use serde_json::Value;

fn lines(name: &str) -> Vec<TailLine> {
    let p = format!(
        "{}/../../tests/fixtures/suricata/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    let mut off = 0u64;
    text.split_inclusive('\n')
        .map(|l| {
            let t = TailLine {
                offset: off,
                text: l.trim_end_matches(['\n', '\r']).to_owned(),
                oversized: false,
            };
            off += l.len() as u64;
            t
        })
        .collect()
}

fn run(name: &str) -> Vec<LineOutcome> {
    lines(name)
        .iter()
        .map(|l| process_line(&SuricataAdapter, "suricata-01", name, l))
        .collect()
}

fn events(out: &[LineOutcome]) -> Vec<NormalizedEvent> {
    out.iter()
        .flat_map(|o| match o {
            LineOutcome::Accepted { events, .. } => events.clone(),
            LineOutcome::Quarantined { .. } => vec![],
        })
        .collect()
}

#[test]
fn recorded_suricata_output_is_accepted_by_the_real_pipeline() {
    let out = run("demo-eve.jsonl");
    assert_eq!(out.len(), 11);
    for o in &out {
        assert!(
            matches!(o, LineOutcome::Accepted { .. }),
            "quarantined: {o:?}"
        );
    }
    let ev = events(&out);
    assert_eq!(
        ev.len(),
        10,
        "10 events; the stats line is accepted with no event"
    );
    let n = |t| ev.iter().filter(|e| e.event_type == t).count();
    assert_eq!(
        (
            n(EventType::IdsAlert),
            n(EventType::NetworkFlow),
            n(EventType::ProtocolRecord)
        ),
        (4, 4, 2)
    );
    for e in &ev {
        assert_eq!(e.evidence_type, EvidenceType::Observed);
        assert!(e.validate().is_ok());
        assert!(
            e.asset_id.is_none() && e.session_id.is_none(),
            "nothing guessed"
        );
        assert!(
            e.network
                .as_ref()
                .and_then(|n| n.community_id.as_ref())
                .is_some()
        );
    }
}

#[test]
fn alert_mapping_and_backend_dedup_vector() {
    let ev = events(&run("demo-eve.jsonl"));
    let e = ev
        .iter()
        .find(|e| e.rule.as_ref().and_then(|r| r.id.as_deref()) == Some("1000001"))
        .expect("inbound SSH alert");
    assert_eq!(e.timestamp.to_rfc3339(), "2026-12-04T06:00:01.250+00:00");
    assert_eq!(e.source_time_raw, "2026-12-04T06:00:01.250000+0000");
    let net = e.network.as_ref().expect("network");
    assert_eq!(net.src_ip.as_deref(), Some("198.51.100.20"));
    assert_eq!(net.dst_ip.as_deref(), Some("172.30.99.10"));
    assert_eq!(
        (net.src_port, net.dst_port, net.proto.as_deref()),
        (Some(51000), Some(22), Some("tcp"))
    );
    assert_eq!(
        net.community_id.as_deref(),
        Some("1:qG/effpXYgLKM3jpCGURsnt9fpM=")
    );
    let r = e.rule.as_ref().expect("rule");
    assert_eq!(r.name.as_deref(), Some("PHANTOM inbound SSH to decoy"));
    assert_eq!(
        (r.version.as_deref(), r.severity.as_deref()),
        (Some("1"), Some("2"))
    );
    assert_eq!(e.data["flow_id"], 510794112446330u64);
    // Cross-implementation vector: computed independently in Python (audit §4 #9)
    // with sha256("suricata" ␟ flow_id ␟ sid ␟ timestamp).
    assert_eq!(
        e.dedup_key,
        "sha256:3d92a1f41e693ba3f904a06c28d381ba8bf77e4c4714ed464883944a3b0a5daf"
    );
    assert_eq!(
        e.dedup_key,
        dedup_key(
            SensorKind::Suricata,
            &[
                "510794112446330",
                "1000001",
                "2026-12-04T06:00:01.250000+0000"
            ]
        )
    );
}

#[test]
fn icmp_has_no_ports_and_flow_keys_follow_the_recipe() {
    let ev = events(&run("demo-eve.jsonl"));
    let icmp = ev
        .iter()
        .find(|e| e.rule.as_ref().and_then(|r| r.id.as_deref()) == Some("1000004"))
        .expect("icmp");
    let n = icmp.network.as_ref().expect("net");
    assert_eq!(
        (n.src_port, n.dst_port, n.proto.as_deref()),
        (None, None, Some("icmp"))
    );
    let ssh_flow = ev
        .iter()
        .find(|e| {
            e.event_type == EventType::NetworkFlow
                && e.network.as_ref().and_then(|n| n.dst_port) == Some(22)
        })
        .expect("ssh flow");
    assert_eq!(
        ssh_flow.dedup_key,
        dedup_key(SensorKind::Suricata, &["510794112446330", "flow"])
    );
    let ssh = ev
        .iter()
        .find(|e| e.data.get("protocol").and_then(Value::as_str) == Some("ssh"))
        .expect("ssh");
    assert_eq!(ssh.data["ssh"]["client"]["software_version"], "OpenSSH_9.7");
}

#[test]
fn identical_lines_same_key_distinct_lines_distinct_keys_and_sensor_namespaced() {
    let a = events(&run("demo-eve.jsonl"));
    let b = events(&run("demo-eve.jsonl"));
    let ka: Vec<_> = a.iter().map(|e| e.dedup_key.clone()).collect();
    assert_eq!(
        ka,
        b.iter().map(|e| e.dedup_key.clone()).collect::<Vec<_>>()
    );
    assert_eq!(ka.iter().collect::<HashSet<_>>().len(), 10);
    // Same parts under another sensor give another key.
    assert_ne!(
        dedup_key(SensorKind::Suricata, &["510794112446330", "flow"]),
        dedup_key(SensorKind::Zeek, &["510794112446330", "flow"])
    );
}

#[test]
fn stats_gives_health_not_events() {
    let out = run("stats-drops.jsonl");
    assert!(matches!(&out[0], LineOutcome::Accepted { events, .. } if events.is_empty()));
    let payload: Value = serde_json::from_str(&lines("stats-drops.jsonl")[0].text).expect("json");
    let rec = RawRecord {
        sensor_id: "suricata-01",
        source_file: "f",
        source_offset: 0,
        payload: &payload,
    };
    let h = SuricataAdapter.observe_health(&rec).expect("health");
    assert_eq!(h.capture_drops, Some(37));
    assert!(h.degraded, "drops mean missing evidence");
    let demo: Value = serde_json::from_str(&lines("demo-eve.jsonl")[10].text).expect("json");
    let rec = RawRecord {
        payload: &demo,
        ..rec
    };
    let h = SuricataAdapter.observe_health(&rec).expect("stats line");
    assert_eq!(h.capture_drops, None, "pcap mode has no kernel counters");
    assert!(!h.degraded);
}

#[test]
fn malformed_unsupported_and_oversized_are_quarantined_not_truncated() {
    let reasons: Vec<String> = run("malformed.jsonl")
        .into_iter()
        .map(|o| match o {
            LineOutcome::Quarantined { reason, .. } => reason,
            o => panic!("accepted malformed line: {o:?}"),
        })
        .collect();
    let expect = [
        "invalid JSON",
        "expected a JSON object",
        "missing required field timestamp",
        "missing required field event_type",
        "not RFC 3339",
        "not an IP address",
        "not a port number",
        "alert.signature_id",
        "flow_id",
        "protocol object",
    ];
    assert_eq!(reasons.len(), expect.len());
    for (r, e) in reasons.iter().zip(expect) {
        assert!(r.contains(e), "{r:?} should contain {e:?}");
    }
    assert!(
        matches!(&run("unsupported.jsonl")[0], LineOutcome::Quarantined { reason, .. } if reason.contains("fileinfo"))
    );

    // A real-shaped http record whose user agent pushes `data` past 64 KiB.
    let big = serde_json::json!({
        "timestamp": "2026-12-04T06:00:40.000000+0000", "flow_id": 7, "event_type": "http",
        "src_ip": "172.30.99.10", "src_port": 40001, "dest_ip": "198.51.100.7", "dest_port": 80, "proto": "TCP",
        "http": {"hostname": "198.51.100.7", "url": "/", "http_user_agent": "A".repeat(70 * 1024)}
    })
    .to_string();
    let out = process_line(
        &SuricataAdapter,
        "suricata-01",
        "f",
        &TailLine {
            offset: 0,
            text: big.clone(),
            oversized: false,
        },
    );
    match out {
        LineOutcome::Quarantined { raw, reason } => {
            assert!(reason.contains("data"), "{reason}");
            assert_eq!(
                raw.payload,
                serde_json::from_str::<Value>(&big).expect("json"),
                "raw kept whole"
            );
        }
        o => panic!("oversized data was accepted: {o:?}"),
    }
}
