//! The adapter through the real pipeline (`phantom_ingestion::process_line`).
//! Fixture provenance is in tests/fixtures/wazuh/README.md: files named
//! `recorded-*` come from a real Wazuh manager, the rest are hand-written.

use std::collections::HashSet;

use phantom_domain::fingerprint::dedup_key;
use phantom_domain::{EventType, EvidenceType, NormalizedEvent, SensorKind};
use phantom_ingestion::{LineOutcome, TailLine, process_line};
use phantom_sensor_wazuh::WazuhAdapter;
use serde_json::Value;

pub fn lines(name: &str) -> Vec<TailLine> {
    let p = format!(
        "{}/../../tests/fixtures/wazuh/{name}",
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

fn run_with(a: &WazuhAdapter, name: &str) -> Vec<LineOutcome> {
    lines(name)
        .iter()
        .map(|l| process_line(a, "wazuh-01", "alerts.json", l))
        .collect()
}

fn run(name: &str) -> Vec<LineOutcome> {
    run_with(&WazuhAdapter::default(), name)
}

fn event(o: &LineOutcome) -> NormalizedEvent {
    match o {
        LineOutcome::Accepted { events, .. } if events.len() == 1 => events[0].clone(),
        o => panic!("expected one event, got {o:?}"),
    }
}

#[test]
fn ufw_tcp_block() {
    let e = event(&run("ufw-block.jsonl")[0]);
    assert_eq!(
        (e.event_type, e.evidence_type),
        (EventType::FirewallBlock, EvidenceType::Observed)
    );
    let n = e.network.as_ref().expect("net");
    assert_eq!(
        (n.src_ip.as_deref(), n.dst_ip.as_deref()),
        (Some("198.51.100.44"), Some("192.0.2.20"))
    );
    assert_eq!(
        (n.src_port, n.dst_port, n.proto.as_deref()),
        (Some(51515), Some(5432), Some("tcp"))
    );
    assert_eq!(n.community_id, None, "never invented");
    assert_eq!(
        e.dedup_key,
        dedup_key(SensorKind::Wazuh, &["1796364005.40211"])
    );
    assert_eq!(e.asset_id, None);
    assert_eq!(e.data["agent_name"], "lab-vm");
    assert!(e.validate().is_ok());
}

#[test]
fn syslog_time_is_not_trusted_and_manager_time_is_labelled() {
    let e = event(&run("ufw-block.jsonl")[0]);
    assert_eq!(
        e.source_time_raw, "2026-12-04T06:00:05.120+0000",
        "manager time, verbatim"
    );
    assert_eq!(e.timestamp.to_rfc3339(), "2026-12-04T06:00:05.120+00:00");
    assert_eq!(e.data["time_basis"], "manager_processing");
    assert_eq!(e.data["log_time_raw"], "Dec  4 06:00:05");
    assert_eq!(
        e.quality["timestamp_basis"],
        "wazuh_manager_processing_time"
    );
}

#[test]
fn iso_log_line_time_is_used_when_reliable() {
    let mut alert: Value = serde_json::from_str(&lines("host-alert.jsonl")[0].text).expect("json");
    alert["full_log"] = Value::String(
        "2026-12-04T05:59:58.123456+00:00 lab-files sshd[2211]: Failed password for invalid user deploy from 198.51.100.44 port 50122 ssh2".into(),
    );
    let out = process_line(
        &WazuhAdapter::default(),
        "wazuh-01",
        "f",
        &TailLine {
            offset: 0,
            text: alert.to_string(),
            oversized: false,
        },
    );
    let e = event(&out);
    assert_eq!(e.timestamp.to_rfc3339(), "2026-12-04T05:59:58.123456+00:00");
    assert_eq!(e.source_time_raw, "2026-12-04T05:59:58.123456+00:00");
    assert_eq!(e.data["time_basis"], "log_line");
    assert_eq!(e.data["manager_timestamp"], "2026-12-04T06:02:00.010+0000");
    assert!(e.quality.is_empty());
}

#[test]
fn icmp_block_and_fim_and_host_alert() {
    let icmp = event(&run("ufw-block.jsonl")[1]);
    let n = icmp.network.as_ref().expect("net");
    assert_eq!(
        (icmp.event_type, n.src_port, n.dst_port, n.proto.as_deref()),
        (EventType::FirewallBlock, None, None, Some("icmp"))
    );

    let fim = event(&run("syscheck.jsonl")[0]);
    assert_eq!(fim.event_type, EventType::FileIntegrityChange);
    assert_eq!(
        fim.data["syscheck"]["path"],
        "/srv/decoy-share/finance/payroll-2026.xlsx"
    );
    assert_eq!(fim.data["time_basis"], "fim_detection");
    assert!(fim.quality.is_empty(), "FIM time is the detection time");

    let host = event(&run("host-alert.jsonl")[0]);
    assert_eq!(host.event_type, EventType::HostAlert);
    assert_eq!(
        host.rule.as_ref().and_then(|r| r.name.as_deref()),
        Some("sshd: authentication failed.")
    );
}

#[test]
fn blackspider_egress_drop_is_quarantined_pending_ownership() {
    match &run("egress-drop.jsonl")[0] {
        LineOutcome::Quarantined { reason, raw } => {
            assert!(reason.contains("BLACKSPIDER_EGRESS_DROP"), "{reason}");
            assert!(raw.payload.is_object(), "raw kept for re-processing");
        }
        o => panic!("must not become an event: {o:?}"),
    }
}

#[test]
fn malformed_are_quarantined_with_reasons() {
    let reasons: Vec<String> = run("malformed.jsonl")
        .into_iter()
        .map(|o| match o {
            LineOutcome::Quarantined { reason, .. } => reason,
            o => panic!("accepted malformed: {o:?}"),
        })
        .collect();
    let expect = [
        "invalid JSON",
        "expected a JSON object",
        "missing required field id",
        "not RFC 3339",
        "not an IP address",
        "SRC/DST were not decoded",
    ];
    assert_eq!(reasons.len(), expect.len());
    for (r, e) in reasons.iter().zip(expect) {
        assert!(r.contains(e), "{r:?} should contain {e:?}");
    }
}

#[test]
fn duplicates_share_a_key_and_rule_ids_are_configurable() {
    let keys: HashSet<String> = run("duplicate.jsonl")
        .iter()
        .map(|o| event(o).dedup_key)
        .collect();
    assert_eq!(keys.len(), 1);
    let a = WazuhAdapter::with_firewall_rules(["999999".to_owned()]).expect("valid");
    assert_eq!(
        event(&run_with(&a, "ufw-block.jsonl")[0]).event_type,
        EventType::HostAlert
    );
    assert!(WazuhAdapter::with_firewall_rules(Vec::<String>::new()).is_err());
    assert!(WazuhAdapter::with_firewall_rules(["1; rm".to_owned()]).is_err());
}

#[test]
fn suricata_and_sysmon_alerts_are_never_forwarded_through_wazuh() {
    let out = run("foreign-sensors.jsonl");
    assert_eq!(out.len(), 3);
    for o in &out {
        match o {
            LineOutcome::Quarantined { reason, .. } => assert!(
                reason.contains("own adapter"),
                "unexpected reason: {reason}"
            ),
            LineOutcome::Accepted { .. } => {
                panic!("another sensor's alert was accepted through Wazuh")
            }
        }
    }
}
