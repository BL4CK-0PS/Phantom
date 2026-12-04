//! Non-DB worker integration checks for Zeek and Sysmon source wiring.

use std::path::PathBuf;

use chrono::{Duration, Utc};
use phantom_api_contracts::SensorStatus;
use phantom_domain::{EventType, SensorKind};
use phantom_ingestion::{LineOutcome, RawRecord, TailLine, process_line};
use phantom_worker::config::{SourceConfig, SourceFormat, parse_sources};
use phantom_worker::runner::{SourceHealth, assess_health, build_sources};
use serde_json::Value;

fn fixture(rel: &str) -> String {
    let p = format!("{}/../../tests/fixtures/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn first_tail_line(rel: &str) -> TailLine {
    let content = fixture(rel);
    let line = content
        .lines()
        .find(|l| !l.trim().is_empty())
        .expect("non-empty fixture line");
    TailLine {
        offset: 0,
        text: line.to_owned(),
        oversized: false,
    }
}

#[test]
fn zeek_and_sysmon_sources_build_and_process_through_worker_wiring() {
    let configs = parse_sources(
        "zeek-conn=zeek:zeek-json:/logs/conn.log;\
         zeek-loss=zeek:zeek-capture-loss:/logs/capture_loss.log;\
         sysmon-lab-app-01=sysmon:sysmon-json:/var/log/phantom/sysmon.jsonl",
    )
    .expect("valid PHANTOM_SOURCES");
    assert_eq!(configs.len(), 3);

    let sources = build_sources(configs);
    assert_eq!(sources[0].adapter.sensor(), SensorKind::Zeek);
    assert_eq!(sources[1].adapter.sensor(), SensorKind::Zeek);
    assert_eq!(sources[2].adapter.sensor(), SensorKind::Sysmon);

    // Zeek conn.log line -> network_flow
    let conn_line = first_tail_line("zeek/conn.log");
    let LineOutcome::Accepted { events, .. } = process_line(
        sources[0].adapter.as_ref(),
        &sources[0].config.sensor_id,
        "conn.log",
        &conn_line,
    ) else {
        panic!("expected accepted Zeek conn line");
    };
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, EventType::NetworkFlow);

    // Zeek capture_loss.log -> 0 events + degraded health observation
    let loss_line = first_tail_line("zeek/capture_loss.log");
    let LineOutcome::Accepted {
        raw,
        events: loss_events,
        ..
    } = process_line(
        sources[1].adapter.as_ref(),
        &sources[1].config.sensor_id,
        "capture_loss.log",
        &loss_line,
    )
    else {
        panic!("expected accepted capture_loss line");
    };
    assert!(loss_events.is_empty());
    let obs = sources[1]
        .adapter
        .observe_health(&RawRecord {
            sensor_id: &sources[1].config.sensor_id,
            source_file: "capture_loss.log",
            source_offset: 0,
            payload: &raw.payload,
        })
        .expect("capture_loss health observation");
    assert!(obs.degraded);
    assert_eq!(obs.capture_drops, Some(2));

    // Zeek capture_loss is periodic (silent > stale_after -> Down), while conn.log is non-periodic (Unknown).
    let now = Utc::now();
    let stale = Duration::seconds(300);
    let old = SourceHealth {
        last_read_at: Some(now - Duration::seconds(301)),
        ..Default::default()
    };
    assert_eq!(assess_health(&old, true, stale, now).0, SensorStatus::Down);
    assert_eq!(
        assess_health(&old, false, stale, now).0,
        SensorStatus::Unknown
    );

    // Sysmon JSON envelope -> process_start
    let sysmon_line = first_tail_line("sysmon/sysmon.jsonl");
    let LineOutcome::Accepted {
        raw: sys_raw,
        events: sys_events,
        ..
    } = process_line(
        sources[2].adapter.as_ref(),
        &sources[2].config.sensor_id,
        "sysmon.jsonl",
        &sysmon_line,
    )
    else {
        panic!("expected accepted Sysmon line");
    };
    assert_eq!(sys_events.len(), 1);
    assert_eq!(sys_events[0].event_type, EventType::ProcessStart);
    let sys_obs = sources[2]
        .adapter
        .observe_health(&RawRecord {
            sensor_id: &sources[2].config.sensor_id,
            source_file: "sysmon.jsonl",
            source_offset: 0,
            payload: &sys_raw.payload,
        })
        .expect("sysmon health observation");
    assert!(!sys_obs.degraded);
    let _: Value = serde_json::to_value(&sys_obs.details).expect("serializable");
}

#[test]
fn rejected_source_format_mismatches_do_not_build() {
    let bad = SourceConfig {
        sensor_id: "zeek-01".into(),
        kind: SensorKind::Zeek,
        format: SourceFormat::ZeekJson,
        path: PathBuf::from("/logs/conn.log"),
    };
    assert_eq!(bad.kind, SensorKind::Zeek);
    assert!(parse_sources("z=zeek:sysmon-json:/var/log/sysmon.jsonl").is_err());
    assert!(parse_sources("s=sysmon:zeek-json:/logs/conn.log").is_err());
}
