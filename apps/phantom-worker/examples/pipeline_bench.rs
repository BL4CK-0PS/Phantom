//! Self-contained micro-benchmark for PHANTOM's core Rust pipeline:
//!   1. Suricata EVE JSON ingestion & normalization (`SuricataAdapter` + `process_line`)
//!   2. Wazuh alert ingestion & normalization (`WazuhAdapter` + `process_line`)
//!   3. Cross-event correlation + investigation graph build (`phantom_correlation`)
//!   4. Deterministic risk & confidence assessment (`phantom_risk`)
//!   5. Bounded policy evaluation & safety guard (`phantom_controller`)
//!   6. End-to-end in-memory pipeline over a synthetic/fixture batch
//!
//! Run with:
//!   cargo run --release --package phantom-worker --example pipeline_bench

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::{TimeZone, Utc};
use phantom_controller::{evaluate, Decision, PolicyContext};
use phantom_correlation::{build_graph, find_links, plan_assignments, CorrelationConfig};
use phantom_domain::asset::{Asset, AssetKind};
use phantom_domain::ids::{new_id, EVENT, LINK, RAW_EVENT};
use phantom_domain::investigation::{EvidenceLink, NodeKind, Relation};
use phantom_domain::policy::{ActionSpec, Policy, PolicyCondition, TargetSelector};
use phantom_domain::{CanonicalEvent, EventSource, EventType, IngestOrigin};
use phantom_ingestion::{process_line, Adapter, LineOutcome, TailLine};
use phantom_risk::assess;
use phantom_sensor_suricata::SuricataAdapter;
use phantom_sensor_wazuh::WazuhAdapter;

const ITERATIONS: usize = 7;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn load_fixture_lines(rel: &str) -> Vec<String> {
    let path = repo_root().join("tests/fixtures").join(rel);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn repeat_lines(seed: &[String], count: usize) -> Vec<TailLine> {
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let base = &seed[idx % seed.len()];
        // Keep payload unique per synthetic line for non-duplicate correlation tests.
        let text = if base.contains("\"flow_id\":") {
            base.replacen("\"flow_id\":", &format!("\"bench_seq\":{idx},\"flow_id\":"), 1)
        } else {
            base.replacen('{', &format!("{{\"bench_seq\":{idx},"), 1)
        };
        out.push(TailLine { offset: (idx * 256) as u64, text, oversized: false });
    }
    out
}

fn ingest_canonical_batch(
    adapter: &dyn Adapter,
    sensor_id: &str,
    source_file: &str,
    lines: &[TailLine],
) -> (Vec<CanonicalEvent>, usize) {
    let now = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).single().unwrap_or_else(Utc::now);
    let mut out = Vec::with_capacity(lines.len());
    let mut quarantined = 0usize;
    for line in lines {
        match process_line(adapter, sensor_id, source_file, line) {
            LineOutcome::Accepted { raw, events, adapter_version } => {
                for mut ev in events {
                    // Give each synthetic copy a unique dedup key and rotating session/community
                    // so downstream correlation/risk benchmark realistic multi-session batches.
                    let seq = out.len();
                    ev.dedup_key = format!("sha256:bench_{sensor_id}_{seq:08}");
                    if ev.session_id.is_none() {
                        ev.session_id = Some(format!("ses_{:04}", seq / 8));
                    }
                    if ev.asset_id.is_none() {
                        ev.asset_id = Some("asset_decoy_01".to_owned());
                    }
                    let origin = IngestOrigin {
                        source: EventSource { sensor: adapter.sensor(), sensor_id: sensor_id.to_owned() },
                        raw_event_ref: new_id(RAW_EVENT),
                        adapter_version: adapter_version.to_owned(),
                        source_file: Some(source_file.to_owned()),
                        source_offset: Some(raw.source_offset),
                    };
                    out.push(ev.into_canonical(new_id(EVENT), origin, now));
                }
            }
            LineOutcome::Quarantined { .. } => {
                quarantined += 1;
            }
        }
    }
    (out, quarantined)
}

#[derive(Debug, Clone, Copy)]
struct Stats {
    p50_ms: f64,
    p95_ms: f64,
    min_ms: f64,
    eps: f64,
}

fn measure<F>(items: usize, mut f: F) -> Stats
where
    F: FnMut(),
{
    // Warmup run.
    f();

    let mut samples_ns = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let start = Instant::now();
        f();
        samples_ns.push(start.elapsed().as_nanos());
    }
    samples_ns.sort_unstable();

    let to_ms = |ns: u128| ns as f64 / 1_000_000.0;
    let p50_ns = samples_ns[samples_ns.len() / 2];
    let p95_idx = ((samples_ns.len() - 1) * 95) / 100;
    let p95_ns = samples_ns[p95_idx];
    let min_ns = samples_ns[0];
    let eps = if p50_ns == 0 {
        0.0
    } else {
        (items as f64) / (Duration::from_nanos(p50_ns as u64).as_secs_f64())
    };

    Stats {
        p50_ms: to_ms(p50_ns),
        p95_ms: to_ms(p95_ns),
        min_ms: to_ms(min_ns),
        eps,
    }
}

fn peak_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

fn sample_policy(now: chrono::DateTime<Utc>) -> (Policy, Vec<Asset>, Vec<(String, i32)>) {
    let policy = Policy {
        id: "pol_isolate_decoy".to_owned(),
        version: 1,
        name: "Isolate decoy on medium risk".to_owned(),
        condition: PolicyCondition {
            min_risk_level: Some(phantom_domain::risk::RiskLevel::Medium),
            min_confidence: Some(0.5),
            requires_event_types: vec![EventType::FirewallBlock],
        },
        action: ActionSpec::ApplyFirewallProfile {
            target: TargetSelector::InvestigationAsset,
            profile_id: "isolate-host".to_owned(),
            profile_version: 1,
        },
        cooldown_secs: 300,
        max_executions: 10,
        enabled: true,
        created_by: "bench".to_owned(),
        created_at: now,
    };
    let assets = vec![Asset {
        id: "asset_decoy_01".to_owned(),
        org_id: Some("org_synth".to_owned()),
        kind: AssetKind::Decoy,
        name: "ssh-decoy-01".to_owned(),
        address: Some("172.30.99.10".to_owned()),
        profile: Some("default".to_owned()),
        state: Some("active".to_owned()),
        synthetic: true,
    }];
    let profiles = vec![("isolate-host".to_owned(), 1)];
    (policy, assets, profiles)
}

fn print_row(stage: &str, batch: usize, s: Stats) {
    println!(
        "| {stage:<38} | {batch:>6} | {min:>8.3} | {p50:>8.3} | {p95:>8.3} | {eps:>12.0} |",
        min = s.min_ms,
        p50 = s.p50_ms,
        p95 = s.p95_ms,
        eps = s.eps,
    );
}

fn main() {
    let suricata_seed = load_fixture_lines("suricata/demo-eve.jsonl");
    let mut wazuh_seed = load_fixture_lines("wazuh/host-alert.jsonl");
    wazuh_seed.extend(load_fixture_lines("wazuh/syscheck.jsonl"));
    wazuh_seed.extend(load_fixture_lines("wazuh/ufw-block.jsonl"));

    let now = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).single().unwrap_or_else(Utc::now);
    let (policy, assets, profiles) = sample_policy(now);
    let suricata = SuricataAdapter;
    let wazuh = WazuhAdapter::default();

    println!("PHANTOM Pipeline Benchmark (arch={}, os={})", std::env::consts::ARCH, std::env::consts::OS);
    println!("Iterations per measurement: {ITERATIONS} (+1 warmup)\n");
    println!(
        "| {:<38} | {:>6} | {:>8} | {:>8} | {:>8} | {:>12} |",
        "Stage", "Batch", "Min (ms)", "p50 (ms)", "p95 (ms)", "Throughput/s"
    );
    println!("| {:-<38} | {:-<6} | {:-<8} | {:-<8} | {:-<8} | {:-<12} |", "", "", "", "", "", "");

    for &batch in &[100usize, 1_000usize, 5_000usize] {
        let suri_lines = repeat_lines(&suricata_seed, batch);
        let wazuh_lines = repeat_lines(&wazuh_seed, batch);

        let s_suri = measure(batch, || {
            let (evs, q) = ingest_canonical_batch(&suricata, "suricata-01", "eve.json", &suri_lines);
            black_box((evs.len(), q));
        });
        print_row("1. Suricata EVE ingest+normalize", batch, s_suri);

        let s_wazuh = measure(batch, || {
            let (evs, q) = ingest_canonical_batch(&wazuh, "wazuh-01", "alerts.json", &wazuh_lines);
            black_box((evs.len(), q));
        });
        print_row("2. Wazuh alerts ingest+normalize", batch, s_wazuh);

        let (mut combined, _) = ingest_canonical_batch(&suricata, "suricata-01", "eve.json", &suri_lines[..batch / 2]);
        let (wazuh_evs, _) = ingest_canonical_batch(&wazuh, "wazuh-01", "alerts.json", &wazuh_lines[..batch / 2]);
        combined.extend(wazuh_evs);

        let membership: HashMap<String, String> = HashMap::new();
        let open_by_seed: HashMap<String, String> = HashMap::new();
        let cfg = CorrelationConfig::default();

        let s_corr = measure(combined.len(), || {
            let links = find_links(&combined, &[], &cfg);
            let plan = plan_assignments(&combined, &[], &links, &membership, &open_by_seed);
            let stored_links: Vec<EvidenceLink> = links
                .iter()
                .map(|l| EvidenceLink {
                    id: new_id(LINK),
                    investigation_id: "inv_bench".to_owned(),
                    from_kind: NodeKind::Event,
                    from_id: l.from_event_id.clone(),
                    to_kind: NodeKind::Event,
                    to_id: l.to_event_id.clone(),
                    relation: Relation::CorrelatedWith,
                    method: l.method,
                    confidence: l.confidence,
                    supporting_event_ids: l.supporting_event_ids.clone(),
                    interval_start: l.interval_start,
                    interval_end: l.interval_end,
                    limitations: l.limitations.clone(),
                    created_at: now,
                })
                .collect();
            let graph = build_graph(&combined, &stored_links);
            black_box((plan.new_investigations.len(), graph.nodes.len(), graph.edges.len()));
        });
        print_row("3. Correlation + graph construction", combined.len(), s_corr);

        let links_once = find_links(&combined, &[], &cfg);
        let stored_links_once: Vec<EvidenceLink> = links_once
            .iter()
            .map(|l| EvidenceLink {
                id: new_id(LINK),
                investigation_id: "inv_bench".to_owned(),
                from_kind: NodeKind::Event,
                from_id: l.from_event_id.clone(),
                to_kind: NodeKind::Event,
                to_id: l.to_event_id.clone(),
                relation: Relation::CorrelatedWith,
                method: l.method,
                confidence: l.confidence,
                supporting_event_ids: l.supporting_event_ids.clone(),
                interval_start: l.interval_start,
                interval_end: l.interval_end,
                limitations: l.limitations.clone(),
                created_at: now,
            })
            .collect();

        let s_risk = measure(combined.len(), || {
            let r = assess("inv_bench", &combined, &stored_links_once, now);
            black_box(r);
        });
        print_row("4. Deterministic risk + confidence", combined.len(), s_risk);

        let assessment = assess("inv_bench", &combined, &stored_links_once, now);
        let event_types: BTreeSet<EventType> = combined.iter().map(|e| e.event_type).collect();
        let inv_assets: BTreeSet<String> = combined.iter().filter_map(|e| e.asset_id.clone()).collect();
        let trigger_ids: Vec<String> = combined.iter().take(16).map(|e| e.id.clone()).collect();

        let s_pol = measure(1, || {
            let ctx = PolicyContext {
                investigation_id: "inv_bench",
                risk: Some(&assessment),
                event_types: &event_types,
                trigger_event_ids: &trigger_ids,
                investigation_assets: &inv_assets,
                assets: &assets,
                firewall_profiles: &profiles,
                history: &[],
                executions_last_minute: 0,
                now,
            };
            let d = evaluate(&policy, &ctx);
            debug_assert!(matches!(d, Decision::Execute(_)));
            black_box(d);
        });
        print_row("5. Controller safety guard (1 inv)", 1, s_pol);

        let half_suri = &suri_lines[..batch / 2];
        let half_wazuh = &wazuh_lines[..batch / 2];
        let s_e2e = measure(batch, || {
            let (mut evs, _) = ingest_canonical_batch(&suricata, "suricata-01", "eve.json", half_suri);
            let (wevs, _) = ingest_canonical_batch(&wazuh, "wazuh-01", "alerts.json", half_wazuh);
            evs.extend(wevs);
            let links = find_links(&evs, &[], &cfg);
            let _plan = plan_assignments(&evs, &[], &links, &membership, &open_by_seed);
            let stored: Vec<EvidenceLink> = links
                .iter()
                .map(|l| EvidenceLink {
                    id: new_id(LINK),
                    investigation_id: "inv_bench".to_owned(),
                    from_kind: NodeKind::Event,
                    from_id: l.from_event_id.clone(),
                    to_kind: NodeKind::Event,
                    to_id: l.to_event_id.clone(),
                    relation: Relation::CorrelatedWith,
                    method: l.method,
                    confidence: l.confidence,
                    supporting_event_ids: l.supporting_event_ids.clone(),
                    interval_start: l.interval_start,
                    interval_end: l.interval_end,
                    limitations: l.limitations.clone(),
                    created_at: now,
                })
                .collect();
            let graph = build_graph(&evs, &stored);
            let r = assess("inv_bench", &evs, &stored, now);
            let et: BTreeSet<EventType> = evs.iter().map(|e| e.event_type).collect();
            let ia: BTreeSet<String> = evs.iter().filter_map(|e| e.asset_id.clone()).collect();
            let tid: Vec<String> = evs.iter().take(16).map(|e| e.id.clone()).collect();
            let ctx = PolicyContext {
                investigation_id: "inv_bench",
                risk: Some(&r),
                event_types: &et,
                trigger_event_ids: &tid,
                investigation_assets: &ia,
                assets: &assets,
                firewall_profiles: &profiles,
                history: &[],
                executions_last_minute: 0,
                now,
            };
            let d = evaluate(&policy, &ctx);
            black_box((graph.nodes.len(), r.score, d));
        });
        print_row("6. End-to-end in-memory pipeline", batch, s_e2e);
    }

    if let Some(rss) = peak_rss_kib() {
        println!("\nPeak process RSS (VmHWM): {:.2} MiB ({rss} KiB)", rss as f64 / 1024.0);
    }
}
