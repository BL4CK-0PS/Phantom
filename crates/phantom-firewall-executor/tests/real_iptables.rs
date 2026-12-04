#![cfg(feature = "netns-tests")]
//! The executor against REAL iptables. Never runs on a normal machine: it needs
//! PHANTOM_EXECUTOR_NETNS_TEST=1 and the hostname `phantom-fw-test`, which only
//! the throwaway container in sensors/ufw/tests/run-executor-netns-test.sh has.

use phantom_controller::{ActionExecutor, ActionVerifier, run};
use phantom_domain::policy::{ExecutionStatus, ResolvedAction};
use phantom_firewall_executor::{CommandRunner, ExecutorConfig, FirewallExecutor, SystemRunner};

const CFG: &str = r#"{"format_version": 1,
  "telemetry": [{"proto": "tcp", "cidr": "203.0.113.1/32", "port": 1514}],
  "assets": {"ast_decoy": {"address": "172.30.99.10", "target_kind": "container", "synthetic": true}},
  "profiles": [
    {"id": "isolate-host", "version": 1, "target_kind": "container",
     "rules": [{"direction": "egress", "action": "drop", "proto": "all"},
               {"direction": "ingress", "action": "drop", "proto": "all"}]},
    {"id": "block-web", "version": 1, "target_kind": "container",
     "rules": [{"direction": "egress", "action": "drop", "proto": "tcp", "port": 443, "peer": "198.51.100.0/24"}]}]}"#;

fn guarded() -> bool {
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    std::env::var("PHANTOM_EXECUTOR_NETNS_TEST").as_deref() == Ok("1")
        && host.trim() == "phantom-fw-test"
}

fn act(p: &str) -> ResolvedAction {
    ResolvedAction::ApplyFirewallProfile {
        asset_id: "ast_decoy".into(),
        profile_id: p.into(),
        profile_version: 1,
    }
}

#[test]
#[ignore = "real iptables: only inside the throwaway netns container"]
fn real_iptables_apply_switch_verify_and_tamper() {
    assert!(
        guarded(),
        "refusing to touch iptables outside the test container"
    );
    let exec = FirewallExecutor::new(
        ExecutorConfig::from_json(CFG).expect("cfg"),
        SystemRunner::default(),
    );
    let v = exec.verifier();
    let e: [&dyn ActionExecutor; 1] = [&exec];
    let vv: [&dyn ActionVerifier; 1] = [&v];

    let first = run(&act("isolate-host"), &e, &vv);
    assert_eq!(first.status, ExecutionStatus::Success, "{first:?}");
    let switched = run(&act("block-web"), &e, &vv);
    assert_eq!(switched.status, ExecutionStatus::Success, "{switched:?}");
    let old = first.receipt["chain"].as_str().expect("chain");
    let new = switched.receipt["chain"].as_str().expect("chain");
    assert_ne!(old, new);
    let sys = SystemRunner::default();
    assert!(
        !sys.iptables(&["-S".into(), old.into()])
            .expect("run")
            .success,
        "old generation deleted"
    );

    // Tamper with the live chain: read-back must notice.
    let del = [
        "-D",
        new,
        "-s",
        "172.30.99.10/32",
        "-d",
        "198.51.100.0/24",
        "-p",
        "tcp",
        "-m",
        "tcp",
        "--dport",
        "443",
        "-j",
        "DROP",
    ];
    let out = sys
        .iptables(&del.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
        .expect("run");
    assert!(out.success, "{}", out.stderr);
    match v.verify(&act("block-web"), &switched.receipt) {
        phantom_controller::Verification::Mismatch(_) => {}
        o => panic!("tamper not detected: {o:?}"),
    }
    println!("REAL-IPTABLES-OK");
}
