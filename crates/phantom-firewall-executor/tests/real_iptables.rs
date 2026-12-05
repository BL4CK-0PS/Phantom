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

fn sys_listing(chain: &str) -> Vec<String> {
    let out = SystemRunner::default()
        .iptables(&["-S".into(), chain.into()])
        .expect("run");
    out.stdout
        .lines()
        .filter(|l| l.starts_with("-A "))
        .map(str::to_owned)
        .collect()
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

    // The profile hook sits after BlackSpider's egress hook, so BlackSpider still
    // sees (and logs) decoy egress first.
    let hook = sys_listing("DOCKER-USER");
    let bs = hook
        .iter()
        .position(|l| l.contains("-j BS_EGRESS_FWD"))
        .expect("bs hook");
    let ours = hook
        .iter()
        .position(|l| l.ends_with("-j PHANTOM_PROFILE"))
        .expect("our hook");
    assert!(bs < ours, "{hook:?}");

    // Re-applying the profile in force changes nothing (real `iptables -C` read-back).
    let again = exec.execute(&act("block-web")).expect("re-apply");
    assert_eq!(again["unchanged"], true, "{again}");
    assert_eq!(again["chain"].as_str(), Some(new));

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

/// The three shipped profiles (sensors/ufw/profiles/) on real iptables.
#[test]
#[ignore = "real iptables: only inside the throwaway netns container"]
fn real_iptables_shipped_profiles_cycle() {
    assert!(
        guarded(),
        "refusing to touch iptables outside the test container"
    );
    let cfg = ExecutorConfig::from_json(include_str!(
        "../../../sensors/ufw/profiles/firewall-executor.example.json"
    ))
    .expect("shipped profiles");
    assert!(cfg.missing_required_profiles().is_empty());
    let exec = FirewallExecutor::new(cfg, SystemRunner::default());
    let v = exec.verifier();
    let e: [&dyn ActionExecutor; 1] = [&exec];
    let vv: [&dyn ActionVerifier; 1] = [&v];
    let shipped = |p: &str| ResolvedAction::ApplyFirewallProfile {
        asset_id: "ast_decoy_ssh".into(),
        profile_id: p.into(),
        profile_version: 1,
    };
    for p in ["baseline", "isolate-host", "expose-decoy", "baseline"] {
        let out = run(&shipped(p), &e, &vv);
        assert_eq!(out.status, ExecutionStatus::Success, "{p}: {out:?}");
        assert_eq!(out.verification_result["result"], "confirmed", "{p}");
        let again = exec.execute(&shipped(p)).expect("re-apply");
        assert_eq!(again["unchanged"], true, "{p} re-apply must be a no-op");
        let chain = out.receipt["chain"].as_str().expect("chain");
        let rules = sys_listing(chain);
        // Telemetry exemptions come first in every profile.
        assert!(
            rules[0].contains("--dport 1514") && rules[0].ends_with("-j RETURN"),
            "{p}: {rules:?}"
        );
        assert!(
            !rules.iter().any(|r| r.contains("ACCEPT")),
            "{p}: no ACCEPT"
        );
        println!("PROFILE-OK {p} ({} rules)", rules.len());
    }
    // Unapproved changes are refused before anything runs.
    for bad in [
        ResolvedAction::ApplyFirewallProfile {
            asset_id: "ast_decoy_ssh".into(),
            profile_id: "open-all".into(),
            profile_version: 1,
        },
        ResolvedAction::ApplyFirewallProfile {
            asset_id: "ast_decoy_ssh".into(),
            profile_id: "baseline".into(),
            profile_version: 9,
        },
        ResolvedAction::ApplyFirewallProfile {
            asset_id: "ast_unknown".into(),
            profile_id: "baseline".into(),
            profile_version: 1,
        },
    ] {
        let out = run(&bad, &e, &vv);
        assert_eq!(out.status, ExecutionStatus::Failed, "{bad:?}");
    }
    println!("SHIPPED-PROFILES-OK");
}
