//! The executor and verifier through Kishanth's `phantom_controller::run`, which
//! decides the final status. Uses the in-memory iptables model (mocked); the same
//! code against real iptables is tested in sensors/ufw/tests/run-isolated-netns-test.sh.

use std::sync::Arc;

use phantom_controller::{ActionExecutor, ActionVerifier, Verification, run};
use phantom_domain::policy::{ExecutionStatus, ResolvedAction};
use phantom_firewall_executor::iptables::{DISPATCH, FakeIptables, HOOK, plan};
use phantom_firewall_executor::{ExecutorConfig, FirewallExecutor};

const CFG: &str = r#"{
  "format_version": 1,
  "telemetry": [{"proto": "tcp", "cidr": "203.0.113.1/32", "port": 1514}],
  "assets": {
    "ast_decoy": {"address": "172.30.99.10", "target_kind": "container", "synthetic": true},
    "ast_real":  {"address": "172.30.99.20", "target_kind": "container", "synthetic": false},
    "ast_vm":    {"address": "203.0.113.30", "target_kind": "vm", "synthetic": true}
  },
  "profiles": [
    {"id": "isolate-host", "version": 1, "target_kind": "container",
     "rules": [{"direction": "egress", "action": "drop", "proto": "all"},
               {"direction": "ingress", "action": "drop", "proto": "all"}]},
    {"id": "block-web", "version": 2, "target_kind": "container",
     "rules": [{"direction": "egress", "action": "drop", "proto": "tcp", "port": 443, "peer": "198.51.100.0/24"}]}
  ]
}"#;

struct Rig {
    fake: Arc<FakeIptables>,
    exec: FirewallExecutor<SharedFake>,
}

/// The executor owns its runner; share one fake so tests can inspect and tamper with it.
#[derive(Clone)]
struct SharedFake(Arc<FakeIptables>);
impl phantom_firewall_executor::CommandRunner for SharedFake {
    fn iptables(
        &self,
        a: &[String],
    ) -> Result<phantom_firewall_executor::iptables::RunOutput, String> {
        self.0.iptables(a)
    }
}

fn rig() -> Rig {
    let fake = Arc::new(FakeIptables::with_docker_user());
    let exec = FirewallExecutor::new(
        ExecutorConfig::from_json(CFG).expect("cfg"),
        SharedFake(Arc::clone(&fake)),
    );
    Rig { fake, exec }
}

fn action(asset: &str, profile: &str, v: i32) -> ResolvedAction {
    ResolvedAction::ApplyFirewallProfile {
        asset_id: asset.into(),
        profile_id: profile.into(),
        profile_version: v,
    }
}

fn chains(f: &FakeIptables) -> std::collections::BTreeMap<String, Vec<Vec<String>>> {
    f.chains.lock().expect("lock").clone()
}

#[test]
fn applies_verifies_and_reports_success_through_the_controller() {
    let r = rig();
    let v = r.exec.verifier();
    let out = run(
        &action("ast_decoy", "isolate-host", 1),
        &[&r.exec as &dyn ActionExecutor],
        &[&v as &dyn ActionVerifier],
    );
    assert_eq!(out.status, ExecutionStatus::Success, "{out:?}");
    assert_eq!(out.verification_result["result"], "confirmed");
    let c = chains(&r.fake);
    let active = out.receipt["chain"].as_str().expect("chain");
    let rules = &c[active];
    // Telemetry exemptions come first, then the profile; never ACCEPT anywhere.
    assert_eq!(
        rules[0].join(" "),
        "-s 172.30.99.10/32 -d 203.0.113.1/32 -p tcp --dport 1514 -j RETURN"
    );
    assert_eq!(
        rules[1].join(" "),
        "-s 203.0.113.1/32 -d 172.30.99.10/32 -p tcp --sport 1514 -j RETURN"
    );
    assert_eq!(rules[2].join(" "), "-s 172.30.99.10/32 -j DROP");
    assert_eq!(rules[3].join(" "), "-d 172.30.99.10/32 -j DROP");
    assert!(
        c.values()
            .flatten()
            .all(|r| r.last().map(String::as_str) != Some("ACCEPT"))
    );
    assert!(c[HOOK].contains(&vec!["-j".to_owned(), DISPATCH.to_owned()]));
}

#[test]
fn reapplying_and_switching_profiles_is_atomic_and_idempotent() {
    let r = rig();
    let first = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("apply");
    let again = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("re-apply");
    assert_eq!(first["unchanged"], false);
    let before_again = chains(&r.fake);
    assert_eq!(
        first["chain"], again["chain"],
        "same profile in force: no new generation"
    );
    assert_eq!(again["unchanged"], true);
    let c = chains(&r.fake);
    assert_eq!(c, before_again, "idempotent re-application changes nothing");
    assert_eq!(c[DISPATCH].len(), 2, "exactly one pair of dispatch jumps");
    assert_eq!(
        c[HOOK]
            .iter()
            .filter(|r| r.last().map(String::as_str) == Some(DISPATCH))
            .count(),
        1
    );

    let switched = r
        .exec
        .execute(&action("ast_decoy", "block-web", 2))
        .expect("switch");
    let c = chains(&r.fake);
    assert_eq!(
        c[switched["chain"].as_str().expect("s")]
            .last()
            .map(|r| r.join(" "))
            .as_deref(),
        Some("-s 172.30.99.10/32 -d 198.51.100.0/24 -p tcp --dport 443 -j DROP")
    );
}

#[test]
fn failed_apply_leaves_the_previous_profile_in_force() {
    let r = rig();
    let first = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("apply");
    let before = chains(&r.fake);
    *r.fake.fail_on.lock().expect("lock") = Some("--dport 443".into());
    let v = r.exec.verifier();
    let out = run(
        &action("ast_decoy", "block-web", 2),
        &[&r.exec as &dyn ActionExecutor],
        &[&v as &dyn ActionVerifier],
    );
    assert_eq!(out.status, ExecutionStatus::Failed);
    assert!(
        out.verification_result["error"]
            .as_str()
            .expect("e")
            .contains("previous profile (if any) is still in force")
    );
    assert_eq!(chains(&r.fake), before, "nothing changed");
    assert!(matches!(
        v.verify(&action("ast_decoy", "isolate-host", 1), &first),
        Verification::Confirmed(_)
    ));
}

#[test]
fn tampering_is_a_mismatch_and_missing_iptables_is_unknown() {
    let r = rig();
    let v = r.exec.verifier();
    let receipt = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("apply");
    let chain = receipt["chain"].as_str().expect("chain").to_owned();
    r.fake
        .chains
        .lock()
        .expect("lock")
        .get_mut(&chain)
        .expect("chain")
        .pop();
    match v.verify(&action("ast_decoy", "isolate-host", 1), &receipt) {
        Verification::Mismatch(d) => assert!(d.to_string().contains("missing rule")),
        o => panic!("tamper not detected: {o:?}"),
    }
    struct Broken;
    impl phantom_firewall_executor::CommandRunner for Broken {
        fn iptables(
            &self,
            _: &[String],
        ) -> Result<phantom_firewall_executor::iptables::RunOutput, String> {
            Err("cannot run iptables: not found".into())
        }
    }
    let b = FirewallExecutor::new(ExecutorConfig::from_json(CFG).expect("cfg"), Broken);
    assert!(matches!(
        b.verifier()
            .verify(&action("ast_decoy", "isolate-host", 1), &receipt),
        Verification::Unknown(_)
    ));
    let out = run(
        &action("ast_decoy", "isolate-host", 1),
        &[&b as &dyn ActionExecutor],
        &[&b.verifier() as &dyn ActionVerifier],
    );
    assert_eq!(out.status, ExecutionStatus::Failed);
}

#[test]
fn refuses_unapproved_targets_and_profiles_without_running_anything() {
    let cfg = ExecutorConfig::from_json(CFG).expect("cfg");
    for (asset, profile, v, why) in [
        ("ast_unknown", "isolate-host", 1, "approved asset list"),
        ("ast_real", "isolate-host", 1, "not synthetic"),
        ("ast_vm", "isolate-host", 1, "remote-execution contract"),
        ("ast_decoy", "isolate-host", 9, "approved profile list"),
        ("ast_decoy", "open-everything", 1, "approved profile list"),
    ] {
        let e = plan(&cfg, asset, profile, v).expect_err(why);
        assert!(e.contains(why), "{e}");
    }
    let r = rig();
    assert!(
        r.exec
            .execute(&action("ast_real", "isolate-host", 1))
            .is_err()
    );
    assert_eq!(
        chains(&r.fake).len(),
        1,
        "only DOCKER-USER: nothing was created"
    );
    assert!(
        r.exec
            .execute(&ResolvedAction::ActivateDecoy {
                asset_id: "ast_decoy".into()
            })
            .is_err()
    );
}

#[test]
fn no_docker_user_chain_fails_cleanly() {
    let fake = FakeIptables::default();
    let e = FirewallExecutor::new(ExecutorConfig::from_json(CFG).expect("cfg"), fake);
    let err = e
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect_err("no hook");
    assert!(err.0.contains("DOCKER-USER chain not found"));
}

#[test]
fn reapplying_after_tampering_rebuilds_a_new_generation() {
    let r = rig();
    let first = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("apply");
    let chain = first["chain"].as_str().expect("chain").to_owned();
    // Someone deletes one rule by hand.
    r.fake
        .chains
        .lock()
        .expect("lock")
        .get_mut(&chain)
        .expect("c")
        .pop();
    let again = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("re-apply");
    assert_eq!(
        again["unchanged"], false,
        "a drifted chain is rebuilt, not trusted"
    );
    assert_ne!(again["chain"], first["chain"]);
    let c = chains(&r.fake);
    assert!(!c.contains_key(&chain), "drifted generation removed");
    let v = r.exec.verifier();
    assert!(matches!(
        v.verify(&action("ast_decoy", "isolate-host", 1), &again),
        Verification::Confirmed(_)
    ));
}

#[test]
fn read_back_mismatch_after_apply_rolls_back_exactly() {
    let r = rig();
    let cfg = ExecutorConfig::from_json(CFG).expect("cfg");
    let first = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("apply");
    let before = chains(&r.fake);
    // The next generation is _B. Make every rule check on it fail, as if iptables
    // accepted the rules but the kernel does not hold them.
    let base = plan(&cfg, "ast_decoy", "block-web", 2).expect("plan").base;
    *r.fake.fail_on.lock().expect("lock") = Some(format!("-C {base}_B"));
    let err = r
        .exec
        .execute(&action("ast_decoy", "block-web", 2))
        .expect_err("read-back must fail");
    assert!(err.0.contains("rolled back"), "{err}");
    *r.fake.fail_on.lock().expect("lock") = None;
    assert_eq!(
        chains(&r.fake),
        before,
        "exact rollback: previous state restored"
    );
    let v = r.exec.verifier();
    assert!(matches!(
        v.verify(&action("ast_decoy", "isolate-host", 1), &first),
        Verification::Confirmed(_)
    ));
}

fn hook_order(f: &FakeIptables) -> Vec<String> {
    chains(f)[HOOK]
        .iter()
        .map(|r| r.last().cloned().unwrap_or_default())
        .collect()
}

fn with_blackspider(f: &FakeIptables) {
    let mut c = f.chains.lock().expect("lock");
    c.insert(
        "BS_EGRESS_FWD".into(),
        vec![vec![
            "-s".into(),
            "172.30.99.0/24".into(),
            "-j".into(),
            "DROP".into(),
        ]],
    );
    c.get_mut(HOOK).expect("hook").insert(
        0,
        vec![
            "-i".into(),
            "br-honeynet".into(),
            "-j".into(),
            "BS_EGRESS_FWD".into(),
        ],
    );
}

#[test]
fn profile_hook_goes_after_blackspider_so_its_egress_logs_are_kept() {
    let r = rig();
    with_blackspider(&r.fake);
    let v = r.exec.verifier();
    let out = run(
        &action("ast_decoy", "isolate-host", 1),
        &[&r.exec as &dyn ActionExecutor],
        &[&v as &dyn ActionVerifier],
    );
    assert_eq!(out.status, ExecutionStatus::Success, "{out:?}");
    assert_eq!(hook_order(&r.fake), ["BS_EGRESS_FWD", DISPATCH, "RETURN"]);
    assert_eq!(
        chains(&r.fake)["BS_EGRESS_FWD"].len(),
        1,
        "BlackSpider's chain is never modified"
    );
}

#[test]
fn misplaced_profile_hook_is_a_mismatch_and_reapply_fixes_it() {
    let r = rig();
    let first = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("apply");
    // BlackSpider is (re)applied afterwards with `-A`, landing after our jump.
    {
        let mut c = r.fake.chains.lock().expect("lock");
        c.insert("BS_EGRESS_FWD".into(), vec![]);
        let hook = c.get_mut(HOOK).expect("hook");
        let at = hook.len() - 1;
        hook.insert(
            at,
            vec![
                "-i".into(),
                "br-honeynet".into(),
                "-j".into(),
                "BS_EGRESS_FWD".into(),
            ],
        );
    }
    assert_eq!(hook_order(&r.fake), [DISPATCH, "BS_EGRESS_FWD", "RETURN"]);
    let v = r.exec.verifier();
    match v.verify(&action("ast_decoy", "isolate-host", 1), &first) {
        Verification::Mismatch(d) => assert!(d.to_string().contains("BlackSpider"), "{d}"),
        o => panic!("expected mismatch, got {o:?}"),
    }
    let again = r
        .exec
        .execute(&action("ast_decoy", "isolate-host", 1))
        .expect("re-apply");
    assert_eq!(hook_order(&r.fake), ["BS_EGRESS_FWD", DISPATCH, "RETURN"]);
    assert!(matches!(
        v.verify(&action("ast_decoy", "isolate-host", 1), &again),
        Verification::Confirmed(_)
    ));
}
