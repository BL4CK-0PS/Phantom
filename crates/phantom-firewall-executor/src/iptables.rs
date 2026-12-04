//! Planning, applying and reading back a profile as iptables rules.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Mutex;

use phantom_controller::Verification;
use phantom_domain::fingerprint::sha256_hex;
use serde_json::json;

use crate::config::{Direction, ExecutorConfig, Proto, RuleAction, TargetKind, parse_cidr};

pub const DISPATCH: &str = "PHANTOM_PROFILE";
pub const HOOK: &str = "DOCKER-USER";

/// Runs `iptables` with an argument vector. Never a shell.
pub trait CommandRunner: Send + Sync + 'static {
    fn iptables(&self, args: &[String]) -> Result<RunOutput, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// The real runner: `iptables -w 5 <args>` (waits for the xtables lock).
#[derive(Debug, Clone)]
pub struct SystemRunner {
    pub program: String,
}

impl Default for SystemRunner {
    fn default() -> Self {
        Self {
            program: "iptables".into(),
        }
    }
}

impl CommandRunner for SystemRunner {
    fn iptables(&self, args: &[String]) -> Result<RunOutput, String> {
        let out = Command::new(&self.program)
            .arg("-w")
            .arg("5")
            .args(args)
            .output()
            .map_err(|e| format!("cannot run {}: {e}", self.program))?;
        Ok(RunOutput {
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// What applying a profile to one asset means, before anything runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub asset_id: String,
    pub address: String,
    pub profile_id: String,
    pub profile_version: i32,
    /// Chain name without the `_A`/`_B` generation suffix.
    pub base: String,
    /// Each rule's arguments after `-A <chain>`.
    pub rules: Vec<Vec<String>>,
}

fn s(v: &str) -> String {
    v.to_owned()
}

/// Validates the action against the configuration and renders the rules.
pub fn plan(
    cfg: &ExecutorConfig,
    asset_id: &str,
    profile_id: &str,
    version: i32,
) -> Result<Plan, String> {
    let asset = cfg.assets.get(asset_id).ok_or_else(|| {
        format!("asset {asset_id:?} is not in the executor's approved asset list")
    })?;
    if !asset.synthetic {
        return Err(format!(
            "asset {asset_id:?} is not synthetic; the executor only changes lab assets"
        ));
    }
    if asset.target_kind == TargetKind::Vm {
        return Err(format!(
            "asset {asset_id:?} is a vm target; applying profiles to other machines needs a remote-execution contract that is not defined"
        ));
    }
    let profile = cfg.profile(profile_id, version).ok_or_else(|| {
        format!("profile {profile_id:?} v{version} is not in the executor's approved profile list")
    })?;
    if profile.target_kind != asset.target_kind {
        return Err(format!(
            "profile {profile_id:?} v{version} is not for this asset's target kind"
        ));
    }
    let addr = format!("{}/32", asset.address);
    let mut rules = Vec::new();
    // Telemetry first: a profile must never silence the evidence from its host.
    for t in &cfg.telemetry {
        let cidr = parse_cidr(&t.cidr)?;
        let mut out = vec![s("-s"), addr.clone(), s("-d"), cidr.clone()];
        let mut back = vec![s("-s"), cidr, s("-d"), addr.clone()];
        if t.proto != Proto::All {
            out.extend([s("-p"), s(t.proto.as_str())]);
            back.extend([s("-p"), s(t.proto.as_str())]);
            if let Some(p) = t.port {
                out.extend([s("--dport"), p.to_string()]);
                back.extend([s("--sport"), p.to_string()]);
            }
        }
        out.extend([s("-j"), s("RETURN")]);
        back.extend([s("-j"), s("RETURN")]);
        rules.push(out);
        rules.push(back);
    }
    for r in &profile.rules {
        let mut a = match r.direction {
            Direction::Egress => vec![s("-s"), addr.clone()],
            Direction::Ingress => vec![s("-d"), addr.clone()],
        };
        if let Some(peer) = &r.peer {
            let peer = parse_cidr(peer)?;
            a.extend(match r.direction {
                Direction::Egress => [s("-d"), peer],
                Direction::Ingress => [s("-s"), peer],
            });
        }
        if r.proto != Proto::All {
            a.extend([s("-p"), s(r.proto.as_str())]);
            if let Some(p) = r.port {
                a.extend([s("--dport"), p.to_string()]);
            }
        }
        // Profiles only restrict: there is no ACCEPT.
        a.extend([
            s("-j"),
            s(match r.action {
                RuleAction::Drop => "DROP",
                RuleAction::Allow => "RETURN",
            }),
        ]);
        rules.push(a);
    }
    let base = format!("PHP_{}", &sha256_hex(asset_id.as_bytes())[..12]);
    Ok(Plan {
        asset_id: asset_id.to_owned(),
        address: addr,
        profile_id: profile_id.to_owned(),
        profile_version: version,
        base,
        rules,
    })
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| (*p).to_owned()).collect()
}

fn ok(r: &dyn CommandRunner, a: Vec<String>) -> Result<bool, String> {
    Ok(r.iptables(&a)?.success)
}

fn must(r: &dyn CommandRunner, a: Vec<String>) -> Result<(), String> {
    let out = r.iptables(&a)?;
    if out.success {
        Ok(())
    } else {
        Err(format!(
            "iptables {} failed: {}",
            a.join(" "),
            out.stderr.trim()
        ))
    }
}

fn dispatch_rules(plan: &Plan, chain: &str) -> [Vec<String>; 2] {
    [
        args(&["-s", &plan.address, "-j", chain]),
        args(&["-d", &plan.address, "-j", chain]),
    ]
}

fn with(prefix: &[&str], rest: &[String]) -> Vec<String> {
    let mut v = args(prefix);
    v.extend(rest.iter().cloned());
    v
}

/// Which generation chain is currently referenced from the dispatch chain, if any.
fn active_chain(r: &dyn CommandRunner, plan: &Plan) -> Result<Option<String>, String> {
    for g in ["A", "B"] {
        let chain = format!("{}_{g}", plan.base);
        if ok(r, with(&["-C", DISPATCH], &dispatch_rules(plan, &chain)[0]))? {
            return Ok(Some(chain));
        }
    }
    Ok(None)
}

/// Applies the plan atomically: build the new generation chain completely, point
/// the dispatch jumps at it, then remove the old one. Returns the active chain.
pub fn apply(r: &dyn CommandRunner, plan: &Plan) -> Result<String, String> {
    if !ok(r, args(&["-S", HOOK]))? {
        return Err(format!("{HOOK} chain not found; is Docker running?"));
    }
    if !ok(r, args(&["-S", DISPATCH]))? {
        must(r, args(&["-N", DISPATCH]))?;
    }
    if !ok(r, args(&["-C", HOOK, "-j", DISPATCH]))? {
        must(r, args(&["-I", HOOK, "1", "-j", DISPATCH]))?;
    }
    let old = active_chain(r, plan)?;
    let new = if old.as_deref() == Some(&format!("{}_A", plan.base)) {
        format!("{}_B", plan.base)
    } else {
        format!("{}_A", plan.base)
    };

    // A leftover from an interrupted run is our own chain: reuse it from empty.
    if ok(r, args(&["-S", &new]))? {
        must(r, args(&["-F", &new]))?;
    } else {
        must(r, args(&["-N", &new]))?;
    }
    let build = || -> Result<(), String> {
        for rule in &plan.rules {
            must(r, with(&["-A", &new], rule))?;
        }
        for d in dispatch_rules(plan, &new) {
            must(r, with(&["-I", DISPATCH, "1"], &d))?;
        }
        Ok(())
    };
    if let Err(e) = build() {
        // The previous generation is untouched and still in force. Remove what we added.
        for d in dispatch_rules(plan, &new) {
            while ok(r, with(&["-C", DISPATCH], &d)).unwrap_or(false) {
                if !ok(r, with(&["-D", DISPATCH], &d)).unwrap_or(false) {
                    break;
                }
            }
        }
        let _ = r.iptables(&args(&["-F", &new]));
        let _ = r.iptables(&args(&["-X", &new]));
        return Err(format!(
            "{e}; the previous profile (if any) is still in force"
        ));
    }
    if let Some(old) = old {
        for d in dispatch_rules(plan, &old) {
            while ok(r, with(&["-C", DISPATCH], &d))? {
                must(r, with(&["-D", DISPATCH], &d))?;
            }
        }
        must(r, args(&["-F", &old]))?;
        must(r, args(&["-X", &old]))?;
    }
    Ok(new)
}

/// Reads the live rules back and compares them with the plan.
pub fn verify(r: &dyn CommandRunner, plan: &Plan, chain: &str) -> Verification {
    let check = || -> Result<Vec<String>, String> {
        let mut problems = Vec::new();
        if !chain.starts_with(&plan.base) {
            problems.push(format!(
                "receipt chain {chain} does not belong to {}",
                plan.asset_id
            ));
            return Ok(problems);
        }
        let listing = r.iptables(&args(&["-S", chain]))?;
        if !listing.success {
            problems.push(format!("chain {chain} is missing"));
            return Ok(problems);
        }
        let count = listing
            .stdout
            .lines()
            .filter(|l| l.starts_with("-A "))
            .count();
        if count != plan.rules.len() {
            problems.push(format!(
                "chain {chain} has {count} rules, expected {}",
                plan.rules.len()
            ));
        }
        for rule in &plan.rules {
            if !ok(r, with(&["-C", chain], rule))? {
                problems.push(format!("missing rule: {}", rule.join(" ")));
            }
        }
        for d in dispatch_rules(plan, chain) {
            if !ok(r, with(&["-C", DISPATCH], &d))? {
                problems.push(format!("missing dispatch: {}", d.join(" ")));
            }
        }
        if !ok(r, args(&["-C", HOOK, "-j", DISPATCH]))? {
            problems.push(format!("{HOOK} does not jump to {DISPATCH}"));
        }
        Ok(problems)
    };
    match check() {
        Ok(p) if p.is_empty() => {
            Verification::Confirmed(json!({"chain": chain, "rules": plan.rules.len()}))
        }
        Ok(p) => Verification::Mismatch(json!({"chain": chain, "problems": p})),
        Err(e) => Verification::Unknown(json!({"error": e})),
    }
}

/// In-memory stand-in for iptables, for tests. Models only what this crate uses:
/// `-N -X -F -A -I -D -C -S` on rule argument vectors.
#[derive(Debug, Default)]
pub struct FakeIptables {
    pub chains: Mutex<BTreeMap<String, Vec<Vec<String>>>>,
    /// Fail any command whose joined arguments contain this text.
    pub fail_on: Mutex<Option<String>>,
}

impl FakeIptables {
    pub fn with_docker_user() -> Self {
        let f = Self::default();
        if let Ok(mut c) = f.chains.lock() {
            c.insert(HOOK.into(), vec![args(&["-j", "RETURN"])]);
        }
        f
    }
}

impl CommandRunner for FakeIptables {
    fn iptables(&self, a: &[String]) -> Result<RunOutput, String> {
        let res = |success: bool, stdout: String| {
            Ok(RunOutput {
                success,
                stdout,
                stderr: if success {
                    String::new()
                } else {
                    "fake: failed".into()
                },
            })
        };
        if let Ok(f) = self.fail_on.lock()
            && let Some(needle) = f.as_deref()
            && a.join(" ").contains(needle)
        {
            return res(false, String::new());
        }
        let mut chains = self.chains.lock().map_err(|_| "poisoned".to_owned())?;
        let (op, chain, rest) = match a {
            [op, chain, rest @ ..] => (op.as_str(), chain.clone(), rest.to_vec()),
            _ => return res(false, String::new()),
        };
        match op {
            "-N" if !chains.contains_key(&chain) => {
                chains.insert(chain, vec![]);
                res(true, String::new())
            }
            "-X" => {
                let referenced = chains.values().flatten().any(|r| r.last() == Some(&chain));
                let empty = chains.get(&chain).is_some_and(Vec::is_empty);
                if empty && !referenced {
                    chains.remove(&chain);
                    res(true, String::new())
                } else {
                    res(false, String::new())
                }
            }
            "-F" => match chains.get_mut(&chain) {
                Some(r) => {
                    r.clear();
                    res(true, String::new())
                }
                None => res(false, String::new()),
            },
            "-A" | "-I" | "-C" | "-D" => {
                let target_exists = rest.last().is_some_and(|t| {
                    ["RETURN", "DROP", "ACCEPT"].contains(&t.as_str()) || chains.contains_key(t)
                });
                let Some(rules) = chains.get_mut(&chain) else {
                    return res(false, String::new());
                };
                match op {
                    "-A" if target_exists => {
                        rules.push(rest);
                        res(true, String::new())
                    }
                    "-I" if target_exists => {
                        let (pos, rule) = match rest.split_first() {
                            Some((p, r)) if p.parse::<usize>().is_ok() => {
                                (p.parse::<usize>().unwrap_or(1), r.to_vec())
                            }
                            _ => (1, rest),
                        };
                        rules.insert((pos - 1).min(rules.len()), rule);
                        res(true, String::new())
                    }
                    "-C" => res(rules.contains(&rest), String::new()),
                    "-D" => match rules.iter().position(|r| *r == rest) {
                        Some(i) => {
                            rules.remove(i);
                            res(true, String::new())
                        }
                        None => res(false, String::new()),
                    },
                    _ => res(false, String::new()),
                }
            }
            "-S" => match chains.get(&chain) {
                Some(rules) => {
                    let mut out = format!("-N {chain}\n");
                    for r in rules {
                        out.push_str(&format!("-A {chain} {}\n", r.join(" ")));
                    }
                    res(true, out)
                }
                None => res(false, String::new()),
            },
            _ => res(false, String::new()),
        }
    }
}
