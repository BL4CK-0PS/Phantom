//! `ApplyFirewallProfile` for the PHANTOM controller (Dharshan).
//!
//! Implements `phantom_controller::{ActionExecutor, ActionVerifier}` exactly as
//! Kishanth defined them. The executor receives only
//! `ResolvedAction::ApplyFirewallProfile { asset_id, profile_id, profile_version }`
//! and has no database handle, so the asset address, target kind and profile
//! rules come from a validated configuration file ([`config`]).
//!
//! **Contract status: PROPOSED, not approved.** The file format and the
//! "profiles only restrict" rule below are Dharshan's proposal (integration
//! audit F10). `firewall_profiles.rules` in the database has no defined schema
//! and no writer; the controller's safety guard checks `(id, version)` against
//! the database, and this executor refuses any `(id, version)` its file lacks,
//! so the two must be kept in step until Kishanth decides the source of truth.
//!
//! Safety properties:
//! * Profiles can only **restrict** traffic: rules compile to `DROP` or `RETURN`,
//!   never `ACCEPT`, so no profile can open a path that BlackSpider's egress
//!   chains or `PHANTOM_DOCKER_IN` close.
//! * The sensor telemetry path is exempted first in every profile, so
//!   `isolate-host` cannot silence the evidence from the host it isolates.
//! * Programs run with argument vectors, never a shell; every value placed in an
//!   argument was validated at load time (IPv4/CIDR, port, enums).
//! * Only the executor's own chains are created, flushed or deleted
//!   (`PHANTOM_PROFILE`, `PHP_<hash>_{A,B}`); a profile is applied by building
//!   the new chain completely and then swapping the jump, so there is no window
//!   without rules.
//! * Only `container` targets on this host are supported. `vm` targets need a
//!   remote-execution contract that does not exist, and are refused.
//! * Re-applying the profile already in force changes nothing (`unchanged` in
//!   the receipt). A new generation is read back before the previous one is
//!   removed; on mismatch it is discarded and the previous profile stays.
//! * Executions through one executor are serialized (one worker per deployment;
//!   the controller adds idempotency keys, cooldowns and rate limits on top).

pub mod config;
pub mod iptables;

use std::sync::{Arc, Mutex};

use phantom_controller::{ActionExecutor, ActionVerifier, ExecError, Verification};
use phantom_domain::policy::{ActionKind, ResolvedAction};
use serde_json::{Value, json};

pub use config::{ExecutorConfig, TargetKind};
pub use iptables::{Applied, CommandRunner, Plan, SystemRunner};

/// Executor and verifier sharing one validated configuration and runner.
pub struct FirewallExecutor<R: CommandRunner> {
    cfg: Arc<ExecutorConfig>,
    runner: Arc<R>,
    /// Shared with the verifier so a read-back never interleaves with an apply.
    lock: Arc<Mutex<()>>,
}

impl<R: CommandRunner> FirewallExecutor<R> {
    pub fn new(cfg: ExecutorConfig, runner: R) -> Self {
        Self {
            cfg: Arc::new(cfg),
            runner: Arc::new(runner),
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// The verifier for the same configuration and runner.
    pub fn verifier(&self) -> FirewallVerifier<R> {
        FirewallVerifier {
            cfg: Arc::clone(&self.cfg),
            runner: Arc::clone(&self.runner),
            lock: Arc::clone(&self.lock),
        }
    }

    fn plan_for(&self, action: &ResolvedAction) -> Result<Plan, ExecError> {
        let ResolvedAction::ApplyFirewallProfile {
            asset_id,
            profile_id,
            profile_version,
        } = action
        else {
            return Err(ExecError(format!(
                "unsupported action {}",
                action.kind().as_str()
            )));
        };
        iptables::plan(&self.cfg, asset_id, profile_id, *profile_version).map_err(ExecError)
    }
}

impl<R: CommandRunner> ActionExecutor for FirewallExecutor<R> {
    fn supports(&self, kind: ActionKind) -> bool {
        kind == ActionKind::ApplyFirewallProfile
    }

    fn execute(&self, action: &ResolvedAction) -> Result<Value, ExecError> {
        let plan = self.plan_for(action)?;
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let applied = iptables::apply_profile(self.runner.as_ref(), &plan).map_err(ExecError)?;
        Ok(json!({
            "asset_id": plan.asset_id,
            "address": plan.address,
            "profile_id": plan.profile_id,
            "profile_version": plan.profile_version,
            "chain": applied.chain,
            "unchanged": applied.unchanged,
            "rules": plan.rules.iter().map(|r| r.join(" ")).collect::<Vec<_>>(),
        }))
    }
}

pub struct FirewallVerifier<R: CommandRunner> {
    cfg: Arc<ExecutorConfig>,
    runner: Arc<R>,
    lock: Arc<Mutex<()>>,
}

impl<R: CommandRunner> ActionVerifier for FirewallVerifier<R> {
    fn supports(&self, kind: ActionKind) -> bool {
        kind == ActionKind::ApplyFirewallProfile
    }

    /// Reads the live rules back. `Confirmed` only if the active chain holds exactly
    /// the planned rules and both dispatch jumps exist.
    fn verify(&self, action: &ResolvedAction, receipt: &Value) -> Verification {
        let ResolvedAction::ApplyFirewallProfile {
            asset_id,
            profile_id,
            profile_version,
        } = action
        else {
            return Verification::Unknown(json!({"error": "unsupported action"}));
        };
        let plan = match iptables::plan(&self.cfg, asset_id, profile_id, *profile_version) {
            Ok(p) => p,
            Err(e) => return Verification::Unknown(json!({"error": e})),
        };
        let Some(chain) = receipt.get("chain").and_then(Value::as_str) else {
            return Verification::Unknown(json!({"error": "receipt has no chain"}));
        };
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        iptables::verify(self.runner.as_ref(), &plan, chain)
    }
}
