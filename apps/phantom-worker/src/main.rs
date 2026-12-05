use std::process::ExitCode;

use phantom_worker::actions::Executors;
use phantom_worker::{config, runner};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let cfg = match config::from_env() {
        Ok(c) => c,
        Err(e) => {
            error!("configuration: {e}");
            return ExitCode::FAILURE;
        }
    };
    let pool = match phantom_storage::connect(&cfg.database_url, 5).await {
        Ok(p) => p,
        Err(e) => {
            error!("database: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = phantom_storage::migrate(&pool).await {
        error!("migrations: {e}");
        return ExitCode::FAILURE;
    }
    if cfg.sources.is_empty() {
        warn!("PHANTOM_SOURCES is empty: correlation, risk and policies run, but nothing is ingested");
    }
    for s in &cfg.sources {
        info!(sensor = %s.sensor_id, kind = %s.kind, path = %s.path.display(), "source configured");
    }

    let sources = runner::build_sources(cfg.sources);
    // Firewall and decoy executors are registered here once their owners provide them.
    let mut registry = Executors::default();
    // REVIEW(Kishanth): Dharshan's firewall executor, opt-in. Unset = no executor
    // (unchanged behaviour). Set but invalid = refuse to start, never run unconfigured.
    if let Ok(path) = std::env::var(phantom_firewall_executor::config::ENV_CONFIG) {
        match phantom_firewall_executor::ExecutorConfig::load(std::path::Path::new(&path)) {
            Ok(cfg) => {
                // Two lists must agree until decision D5 names one source of truth:
                // a profile the controller approves (database) but the executor lacks
                // (file) would always fail at execution time. Say so now.
                match phantom_storage::control::firewall_profile_keys(&pool).await {
                    Ok(approved) => {
                        for (id, version) in cfg.missing_from_config(&approved) {
                            warn!(profile = %id, version, config = %path, "approved firewall profile is not in the executor config; executions of it will fail");
                        }
                    }
                    Err(e) => warn!("cannot read firewall_profiles for the executor consistency check: {e}"),
                }
                for id in cfg.missing_required_profiles() {
                    warn!(profile = id, config = %path, "required firewall profile is not defined in the executor config");
                }
                let exec = phantom_firewall_executor::FirewallExecutor::new(cfg, phantom_firewall_executor::SystemRunner::default());
                registry.verifiers.push(std::sync::Arc::new(exec.verifier()));
                registry.executors.push(std::sync::Arc::new(exec));
                info!(config = %path, "firewall executor registered (apply_firewall_profile)");
            }
            Err(e) => {
                error!("firewall executor: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    // Opt-in osquery controller verifier. Registered after FirewallVerifier so
    // FirewallVerifier retains primary ownership of ApplyFirewallProfile when enabled,
    // while osquery verifies decoy/process actions and firewall profiles if requested.
    if let Ok(path) = std::env::var(phantom_sensor_osquery::verify::ENV_VERIFIER_CONFIG) {
        match phantom_sensor_osquery::OsqueryVerifierConfig::load(std::path::Path::new(&path)) {
            Ok(vcfg) => {
                let verifier = phantom_sensor_osquery::OsqueryVerifier::new(
                    vcfg,
                    phantom_sensor_osquery::SystemOsqueryRunner::default(),
                );
                registry.verifiers.push(std::sync::Arc::new(verifier));
                info!(config = %path, "osquery verifier registered");
            }
            Err(e) => {
                error!("osquery verifier: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    // REVIEW(Kishanth): MISP enrichment and Arkime references (Dharshan), opt-in by env.
    let intel = match phantom_worker::intel::IntelState::from_env() {
        Ok(i) => {
            info!(misp = i.misp_enabled(), arkime = i.arkime_enabled(), "intelligence context");
            i
        }
        Err(e) => {
            error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let shutdown = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            error!("cannot listen for shutdown signal: {e}");
        }
    };
    runner::run(pool, sources, registry, intel, cfg.interval, shutdown).await;
    ExitCode::SUCCESS
}
