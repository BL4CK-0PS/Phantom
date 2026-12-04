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
    let registry = Executors::default();
    let shutdown = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            error!("cannot listen for shutdown signal: {e}");
        }
    };
    runner::run(pool, sources, registry, cfg.interval, shutdown).await;
    ExitCode::SUCCESS
}
