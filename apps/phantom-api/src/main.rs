//! `phantom-api [serve]` runs the server.
//! `phantom-api create-user <username> <analyst|admin>` reads the password from stdin.

use std::io::BufRead;
use std::process::ExitCode;
use std::time::Duration;

use chrono::Utc;
use phantom_api::auth::{hash_password, valid_username, MIN_PASSWORD_LEN};
use phantom_api::{config, router, ws, AppState};
use phantom_api_contracts::Role;
use phantom_controller::audit::{action, record};
use phantom_storage::{control, users, PgPool};
use serde_json::json;
use tower_sessions::ExpiredDeletion;
use tower_sessions_sqlx_store::PostgresStore;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage: phantom-api [serve]\n       phantom-api create-user <username> <analyst|admin>   (password on stdin)";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,tower_http=info")))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match config::from_env() {
        Ok(c) => c,
        Err(e) => {
            error!("configuration: {e}");
            return ExitCode::FAILURE;
        }
    };
    let pool = match phantom_storage::connect(&cfg.database_url, 10).await {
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

    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["serve"] => serve(pool, cfg).await,
        ["create-user", username, role] => create_user(&pool, username, role).await,
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(pool: PgPool, cfg: config::ApiConfig) -> Result<(), String> {
    let store = PostgresStore::new(pool.clone());
    store.migrate().await.map_err(|e| format!("session store: {e}"))?;
    let cleanup = store.clone();
    tokio::spawn(async move {
        if let Err(e) = cleanup.continuously_delete_expired(Duration::from_secs(60)).await {
            warn!(error = %e, "expired-session cleanup stopped");
        }
    });

    let state = AppState::new(pool.clone(), cfg.allowed_origin.clone());
    tokio::spawn(ws::pump(pool, state.notifications.clone(), Duration::from_millis(500)));
    if !cfg.secure_cookie {
        warn!("PHANTOM_INSECURE_COOKIE=1: session cookies are sent over plain HTTP");
    }

    let app = router(state, store, cfg.secure_cookie);
    let listener = tokio::net::TcpListener::bind(cfg.bind).await.map_err(|e| format!("bind {}: {e}", cfg.bind))?;
    info!(addr = %cfg.bind, "phantom-api listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| format!("server: {e}"))
}

async fn create_user(pool: &PgPool, username: &str, role: &str) -> Result<(), String> {
    if !valid_username(username) {
        return Err("username must be 1-64 characters of letters, digits, '.', '_' or '-'".into());
    }
    let role = Role::parse(role).ok_or("role must be analyst or admin")?;
    let mut password = String::new();
    std::io::stdin().lock().read_line(&mut password).map_err(|e| format!("reading password: {e}"))?;
    let password = password.trim_end_matches(['\r', '\n']);
    if password.chars().count() < MIN_PASSWORD_LEN || password.len() > 1024 {
        return Err(format!("password must be at least {MIN_PASSWORD_LEN} characters"));
    }
    let hash = hash_password(password).map_err(|e| e.to_string())?;
    let id = users::create(pool, username, &hash, role, Utc::now()).await.map_err(|e| e.to_string())?;
    let audit = record("cli", action::USER_CREATED, &id, json!({ "username": username, "role": role.as_str() }), Utc::now());
    control::audit(pool, &audit).await.map_err(|e| e.to_string())?;
    info!(%id, %username, role = role.as_str(), "user created");
    Ok(())
}
