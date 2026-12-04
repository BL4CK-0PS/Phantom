//! PHANTOM REST and WebSocket API. See `docs/reference/api.md`.

pub mod auth;
pub mod config;
pub mod error;
pub mod extract;
pub mod routes;
pub mod security;
pub mod ws;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use axum_login::AuthManagerLayerBuilder;
use phantom_api_contracts::{Notification, API_PREFIX};
use phantom_storage::PgPool;
use tokio::sync::broadcast;
use tower_http::trace::TraceLayer;
use tower_sessions::cookie::SameSite;
use tower_sessions::{Expiry, SessionManagerLayer, SessionStore};

use crate::auth::{AuthSession, Backend};
use crate::error::ApiError;
use crate::security::LoginLimiter;

pub const SESSION_COOKIE: &str = "phantom_session";
/// Request bodies above this are refused; no endpoint needs more.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub limiter: Arc<LoginLimiter>,
    pub notifications: broadcast::Sender<Notification>,
    pub allowed_origin: Option<Arc<str>>,
}

impl AppState {
    pub fn new(pool: PgPool, allowed_origin: Option<String>) -> Self {
        let (notifications, _) = broadcast::channel(1024);
        Self {
            pool,
            // 5 failed sign-ins per username per 15 minutes.
            limiter: Arc::new(LoginLimiter::new(5, Duration::from_secs(15 * 60))),
            notifications,
            allowed_origin: allowed_origin.map(Arc::from),
        }
    }
}

pub fn router<S>(state: AppState, store: S, secure_cookie: bool) -> Router
where
    S: SessionStore + Clone,
{
    let sessions = SessionManagerLayer::new(store)
        .with_name(SESSION_COOKIE)
        .with_secure(secure_cookie)
        .with_http_only(true)
        .with_same_site(SameSite::Strict)
        .with_expiry(Expiry::OnInactivity(time::Duration::hours(8)));
    let auth = AuthManagerLayerBuilder::new(Backend::new(state.pool.clone()), sessions).build();

    let api = routes::public()
        .merge(routes::protected().route_layer(middleware::from_fn(require_login)))
        .layer(middleware::from_fn(security::require_csrf_header));

    Router::new()
        .nest(API_PREFIX, api)
        .route("/healthz", get(health))
        .fallback(not_found)
        .layer(auth)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn(security::security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Rejects requests without a valid session before any handler or parser runs.
async fn require_login(auth: AuthSession, req: Request, next: Next) -> Response {
    if auth.user().await.is_none() {
        return ApiError::unauthorized().into_response();
    }
    next.run(req).await
}

async fn health(State(st): State<AppState>) -> StatusCode {
    match sqlx::query("SELECT 1").execute(&st.pool).await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn not_found() -> ApiError {
    ApiError::not_found("route")
}
