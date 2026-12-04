//! HTTP tests for `phantom-api`. The first group needs no database: requests are
//! refused before any query runs. The `#[ignore]` group needs
//! `PHANTOM_TEST_DATABASE_URL` (see crates/phantom-storage/tests/db.rs) and creates
//! its own database per test.

use std::collections::HashMap;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::Router;
use chrono::Utc;
use http_body_util::BodyExt;
use phantom_api::auth::hash_password;
use phantom_api::{router, AppState};
use phantom_api_contracts::mock::sample_events;
use phantom_api_contracts::{Role, CSRF_HEADER};
use phantom_correlation::{find_links, plan_assignments, CorrelationConfig};
use phantom_domain::{CanonicalEvent, SensorKind};
use phantom_storage::ingest::{IngestBatch, RawEventInsert, SensorRegistration, StoredCursor};
use phantom_storage::{events, ingest, investigations, users, PgPool};
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions};
use tower::ServiceExt;

// Helpers --------------------------------------------------------------------------

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let res = app.clone().oneshot(req).await.expect("router is infallible");
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, body)
}

fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::get(path);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).expect("request")
}

fn post(path: &str, body: &Value, cookie: Option<&str>, csrf: bool) -> Request<Body> {
    let mut b = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    if csrf {
        b = b.header(CSRF_HEADER, "1");
    }
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::from(body.to_string())).expect("request")
}

/// A router whose database is never reached; a query would fail fast.
fn offline_app() -> Router {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(500))
        .connect_lazy("postgres://nobody@127.0.0.1:1/none")
        .expect("lazy pool");
    router(AppState::new(pool, None), tower_sessions::MemoryStore::default(), true)
}

// No database ----------------------------------------------------------------------

#[tokio::test]
async fn unauthenticated_request_gets_json_401_with_security_headers() {
    let (status, headers, body) = call(&offline_app(), get("/api/v1/me", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "unauthorized");
    assert_eq!(headers.get("x-content-type-options").and_then(|v| v.to_str().ok()), Some("nosniff"));
    assert_eq!(headers.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()), Some("no-store"));
}

#[tokio::test]
async fn every_protected_route_requires_a_session() {
    let app = offline_app();
    for path in [
        "/api/v1/dashboard/overview",
        "/api/v1/events",
        "/api/v1/events/evt_1",
        "/api/v1/investigations",
        "/api/v1/investigations/inv_1/graph",
        "/api/v1/policies",
        "/api/v1/actions",
        "/api/v1/environment",
        "/api/v1/audit",
        "/api/v1/notifications",
        "/api/v1/ws",
        "/api/v1/reports",
    ] {
        let (status, _, body) = call(&app, get(path, None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["error"]["code"], "unauthorized", "{path}");
    }
}

#[tokio::test]
async fn state_change_without_csrf_header_is_refused() {
    let body = json!({"username": "ana", "password": "x"});
    let (status, _, body) = call(&offline_app(), post("/api/v1/auth/login", &body, None, false)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "csrf_header_missing");
}

#[tokio::test]
async fn unknown_route_is_json_404() {
    let (status, _, body) = call(&offline_app(), get("/api/v1/nope", None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn oversized_body_is_refused() {
    let big = json!({"username": "ana", "password": "x".repeat(100 * 1024)});
    let (status, _, _) = call(&offline_app(), post("/api/v1/auth/login", &big, None, true)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn malformed_login_body_is_json_400() {
    let req = Request::post("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header(CSRF_HEADER, "1")
        .body(Body::from("{not json"))
        .expect("request");
    let (status, _, body) = call(&offline_app(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "bad_request");
}

// With a database ------------------------------------------------------------------

async fn fresh_db() -> PgPool {
    let url = std::env::var("PHANTOM_TEST_DATABASE_URL").expect("set PHANTOM_TEST_DATABASE_URL to run DB tests");
    let opts: PgConnectOptions = url.parse().expect("valid URL");
    let mut admin = opts.connect().await.expect("connect");
    // Generated name, not input: safe to format into DDL.
    let name = phantom_domain::ids::new_id("phantom_test").to_ascii_lowercase();
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut admin).await.expect("create db");
    let pool = PgPool::connect_with(opts.database(&name)).await.expect("connect test db");
    phantom_storage::migrate(&pool).await.expect("migrate");
    pool
}

async fn online_app(pool: &PgPool) -> Router {
    let store = tower_sessions_sqlx_store::PostgresStore::new(pool.clone());
    store.migrate().await.expect("session store");
    router(AppState::new(pool.clone(), None), store, true)
}

/// Ingests and correlates the worked example as the worker would; returns the
/// investigation ID.
async fn seed_investigation(pool: &PgPool) -> String {
    let mut by_sensor: HashMap<(String, SensorKind), Vec<CanonicalEvent>> = HashMap::new();
    for e in sample_events() {
        by_sensor.entry((e.source.sensor_id.clone(), e.source.sensor)).or_default().push(e);
    }
    for ((sensor_id, kind), group) in by_sensor {
        let raws = group
            .iter()
            .map(|e| RawEventInsert {
                id: e.provenance.raw_event_ref.clone(),
                source_offset: e.provenance.source_offset.unwrap_or(0),
                payload: json!({"id": e.id}),
                payload_sha256: format!("sha-{}", e.id),
                quarantine_reason: None,
            })
            .collect();
        let batch = IngestBatch {
            source_file: format!("/logs/{sensor_id}.jsonl"),
            cursor: StoredCursor { file_identity: "id".into(), byte_offset: 100 },
            raws,
            events: group,
        };
        let sensor = SensorRegistration { id: &sensor_id, kind, adapter_version: "0.1.0" };
        ingest::commit_batch(pool, sensor, &batch, Utc::now()).await.expect("ingest");
    }

    let new = events::uncorrelated(pool, 500).await.expect("queue");
    let links = find_links(&new, &[], &CorrelationConfig::default());
    let seeds: Vec<String> = new
        .iter()
        .flat_map(|e| {
            let mut v = vec![format!("event:{}", e.id)];
            v.extend(phantom_correlation::assign::session_seed_key(e));
            v
        })
        .collect();
    let open = investigations::open_by_seed(pool, &seeds).await.expect("open");
    let plan = plan_assignments(&new, &[], &links, &HashMap::new(), &open);
    let processed: Vec<String> = new.iter().map(|e| e.id.clone()).collect();
    investigations::apply_plan(pool, &plan, &processed, Utc::now()).await.expect("apply");

    let inv = investigations::list(pool, None, None, 1).await.expect("list").items.remove(0).id;
    let evs = investigations::events(pool, &inv, 100).await.expect("events");
    let stored = investigations::links(pool, &inv).await.expect("links");
    investigations::save_risk(pool, &phantom_risk::assess(&inv, &evs, &stored, Utc::now())).await.expect("risk");
    inv
}

/// Returns the status, the session cookie (`name=value`) on success, and the body.
async fn login(app: &Router, username: &str, password: &str) -> (StatusCode, Option<String>, Value, HeaderMap) {
    let req = post("/api/v1/auth/login", &json!({"username": username, "password": password}), None, true);
    let (status, headers, body) = call(app, req).await;
    let cookie = headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .map(str::to_owned)
        .filter(|_| status == StatusCode::OK);
    (status, cookie, body, headers)
}

const ADMIN_PW: &str = "admin-password-for-tests";
const ANALYST_PW: &str = "analyst-password-for-tests";

async fn add_user(pool: &PgPool, name: &str, pw: &str, role: Role) {
    users::create(pool, name, &hash_password(pw).expect("hash"), role, Utc::now()).await.expect("user");
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn login_rbac_and_read_endpoints() {
    let pool = fresh_db().await;
    add_user(&pool, "admin", ADMIN_PW, Role::Admin).await;
    add_user(&pool, "amirtha", ANALYST_PW, Role::Analyst).await;
    let inv = seed_investigation(&pool).await;
    let app = online_app(&pool).await;

    // A wrong password and an unknown user get the same answer.
    let (s1, c1, b1, _) = login(&app, "amirtha", "wrong-password-123").await;
    let (s2, _, b2, _) = login(&app, "nobody", "wrong-password-123").await;
    assert_eq!((s1, s2), (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED));
    assert_eq!(b1, b2);
    assert_eq!(c1, None);

    let (status, analyst, me, headers) = login(&app, "amirtha", ANALYST_PW).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["role"], "analyst");
    let set = headers.get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).unwrap_or_default().to_ascii_lowercase();
    assert!(set.starts_with("phantom_session="), "{set}");
    assert!(set.contains("httponly") && set.contains("secure") && set.contains("samesite=strict"), "{set}");
    let analyst = analyst.expect("cookie");

    let (status, _, body) = call(&app, get("/api/v1/me", Some(&analyst))).await;
    assert_eq!((status, body["username"].as_str()), (StatusCode::OK, Some("amirtha")));

    // Analysts read; only admins write policies or read the audit log.
    let policy = json!({
        "name": "Preserve on medium", "condition": {"min_risk_level": "medium"},
        "action": {"type": "preserve_evidence"}, "cooldown_secs": 60, "max_executions": 3
    });
    let (status, _, body) = call(&app, post("/api/v1/policies", &policy, Some(&analyst), true)).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")));
    let (status, _, _) = call(&app, get("/api/v1/audit", Some(&analyst))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (_, admin, _, _) = login(&app, "admin", ADMIN_PW).await;
    let admin = admin.expect("cookie");
    let (status, _, created) = call(&app, post("/api/v1/policies", &policy, Some(&admin), true)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["version"], 1);
    let unapproved = json!({
        "name": "Isolate", "condition": {"min_risk_level": "high"},
        "action": {"type": "apply_firewall_profile", "target": {"type": "investigation_asset"},
                   "profile_id": "allow-all", "profile_version": 1},
        "cooldown_secs": 60, "max_executions": 3
    });
    let (status, _, body) = call(&app, post("/api/v1/policies", &unapproved, Some(&admin), true)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let shell = json!({"name": "x", "condition": {"min_risk_level": "high"},
                       "action": {"type": "run_shell", "command": "id"}, "cooldown_secs": 0, "max_executions": 1});
    let (status, _, body) = call(&app, post("/api/v1/policies", &shell, Some(&admin), true)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "unknown action types never deserialize: {body}");

    // Investigation reads.
    let (status, _, list) = call(&app, get("/api/v1/investigations?status=open", Some(&analyst))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"][0]["id"], inv.as_str());
    let (status, _, graph) = call(&app, get(&format!("/api/v1/investigations/{inv}/graph"), Some(&analyst))).await;
    assert_eq!(status, StatusCode::OK);
    let edges = graph["edges"].as_array().expect("edges");
    assert!(!edges.is_empty());
    assert!(edges.iter().all(|e| e["method"].is_string() && e["supporting_event_ids"].is_array()));
    let (status, _, risk) = call(&app, get(&format!("/api/v1/investigations/{inv}/risk"), Some(&analyst))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(risk["contributions"].as_array().is_some_and(|c| !c.is_empty()), "{risk}");
    let (status, _, body) = call(&app, get("/api/v1/investigations/inv_missing", Some(&analyst))).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));

    // Input validation.
    for bad in ["/api/v1/events?sensor=nmap", "/api/v1/events?cursor=garbage", "/api/v1/events?bogus=1"] {
        let (status, _, body) = call(&app, get(bad, Some(&analyst))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (status, _, page) = call(&app, get("/api/v1/events?evidence_type=predicted", Some(&analyst))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().map(Vec::len), Some(1));

    let (status, _, report) = call(&app, get("/api/v1/reports", Some(&analyst))).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["investigation"]["id"], inv.as_str());
    assert!(report["events"].as_array().is_some_and(|evs| !evs.is_empty()), "{report}");
    assert!(report["risk"]["score"].as_f64().is_some(), "{report}");
    assert_eq!(report["epistemic_counts"]["predicted"], 1, "{report}");

    let (status, _, missing_report) =
        call(&app, get("/api/v1/reports?investigation_id=inv_missing", Some(&analyst))).await;
    assert_eq!((status, missing_report["error"]["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));

    let (status, _, bad_report_query) = call(&app, get("/api/v1/reports?bogus=1", Some(&analyst))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_report_query}");

    let (status, _, notes) = call(&app, get("/api/v1/notifications?after_seq=0&limit=200", Some(&analyst))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(notes["items"].as_array().is_some_and(|n| n.iter().any(|x| x["type"] == "risk.updated")), "{notes}");

    let (status, _, audit) = call(&app, get("/api/v1/audit", Some(&admin))).await;
    assert_eq!(status, StatusCode::OK);
    let actions: Vec<&str> = audit["items"].as_array().expect("items").iter().filter_map(|a| a["action"].as_str()).collect();
    for expected in ["user.login", "user.login_failed", "policy.created"] {
        assert!(actions.contains(&expected), "missing {expected}: {actions:?}");
    }

    // Logout ends the session on the server, not only in the browser.
    let (status, _, _) = call(&app, post("/api/v1/auth/logout", &json!({}), Some(&analyst), true)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = call(&app, get("/api/v1/me", Some(&analyst))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn repeated_failed_logins_are_throttled() {
    let pool = fresh_db().await;
    add_user(&pool, "amirtha", ANALYST_PW, Role::Analyst).await;
    let app = online_app(&pool).await;
    for _ in 0..5 {
        let (status, _, _, _) = login(&app, "amirtha", "wrong-password-123").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, cookie, body, _) = login(&app, "amirtha", ANALYST_PW).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "even the right password waits out the window");
    assert_eq!(body["error"]["code"], "rate_limited");
    assert_eq!(cookie, None);
}

#[tokio::test]
#[ignore = "needs PHANTOM_TEST_DATABASE_URL"]
async fn disabled_user_cannot_sign_in() {
    let pool = fresh_db().await;
    add_user(&pool, "amirtha", ANALYST_PW, Role::Analyst).await;
    sqlx::query("UPDATE users SET disabled = true WHERE username = $1")
        .bind("amirtha")
        .execute(&pool)
        .await
        .expect("disable");
    let app = online_app(&pool).await;
    let (status, cookie, _, _) = login(&app, "amirtha", ANALYST_PW).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(cookie, None);
}
