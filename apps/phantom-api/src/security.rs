//! Request-level defenses: CSRF header, WebSocket origin check, login throttling and
//! response headers.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use phantom_api_contracts::{error_code, CSRF_HEADER};

use crate::error::ApiError;

/// State-changing requests must carry `x-phantom-csrf: 1`. Browsers cannot add a
/// custom header to a cross-site request without a CORS preflight, which this API
/// never approves; together with the `SameSite=Strict` cookie this blocks CSRF.
pub async fn require_csrf_header(req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && req.headers().get(CSRF_HEADER).and_then(|v| v.to_str().ok()) != Some("1") {
        return ApiError::new(StatusCode::FORBIDDEN, error_code::CSRF, format!("missing {CSRF_HEADER}: 1 header"))
            .into_response();
    }
    next.run(req).await
}

pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}

/// WebSocket handshakes are GET requests, so the CSRF header does not apply. The
/// `Origin` must match the `Host` (same origin) or the configured allowed origin.
pub fn origin_allowed(headers: &HeaderMap, allowed_origin: Option<&str>) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true; // Non-browser clients send no Origin; they still need the session cookie.
    };
    if allowed_origin.is_some_and(|a| a.eq_ignore_ascii_case(origin)) {
        return true;
    }
    let origin_host = origin.split_once("://").map(|(_, rest)| rest).unwrap_or(origin);
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    host.is_some_and(|h| h.eq_ignore_ascii_case(origin_host))
}

/// Limits failed logins per username: `max_failures` within `window`.
pub struct LoginLimiter {
    max_failures: usize,
    window: Duration,
    failures: Mutex<HashMap<String, VecDeque<Instant>>>,
}

/// Entries kept before the oldest are dropped, so the map cannot grow without bound.
const MAX_TRACKED_USERNAMES: usize = 10_000;

impl LoginLimiter {
    pub fn new(max_failures: usize, window: Duration) -> Self {
        Self { max_failures, window, failures: Mutex::new(HashMap::new()) }
    }

    fn key(username: &str) -> String {
        username.to_ascii_lowercase()
    }

    pub fn is_blocked(&self, username: &str, now: Instant) -> bool {
        let Ok(mut map) = self.failures.lock() else { return true };
        let key = Self::key(username);
        let Some(q) = map.get_mut(&key) else { return false };
        while q.front().is_some_and(|t| now.duration_since(*t) > self.window) {
            q.pop_front();
        }
        let blocked = q.len() >= self.max_failures;
        if q.is_empty() {
            map.remove(&key);
        }
        blocked
    }

    pub fn record_failure(&self, username: &str, now: Instant) {
        let Ok(mut map) = self.failures.lock() else { return };
        if map.len() >= MAX_TRACKED_USERNAMES && !map.contains_key(&Self::key(username)) {
            map.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) <= self.window));
        }
        map.entry(Self::key(username)).or_default().push_back(now);
    }

    pub fn reset(&self, username: &str) {
        if let Ok(mut map) = self.failures.lock() {
            map.remove(&Self::key(username));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_blocks_after_max_failures_and_expires() {
        let l = LoginLimiter::new(3, Duration::from_secs(60));
        let t = Instant::now();
        for _ in 0..3 {
            assert!(!l.is_blocked("Ana", t));
            l.record_failure("ana", t);
        }
        assert!(l.is_blocked("ANA", t), "case-insensitive");
        assert!(!l.is_blocked("ana", t + Duration::from_secs(61)), "window expired");
    }

    #[test]
    fn limiter_reset_clears_failures() {
        let l = LoginLimiter::new(1, Duration::from_secs(60));
        let t = Instant::now();
        l.record_failure("ana", t);
        assert!(l.is_blocked("ana", t));
        l.reset("ana");
        assert!(!l.is_blocked("ana", t));
    }

    fn headers(origin: Option<&str>, host: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_str(host).expect("host"));
        if let Some(o) = origin {
            h.insert(header::ORIGIN, HeaderValue::from_str(o).expect("origin"));
        }
        h
    }

    #[test]
    fn origin_check() {
        assert!(origin_allowed(&headers(Some("http://localhost:8080"), "localhost:8080"), None));
        assert!(!origin_allowed(&headers(Some("https://evil.example"), "localhost:8080"), None));
        assert!(origin_allowed(&headers(Some("http://localhost:5173"), "localhost:8080"), Some("http://localhost:5173")));
        assert!(origin_allowed(&headers(None, "localhost:8080"), None));
    }
}
