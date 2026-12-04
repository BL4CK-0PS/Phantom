//! MISP client tests against a mock transport and hand-written fixtures.
//! No network access; no live MISP needed.

use chrono::{DateTime, TimeZone, Utc};
use phantom_misp::config::ApiKey;
use phantom_misp::*;
use serde_json::Value;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

fn fixture(name: &str) -> String {
    let p = format!(
        "{}/../../tests/fixtures/misp/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

#[derive(Clone, Default)]
struct Mock {
    replies: Arc<Mutex<Vec<Result<HttpReply, TransportError>>>>,
    calls: Arc<Mutex<Vec<(String, String, Value)>>>,
}

impl Mock {
    fn reply(status: u16, body: &str) -> Self {
        let m = Mock::default();
        m.push(Ok(HttpReply {
            status,
            body: body.into(),
            retry_after_secs: None,
        }));
        m
    }
    fn push(&self, r: Result<HttpReply, TransportError>) {
        self.replies.lock().expect("test value").push(r);
    }
    fn calls(&self) -> usize {
        self.calls.lock().expect("test value").len()
    }
}

impl Transport for Mock {
    fn post_json(&self, url: &str, key: &str, body: &Value) -> Result<HttpReply, TransportError> {
        self.calls
            .lock()
            .expect("test value")
            .push((url.into(), key.into(), body.clone()));
        let mut r = self.replies.lock().expect("test value");
        if r.is_empty() {
            Err(TransportError::Other("no reply queued".into()))
        } else {
            r.remove(0)
        }
    }
}

fn cfg() -> MispConfig {
    MispConfig::new(
        "https://misp.lab.example",
        ApiKey::new("test-key-123").expect("test value"),
    )
    .expect("test value")
}

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 4, 6, 0, 0)
        .single()
        .expect("test value")
}

/// Client with a controllable clock (seconds after t0).
fn client(mock: Mock) -> (MispClient<Mock>, Arc<AtomicI64>) {
    let offset = Arc::new(AtomicI64::new(0));
    let o = offset.clone();
    let c = MispClient::with_clock(
        cfg(),
        mock,
        Box::new(move || t0() + chrono::Duration::seconds(o.load(Ordering::SeqCst))),
    );
    (c, offset)
}

fn ip() -> Indicator {
    Indicator::infer("198.51.100.7").expect("test value")
}

#[test]
fn matched_lookup_produces_context_record() {
    let mock = Mock::reply(200, &fixture("restsearch-matched.json"));
    let (c, _) = client(mock.clone());
    let r = c.lookup(&ip()).expect("test value");
    let e = &r.enrichment;
    assert!(e.matched);
    assert_eq!(e.provider, "misp");
    assert_eq!(e.indicator, "198.51.100.7");
    assert_eq!(e.indicator_type, IndicatorType::Ip);
    assert_eq!(
        e.misp_event_ids,
        vec!["121", "88"],
        "only events whose attribute value really matches"
    );
    assert_eq!(
        e.tags,
        vec!["misp:confidence-level=\"usually-confident\"", "tlp:white"]
    );
    assert_eq!(e.looked_up_at.to_rfc3339(), "2026-12-04T06:00:00+00:00");
    assert_eq!(e.expires_at.to_rfc3339(), "2026-12-04T07:00:00+00:00");
    assert_eq!(r.matches.len(), 2, "loose match for 198.51.100.70 dropped");
    assert_eq!(r.matches[0].org.as_deref(), Some("CIRCL"));
    assert_eq!(
        r.matches[1].event_info.as_deref(),
        Some("Scanner list <b>weekly</b>"),
        "kept verbatim; UI must escape"
    );
    assert!(!r.from_cache);

    let calls = mock.calls.lock().expect("test value");
    let (url, key, body) = &calls[0];
    assert_eq!(url, "https://misp.lab.example/attributes/restSearch");
    assert_eq!(key, "test-key-123");
    assert_eq!(
        body,
        &serde_json::json!({"returnFormat":"json","value":"198.51.100.7","limit":20})
    );
}

#[test]
fn enrichment_is_never_evidence() {
    let (c, _) = client(Mock::reply(200, &fixture("restsearch-matched.json")));
    let v =
        serde_json::to_value(c.lookup(&ip()).expect("test value").enrichment).expect("test value");
    for forbidden in [
        "event_type",
        "evidence_type",
        "risk",
        "confidence",
        "score",
        "action",
    ] {
        assert!(
            v.get(forbidden).is_none(),
            "enrichment must not carry {forbidden}"
        );
    }
}

#[test]
fn no_match_and_empty_array_reply() {
    for f in ["restsearch-unmatched.json", "restsearch-empty-array.json"] {
        let (c, _) = client(Mock::reply(200, &fixture(f)));
        let r = c.lookup(&ip()).expect("test value");
        assert!(!r.enrichment.matched, "{f}");
        assert!(r.enrichment.misp_event_ids.is_empty() && r.enrichment.tags.is_empty());
    }
}

#[test]
fn invalid_api_key() {
    for status in [401, 403] {
        let (c, _) = client(Mock::reply(status, &fixture("error-401.json")));
        assert_eq!(
            c.lookup(&ip()).expect_err("test value"),
            MispError::Unauthorized(status)
        );
    }
}

#[test]
fn rate_limited_reports_retry_after() {
    let m = Mock::default();
    m.push(Ok(HttpReply {
        status: 429,
        body: String::new(),
        retry_after_secs: Some(30),
    }));
    let (c, _) = client(m);
    let e = c.lookup(&ip()).expect_err("test value");
    assert_eq!(
        e,
        MispError::RateLimited {
            retry_after_secs: Some(30)
        }
    );
    assert!(e.to_string().contains("retry after 30s"));
}

#[test]
fn timeout_and_unavailable_and_unexpected() {
    let m = Mock::default();
    m.push(Err(TransportError::Timeout));
    let (c, _) = client(m);
    assert_eq!(c.lookup(&ip()).expect_err("test value"), MispError::Timeout);

    let (c, _) = client(Mock::reply(503, "Service Unavailable"));
    assert_eq!(
        c.lookup(&ip()).expect_err("test value"),
        MispError::Unavailable(503)
    );

    let (c, _) = client(Mock::reply(302, ""));
    assert_eq!(
        c.lookup(&ip()).expect_err("test value"),
        MispError::UnexpectedStatus(302)
    );

    let m = Mock::default();
    m.push(Err(TransportError::Connect("refused".into())));
    let (c, _) = client(m);
    assert!(matches!(
        c.lookup(&ip()).expect_err("test value"),
        MispError::Transport(TransportError::Connect(_))
    ));
}

#[test]
fn malformed_replies() {
    for body in [
        fixture("restsearch-malformed.json"),
        "not json".into(),
        "{}".into(),
        r#"{"response":"x"}"#.into(),
        r#"{"response":{"Attribute":[{"event_id":"1"}]}}"#.into(),
        r#"{"response":{"Attribute":[{"value":"198.51.100.7"}]}}"#.into(),
    ] {
        let (c, _) = client(Mock::reply(200, &body));
        assert!(
            matches!(c.lookup(&ip()), Err(MispError::MalformedResponse(_))),
            "{body}"
        );
    }
}

#[test]
fn cache_hits_until_expiry_and_failures_are_not_cached() {
    let m = Mock::default();
    m.push(Err(TransportError::Timeout));
    m.push(Ok(HttpReply {
        status: 200,
        body: fixture("restsearch-matched.json"),
        retry_after_secs: None,
    }));
    m.push(Ok(HttpReply {
        status: 200,
        body: fixture("restsearch-unmatched.json"),
        retry_after_secs: None,
    }));
    let (c, clock) = client(m.clone());

    assert_eq!(c.lookup(&ip()).expect_err("test value"), MispError::Timeout);
    let first = c.lookup(&ip()).expect("test value");
    assert_eq!(m.calls(), 2, "failure was not cached");

    clock.store(3599, Ordering::SeqCst);
    let cached = c.lookup(&ip()).expect("test value");
    assert!(cached.from_cache);
    assert_eq!(
        cached.enrichment.looked_up_at, first.enrichment.looked_up_at,
        "cache keeps the original lookup time"
    );
    assert_eq!(m.calls(), 2);

    clock.store(3600, Ordering::SeqCst);
    let fresh = c.lookup(&ip()).expect("test value");
    assert!(!fresh.from_cache && !fresh.enrichment.matched);
    assert_eq!(m.calls(), 3);
}

#[test]
fn cache_is_per_indicator() {
    let m = Mock::default();
    for _ in 0..2 {
        m.push(Ok(HttpReply {
            status: 200,
            body: fixture("restsearch-unmatched.json"),
            retry_after_secs: None,
        }));
    }
    let (c, _) = client(m.clone());
    c.lookup(&ip()).expect("test value");
    c.lookup(&Indicator::infer("evil.example").expect("test value"))
        .expect("test value");
    assert_eq!(m.calls(), 2);
}
