use chrono::{DateTime, TimeZone, Utc};
use phantom_arkime::*;
use serde_json::Value;
use std::collections::HashMap;

fn cfg() -> ArkimeConfig {
    ArkimeConfig::new("https://arkime.lab.example:8005").expect("test value")
}

fn sessions() -> Vec<Value> {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/arkime/sessions.jsonl"
    );
    std::fs::read_to_string(p)
        .expect("test value")
        .lines()
        .map(|l| serde_json::from_str(l).expect("test value"))
        .collect()
}

fn ts(v: &Value, k: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(v[k].as_str().expect("test value"))
        .expect("test value")
        .with_timezone(&Utc)
}

#[test]
fn fixture_flows_produce_expected_refs_and_links() {
    let fixtures = sessions();
    assert_eq!(fixtures.len(), 3);
    for f in fixtures {
        let cid = f["community_id"].as_str().expect("test value");
        let r = pcap_ref_for_event(&cfg(), cid, ts(&f, "timestamp")).expect("test value");
        assert_eq!(
            r.start_time
                .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            f["expected_start_time"].as_str().expect("test value"),
            "{}",
            f["case"]
        );
        assert_eq!(
            r.end_time
                .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            f["expected_end_time"].as_str().expect("test value"),
            "{}",
            f["case"]
        );
        assert_eq!(
            link_for_ref(&cfg(), &r).expect("test value"),
            f["expected_link"].as_str().expect("test value"),
            "{}",
            f["case"]
        );
    }
}

#[test]
fn community_id_special_characters_are_encoded() {
    let start = Utc
        .with_ymd_and_hms(2026, 12, 4, 6, 0, 0)
        .single()
        .expect("test value");
    let link =
        session_link(&cfg(), "1:qG/effpXYgLKM3jpCGURsnt9fpM=", start, start).expect("test value");
    assert!(
        link.contains("communityId%20%3D%3D%20%221%3AqG%2FeffpXYgLKM3jpCGURsnt9fpM%3D%22"),
        "{link}"
    );
    assert!(!link.contains(' ') && !link.contains('"'));
    assert!(link.ends_with("&startTime=1796364000&stopTime=1796364000"));
}

#[test]
fn invalid_community_ids_rejected() {
    let t = Utc::now();
    for bad in [
        "",
        "1:",
        "2:qG/effpXYgLKM3jpCGURsnt9fpM=",
        "1:qG/effpXYgLKM3jpCGURsnt9fpM",
        "1:qG/effpXYgLKM3jpCGURsnt9f==",
        "1:qG/effpXYgLKM3jpCGURsnt9fp\"=",
        "1:\" || true || \"aaaaaaaaaaaaa=",
        "S1 OR 1=1",
    ] {
        assert!(
            matches!(
                session_link(&cfg(), bad, t, t),
                Err(LinkError::InvalidCommunityId(_))
            ),
            "{bad:?}"
        );
        assert!(pcap_ref_for_event(&cfg(), bad, t).is_err(), "{bad:?}");
    }
}

#[test]
fn time_range_rules() {
    let cid = "1:qG/effpXYgLKM3jpCGURsnt9fpM=";
    let t = Utc
        .with_ymd_and_hms(2026, 12, 4, 6, 0, 0)
        .single()
        .expect("test value");
    assert!(matches!(
        session_link(&cfg(), cid, t, t - chrono::Duration::seconds(1)),
        Err(LinkError::InvalidRange(_))
    ));
    assert!(session_link(&cfg(), cid, t, t + chrono::Duration::days(8)).is_err());
    // Sub-second end rounds up so the range is covered.
    let link =
        session_link(&cfg(), cid, t, t + chrono::Duration::milliseconds(1500)).expect("test value");
    assert!(link.ends_with("&stopTime=1796364002"), "{link}");
    let bad_ref = PcapRef {
        community_id: cid.into(),
        // A reversed range (types now rule out unparsable times).
        start_time: t + chrono::Duration::seconds(10),
        end_time: t,
        arkime_node: None,
    };
    assert!(link_for_ref(&cfg(), &bad_ref).is_err());
}

#[test]
fn base_url_validation() {
    for bad in [
        "",
        "ftp://a.example",
        "https://user:pw@a.example",
        "https://a.example/?token=abc",
        "https://a.example/#x",
        "javascript:alert(1)",
        "not a url",
    ] {
        assert!(ArkimeConfig::new(bad).is_err(), "{bad:?}");
    }
    // Path prefixes (reverse proxy) are kept; a trailing slash is not doubled.
    let c = ArkimeConfig::new("https://proxy.lab.example/arkime/").expect("test value");
    let t = Utc
        .with_ymd_and_hms(2026, 12, 4, 6, 0, 0)
        .single()
        .expect("test value");
    assert!(
        session_link(&c, "1:qG/effpXYgLKM3jpCGURsnt9fpM=", t, t)
            .expect("test value")
            .starts_with("https://proxy.lab.example/arkime/sessions?expression=")
    );
}

#[test]
fn config_from_env() {
    let env = |pairs: &[(&str, &str)]| {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| m.get(k).cloned()
    };
    assert_eq!(
        ArkimeConfig::from_lookup(env(&[])).expect_err("test value"),
        LinkError::MissingConfig(ENV_BASE_URL)
    );
    let c = ArkimeConfig::from_lookup(env(&[
        (ENV_BASE_URL, "http://192.0.2.5:8005"),
        (ENV_WINDOW_SECS, "30"),
        (ENV_NODE, "lab-vm"),
    ]))
    .expect("test value");
    assert_eq!(
        (c.window.num_seconds(), c.node.as_deref()),
        (30, Some("lab-vm"))
    );
    assert!(
        ArkimeConfig::from_lookup(env(&[
            (ENV_BASE_URL, "http://a.example"),
            (ENV_WINDOW_SECS, "0")
        ]))
        .is_err()
    );
    assert!(
        ArkimeConfig::from_lookup(env(&[
            (ENV_BASE_URL, "http://a.example"),
            (ENV_NODE, "a b")
        ]))
        .is_err()
    );
}

#[test]
fn availability_is_an_expectation_never_a_promise() {
    let t0 = Utc
        .with_ymd_and_hms(2026, 12, 4, 6, 0, 0)
        .single()
        .expect("t");
    let cid = "1:LQU9qZlK+B5F3KDmev6m5PMibrg=";
    let mut c = cfg();
    let r = pcap_ref_for_event(&c, cid, t0).expect("ref");
    // Window still open.
    assert_eq!(availability(&c, &r, t0), RefAvailability::Pending);
    // No retention stated: cannot tell.
    let later = t0 + chrono::Duration::days(30);
    assert_eq!(availability(&c, &r, later), RefAvailability::Unknown);
    assert_eq!(
        RefAvailability::Unknown.note(),
        "packets may not be available"
    );
    // With a stated retention of 7 days.
    c.retention = Some(chrono::Duration::days(7));
    assert_eq!(
        availability(&c, &r, t0 + chrono::Duration::days(1)),
        RefAvailability::Retained
    );
    assert_eq!(
        availability(&c, &r, t0 + chrono::Duration::days(8)),
        RefAvailability::PossiblyExpired
    );
}

#[test]
fn retention_setting_is_validated() {
    let env = |v: &'static str| {
        move |k: &str| match k {
            ENV_BASE_URL => Some("http://192.0.2.20:8005".to_owned()),
            ENV_RETENTION_HOURS => Some(v.to_owned()),
            _ => None,
        }
    };
    assert_eq!(
        ArkimeConfig::from_lookup(env("168")).expect("ok").retention,
        Some(chrono::Duration::hours(168))
    );
    for bad in ["0", "-1", "1h", "999999"] {
        assert!(ArkimeConfig::from_lookup(env(bad)).is_err(), "{bad}");
    }
}
