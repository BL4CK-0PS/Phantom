//! Finds evidence links between events using explicit shared identifiers.
//!
//! Rules (architecture §5.4): never link on a shared IP address alone, and never on
//! time proximity alone. Every link records its method, confidence and limitations.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, Utc};
use phantom_domain::investigation::CorrelationMethod;
use phantom_domain::{CanonicalEvent, EventType};
use serde::{Deserialize, Serialize};

/// Base confidence per method. Initial values: validate against scenarios before
/// presenting them as calibrated (architecture §5.6).
pub fn base_confidence(method: CorrelationMethod) -> f64 {
    match method {
        CorrelationMethod::SameCommand => 0.98,
        CorrelationMethod::SameSession => 0.95,
        CorrelationMethod::CommunityId => 0.90,
        CorrelationMethod::DestinationTimeWindow => 0.50,
    }
}

pub const DESTINATION_WINDOW_LIMITATION: &str =
    "matched on destination address, port and a time window; no source port or flow ID confirms it";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorrelationConfig {
    /// Max time between two records with the same Community ID.
    pub community_id_window: Duration,
    /// Max time between two records matched on destination only.
    pub destination_window: Duration,
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        Self { community_id_window: Duration::hours(1), destination_window: Duration::seconds(5) }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateLink {
    pub from_event_id: String,
    pub to_event_id: String,
    pub method: CorrelationMethod,
    pub confidence: f64,
    pub interval_start: DateTime<Utc>,
    pub interval_end: DateTime<Utc>,
    pub supporting_event_ids: Vec<String>,
    pub limitations: Option<String>,
}

/// Links every event in `new_events` to related events in `new_events` and `existing`.
/// Links among `existing` events are assumed to exist already and are not repeated.
/// When several methods match a pair, only the strongest is kept.
pub fn find_links(
    new_events: &[CanonicalEvent],
    existing: &[CanonicalEvent],
    cfg: &CorrelationConfig,
) -> Vec<CandidateLink> {
    let mut all: Vec<&CanonicalEvent> = new_events.iter().chain(existing.iter()).collect();
    all.sort_by(|a, b| a.id.cmp(&b.id));
    all.dedup_by(|a, b| a.id == b.id);

    let by_command = index(&all, |e| e.command_id.clone());
    let by_session = index(&all, |e| e.session_id.as_ref().map(|s| format!("{}\u{1f}{s}", e.source.sensor)));
    let by_community = index(&all, |e| e.community_id().map(str::to_owned));
    let by_destination = index(&all, |e| {
        let n = e.network.as_ref()?;
        Some(format!("{}\u{1f}{}", n.dst_ip.as_ref()?, n.dst_port?))
    });

    // Strongest method per unordered pair.
    let mut best: BTreeMap<(String, String), CandidateLink> = BTreeMap::new();
    let mut offer = |a: &CanonicalEvent, b: &CanonicalEvent, method: CorrelationMethod| {
        if a.id == b.id {
            return;
        }
        let key = ordered(&a.id, &b.id);
        let confidence = base_confidence(method);
        if best.get(&key).is_some_and(|l| l.confidence >= confidence) {
            return;
        }
        let (start, end) = if a.timestamp <= b.timestamp { (a.timestamp, b.timestamp) } else { (b.timestamp, a.timestamp) };
        best.insert(
            key.clone(),
            CandidateLink {
                from_event_id: key.0,
                to_event_id: key.1,
                method,
                confidence,
                interval_start: start,
                interval_end: end,
                supporting_event_ids: vec![a.id.clone(), b.id.clone()],
                limitations: (method == CorrelationMethod::DestinationTimeWindow)
                    .then(|| DESTINATION_WINDOW_LIMITATION.to_owned()),
            },
        );
    };

    for ev in new_events {
        if let Some(cmd) = &ev.command_id {
            for other in by_command.get(cmd).into_iter().flatten() {
                offer(ev, other, CorrelationMethod::SameCommand);
            }
        }
        if let Some(session) = &ev.session_id {
            let key = format!("{}\u{1f}{session}", ev.source.sensor);
            for other in by_session.get(&key).into_iter().flatten() {
                offer(ev, other, CorrelationMethod::SameSession);
            }
        }
        if let Some(cid) = ev.community_id() {
            for other in by_community.get(cid).into_iter().flatten() {
                if within(ev.timestamp, other.timestamp, cfg.community_id_window) {
                    offer(ev, other, CorrelationMethod::CommunityId);
                }
            }
        }
        if let Some(net) = &ev.network
            && let (Some(ip), Some(port)) = (&net.dst_ip, net.dst_port)
        {
            let key = format!("{ip}\u{1f}{port}");
            for other in by_destination.get(&key).into_iter().flatten() {
                if destination_match(ev, other, cfg) {
                    offer(ev, other, CorrelationMethod::DestinationTimeWindow);
                }
            }
        }
    }

    best.into_values().collect()
}

/// Destination-only matching is allowed only across different sensors, when the
/// protocols agree, inside the window, and when one side is an outbound attempt or
/// a firewall block: the case it exists for (architecture §5.4 worked example).
fn destination_match(a: &CanonicalEvent, b: &CanonicalEvent, cfg: &CorrelationConfig) -> bool {
    if a.source.sensor == b.source.sensor {
        return false;
    }
    let anchors = [EventType::NetworkAttempt, EventType::FirewallBlock];
    if !anchors.contains(&a.event_type) && !anchors.contains(&b.event_type) {
        return false;
    }
    let proto = |e: &CanonicalEvent| e.network.as_ref().and_then(|n| n.proto.as_deref()).map(str::to_ascii_lowercase);
    if let (Some(pa), Some(pb)) = (proto(a), proto(b))
        && pa != pb
    {
        return false;
    }
    within(a.timestamp, b.timestamp, cfg.destination_window)
}

fn within(a: DateTime<Utc>, b: DateTime<Utc>, window: Duration) -> bool {
    (a - b).abs() <= window
}

fn ordered(a: &str, b: &str) -> (String, String) {
    if a <= b { (a.to_owned(), b.to_owned()) } else { (b.to_owned(), a.to_owned()) }
}

fn index<'a, F>(events: &[&'a CanonicalEvent], key: F) -> HashMap<String, Vec<&'a CanonicalEvent>>
where
    F: Fn(&CanonicalEvent) -> Option<String>,
{
    let mut map: HashMap<String, Vec<&'a CanonicalEvent>> = HashMap::new();
    for e in events {
        if let Some(k) = key(e) {
            map.entry(k).or_default().push(e);
        }
    }
    map
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use phantom_domain::{EventSource, NetworkInfo, Provenance, SensorKind};
    use serde_json::Map;

    pub fn ev(id: &str, sensor: SensorKind, event_type: EventType, secs: i64) -> CanonicalEvent {
        let ts = DateTime::from_timestamp(1_796_364_000 + secs, 0).unwrap_or_default();
        CanonicalEvent {
            id: id.into(),
            schema_version: "1.0".into(),
            timestamp: ts,
            source_time_raw: ts.to_rfc3339(),
            ingested_at: ts,
            source: EventSource { sensor, sensor_id: format!("{sensor}-01") },
            event_type,
            evidence_type: event_type.required_evidence_type(),
            asset_id: None,
            session_id: None,
            command_id: None,
            network: None,
            process: None,
            rule: None,
            data: Map::new(),
            quality: Map::new(),
            provenance: Provenance {
                raw_event_ref: format!("raw_{id}"),
                adapter_version: "test".into(),
                source_file: None,
                source_offset: None,
                dedup_key: format!("k_{id}"),
            },
        }
    }

    pub fn with_dst(mut e: CanonicalEvent, ip: &str, port: u16) -> CanonicalEvent {
        let mut n = e.network.take().unwrap_or_default();
        n.dst_ip = Some(ip.into());
        n.dst_port = Some(port);
        n.proto = Some("tcp".into());
        e.network = Some(n);
        e
    }

    pub fn with_cid(mut e: CanonicalEvent, cid: &str) -> CanonicalEvent {
        let mut n = e.network.take().unwrap_or_default();
        n.community_id = Some(cid.into());
        e.network = Some(n);
        e
    }

    fn methods(links: &[CandidateLink]) -> Vec<(String, String, CorrelationMethod)> {
        links.iter().map(|l| (l.from_event_id.clone(), l.to_event_id.clone(), l.method)).collect()
    }

    #[test]
    fn same_session_links_within_one_sensor_only() {
        let mut a = ev("a", SensorKind::Blackspider, EventType::CommandObservation, 0);
        let mut b = ev("b", SensorKind::Blackspider, EventType::CommandObservation, 10);
        let mut c = ev("c", SensorKind::Zeek, EventType::ProtocolRecord, 10);
        a.session_id = Some("s1".into());
        b.session_id = Some("s1".into());
        c.session_id = Some("s1".into()); // same text, different sensor: unrelated
        let links = find_links(&[a, b, c], &[], &CorrelationConfig::default());
        assert_eq!(methods(&links), vec![("a".into(), "b".into(), CorrelationMethod::SameSession)]);
    }

    #[test]
    fn unrelated_sessions_are_not_linked() {
        let mut a = ev("a", SensorKind::Blackspider, EventType::CommandObservation, 0);
        let mut b = ev("b", SensorKind::Blackspider, EventType::CommandObservation, 1);
        a.session_id = Some("s1".into());
        b.session_id = Some("s2".into());
        assert!(find_links(&[a, b], &[], &CorrelationConfig::default()).is_empty());
    }

    #[test]
    fn shared_ip_alone_never_links() {
        let mut a = ev("a", SensorKind::Suricata, EventType::IdsAlert, 0);
        let mut b = ev("b", SensorKind::Zeek, EventType::NetworkFlow, 1);
        a.network = Some(NetworkInfo { src_ip: Some("198.51.100.7".into()), ..Default::default() });
        b.network = Some(NetworkInfo { src_ip: Some("198.51.100.7".into()), ..Default::default() });
        assert!(find_links(&[a, b], &[], &CorrelationConfig::default()).is_empty());
    }

    #[test]
    fn community_id_links_across_sensors_inside_window() {
        let a = with_cid(ev("a", SensorKind::Suricata, EventType::IdsAlert, 0), "1:abc=");
        let b = with_cid(ev("b", SensorKind::Zeek, EventType::NetworkFlow, 30), "1:abc=");
        let late = with_cid(ev("c", SensorKind::Zeek, EventType::NetworkFlow, 3 * 3600), "1:abc=");
        let links = find_links(&[a, b, late], &[], &CorrelationConfig::default());
        assert_eq!(methods(&links), vec![("a".into(), "b".into(), CorrelationMethod::CommunityId)]);
    }

    #[test]
    fn destination_window_link_is_weak_and_labeled() {
        let attempt = with_dst(ev("a", SensorKind::Blackspider, EventType::NetworkAttempt, 0), "198.51.100.7", 443);
        let flow = with_dst(ev("b", SensorKind::Suricata, EventType::NetworkFlow, 2), "198.51.100.7", 443);
        let links = find_links(&[attempt], &[flow], &CorrelationConfig::default());
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].method, CorrelationMethod::DestinationTimeWindow);
        assert!(links[0].confidence < 0.6);
        assert!(links[0].limitations.is_some());
    }

    #[test]
    fn destination_match_needs_an_anchor_event_and_the_window() {
        // Two flows to the same destination from different sensors: no attempt/block anchor.
        let a = with_dst(ev("a", SensorKind::Suricata, EventType::NetworkFlow, 0), "198.51.100.7", 443);
        let b = with_dst(ev("b", SensorKind::Zeek, EventType::NetworkFlow, 1), "198.51.100.7", 443);
        assert!(find_links(&[a, b], &[], &CorrelationConfig::default()).is_empty());
        // Anchor present but outside the 5 s window.
        let c = with_dst(ev("c", SensorKind::Blackspider, EventType::NetworkAttempt, 0), "198.51.100.7", 443);
        let d = with_dst(ev("d", SensorKind::Suricata, EventType::NetworkFlow, 60), "198.51.100.7", 443);
        assert!(find_links(&[c, d], &[], &CorrelationConfig::default()).is_empty());
    }

    #[test]
    fn strongest_method_wins_for_a_pair() {
        let mut a = ev("a", SensorKind::Blackspider, EventType::CommandObservation, 0);
        let mut b = ev("b", SensorKind::Blackspider, EventType::CommandCompleted, 1);
        a.session_id = Some("s1".into());
        b.session_id = Some("s1".into());
        a.command_id = Some("s1-c1".into());
        b.command_id = Some("s1-c1".into());
        let links = find_links(&[a, b], &[], &CorrelationConfig::default());
        assert_eq!(methods(&links), vec![("a".into(), "b".into(), CorrelationMethod::SameCommand)]);
    }

    #[test]
    fn existing_pairs_are_not_relinked() {
        let mut a = ev("a", SensorKind::Blackspider, EventType::CommandObservation, 0);
        let mut b = ev("b", SensorKind::Blackspider, EventType::CommandObservation, 1);
        a.session_id = Some("s1".into());
        b.session_id = Some("s1".into());
        assert!(find_links(&[], &[a, b], &CorrelationConfig::default()).is_empty());
    }
}
