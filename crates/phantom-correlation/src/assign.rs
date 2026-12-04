//! Decides which investigation each event belongs to.
//!
//! - A sensor session starts (or continues) one investigation.
//! - A few high-signal event types start an investigation on their own.
//! - Links pull *unassigned* events into an investigation.
//! - Two existing investigations are never merged automatically; a link between
//!   them is reported, not stored, so an analyst can decide.

use std::collections::{BTreeMap, HashMap};

use phantom_domain::{CanonicalEvent, EventType};
use serde::{Deserialize, Serialize};

use crate::links::CandidateLink;

/// Event types that start an investigation even without a session.
pub const STANDALONE_SEEDS: &[EventType] = &[
    EventType::RuntimeAlert,
    EventType::FileIntegrityChange,
    EventType::IdsAlert,
    EventType::BehaviorDetection,
];

/// Where an event goes: an existing investigation, or a new one identified by its seed key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Target {
    Existing(String),
    New(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewInvestigation {
    pub seed_key: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub target: Target,
    pub event_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AssignmentPlan {
    pub new_investigations: Vec<NewInvestigation>,
    pub attachments: Vec<Attachment>,
    /// Links whose two events end up in the same investigation.
    pub links: Vec<(Target, CandidateLink)>,
    /// Links between events of different investigations: reported, not stored.
    pub cross_investigation_links: Vec<CandidateLink>,
}

/// The seed key a session-bearing event belongs to.
pub fn session_seed_key(e: &CanonicalEvent) -> Option<String> {
    e.session_id.as_ref().map(|s| format!("session:{}:{s}", e.source.sensor))
}

/// Plans investigation membership for `new_events`.
///
/// * `existing` — older events that may link to new ones (assigned or not).
/// * `membership` — current investigation of each already-assigned event.
/// * `open_by_seed` — open investigations by seed key.
pub fn plan_assignments(
    new_events: &[CanonicalEvent],
    existing: &[CanonicalEvent],
    links: &[CandidateLink],
    membership: &HashMap<String, String>,
    open_by_seed: &HashMap<String, String>,
) -> AssignmentPlan {
    let mut events: BTreeMap<&str, &CanonicalEvent> = BTreeMap::new();
    for e in existing.iter().chain(new_events.iter()) {
        events.insert(e.id.as_str(), e);
    }
    let mut ordered_new: Vec<&CanonicalEvent> = new_events.iter().collect();
    ordered_new.sort_by(|a, b| (a.timestamp, &a.id).cmp(&(b.timestamp, &b.id)));

    let mut assigned: HashMap<String, Target> =
        membership.iter().map(|(ev, inv)| (ev.clone(), Target::Existing(inv.clone()))).collect();
    let mut plan = AssignmentPlan::default();
    let mut titles: BTreeMap<String, String> = BTreeMap::new();

    let resolve_seed = |key: String, title: String, plan_titles: &mut BTreeMap<String, String>| -> Target {
        match open_by_seed.get(&key) {
            Some(inv) => Target::Existing(inv.clone()),
            None => {
                plan_titles.entry(key.clone()).or_insert(title);
                Target::New(key)
            }
        }
    };

    // 1. Sessions.
    for e in &ordered_new {
        if assigned.contains_key(&e.id) {
            continue;
        }
        if let Some(key) = session_seed_key(e) {
            let title = format!(
                "{} session {}",
                e.source.sensor,
                e.session_id.as_deref().unwrap_or_default()
            );
            let target = resolve_seed(key, title, &mut titles);
            plan.attachments.push(Attachment { target: target.clone(), event_id: e.id.clone(), reason: "session".into() });
            assigned.insert(e.id.clone(), target);
        }
    }

    // 2. Links, then standalone seeds, then links again until nothing changes.
    loop {
        let mut changed = propagate(links, &events, &mut assigned, &mut plan);
        for e in &ordered_new {
            if assigned.contains_key(&e.id) || !STANDALONE_SEEDS.contains(&e.event_type) {
                continue;
            }
            let title = format!("{} from {}", e.event_type, e.source.sensor_id);
            let target = resolve_seed(format!("event:{}", e.id), title, &mut titles);
            plan.attachments.push(Attachment { target: target.clone(), event_id: e.id.clone(), reason: "standalone seed".into() });
            assigned.insert(e.id.clone(), target);
            changed = true;
            // One seed per pass so linked events join it before the next seed is considered.
            break;
        }
        if !changed {
            break;
        }
    }

    // 3. Keep links whose ends share an investigation.
    for link in links {
        match (assigned.get(&link.from_event_id), assigned.get(&link.to_event_id)) {
            (Some(a), Some(b)) if a == b => plan.links.push((a.clone(), link.clone())),
            (Some(_), Some(_)) => plan.cross_investigation_links.push(link.clone()),
            _ => {}
        }
    }

    plan.new_investigations = titles
        .into_iter()
        .map(|(seed_key, title)| NewInvestigation { seed_key, title })
        .collect();
    plan
}

/// Attaches unassigned events reachable over links. Returns whether anything changed.
fn propagate(
    links: &[CandidateLink],
    events: &BTreeMap<&str, &CanonicalEvent>,
    assigned: &mut HashMap<String, Target>,
    plan: &mut AssignmentPlan,
) -> bool {
    let mut changed_any = false;
    loop {
        let mut changed = false;
        for link in links {
            let (a, b) = (&link.from_event_id, &link.to_event_id);
            let pair = (assigned.get(a).cloned(), assigned.get(b).cloned());
            let (target, joiner) = match pair {
                (Some(t), None) => (t, b),
                (None, Some(t)) => (t, a),
                _ => continue,
            };
            if !events.contains_key(joiner.as_str()) {
                continue;
            }
            plan.attachments.push(Attachment {
                target: target.clone(),
                event_id: joiner.clone(),
                reason: format!("linked by {}", link.method.as_str()),
            });
            assigned.insert(joiner.clone(), target);
            changed = true;
        }
        if !changed {
            return changed_any;
        }
        changed_any = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::links::tests::{ev, with_cid, with_dst};
    use crate::links::{find_links, CorrelationConfig};
    use phantom_domain::SensorKind;

    fn session_ev(id: &str, session: &str, secs: i64) -> CanonicalEvent {
        let mut e = ev(id, SensorKind::Blackspider, EventType::CommandObservation, secs);
        e.session_id = Some(session.into());
        e
    }

    fn plan(new: &[CanonicalEvent], existing: &[CanonicalEvent], membership: &HashMap<String, String>, open: &HashMap<String, String>) -> AssignmentPlan {
        let links = find_links(new, existing, &CorrelationConfig::default());
        plan_assignments(new, existing, &links, membership, open)
    }

    fn target_of<'a>(p: &'a AssignmentPlan, id: &str) -> Option<&'a Target> {
        p.attachments.iter().find(|a| a.event_id == id).map(|a| &a.target)
    }

    #[test]
    fn new_session_creates_one_investigation() {
        let p = plan(&[session_ev("a", "s1", 0), session_ev("b", "s1", 1)], &[], &HashMap::new(), &HashMap::new());
        assert_eq!(p.new_investigations.len(), 1);
        assert_eq!(p.new_investigations[0].seed_key, "session:blackspider:s1");
        assert_eq!(target_of(&p, "a"), target_of(&p, "b"));
        assert_eq!(p.links.len(), 1);
    }

    #[test]
    fn known_session_reuses_open_investigation() {
        let open = HashMap::from([("session:blackspider:s1".to_string(), "inv_1".to_string())]);
        let p = plan(&[session_ev("a", "s1", 0)], &[], &HashMap::new(), &open);
        assert!(p.new_investigations.is_empty());
        assert_eq!(target_of(&p, "a"), Some(&Target::Existing("inv_1".into())));
    }

    #[test]
    fn two_sessions_stay_separate() {
        let p = plan(&[session_ev("a", "s1", 0), session_ev("b", "s2", 0)], &[], &HashMap::new(), &HashMap::new());
        assert_eq!(p.new_investigations.len(), 2);
        assert_ne!(target_of(&p, "a"), target_of(&p, "b"));
    }

    #[test]
    fn worked_example_pulls_network_evidence_into_the_session() {
        // BlackSpider attempt -> (destination window) -> Suricata flow -> (community id) -> Zeek conn
        let mut attempt = with_dst(ev("a", SensorKind::Blackspider, EventType::NetworkAttempt, 0), "198.51.100.7", 443);
        attempt.session_id = Some("s1".into());
        let flow = with_cid(with_dst(ev("b", SensorKind::Suricata, EventType::NetworkFlow, 1), "198.51.100.7", 443), "1:x=");
        let conn = with_cid(ev("c", SensorKind::Zeek, EventType::NetworkFlow, 2), "1:x=");
        let p = plan(&[attempt, flow, conn], &[], &HashMap::new(), &HashMap::new());
        assert_eq!(p.new_investigations.len(), 1);
        let t = target_of(&p, "a");
        assert_eq!(target_of(&p, "b"), t);
        assert_eq!(target_of(&p, "c"), t);
        assert_eq!(p.links.len(), 2);
    }

    #[test]
    fn existing_investigations_are_never_merged() {
        // Events a and b are already in different investigations but share a Community ID.
        let a = with_cid(ev("a", SensorKind::Suricata, EventType::IdsAlert, 0), "1:y=");
        let b = with_cid(ev("b", SensorKind::Zeek, EventType::NetworkFlow, 1), "1:y=");
        let membership = HashMap::from([("a".to_string(), "inv_1".to_string()), ("b".to_string(), "inv_2".to_string())]);
        let p = plan(&[b], &[a], &membership, &HashMap::new());
        assert!(p.links.is_empty());
        assert_eq!(p.cross_investigation_links.len(), 1);
        assert!(p.attachments.is_empty());
    }

    #[test]
    fn plain_flow_without_links_stays_unassigned() {
        let flow = ev("f", SensorKind::Zeek, EventType::NetworkFlow, 0);
        let p = plan(&[flow], &[], &HashMap::new(), &HashMap::new());
        assert!(p.attachments.is_empty());
        assert!(p.new_investigations.is_empty());
    }

    #[test]
    fn standalone_alert_seeds_and_pulls_linked_flow() {
        let alert = with_cid(ev("a", SensorKind::Falco, EventType::RuntimeAlert, 0), "1:z=");
        let flow = with_cid(ev("b", SensorKind::Zeek, EventType::NetworkFlow, 1), "1:z=");
        let p = plan(&[alert, flow], &[], &HashMap::new(), &HashMap::new());
        assert_eq!(p.new_investigations.len(), 1);
        assert_eq!(target_of(&p, "a"), target_of(&p, "b"));
    }

    #[test]
    fn late_event_attaches_an_older_unassigned_one() {
        let old_flow = with_dst(ev("old", SensorKind::Suricata, EventType::NetworkFlow, 0), "198.51.100.7", 443);
        let mut attempt = with_dst(ev("new", SensorKind::Blackspider, EventType::NetworkAttempt, 1), "198.51.100.7", 443);
        attempt.session_id = Some("s1".into());
        let p = plan(&[attempt], &[old_flow], &HashMap::new(), &HashMap::new());
        assert_eq!(target_of(&p, "old"), target_of(&p, "new"));
    }
}
