//! Deterministic risk rules and a separate confidence estimate (architecture §5.6).
//!
//! R = Σ wᵢ·eᵢ, where eᵢ is the number of *distinct* pieces of evidence a rule
//! matched, capped per rule. The weights are an initial, uncalibrated model:
//! validate them against repeatable scenarios before presenting scores as meaningful.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use phantom_domain::ids::{new_id, RISK};
use phantom_domain::investigation::EvidenceLink;
use phantom_domain::risk::{ConfidenceTier, RiskAssessment, RiskLevel, RuleContribution};
use phantom_domain::{CanonicalEvent, EventType, EvidenceType};

pub const RULES_VERSION: &str = "risk-rules-0.1.0";

struct Rule {
    id: &'static str,
    description: &'static str,
    weight: f64,
    cap: usize,
    /// Distinct-evidence key if the event matches, so copies count once.
    key: fn(&CanonicalEvent) -> Option<String>,
}

const RULES: &[Rule] = &[
    Rule {
        id: "R-AUTH-SUCCESS",
        description: "Successful login to a decoy",
        weight: 10.0,
        cap: 1,
        key: |e| {
            (e.event_type == EventType::AuthAttempt
                && e.data.get("auth_result").and_then(|v| v.as_str()) == Some("success"))
            .then(|| e.session_id.clone().unwrap_or_else(|| e.id.clone()))
        },
    },
    Rule {
        id: "R-COMMANDS",
        description: "Commands executed in a decoy (up to 5 counted)",
        weight: 2.0,
        cap: 5,
        key: |e| {
            (e.event_type == EventType::CommandObservation)
                .then(|| e.command_id.clone().unwrap_or_else(|| e.provenance.dedup_key.clone()))
        },
    },
    Rule {
        id: "R-OUTBOUND",
        description: "Outbound connection attempted from the lab (blocked or not)",
        weight: 15.0,
        cap: 1,
        key: |e| {
            matches!(e.event_type, EventType::NetworkAttempt | EventType::FirewallBlock).then(|| destination(e))
        },
    },
    Rule {
        id: "R-IDS",
        description: "Network signature alerts (distinct signatures, up to 3)",
        weight: 5.0,
        cap: 3,
        key: |e| (e.event_type == EventType::IdsAlert).then(|| rule_key(e)),
    },
    Rule {
        id: "R-DETECTION",
        description: "Sensor behavioral detections (distinct rules, up to 3)",
        weight: 10.0,
        cap: 3,
        key: |e| (e.event_type == EventType::BehaviorDetection).then(|| rule_key(e)),
    },
    Rule {
        id: "R-RUNTIME",
        description: "Container runtime alerts (distinct rules, up to 2)",
        weight: 20.0,
        cap: 2,
        key: |e| (e.event_type == EventType::RuntimeAlert).then(|| rule_key(e)),
    },
    Rule {
        id: "R-FIM",
        description: "Decoy file created, changed or deleted (distinct paths, up to 2)",
        weight: 15.0,
        cap: 2,
        key: |e| {
            (e.event_type == EventType::FileIntegrityChange).then(|| {
                e.data.get("path").and_then(|v| v.as_str()).map_or_else(|| e.id.clone(), str::to_owned)
            })
        },
    },
    Rule {
        id: "R-HOST-ALERT",
        description: "Host log alerts (distinct rules, up to 3)",
        weight: 3.0,
        cap: 3,
        key: |e| (e.event_type == EventType::HostAlert).then(|| rule_key(e)),
    },
];

fn destination(e: &CanonicalEvent) -> String {
    e.network
        .as_ref()
        .and_then(|n| Some(format!("{}:{}", n.dst_ip.as_deref()?, n.dst_port.map_or_else(|| "*".into(), |p| p.to_string()))))
        .unwrap_or_else(|| e.id.clone())
}

fn rule_key(e: &CanonicalEvent) -> String {
    e.rule
        .as_ref()
        .and_then(|r| r.id.clone().or_else(|| r.name.clone()))
        .unwrap_or_else(|| e.id.clone())
}

pub fn level_for(score: f64) -> RiskLevel {
    if score >= 80.0 {
        RiskLevel::Critical
    } else if score >= 45.0 {
        RiskLevel::High
    } else if score >= 20.0 {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    }
}

/// Assesses one investigation. Predicted events never contribute to risk.
pub fn assess(investigation_id: &str, events: &[CanonicalEvent], links: &[EvidenceLink], now: DateTime<Utc>) -> RiskAssessment {
    let counted: Vec<&CanonicalEvent> = events.iter().filter(|e| e.evidence_type != EvidenceType::Predicted).collect();

    let mut contributions = Vec::new();
    let mut contributing_events: BTreeSet<&str> = BTreeSet::new();
    for rule in RULES {
        let mut by_key: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for e in &counted {
            if let Some(k) = (rule.key)(e) {
                by_key.entry(k).or_default().push(&e.id);
            }
        }
        if by_key.is_empty() {
            continue;
        }
        let evidence_value = by_key.len().min(rule.cap) as f64;
        let mut ids: Vec<String> = by_key.values().flatten().map(|s| (*s).to_owned()).collect();
        ids.sort();
        ids.dedup();
        contributing_events.extend(by_key.values().flatten().copied());
        contributions.push(RuleContribution {
            rule_id: rule.id.into(),
            description: rule.description.into(),
            weight: rule.weight,
            evidence_value,
            points: rule.weight * evidence_value,
            event_ids: ids,
        });
    }

    let score: f64 = contributions.iter().map(|c| c.points).sum();
    let contributing: Vec<&CanonicalEvent> =
        counted.iter().copied().filter(|e| contributing_events.contains(e.id.as_str())).collect();
    let (confidence, confidence_factors) = confidence(&contributing, links);

    RiskAssessment {
        id: new_id(RISK),
        investigation_id: investigation_id.to_owned(),
        score,
        level: level_for(score),
        confidence,
        confidence_tier: ConfidenceTier::from_value(confidence),
        rules_version: RULES_VERSION.into(),
        contributions,
        confidence_factors,
        assessed_at: now,
    }
}

/// Confidence reflects how strong and complete the evidence is, not how bad it is.
fn confidence(contributing: &[&CanonicalEvent], links: &[EvidenceLink]) -> (f64, Vec<String>) {
    if contributing.is_empty() {
        return (0.05, vec!["no evidence matched any risk rule".into()]);
    }
    let mut factors = Vec::new();
    let sensors: BTreeSet<_> = contributing.iter().map(|e| e.source.sensor).collect();
    let mut c = 0.55;
    factors.push(format!("base 0.55 for evidence from {}", join(&sensors)));

    let extra = (sensors.len().saturating_sub(1)).min(2) as f64 * 0.15;
    if extra > 0.0 {
        c += extra;
        factors.push(format!("+{extra:.2} for {} independent sensor kinds", sensors.len()));
    }
    if links.iter().any(|l| l.method.is_strong()) {
        c += 0.05;
        factors.push("+0.05 for at least one link on an explicit shared identifier".into());
    }
    if contributing.iter().any(|e| e.has_quality_flags()) {
        c -= 0.10;
        factors.push("-0.10 because some evidence is degraded (truncated or dropped data)".into());
    }
    // Two decimals: the factors above are stated to two decimals, and float sums
    // like 0.55 + 0.15 + 0.05 would otherwise show as 0.7500000000000001.
    let c = (c.clamp(0.05, 0.95) * 100.0).round() / 100.0;
    (c, factors)
}

fn join<T: std::fmt::Display>(items: &BTreeSet<T>) -> String {
    items.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_domain::{EventSource, NetworkInfo, Provenance, RuleInfo, SensorKind};
    use serde_json::{json, Map};

    fn ev(id: &str, sensor: SensorKind, t: EventType) -> CanonicalEvent {
        let now = Utc::now();
        CanonicalEvent {
            id: id.into(),
            schema_version: "1.0".into(),
            timestamp: now,
            source_time_raw: now.to_rfc3339(),
            ingested_at: now,
            source: EventSource { sensor, sensor_id: format!("{sensor}-01") },
            event_type: t,
            evidence_type: t.required_evidence_type(),
            asset_id: None,
            session_id: Some("s1".into()),
            command_id: None,
            network: None,
            process: None,
            rule: None,
            data: Map::new(),
            quality: Map::new(),
            provenance: Provenance {
                raw_event_ref: "raw".into(),
                adapter_version: "t".into(),
                source_file: None,
                source_offset: None,
                dedup_key: format!("k_{id}"),
            },
        }
    }

    fn outbound(id: &str, sensor: SensorKind, t: EventType) -> CanonicalEvent {
        let mut e = ev(id, sensor, t);
        e.network = Some(NetworkInfo { dst_ip: Some("198.51.100.7".into()), dst_port: Some(443), ..Default::default() });
        e
    }

    fn points(a: &RiskAssessment, rule: &str) -> f64 {
        a.contributions.iter().find(|c| c.rule_id == rule).map_or(0.0, |c| c.points)
    }

    #[test]
    fn predictions_never_add_risk() {
        let a = assess("inv", &[ev("p1", SensorKind::Blackspider, EventType::TacticPrediction)], &[], Utc::now());
        assert_eq!(a.score, 0.0);
        assert_eq!(a.level, RiskLevel::Low);
        assert!(a.contributions.is_empty());
    }

    #[test]
    fn same_outbound_seen_by_two_sensors_counts_once() {
        let events = [
            outbound("a", SensorKind::Blackspider, EventType::NetworkAttempt),
            outbound("b", SensorKind::Wazuh, EventType::FirewallBlock),
        ];
        let a = assess("inv", &events, &[], Utc::now());
        assert_eq!(points(&a, "R-OUTBOUND"), 15.0);
        let c = a.contributions.iter().find(|c| c.rule_id == "R-OUTBOUND").expect("rule");
        assert_eq!(c.event_ids, vec!["a".to_string(), "b".to_string()], "both events shown as support");
    }

    #[test]
    fn caps_limit_repeated_evidence() {
        let events: Vec<_> = (0..20)
            .map(|i| {
                let mut e = ev(&format!("c{i}"), SensorKind::Blackspider, EventType::CommandObservation);
                e.command_id = Some(format!("cmd{i}"));
                e
            })
            .collect();
        let a = assess("inv", &events, &[], Utc::now());
        assert_eq!(points(&a, "R-COMMANDS"), 10.0);
    }

    #[test]
    fn distinct_rules_count_separately_for_ids() {
        let mk = |id: &str, sig: &str| {
            let mut e = ev(id, SensorKind::Suricata, EventType::IdsAlert);
            e.rule = Some(RuleInfo { id: Some(sig.into()), ..Default::default() });
            e
        };
        let a = assess("inv", &[mk("a", "1000001"), mk("b", "1000001"), mk("c", "1000002")], &[], Utc::now());
        assert_eq!(points(&a, "R-IDS"), 10.0);
    }

    #[test]
    fn successful_login_matters_failed_does_not() {
        let mut ok = ev("ok", SensorKind::Blackspider, EventType::AuthAttempt);
        ok.data.insert("auth_result".into(), json!("success"));
        let mut bad = ev("bad", SensorKind::Blackspider, EventType::AuthAttempt);
        bad.data.insert("auth_result".into(), json!("failed"));
        assert_eq!(points(&assess("i", &[bad.clone()], &[], Utc::now()), "R-AUTH-SUCCESS"), 0.0);
        assert_eq!(points(&assess("i", &[ok, bad], &[], Utc::now()), "R-AUTH-SUCCESS"), 10.0);
    }

    #[test]
    fn confidence_is_separate_and_grows_with_independent_sensors() {
        let one = assess("i", &[outbound("a", SensorKind::Blackspider, EventType::NetworkAttempt)], &[], Utc::now());
        let mut ids = ev("b", SensorKind::Suricata, EventType::IdsAlert);
        ids.rule = Some(RuleInfo { id: Some("1".into()), ..Default::default() });
        let two = assess("i", &[outbound("a", SensorKind::Blackspider, EventType::NetworkAttempt), ids], &[], Utc::now());
        assert!(two.confidence > one.confidence);
        assert!(two.score > one.score);
        assert!(!two.confidence_factors.is_empty());
    }

    #[test]
    fn degraded_evidence_lowers_confidence() {
        let clean = outbound("a", SensorKind::Blackspider, EventType::NetworkAttempt);
        let mut degraded = clean.clone();
        degraded.quality.insert("trace_truncated".into(), json!(true));
        let c1 = assess("i", &[clean], &[], Utc::now()).confidence;
        let c2 = assess("i", &[degraded], &[], Utc::now()).confidence;
        assert!(c2 < c1);
    }

    #[test]
    fn no_evidence_means_minimal_confidence() {
        let a = assess("i", &[], &[], Utc::now());
        assert_eq!(a.confidence_tier, ConfidenceTier::Tentative);
        assert_eq!(a.rules_version, RULES_VERSION);
    }

    #[test]
    fn confidence_has_no_float_noise() {
        let mut ids = ev("b", SensorKind::Suricata, EventType::IdsAlert);
        ids.rule = Some(RuleInfo { id: Some("1".into()), ..Default::default() });
        let link = EvidenceLink {
            id: "l".into(),
            investigation_id: "i".into(),
            from_kind: phantom_domain::investigation::NodeKind::Event,
            from_id: "a".into(),
            to_kind: phantom_domain::investigation::NodeKind::Event,
            to_id: "b".into(),
            relation: phantom_domain::investigation::Relation::CorrelatedWith,
            method: phantom_domain::investigation::CorrelationMethod::SameSession,
            confidence: 0.95,
            supporting_event_ids: vec![],
            interval_start: Utc::now(),
            interval_end: Utc::now(),
            limitations: None,
            created_at: Utc::now(),
        };
        let a = assess("i", &[outbound("a", SensorKind::Blackspider, EventType::NetworkAttempt), ids], &[link], Utc::now());
        assert_eq!(a.confidence, 0.75);
    }

    #[test]
    fn level_thresholds() {
        assert_eq!(level_for(0.0), RiskLevel::Low);
        assert_eq!(level_for(20.0), RiskLevel::Medium);
        assert_eq!(level_for(45.0), RiskLevel::High);
        assert_eq!(level_for(80.0), RiskLevel::Critical);
    }
}
