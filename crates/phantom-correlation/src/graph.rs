//! Builds the typed investigation graph (architecture §5.5) from stored events and links.

use std::collections::BTreeMap;

use phantom_domain::investigation::{EvidenceLink, NodeKind, Relation};
use phantom_domain::{CanonicalEvent, EventType, EvidenceType};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    /// Set for event nodes, so the UI can render evidence type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_type: Option<EvidenceType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_type: Option<EventType>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relation: Relation,
    /// `structural` for edges implied by event fields; a correlation method otherwise.
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub supporting_event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitations: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InvestigationGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

pub fn build_graph(events: &[CanonicalEvent], links: &[EvidenceLink]) -> InvestigationGraph {
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges: Vec<GraphEdge> = Vec::new();

    let structural = |source: &str, target: &str, relation: Relation, event_id: &str, edges: &mut Vec<GraphEdge>| {
        edges.push(GraphEdge {
            id: format!("{source}->{target}:{}", relation.as_str()),
            source: source.to_owned(),
            target: target.to_owned(),
            relation,
            method: "structural".into(),
            confidence: None,
            supporting_event_ids: vec![event_id.to_owned()],
            limitations: None,
        });
    };

    for e in events {
        nodes.insert(
            e.id.clone(),
            GraphNode {
                id: e.id.clone(),
                kind: NodeKind::Event,
                label: event_label(e),
                evidence_type: Some(e.evidence_type),
                event_type: Some(e.event_type),
            },
        );

        let sensor_node = format!("sensor:{}", e.source.sensor_id);
        nodes.entry(sensor_node.clone()).or_insert_with(|| GraphNode {
            id: sensor_node.clone(),
            kind: NodeKind::Sensor,
            label: format!("{} ({})", e.source.sensor_id, e.source.sensor),
            evidence_type: None,
            event_type: None,
        });
        structural(&e.id, &sensor_node, Relation::ObservedBy, &e.id, &mut edges);

        let session_node = e.session_id.as_ref().map(|s| format!("session:{}:{s}", e.source.sensor));
        if let (Some(node_id), Some(session)) = (&session_node, &e.session_id) {
            nodes.entry(node_id.clone()).or_insert_with(|| GraphNode {
                id: node_id.clone(),
                kind: NodeKind::Session,
                label: format!("session {session}"),
                evidence_type: None,
                event_type: None,
            });
            let relation = if e.evidence_type == EvidenceType::Predicted { Relation::Predicts } else { Relation::BelongsTo };
            structural(&e.id, node_id, relation, &e.id, &mut edges);
        }

        if let Some(asset) = &e.asset_id {
            let asset_node = format!("asset:{asset}");
            nodes.entry(asset_node.clone()).or_insert_with(|| GraphNode {
                id: asset_node.clone(),
                kind: NodeKind::Asset,
                label: asset.clone(),
                evidence_type: None,
                event_type: None,
            });
            match &session_node {
                Some(s) => structural(s, &asset_node, Relation::InteractedWith, &e.id, &mut edges),
                None => structural(&e.id, &asset_node, Relation::AssociatedWith, &e.id, &mut edges),
            }
        }
    }

    for l in links {
        edges.push(GraphEdge {
            id: l.id.clone(),
            source: l.from_id.clone(),
            target: l.to_id.clone(),
            relation: l.relation,
            method: l.method.as_str().to_owned(),
            confidence: Some(l.confidence),
            supporting_event_ids: l.supporting_event_ids.clone(),
            limitations: l.limitations.clone(),
        });
    }

    // Structural edges repeat for every event in a session; keep one per id.
    edges.sort_by(|a, b| a.id.cmp(&b.id));
    edges.dedup_by(|a, b| {
        if a.id == b.id {
            for id in a.supporting_event_ids.drain(..) {
                if !b.supporting_event_ids.contains(&id) {
                    b.supporting_event_ids.push(id);
                }
            }
            true
        } else {
            false
        }
    });

    InvestigationGraph { nodes: nodes.into_values().collect(), edges }
}

fn event_label(e: &CanonicalEvent) -> String {
    let detail = e
        .rule
        .as_ref()
        .and_then(|r| r.name.clone())
        .or_else(|| e.data.get("command").and_then(|v| v.as_str()).map(str::to_owned))
        .or_else(|| {
            let n = e.network.as_ref()?;
            Some(format!("{}:{}", n.dst_ip.as_deref()?, n.dst_port?))
        });
    match detail {
        Some(d) => format!("{}: {d}", e.event_type),
        None => e.event_type.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::links::tests::ev;
    use chrono::Utc;
    use phantom_domain::investigation::CorrelationMethod;
    use phantom_domain::SensorKind;

    #[test]
    fn graph_has_sensor_session_and_correlation_edges() {
        let mut a = ev("a", SensorKind::Blackspider, EventType::CommandObservation, 0);
        let mut b = ev("b", SensorKind::Blackspider, EventType::TacticPrediction, 1);
        a.session_id = Some("s1".into());
        b.session_id = Some("s1".into());
        a.asset_id = Some("ast_decoy".into());
        let link = EvidenceLink {
            id: "lnk_1".into(),
            investigation_id: "inv_1".into(),
            from_kind: NodeKind::Event,
            from_id: "a".into(),
            to_kind: NodeKind::Event,
            to_id: "b".into(),
            relation: Relation::CorrelatedWith,
            method: CorrelationMethod::SameSession,
            confidence: 0.95,
            supporting_event_ids: vec!["a".into(), "b".into()],
            interval_start: Utc::now(),
            interval_end: Utc::now(),
            limitations: None,
            created_at: Utc::now(),
        };
        let g = build_graph(&[a, b], &[link]);

        let kinds: Vec<NodeKind> = g.nodes.iter().map(|n| n.kind).collect();
        assert!(kinds.contains(&NodeKind::Sensor));
        assert!(kinds.contains(&NodeKind::Session));
        assert!(kinds.contains(&NodeKind::Asset));

        let rel = |r: Relation| g.edges.iter().filter(|e| e.relation == r).count();
        assert_eq!(rel(Relation::ObservedBy), 2);
        assert_eq!(rel(Relation::BelongsTo), 1);
        assert_eq!(rel(Relation::Predicts), 1, "prediction must use PREDICTS, not BELONGS_TO");
        assert_eq!(rel(Relation::InteractedWith), 1);
        let corr = g.edges.iter().find(|e| e.relation == Relation::CorrelatedWith).expect("link edge");
        assert_eq!(corr.method, "same_session");
        assert_eq!(corr.confidence, Some(0.95));
    }
}
