//! Investigations and the typed evidence graph (architecture §5.5).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationStatus {
    Open,
    Closed,
}

impl InvestigationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            InvestigationStatus::Open => "open",
            InvestigationStatus::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Investigation {
    pub id: String,
    pub title: String,
    pub status: InvestigationStatus,
    pub preserved: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Graph edge names from architecture §5.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Relation {
    ObservedBy,
    InteractedWith,
    AssociatedWith,
    CorrelatedWith,
    DerivedFrom,
    Predicts,
    BelongsTo,
    TriggeredPolicy,
    ActionedBy,
}

impl Relation {
    pub fn as_str(self) -> &'static str {
        match self {
            Relation::ObservedBy => "OBSERVED_BY",
            Relation::InteractedWith => "INTERACTED_WITH",
            Relation::AssociatedWith => "ASSOCIATED_WITH",
            Relation::CorrelatedWith => "CORRELATED_WITH",
            Relation::DerivedFrom => "DERIVED_FROM",
            Relation::Predicts => "PREDICTS",
            Relation::BelongsTo => "BELONGS_TO",
            Relation::TriggeredPolicy => "TRIGGERED_POLICY",
            Relation::ActionedBy => "ACTIONED_BY",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Event,
    Asset,
    Identity,
    Session,
    Investigation,
    Sensor,
    Policy,
    Action,
}

/// How two events were linked. Each method has a documented base confidence;
/// see `phantom-correlation` for the rules that produce them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationMethod {
    /// Same BlackSpider `command_id`.
    SameCommand,
    /// Same sensor session ID from the same sensor kind.
    SameSession,
    /// Same Community ID flow hash, close in time.
    CommunityId,
    /// Same destination address and port within a short time window. Weak: no source port.
    DestinationTimeWindow,
}

impl CorrelationMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            CorrelationMethod::SameCommand => "same_command",
            CorrelationMethod::SameSession => "same_session",
            CorrelationMethod::CommunityId => "community_id",
            CorrelationMethod::DestinationTimeWindow => "destination_time_window",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            CorrelationMethod::SameCommand,
            CorrelationMethod::SameSession,
            CorrelationMethod::CommunityId,
            CorrelationMethod::DestinationTimeWindow,
        ]
        .into_iter()
        .find(|m| m.as_str() == s)
    }

    /// Strong methods rest on an explicit shared identifier.
    pub fn is_strong(self) -> bool {
        !matches!(self, CorrelationMethod::DestinationTimeWindow)
    }
}

/// A stored, typed relationship between two evidence nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceLink {
    pub id: String,
    pub investigation_id: String,
    pub from_kind: NodeKind,
    pub from_id: String,
    pub to_kind: NodeKind,
    pub to_id: String,
    pub relation: Relation,
    pub method: CorrelationMethod,
    pub confidence: f64,
    pub supporting_event_ids: Vec<String>,
    pub interval_start: DateTime<Utc>,
    pub interval_end: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitations: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_text_round_trips() {
        for m in [
            CorrelationMethod::SameCommand,
            CorrelationMethod::SameSession,
            CorrelationMethod::CommunityId,
            CorrelationMethod::DestinationTimeWindow,
        ] {
            assert_eq!(CorrelationMethod::parse(m.as_str()), Some(m));
        }
        assert_eq!(CorrelationMethod::parse("same_ip"), None);
    }

    #[test]
    fn relation_serializes_like_the_architecture() {
        assert_eq!(serde_json::to_string(&Relation::CorrelatedWith).ok().as_deref(), Some("\"CORRELATED_WITH\""));
    }
}
