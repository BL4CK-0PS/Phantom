//! Risk and confidence are separate measurements (architecture §5.6).

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
            RiskLevel::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [RiskLevel::Low, RiskLevel::Medium, RiskLevel::High, RiskLevel::Critical]
            .into_iter()
            .find(|l| l.as_str() == s)
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Confidence words shared with BlackSpider's calibration tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceTier {
    Tentative,
    Moderate,
    High,
}

impl ConfidenceTier {
    pub fn from_value(confidence: f64) -> Self {
        if confidence >= 0.85 {
            ConfidenceTier::High
        } else if confidence >= 0.70 {
            ConfidenceTier::Moderate
        } else {
            ConfidenceTier::Tentative
        }
    }
}

/// One rule's share of a risk score, with the evidence behind it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleContribution {
    pub rule_id: String,
    pub description: String,
    pub weight: f64,
    pub evidence_value: f64,
    pub points: f64,
    pub event_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub id: String,
    pub investigation_id: String,
    pub score: f64,
    pub level: RiskLevel,
    pub confidence: f64,
    pub confidence_tier: ConfidenceTier,
    pub rules_version: String,
    pub contributions: Vec<RuleContribution>,
    /// Why confidence is what it is, in plain words.
    pub confidence_factors: Vec<String>,
    pub assessed_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_match_blackspider_thresholds() {
        assert_eq!(ConfidenceTier::from_value(0.69), ConfidenceTier::Tentative);
        assert_eq!(ConfidenceTier::from_value(0.70), ConfidenceTier::Moderate);
        assert_eq!(ConfidenceTier::from_value(0.85), ConfidenceTier::High);
    }

    #[test]
    fn levels_are_ordered() {
        assert!(RiskLevel::Critical > RiskLevel::High);
        assert_eq!(RiskLevel::parse("medium"), Some(RiskLevel::Medium));
    }
}
