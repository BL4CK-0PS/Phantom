//! Synthetic environment assets (architecture §5.1).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Host,
    Service,
    Decoy,
}

impl AssetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AssetKind::Host => "host",
            AssetKind::Service => "service",
            AssetKind::Decoy => "decoy",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [AssetKind::Host, AssetKind::Service, AssetKind::Decoy]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub id: String,
    pub org_id: Option<String>,
    pub kind: AssetKind,
    pub name: String,
    pub address: Option<String>,
    pub profile: Option<String>,
    pub state: Option<String>,
    /// Only synthetic assets may ever be an action target.
    pub synthetic: bool,
}
