//! The API contract between `phantom-api` and the frontend. Generated sample
//! responses for frontend work live in `mocks/` (see [`mock`]).

pub mod dto;
pub mod mock;

pub use dto::*;
pub use phantom_correlation::{GraphEdge, GraphNode, InvestigationGraph};
pub use phantom_domain::asset::Asset;
pub use phantom_domain::policy::{AuditRecord, Policy, PolicyExecution};
pub use phantom_domain::risk::RiskAssessment;
pub use phantom_domain::CanonicalEvent;
