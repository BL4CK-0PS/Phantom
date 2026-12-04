//! Correlation: evidence links between events, investigation assignment, and the
//! investigation graph. Pure functions; the worker supplies events and persists results.

pub mod assign;
pub mod graph;
pub mod links;

pub use assign::{plan_assignments, AssignmentPlan, Attachment, NewInvestigation, Target};
pub use graph::{build_graph, GraphEdge, GraphNode, InvestigationGraph};
pub use links::{find_links, CandidateLink, CorrelationConfig};
