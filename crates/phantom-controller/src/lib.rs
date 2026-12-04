//! The response controller: the only component allowed to act (architecture §5.7).
//! Policy evaluation and the safety guard are pure; executors and verifiers are traits
//! that other members implement (firewall, decoy, osquery verification).

pub mod audit;
pub mod execute;
pub mod policy;

pub use execute::{run, ActionExecutor, ActionVerifier, ExecError, ExecutionOutcome, Verification};
pub use policy::{evaluate, Decision, PlannedExecution, PolicyContext, PriorExecution, SafetyCheck, SafetyReport};
