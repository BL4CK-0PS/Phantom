//! Shared PHANTOM domain types: the canonical event schema, investigations,
//! risk, policies and assets. No I/O lives here.

pub mod asset;
pub mod error;
pub mod event;
pub mod fingerprint;
pub mod ids;
pub mod investigation;
pub mod policy;
pub mod risk;

pub use error::ValidationError;
pub use event::{
    CanonicalEvent, EventSource, EventType, EvidenceType, IngestOrigin, NetworkInfo, NormalizedEvent,
    ProcessInfo, Provenance, RuleInfo, SensorKind, SCHEMA_VERSION,
};
