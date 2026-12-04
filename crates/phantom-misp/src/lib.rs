//! MISP threat-intelligence enrichment for PHANTOM.
//!
//! **MISP is context, never evidence** (architecture §4, §5.2.1; docs/sensors/misp.md).
//! A MISP match says "this indicator is known elsewhere", never "this happened
//! in the lab". This crate therefore:
//!
//! * produces [`Enrichment`] records shaped like the draft `enrichments` table,
//!   which reference an event and never modify it;
//! * produces no events, no evidence type, no risk value and no confidence score;
//! * exposes nothing a controller could call: a lookup returns data only.
//!
//! Lab-internal and special-purpose indicators are filtered out by
//! [`LookupScope`] before any request exists, so they never reach MISP.
//!
//! Failures (timeout, bad key, rate limit, MISP down, malformed reply) return
//! an error and produce **no** enrichment, so the caller records nothing and
//! carries on. Enrichment must never block ingestion.

pub mod client;
pub mod config;
pub mod indicator;
pub mod scope;
pub mod transport;

pub use client::{Enrichment, LookupResult, MispAttributeMatch, MispClient, MispError};
pub use config::{ConfigError, MispConfig};
pub use indicator::{Indicator, IndicatorType};
pub use scope::LookupScope;
pub use transport::{HttpReply, Transport, TransportError, UreqTransport};
