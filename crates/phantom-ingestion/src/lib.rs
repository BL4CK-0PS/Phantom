//! Sensor ingestion: the adapter interface, line processing with quarantine, and a
//! restart-safe JSONL reader. Sensor-specific adapters implement [`Adapter`].

pub mod adapter;
pub mod pipeline;
pub mod replay;
pub mod rotation;
pub mod tailer;

pub use adapter::{Adapter, HealthObservation, NormalizeError, RawRecord};
pub use pipeline::{process_line, LineOutcome, RawEnvelope};
pub use replay::ReplayAdapter;
pub use rotation::{read_following_rotation, Followed};
pub use tailer::{identity_of, read_new_lines, Cursor, ReadBatch, ResetReason, TailLine};
