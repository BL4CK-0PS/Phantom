use thiserror::Error;

use crate::event::{EventType, EvidenceType};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("{event_type} events must be {expected}, got {actual}")]
    EvidenceTypeMismatch {
        event_type: EventType,
        expected: EvidenceType,
        actual: EvidenceType,
    },
    #[error("{field} has length {len}; allowed 1..={max}")]
    BadLength { field: &'static str, len: usize, max: usize },
    #[error("{field} is not an IP address: {value:?}")]
    InvalidIp { field: &'static str, value: String },
    #[error("{field} is {actual} bytes; limit is {limit}")]
    TooLarge { field: &'static str, limit: usize, actual: usize },
    #[error("unknown {field} value {value:?}")]
    UnknownValue { field: &'static str, value: String },
}
