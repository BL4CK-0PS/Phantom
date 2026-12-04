//! Helpers for Dharshan's sensor adapters (Suricata, Wazuh).
//!
//! * [`time`]: timestamps as real sensors write them. Suricata and Wazuh use an
//!   offset without a colon (`+0000`), which RFC 3339 and therefore
//!   `phantom_ingestion::adapter::parse_timestamp` reject. That shared parser is
//!   left unchanged (Kishanth's); adapters here use [`time::parse_sensor_time`].
//! * [`fields`]: typed access to JSON fields that reports wrong types as
//!   `NormalizeError` instead of guessing.

pub mod fields;
pub mod time;
