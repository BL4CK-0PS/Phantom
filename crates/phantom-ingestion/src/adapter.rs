//! The adapter interface every sensor integration implements.

use chrono::{DateTime, TimeZone, Utc};
use phantom_domain::{NormalizedEvent, SensorKind};
use serde_json::Value;
use thiserror::Error;

/// One raw record, already parsed as JSON.
#[derive(Debug, Clone, Copy)]
pub struct RawRecord<'a> {
    pub sensor_id: &'a str,
    pub source_file: &'a str,
    pub source_offset: u64,
    pub payload: &'a Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NormalizeError {
    #[error("missing required field {0}")]
    MissingField(&'static str),
    #[error("invalid field {field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("unsupported record: {0}")]
    Unsupported(String),
}

/// Maps one sensor's native records to canonical events.
///
/// Implementations must be pure: no I/O, no clock reads for event times, so they
/// can be tested against recorded fixtures (architecture §5.2).
pub trait Adapter: Send + Sync {
    fn sensor(&self) -> SensorKind;

    /// Semver of the mapping, stored in every event's provenance.
    fn version(&self) -> &'static str;

    /// Zero or more events per record. `Err` quarantines the record with the message.
    /// `Ok(vec![])` accepts the raw record without events (e.g. sensor stats lines).
    fn normalize(&self, record: &RawRecord<'_>) -> Result<Vec<NormalizedEvent>, NormalizeError>;

    /// Health the sensor reports about itself in this record (e.g. Suricata `stats`
    /// capture drops). Most records carry none. Pure, like `normalize`.
    ///
    /// REVIEW(Kishanth): added by Dharshan for the sensor-health hook (integration
    /// audit F5). The default keeps every existing adapter unchanged.
    fn observe_health(&self, _record: &RawRecord<'_>) -> Option<HealthObservation> {
        None
    }
}

/// Self-reported sensor health from one record. The worker turns it into a
/// `sensor_health` row; liveness itself comes from ingestion activity, not from here.
#[derive(Debug, Clone, PartialEq)]
pub struct HealthObservation {
    /// When the sensor wrote the record (not when PHANTOM read it).
    pub observed_at: DateTime<Utc>,
    /// Cumulative packets the sensor reports it failed to capture, if it reports them.
    pub capture_drops: Option<u64>,
    /// True when the sensor itself reports degraded collection (e.g. drops > 0).
    pub degraded: bool,
    pub details: serde_json::Map<String, Value>,
}

/// Parses an RFC 3339 timestamp, or a Unix epoch in seconds (integer or fractional).
pub fn parse_timestamp(field: &'static str, value: &Value) -> Result<DateTime<Utc>, NormalizeError> {
    let invalid = |reason: &str| NormalizeError::InvalidField { field, reason: reason.to_owned() };
    match value {
        Value::String(s) => DateTime::parse_from_rfc3339(s)
            .map(|t| t.with_timezone(&Utc))
            .map_err(|e| invalid(&e.to_string())),
        Value::Number(n) => {
            // Parse the decimal text, not an f64: epoch seconds near 1.8e9 lose
            // sub-microsecond digits as floats (…002.1 would become …002.0999999).
            let text = n.to_string();
            let (whole_txt, frac_txt) = text.split_once('.').unwrap_or((&text, ""));
            if whole_txt.starts_with('-') || text.contains(['e', 'E']) {
                return Err(invalid("expected non-negative decimal epoch seconds"));
            }
            let whole: i64 = whole_txt.parse().map_err(|_| invalid("out of range"))?;
            let digits: String = frac_txt.chars().take(9).collect();
            let nanos: u32 = if digits.is_empty() {
                0
            } else {
                let scale = 10u32.pow(9 - digits.len() as u32);
                digits.parse::<u32>().map_err(|_| invalid("bad fraction"))? * scale
            };
            Utc.timestamp_opt(whole, nanos).single().ok_or_else(|| invalid("out of range"))
        }
        _ => Err(invalid("expected RFC 3339 string or epoch seconds")),
    }
}

/// Raw text of a timestamp field, for `source_time_raw`.
pub fn raw_time_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `payload[key]` as a string, if present and a string.
pub fn str_field<'a>(payload: &'a Value, key: &str) -> Option<&'a str> {
    payload.get(key).and_then(Value::as_str)
}

/// `payload[key]` as a required string.
pub fn required_str<'a>(payload: &'a Value, key: &'static str) -> Result<&'a str, NormalizeError> {
    str_field(payload, key).ok_or(NormalizeError::MissingField(key))
}

/// `payload[key]` as a port number.
pub fn port_field(payload: &Value, key: &'static str) -> Result<Option<u16>, NormalizeError> {
    match payload.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .map(Some)
            .ok_or(NormalizeError::InvalidField { field: key, reason: "not a port number".into() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_rfc3339_and_epoch() {
        let a = parse_timestamp("ts", &json!("2026-12-04T06:00:02.100000Z")).expect("rfc3339");
        let b = parse_timestamp("ts", &json!(1_796_364_002.1)).expect("epoch");
        assert_eq!(a.timestamp(), 1_796_364_002);
        assert_eq!(b.timestamp(), 1_796_364_002);
        assert_eq!(b.timestamp_subsec_millis(), 100);
    }

    #[test]
    fn rejects_bad_timestamps() {
        assert!(parse_timestamp("ts", &json!("yesterday")).is_err());
        assert!(parse_timestamp("ts", &json!(-5)).is_err());
        assert!(parse_timestamp("ts", &json!(null)).is_err());
    }

    #[test]
    fn port_field_checks_range() {
        let v = json!({"p": 443, "big": 70000, "s": "x"});
        assert_eq!(port_field(&v, "p"), Ok(Some(443)));
        assert_eq!(port_field(&v, "missing"), Ok(None));
        assert!(port_field(&v, "big").is_err());
        assert!(port_field(&v, "s").is_err());
    }
}
