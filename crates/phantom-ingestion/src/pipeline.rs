//! Turns one raw line into an accepted record (raw + events) or a quarantined one.
//! Nothing here touches the database; `phantom-storage` persists the outcome.

use phantom_domain::fingerprint::sha256_hex;
use phantom_domain::NormalizedEvent;
use serde_json::Value;

use crate::adapter::{Adapter, RawRecord};
use crate::tailer::TailLine;

/// Lines longer than this are quarantined without parsing.
pub const MAX_LINE_BYTES: usize = 256 * 1024;

/// The raw record exactly as received, with where it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct RawEnvelope {
    pub sensor_id: String,
    pub source_file: String,
    pub source_offset: u64,
    /// Parsed JSON, or the original text as a JSON string if it did not parse.
    pub payload: Value,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum LineOutcome {
    Accepted { raw: RawEnvelope, events: Vec<NormalizedEvent>, adapter_version: &'static str },
    Quarantined { raw: RawEnvelope, reason: String },
}

impl LineOutcome {
    pub fn raw(&self) -> &RawEnvelope {
        match self {
            LineOutcome::Accepted { raw, .. } | LineOutcome::Quarantined { raw, .. } => raw,
        }
    }
}

pub fn process_line(adapter: &dyn Adapter, sensor_id: &str, source_file: &str, line: &TailLine) -> LineOutcome {
    let envelope = |payload: Value| RawEnvelope {
        sensor_id: sensor_id.to_owned(),
        source_file: source_file.to_owned(),
        source_offset: line.offset,
        payload_sha256: sha256_hex(line.text.as_bytes()),
        payload,
    };

    if line.oversized || line.text.len() > MAX_LINE_BYTES {
        return LineOutcome::Quarantined {
            raw: envelope(Value::String(truncate(&line.text, 1024))),
            reason: format!("line exceeds {MAX_LINE_BYTES} bytes"),
        };
    }

    let payload: Value = match serde_json::from_str(&line.text) {
        Ok(v) => v,
        Err(e) => {
            return LineOutcome::Quarantined {
                raw: envelope(Value::String(line.text.clone())),
                reason: format!("invalid JSON: {e}"),
            };
        }
    };

    let record = RawRecord { sensor_id, source_file, source_offset: line.offset, payload: &payload };
    let events = match adapter.normalize(&record) {
        Ok(events) => events,
        Err(e) => return LineOutcome::Quarantined { raw: envelope(payload), reason: e.to_string() },
    };

    for ev in &events {
        if let Err(e) = ev.validate() {
            return LineOutcome::Quarantined { raw: envelope(payload), reason: format!("invalid event: {e}") };
        }
    }

    LineOutcome::Accepted { raw: envelope(payload), events, adapter_version: adapter.version() }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{parse_timestamp, raw_time_text, required_str, NormalizeError};
    use phantom_domain::fingerprint::dedup_key;
    use phantom_domain::{EventType, EvidenceType, SensorKind};
    use serde_json::Map;

    /// Minimal adapter for tests: `{"ts": ..., "id": ..., "kind": "cmd"|"predict"|"skip"}`.
    struct FakeAdapter;

    impl Adapter for FakeAdapter {
        fn sensor(&self) -> SensorKind {
            SensorKind::Blackspider
        }
        fn version(&self) -> &'static str {
            "0.0.1-test"
        }
        fn normalize(&self, r: &RawRecord<'_>) -> Result<Vec<NormalizedEvent>, NormalizeError> {
            let ts = r.payload.get("ts").ok_or(NormalizeError::MissingField("ts"))?;
            let id = required_str(r.payload, "id")?;
            let (event_type, evidence_type) = match required_str(r.payload, "kind")? {
                "cmd" => (EventType::CommandObservation, EvidenceType::Observed),
                // Deliberately wrong: a prediction claiming to be observed.
                "predict_as_fact" => (EventType::TacticPrediction, EvidenceType::Observed),
                "skip" => return Ok(vec![]),
                other => return Err(NormalizeError::Unsupported(other.into())),
            };
            Ok(vec![NormalizedEvent {
                timestamp: parse_timestamp("ts", ts)?,
                source_time_raw: raw_time_text(ts),
                event_type,
                evidence_type,
                asset_id: None,
                session_id: Some("s1".into()),
                command_id: None,
                network: None,
                process: None,
                rule: None,
                data: Map::new(),
                quality: Map::new(),
                dedup_key: dedup_key(SensorKind::Blackspider, &[id]),
            }])
        }
    }

    fn line(text: &str) -> TailLine {
        TailLine { offset: 42, text: text.into(), oversized: false }
    }

    #[test]
    fn good_line_is_accepted() {
        let out = process_line(&FakeAdapter, "bs-01", "f.jsonl", &line(r#"{"ts":"2026-12-04T06:00:00Z","id":"e1","kind":"cmd"}"#));
        match out {
            LineOutcome::Accepted { raw, events, adapter_version } => {
                assert_eq!(events.len(), 1);
                assert_eq!(raw.source_offset, 42);
                assert_eq!(adapter_version, "0.0.1-test");
            }
            other => panic!("expected accepted, got {other:?}"),
        }
    }

    #[test]
    fn malformed_json_is_quarantined_not_crashed() {
        let out = process_line(&FakeAdapter, "bs-01", "f.jsonl", &line("{not json"));
        match out {
            LineOutcome::Quarantined { raw, reason } => {
                assert!(reason.starts_with("invalid JSON"));
                assert_eq!(raw.payload, Value::String("{not json".into()));
            }
            other => panic!("expected quarantine, got {other:?}"),
        }
    }

    #[test]
    fn adapter_error_is_quarantined() {
        let out = process_line(&FakeAdapter, "bs-01", "f.jsonl", &line(r#"{"ts":"2026-12-04T06:00:00Z","kind":"cmd"}"#));
        assert!(matches!(out, LineOutcome::Quarantined { ref reason, .. } if reason.contains("id")));
    }

    #[test]
    fn prediction_posing_as_observation_is_quarantined() {
        let out = process_line(&FakeAdapter, "bs-01", "f.jsonl", &line(r#"{"ts":"2026-12-04T06:00:00Z","id":"e1","kind":"predict_as_fact"}"#));
        assert!(matches!(out, LineOutcome::Quarantined { ref reason, .. } if reason.starts_with("invalid event")));
    }

    #[test]
    fn record_without_events_is_still_accepted() {
        let out = process_line(&FakeAdapter, "bs-01", "f.jsonl", &line(r#"{"ts":"2026-12-04T06:00:00Z","id":"e1","kind":"skip"}"#));
        assert!(matches!(out, LineOutcome::Accepted { ref events, .. } if events.is_empty()));
    }

    #[test]
    fn oversized_line_is_quarantined() {
        let mut l = line("x");
        l.oversized = true;
        let out = process_line(&FakeAdapter, "bs-01", "f.jsonl", &l);
        assert!(matches!(out, LineOutcome::Quarantined { .. }));
    }
}
