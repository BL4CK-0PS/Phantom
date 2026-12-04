//! An adapter for lines that are already schema-v1 [`NormalizedEvent`] JSON.
//!
//! Used for demo replays, end-to-end tests, and sensors that emit the canonical
//! format themselves. Sensor-specific adapters replace it per sensor.

use phantom_domain::{NormalizedEvent, SensorKind};

use crate::adapter::{Adapter, NormalizeError, RawRecord};

pub const REPLAY_ADAPTER_VERSION: &str = "replay-1.0.0";

pub struct ReplayAdapter {
    sensor: SensorKind,
}

impl ReplayAdapter {
    pub fn new(sensor: SensorKind) -> Self {
        Self { sensor }
    }
}

impl Adapter for ReplayAdapter {
    fn sensor(&self) -> SensorKind {
        self.sensor
    }

    fn version(&self) -> &'static str {
        REPLAY_ADAPTER_VERSION
    }

    fn normalize(&self, record: &RawRecord<'_>) -> Result<Vec<NormalizedEvent>, NormalizeError> {
        let event: NormalizedEvent = serde_json::from_value(record.payload.clone())
            .map_err(|e| NormalizeError::Unsupported(format!("not a schema-v1 normalized event: {e}")))?;
        Ok(vec![event])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{process_line, LineOutcome};
    use crate::tailer::TailLine;
    use phantom_domain::{EventType, EvidenceType};

    fn line(text: &str) -> TailLine {
        TailLine { offset: 0, text: text.into(), oversized: false }
    }

    const GOOD: &str = r#"{"timestamp":"2026-12-04T06:00:02Z","source_time_raw":"2026-12-04T06:00:02Z",
        "event_type":"ids_alert","evidence_type":"observed","dedup_key":"sha256:1",
        "network":{"dst_ip":"198.51.100.7","dst_port":443,"community_id":"1:abc="}}"#;

    #[test]
    fn canonical_line_is_accepted_as_is() {
        let adapter = ReplayAdapter::new(SensorKind::Suricata);
        match process_line(&adapter, "suricata-01", "f", &line(&GOOD.replace('\n', " "))) {
            LineOutcome::Accepted { events, adapter_version, .. } => {
                assert_eq!(adapter_version, REPLAY_ADAPTER_VERSION);
                assert_eq!(events[0].event_type, EventType::IdsAlert);
                assert_eq!(events[0].evidence_type, EvidenceType::Observed);
            }
            other => panic!("expected accepted, got {other:?}"),
        }
    }

    #[test]
    fn non_canonical_line_is_quarantined() {
        let adapter = ReplayAdapter::new(SensorKind::Suricata);
        let out = process_line(&adapter, "suricata-01", "f", &line(r#"{"event_type":"alert"}"#));
        assert!(matches!(out, LineOutcome::Quarantined { ref reason, .. } if reason.contains("schema-v1")));
    }

    #[test]
    fn replayed_prediction_must_still_be_labelled_predicted() {
        let adapter = ReplayAdapter::new(SensorKind::Blackspider);
        let bad = GOOD.replace('\n', " ").replace("ids_alert", "tactic_prediction");
        let out = process_line(&adapter, "bs-01", "f", &line(&bad));
        assert!(matches!(out, LineOutcome::Quarantined { ref reason, .. } if reason.starts_with("invalid event")));
    }
}
