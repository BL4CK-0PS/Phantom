//! Sensor timestamps. The instant is normalized to UTC; the original text is
//! kept by the caller in `source_time_raw`. A timestamp without an explicit
//! offset is rejected: assuming a zone would fabricate evidence, and the
//! current time is never substituted.

use chrono::{DateTime, FixedOffset, Utc};
use phantom_ingestion::NormalizeError;

/// Accepts RFC 3339 (`…Z`, `…+00:00`) and ISO 8601 with a colon-less offset
/// (`…+0000`, `…+0530`), with or without fractional seconds.
pub fn parse_sensor_time(field: &'static str, raw: &str) -> Result<DateTime<Utc>, NormalizeError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(NormalizeError::InvalidField {
            field,
            reason: "empty timestamp".into(),
        });
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Ok(t.with_timezone(&Utc));
    }
    DateTime::<FixedOffset>::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z")
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| NormalizeError::InvalidField {
            field,
            reason: format!("{s:?} is not RFC 3339 or ISO 8601 with a UTC offset"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn utc(s: &str) -> DateTime<Utc> {
        parse_sensor_time("ts", s).expect(s)
    }

    #[test]
    fn all_supported_forms_give_the_same_instant() {
        let want = Utc
            .with_ymd_and_hms(2026, 12, 4, 6, 0, 1)
            .single()
            .expect("valid")
            + chrono::Duration::milliseconds(250);
        for s in [
            "2026-12-04T06:00:01.250000+0000", // Suricata eve.json
            "2026-12-04T06:00:01.250+0000",    // Wazuh alerts.json
            "2026-12-04T06:00:01.25Z",
            "2026-12-04T06:00:01.250+00:00",
            "2026-12-04T11:30:01.250+0530",
            "2026-12-04T01:00:01.250-0500",
        ] {
            assert_eq!(utc(s), want, "{s}");
        }
        assert_eq!(utc("2026-12-04T06:00:01Z").timestamp(), want.timestamp());
    }

    #[test]
    fn rejects_missing_zone_and_garbage_without_substituting_now() {
        for s in [
            "",
            "   ",
            "2026-12-04T06:00:01.25",
            "Dec  4 06:00:05",
            "yesterday",
            "2026-13-04T06:00:01Z",
            "2026-12-04T06:00:01+99",
        ] {
            let e = parse_sensor_time("ts", s).expect_err(s);
            assert!(
                matches!(e, NormalizeError::InvalidField { field: "ts", .. }),
                "{s}: {e:?}"
            );
        }
    }
}
