//! Deterministic hashing for deduplication keys and raw-record fingerprints.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::event::SensorKind;

/// Lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest.iter() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Dedup key from a sensor's stable identifying fields, e.g. `[event_id]` or
/// `[uid, "dns", ts]`. Parts are separated by a unit separator so `["ab","c"]`
/// and `["a","bc"]` differ.
pub fn dedup_key(sensor: SensorKind, parts: &[&str]) -> String {
    let mut buf = String::from(sensor.as_str());
    for p in parts {
        buf.push('\u{1f}');
        buf.push_str(p);
    }
    format!("sha256:{}", sha256_hex(buf.as_bytes()))
}

/// Dedup key for records without a stable ID: the hash of the record's canonical JSON.
pub fn dedup_key_from_record(sensor: SensorKind, record: &Value) -> String {
    dedup_key(sensor, &[&canonical_json(record)])
}

/// JSON with object keys sorted at every level, independent of serde_json features.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                if let Some(v) = map.get(*k) {
                    write_canonical(v, out);
                }
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_order_does_not_change_fingerprint() {
        let a = json!({"b": 1, "a": {"y": [1, 2], "x": null}});
        let b = json!({"a": {"x": null, "y": [1, 2]}, "b": 1});
        assert_eq!(
            dedup_key_from_record(SensorKind::Falco, &a),
            dedup_key_from_record(SensorKind::Falco, &b)
        );
    }

    #[test]
    fn part_boundaries_matter() {
        assert_ne!(
            dedup_key(SensorKind::Zeek, &["ab", "c"]),
            dedup_key(SensorKind::Zeek, &["a", "bc"])
        );
    }

    #[test]
    fn sensor_is_part_of_the_key() {
        assert_ne!(dedup_key(SensorKind::Zeek, &["x"]), dedup_key(SensorKind::Suricata, &["x"]));
    }

    #[test]
    fn known_sha256() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
