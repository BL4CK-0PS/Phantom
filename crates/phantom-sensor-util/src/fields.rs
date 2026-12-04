//! Typed JSON field access. Absent or `null` → `Ok(None)`; present with the
//! wrong type or an invalid value → `Err(NormalizeError::InvalidField)`.

use std::net::IpAddr;

use phantom_ingestion::NormalizeError;
use serde_json::{Map, Value};

pub type Obj = Map<String, Value>;

fn invalid(field: &'static str, reason: &str) -> NormalizeError {
    NormalizeError::InvalidField {
        field,
        reason: reason.to_owned(),
    }
}

pub fn opt_str<'a>(m: &'a Obj, key: &'static str) -> Result<Option<&'a str>, NormalizeError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(invalid(key, "expected a string")),
    }
}

pub fn req_str<'a>(m: &'a Obj, key: &'static str) -> Result<&'a str, NormalizeError> {
    opt_str(m, key)?.ok_or(NormalizeError::MissingField(key))
}

pub fn opt_obj<'a>(m: &'a Obj, key: &'static str) -> Result<Option<&'a Obj>, NormalizeError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o)),
        Some(_) => Err(invalid(key, "expected an object")),
    }
}

pub fn req_obj<'a>(m: &'a Obj, key: &'static str) -> Result<&'a Obj, NormalizeError> {
    opt_obj(m, key)?.ok_or(NormalizeError::MissingField(key))
}

pub fn opt_u64(m: &Obj, key: &'static str) -> Result<Option<u64>, NormalizeError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(key, "expected a non-negative integer")),
    }
}

/// A port as a JSON number or a decimal string (Wazuh decoders emit strings).
pub fn opt_port(m: &Obj, key: &'static str) -> Result<Option<u16>, NormalizeError> {
    let n = match m.get(key) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.parse::<u64>().ok(),
        Some(_) => None,
    };
    n.and_then(|p| u16::try_from(p).ok())
        .map(Some)
        .ok_or_else(|| invalid(key, "not a port number"))
}

/// An IP address, validated, returned in canonical text form (the schema stores strings).
pub fn opt_ip(m: &Obj, key: &'static str) -> Result<Option<String>, NormalizeError> {
    match opt_str(m, key)? {
        None => Ok(None),
        Some(s) => s
            .parse::<IpAddr>()
            .map(|ip| Some(ip.to_string()))
            .map_err(|_| invalid(key, "not an IP address")),
    }
}

/// An identifier written as a non-empty string or a number.
pub fn opt_id(m: &Obj, key: &'static str) -> Result<Option<String>, NormalizeError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        Some(_) => Err(invalid(key, "expected a non-empty string or a number")),
    }
}

/// Strings in an array field.
pub fn string_list(m: &Obj, key: &'static str) -> Result<Vec<String>, NormalizeError> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid(key, "expected strings"))
            })
            .collect(),
        Some(_) => Err(invalid(key, "expected an array")),
    }
}

/// Copy `key` into `dst` if present and not null. Never invents a value.
pub fn copy_if_present(src: &Obj, key: &str, dst: &mut Obj) {
    if let Some(v) = src.get(key).filter(|v| !v.is_null()) {
        dst.insert(key.to_owned(), v.clone());
    }
}

/// The record as an object, or `InvalidField` for any other JSON type.
pub fn as_object(payload: &Value) -> Result<&Obj, NormalizeError> {
    payload
        .as_object()
        .ok_or_else(|| invalid("record", "expected a JSON object"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> Obj {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn typed_access() {
        let m = obj(
            json!({"s":"x","n":5,"p":"443","big":70000,"ip":"2001:DB8::1","bad":"999.1.1.1","o":{},"l":["a"]}),
        );
        assert_eq!(opt_str(&m, "s"), Ok(Some("x")));
        assert!(opt_str(&m, "n").is_err());
        assert_eq!(
            req_str(&m, "missing"),
            Err(NormalizeError::MissingField("missing"))
        );
        assert_eq!(opt_port(&m, "p"), Ok(Some(443)));
        assert!(opt_port(&m, "big").is_err());
        assert_eq!(opt_ip(&m, "ip"), Ok(Some("2001:db8::1".into())));
        assert!(opt_ip(&m, "bad").is_err());
        assert_eq!(opt_id(&m, "n"), Ok(Some("5".into())));
        assert!(opt_obj(&m, "o").expect("ok").is_some());
        assert_eq!(string_list(&m, "l"), Ok(vec!["a".to_owned()]));
        assert!(as_object(&json!([1])).is_err());
    }
}
