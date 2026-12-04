//! Indicators PHANTOM looks up: IP addresses, domains and file hashes
//! (docs/sensors/misp.md, "What to look up").
//!
//! `indicator_type` values are a proposal: the draft data model does not
//! define the vocabulary (repository audit D7).

use serde::Serialize;
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IndicatorType {
    Ip,
    Domain,
    Md5,
    Sha1,
    Sha256,
}

impl fmt::Display for IndicatorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IndicatorType::Ip => "ip",
            IndicatorType::Domain => "domain",
            IndicatorType::Md5 => "md5",
            IndicatorType::Sha1 => "sha1",
            IndicatorType::Sha256 => "sha256",
        })
    }
}

/// A validated, normalized indicator.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Indicator {
    kind: IndicatorType,
    value: String,
}

impl Indicator {
    pub fn kind(&self) -> IndicatorType {
        self.kind
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    /// Validate `value` as the given type and normalize it (canonical IP form,
    /// lowercase domain without a trailing dot, lowercase hex).
    pub fn new(kind: IndicatorType, value: &str) -> Result<Self, String> {
        let v = value.trim();
        let value = match kind {
            IndicatorType::Ip => v
                .parse::<IpAddr>()
                .map_err(|_| format!("{v:?} is not an IP address"))?
                .to_string(),
            IndicatorType::Domain => normalize_domain(v)?,
            IndicatorType::Md5 => hex_of_len(v, 32)?,
            IndicatorType::Sha1 => hex_of_len(v, 40)?,
            IndicatorType::Sha256 => hex_of_len(v, 64)?,
        };
        Ok(Self { kind, value })
    }

    /// Infer the type: IP first, then a hex string of a known hash length, then domain.
    pub fn infer(value: &str) -> Result<Self, String> {
        let v = value.trim();
        if v.parse::<IpAddr>().is_ok() {
            return Self::new(IndicatorType::Ip, v);
        }
        if v.chars().all(|c| c.is_ascii_hexdigit()) {
            match v.len() {
                32 => return Self::new(IndicatorType::Md5, v),
                40 => return Self::new(IndicatorType::Sha1, v),
                64 => return Self::new(IndicatorType::Sha256, v),
                _ => {}
            }
        }
        Self::new(IndicatorType::Domain, v)
            .map_err(|_| format!("{v:?} is not an IP address, hash or domain"))
    }

    /// Does a MISP attribute value refer to this indicator? Composite MISP
    /// types (`ip-dst|port`, `domain|ip`, `filename|sha256`) are split on `|`.
    pub fn matches_attribute_value(&self, attr_value: &str) -> bool {
        attr_value.split('|').any(|part| match self.kind {
            IndicatorType::Ip => part
                .trim()
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.to_string() == self.value),
            _ => part
                .trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&self.value),
        })
    }
}

fn hex_of_len(v: &str, len: usize) -> Result<String, String> {
    if v.len() == len && v.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(v.to_ascii_lowercase())
    } else {
        Err(format!("expected {len} hex characters"))
    }
}

fn normalize_domain(v: &str) -> Result<String, String> {
    let d = v.trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    if d.len() > 253 || !d.contains('.') || !d.split('.').all(label_ok) {
        return Err(format!("{v:?} is not a domain name"));
    }
    if d.split('.')
        .next_back()
        .is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(format!(
            "{v:?} looks like a malformed IP address, not a domain"
        ));
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_and_normalizes() {
        assert_eq!(
            Indicator::infer("198.51.100.7").expect("test value").kind(),
            IndicatorType::Ip
        );
        assert_eq!(
            Indicator::infer("2001:DB8::1").expect("test value").value(),
            "2001:db8::1"
        );
        assert_eq!(
            Indicator::infer("Evil.Example.")
                .expect("test value")
                .value(),
            "evil.example"
        );
        let h = "D41D8CD98F00B204E9800998ECF8427E";
        assert_eq!(
            Indicator::infer(h).expect("test value").kind(),
            IndicatorType::Md5
        );
        assert_eq!(
            Indicator::infer(&"a".repeat(64))
                .expect("test value")
                .kind(),
            IndicatorType::Sha256
        );
    }

    #[test]
    fn rejects_garbage() {
        for v in [
            "",
            "not a domain",
            "999.1.1.1",
            "localhost",
            "a..b",
            "-a.example",
            "x.example;rm",
        ] {
            assert!(Indicator::infer(v).is_err(), "{v:?}");
        }
        assert!(Indicator::new(IndicatorType::Sha1, "abc").is_err());
    }

    #[test]
    fn attribute_matching() {
        let ip = Indicator::infer("198.51.100.7").expect("test value");
        assert!(ip.matches_attribute_value("198.51.100.7"));
        assert!(ip.matches_attribute_value("198.51.100.7|443"));
        assert!(!ip.matches_attribute_value("198.51.100.70"));
        let d = Indicator::infer("evil.example").expect("test value");
        assert!(d.matches_attribute_value("EVIL.example|198.51.100.7"));
        assert!(!d.matches_attribute_value("notevil.example"));
    }
}
