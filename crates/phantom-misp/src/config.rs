//! Configuration from environment variables. Nothing secret is ever hardcoded
//! or printed: the API key's `Debug` output is redacted.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

pub const ENV_URL: &str = "PHANTOM_MISP_URL";
pub const ENV_API_KEY: &str = "PHANTOM_MISP_API_KEY";
pub const ENV_CA_CERT: &str = "PHANTOM_MISP_CA_CERT";
pub const ENV_TIMEOUT: &str = "PHANTOM_MISP_TIMEOUT_SECS";
pub const ENV_CACHE_TTL: &str = "PHANTOM_MISP_CACHE_TTL_SECS";
pub const ENV_LIMIT: &str = "PHANTOM_MISP_LIMIT";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{0} is not set")]
    Missing(&'static str),
    #[error("{name} is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
}

/// The API key. `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(key: impl Into<String>) -> Result<Self, ConfigError> {
        let key = key.into();
        let invalid = |reason: &str| ConfigError::Invalid {
            name: ENV_API_KEY,
            reason: reason.into(),
        };
        if key.is_empty() {
            return Err(invalid("empty"));
        }
        // A key with whitespace or control characters could inject headers.
        if !key.chars().all(|c| c.is_ascii_graphic()) {
            return Err(invalid("must contain only printable ASCII without spaces"));
        }
        Ok(Self(key))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub struct MispConfig {
    /// Base URL of the team's own MISP, e.g. `https://misp.lab.example`.
    pub base_url: Url,
    pub api_key: ApiKey,
    /// PEM file with the CA (or self-signed) certificate to trust. TLS
    /// verification is never turned off (docs/sensors/misp.md).
    pub ca_cert: Option<PathBuf>,
    pub timeout: Duration,
    pub cache_ttl: Duration,
    /// `limit` sent to restSearch (docs/sensors/misp.md uses 20).
    pub limit: u32,
}

impl MispConfig {
    pub fn new(base_url: &str, api_key: ApiKey) -> Result<Self, ConfigError> {
        Ok(Self {
            base_url: validate_base_url(base_url)?,
            api_key,
            ca_cert: None,
            timeout: Duration::from_secs(5),
            cache_ttl: Duration::from_secs(3600),
            limit: 20,
        })
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Same as [`from_env`](Self::from_env) with an injectable source (for tests).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let url = get(ENV_URL).ok_or(ConfigError::Missing(ENV_URL))?;
        let key = ApiKey::new(get(ENV_API_KEY).ok_or(ConfigError::Missing(ENV_API_KEY))?)?;
        let mut cfg = Self::new(&url, key)?;
        if let Some(p) = get(ENV_CA_CERT).filter(|s| !s.is_empty()) {
            cfg.ca_cert = Some(PathBuf::from(p));
        }
        if let Some(v) = get(ENV_TIMEOUT) {
            cfg.timeout = Duration::from_secs(parse_range(ENV_TIMEOUT, &v, 1, 120)?);
        }
        if let Some(v) = get(ENV_CACHE_TTL) {
            cfg.cache_ttl = Duration::from_secs(parse_range(ENV_CACHE_TTL, &v, 0, 7 * 86400)?);
        }
        if let Some(v) = get(ENV_LIMIT) {
            cfg.limit = parse_range(ENV_LIMIT, &v, 1, 1000)? as u32;
        }
        Ok(cfg)
    }

    pub fn rest_search_url(&self) -> String {
        let base = self.base_url.as_str().trim_end_matches('/');
        format!("{base}/attributes/restSearch")
    }
}

fn parse_range(name: &'static str, v: &str, min: u64, max: u64) -> Result<u64, ConfigError> {
    match v.trim().parse::<u64>() {
        Ok(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(ConfigError::Invalid {
            name,
            reason: format!("must be an integer from {min} to {max}"),
        }),
    }
}

fn validate_base_url(s: &str) -> Result<Url, ConfigError> {
    let invalid = |reason: &str| ConfigError::Invalid {
        name: ENV_URL,
        reason: reason.into(),
    };
    let url = Url::parse(s).map_err(|e| invalid(&e.to_string()))?;
    if url.scheme() != "https" {
        return Err(invalid("must use https (the API key is sent in a header)"));
    }
    if url.host_str().is_none() {
        return Err(invalid("has no host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("must not contain a query or fragment"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn minimal_env() {
        let c = MispConfig::from_lookup(env(&[
            (ENV_URL, "https://misp.lab.example/"),
            (ENV_API_KEY, "abc123"),
        ]))
        .expect("test value");
        assert_eq!(
            c.rest_search_url(),
            "https://misp.lab.example/attributes/restSearch"
        );
        assert_eq!(
            (c.timeout.as_secs(), c.cache_ttl.as_secs(), c.limit),
            (5, 3600, 20)
        );
    }

    #[test]
    fn missing_values() {
        assert_eq!(
            MispConfig::from_lookup(env(&[])).expect_err("test value"),
            ConfigError::Missing(ENV_URL)
        );
        assert_eq!(
            MispConfig::from_lookup(env(&[(ENV_URL, "https://m.example")]))
                .expect_err("test value"),
            ConfigError::Missing(ENV_API_KEY)
        );
    }

    #[test]
    fn rejects_unsafe_urls() {
        for u in [
            "http://m.example",
            "https://user:pw@m.example",
            "https://m.example/?k=1",
            "not a url",
        ] {
            assert!(
                MispConfig::new(u, ApiKey::new("k").expect("test value")).is_err(),
                "{u}"
            );
        }
    }

    #[test]
    fn rejects_bad_keys_and_numbers() {
        assert!(ApiKey::new("a b").is_err());
        assert!(ApiKey::new("a\r\nX-Evil: 1").is_err());
        let r = MispConfig::from_lookup(env(&[
            (ENV_URL, "https://m.example"),
            (ENV_API_KEY, "k"),
            (ENV_TIMEOUT, "0"),
        ]));
        assert!(matches!(
            r,
            Err(ConfigError::Invalid {
                name: ENV_TIMEOUT,
                ..
            })
        ));
    }

    #[test]
    fn debug_never_shows_the_key() {
        let c = MispConfig::new(
            "https://m.example",
            ApiKey::new("supersecretkey").expect("test value"),
        )
        .expect("test value");
        assert!(!format!("{c:?}").contains("supersecretkey"));
    }
}
