//! HTTP transport. The client depends on the [`Transport`] trait so tests use
//! recorded replies and never need a live MISP server.

use crate::config::MispConfig;
use serde_json::Value;

/// Largest reply body accepted, in bytes.
pub const MAX_REPLY_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: String,
    /// Seconds from a `Retry-After` header, when present and numeric.
    pub retry_after_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("request timed out")]
    Timeout,
    #[error("cannot connect: {0}")]
    Connect(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("reply larger than {MAX_REPLY_BYTES} bytes")]
    TooLarge,
    #[error("transport error: {0}")]
    Other(String),
}

pub trait Transport {
    /// POST a JSON body with the MISP `Authorization` header.
    fn post_json(
        &self,
        url: &str,
        api_key: &str,
        body: &Value,
    ) -> Result<HttpReply, TransportError>;
}

/// Real transport (ureq + rustls). Verifies TLS with the system roots, or with
/// only the configured CA file when `PHANTOM_MISP_CA_CERT` is set.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new(cfg: &MispConfig) -> Result<Self, String> {
        use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};
        let mut tls = TlsConfig::builder();
        if let Some(path) = &cfg.ca_cert {
            let pem = std::fs::read(path)
                .map_err(|e| format!("cannot read CA file {}: {e}", path.display()))?;
            let certs: Vec<_> = parse_pem(&pem)
                .filter_map(|item| match item {
                    Ok(PemItem::Certificate(c)) => Some(Ok(c)),
                    Ok(_) => None,
                    Err(e) => Some(Err(e)),
                })
                .collect::<Result<_, _>>()
                .map_err(|e| format!("invalid PEM in {}: {e}", path.display()))?;
            if certs.is_empty() {
                return Err(format!("no certificate found in {}", path.display()));
            }
            tls = tls.root_certs(RootCerts::new_with_certs(&certs));
        }
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(cfg.timeout))
            .http_status_as_error(false)
            .tls_config(tls.build())
            .max_redirects(0) // never follow a redirect with the API key attached
            .build()
            .into();
        Ok(Self { agent })
    }
}

impl Transport for UreqTransport {
    fn post_json(
        &self,
        url: &str,
        api_key: &str,
        body: &Value,
    ) -> Result<HttpReply, TransportError> {
        let mut resp = self
            .agent
            .post(url)
            .header("Authorization", api_key)
            .header("Accept", "application/json")
            .send_json(body)
            .map_err(map_err)?;
        let status = resp.status().as_u16();
        let retry_after_secs = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let body = resp
            .body_mut()
            .with_config()
            .limit(MAX_REPLY_BYTES)
            .read_to_string()
            .map_err(map_err)?;
        Ok(HttpReply {
            status,
            body,
            retry_after_secs,
        })
    }
}

fn map_err(e: ureq::Error) -> TransportError {
    match e {
        ureq::Error::Timeout(_) => TransportError::Timeout,
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            TransportError::Connect(e.to_string())
        }
        ureq::Error::BodyExceedsLimit(_) => TransportError::TooLarge,
        ureq::Error::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut => {
            TransportError::Timeout
        }
        ureq::Error::Io(ref io)
            if matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
            ) =>
        {
            TransportError::Connect(e.to_string())
        }
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) => TransportError::Tls(e.to_string()),
        other => TransportError::Other(other.to_string()),
    }
}
