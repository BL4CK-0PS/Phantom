//! API configuration from environment variables. The database URL is a secret: it
//! is read from the environment only and never logged.

use std::fmt;
use std::net::SocketAddr;

pub struct ApiConfig {
    pub database_url: String,
    pub bind: SocketAddr,
    /// Extra origin allowed to open the WebSocket (e.g. a dev server on another port).
    pub allowed_origin: Option<String>,
    /// `false` only when `PHANTOM_INSECURE_COOKIE=1`, for plain-HTTP lab setups
    /// that are not `localhost`. Browsers accept Secure cookies on `http://localhost`.
    pub secure_cookie: bool,
}

impl fmt::Debug for ApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiConfig")
            .field("database_url", &"<redacted>")
            .field("bind", &self.bind)
            .field("allowed_origin", &self.allowed_origin)
            .field("secure_cookie", &self.secure_cookie)
            .finish()
    }
}

pub fn from_env() -> Result<ApiConfig, String> {
    let database_url = std::env::var("PHANTOM_DATABASE_URL").map_err(|_| "PHANTOM_DATABASE_URL is not set".to_owned())?;
    let bind_text = std::env::var("PHANTOM_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let bind = bind_text.parse().map_err(|_| format!("PHANTOM_BIND is not an address:port, got {bind_text:?}"))?;
    let allowed_origin = std::env::var("PHANTOM_ALLOWED_ORIGIN").ok().filter(|s| !s.trim().is_empty());
    let secure_cookie = std::env::var("PHANTOM_INSECURE_COOKIE").map(|v| v != "1").unwrap_or(true);
    Ok(ApiConfig { database_url, bind, allowed_origin, secure_cookie })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_database_url() {
        let c = ApiConfig {
            database_url: "postgres://u:secret@h/db".into(),
            bind: "127.0.0.1:8080".parse().expect("addr"),
            allowed_origin: None,
            secure_cookie: true,
        };
        assert!(!format!("{c:?}").contains("secret"));
    }
}
