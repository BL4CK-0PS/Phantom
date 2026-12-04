//! The executor's configuration file (PROPOSED format, version 1).
//!
//! ```json
//! {
//!   "format_version": 1,
//!   "telemetry": [ { "proto": "tcp", "cidr": "203.0.113.1/32", "port": 1514 } ],
//!   "assets": {
//!     "ast_decoy_web": { "address": "172.30.99.10", "target_kind": "container", "synthetic": true }
//!   },
//!   "profiles": [
//!     { "id": "isolate-host", "version": 1, "target_kind": "container",
//!       "rules": [ { "direction": "egress",  "action": "drop", "proto": "all" },
//!                  { "direction": "ingress", "action": "drop", "proto": "all" } ] }
//!   ]
//! }
//! ```
//!
//! * `telemetry`: sensor paths every profile exempts (checked before profile rules).
//! * `direction`: `egress` = traffic from the asset, `ingress` = traffic to it.
//! * `action`: `drop`, or `allow` = "this profile does not restrict it" (`RETURN`).
//!   There is deliberately no way to express ACCEPT.
//! * `peer`: optional IPv4 CIDR on the far side; absent = any.
//! * `port`: optional destination port, only with `tcp`/`udp`.
//!
//! Unknown fields are rejected, so a typo cannot silently drop a restriction.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::Deserialize;

pub const FORMAT_VERSION: u32 = 1;
pub const ENV_CONFIG: &str = "PHANTOM_FIREWALL_EXECUTOR_CONFIG";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Container,
    Vm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    All,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Icmp => "icmp",
            Proto::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Egress,
    Ingress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Drop,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    pub proto: Proto,
    pub cidr: String,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub address: String,
    pub target_kind: TargetKind,
    pub synthetic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub direction: Direction,
    pub action: RuleAction,
    pub proto: Proto,
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub version: i32,
    pub target_kind: TargetKind,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorConfig {
    pub format_version: u32,
    pub telemetry: Vec<Telemetry>,
    pub assets: BTreeMap<String, Asset>,
    pub profiles: Vec<Profile>,
}

impl ExecutorConfig {
    pub fn from_json(text: &str) -> Result<Self, String> {
        let cfg: ExecutorConfig = serde_json::from_str(text)
            .map_err(|e| format!("invalid firewall executor config: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads and validates a config file. On Unix the file must not be writable by
    /// group or others: it decides what the controller may change.
    pub fn load(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o022 != 0 {
                return Err(format!(
                    "{} is writable by group or others; chmod 600 or 644 it",
                    path.display()
                ));
            }
        }
        if meta.len() > 1024 * 1024 {
            return Err(format!("{} is larger than 1 MiB", path.display()));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_json(&text)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.format_version != FORMAT_VERSION {
            return Err(format!("format_version must be {FORMAT_VERSION}"));
        }
        if self.telemetry.is_empty() {
            return Err("telemetry must list at least one sensor path: profiles must never silence evidence".into());
        }
        for t in &self.telemetry {
            parse_cidr(&t.cidr).map_err(|e| format!("telemetry cidr: {e}"))?;
            check_port(t.proto, t.port).map_err(|e| format!("telemetry: {e}"))?;
        }
        for (id, a) in &self.assets {
            check_id("asset id", id)?;
            a.address
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("asset {id}: address must be one IPv4 address"))?;
        }
        let mut seen = std::collections::BTreeSet::new();
        for p in &self.profiles {
            check_id("profile id", &p.id)?;
            if p.version < 1 {
                return Err(format!("profile {}: version must be >= 1", p.id));
            }
            if !seen.insert((p.id.clone(), p.version)) {
                return Err(format!("profile {} v{} is listed twice", p.id, p.version));
            }
            if p.rules.is_empty() || p.rules.len() > 64 {
                return Err(format!("profile {} v{}: 1 to 64 rules", p.id, p.version));
            }
            for r in &p.rules {
                if let Some(peer) = &r.peer {
                    parse_cidr(peer)
                        .map_err(|e| format!("profile {} v{}: peer {e}", p.id, p.version))?;
                }
                check_port(r.proto, r.port)
                    .map_err(|e| format!("profile {} v{}: {e}", p.id, p.version))?;
            }
        }
        Ok(())
    }

    pub fn profile(&self, id: &str, version: i32) -> Option<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.id == id && p.version == version)
    }
}

fn check_id(what: &str, s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!("{what} {s:?}: use 1-64 of [A-Za-z0-9_-]"))
    }
}

fn check_port(proto: Proto, port: Option<u16>) -> Result<(), String> {
    match (proto, port) {
        (_, Some(0)) => Err("port 0 is not a port".into()),
        (Proto::Icmp | Proto::All, Some(_)) => Err("a port needs proto tcp or udp".into()),
        _ => Ok(()),
    }
}

/// `a.b.c.d` or `a.b.c.d/n`, returned as `a.b.c.d/n`.
pub fn parse_cidr(s: &str) -> Result<String, String> {
    let (ip, len) = match s.split_once('/') {
        Some((ip, len)) => (
            ip,
            len.parse::<u8>()
                .map_err(|_| format!("{s:?}: bad prefix"))?,
        ),
        None => (s, 32),
    };
    let ip: Ipv4Addr = ip.parse().map_err(|_| format!("{s:?}: not IPv4"))?;
    if len > 32 {
        return Err(format!("{s:?}: prefix over 32"));
    }
    Ok(format!("{ip}/{len}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const SAMPLE: &str = r#"{
      "format_version": 1,
      "telemetry": [{"proto": "tcp", "cidr": "203.0.113.1/32", "port": 1514}],
      "assets": {"ast_decoy": {"address": "172.30.99.10", "target_kind": "container", "synthetic": true}},
      "profiles": [{"id": "isolate-host", "version": 1, "target_kind": "container",
                    "rules": [{"direction": "egress", "action": "drop", "proto": "all"}]}]
    }"#;

    #[test]
    fn sample_is_valid() {
        let c = ExecutorConfig::from_json(SAMPLE).expect("valid");
        assert!(c.profile("isolate-host", 1).is_some());
        assert!(c.profile("isolate-host", 2).is_none());
    }

    #[test]
    fn rejects_unsafe_or_ambiguous_configs() {
        let bad = [
            (
                SAMPLE.replace(r#""format_version": 1"#, r#""format_version": 2"#),
                "format_version",
            ),
            (
                SAMPLE.replace(
                    r#"[{"proto": "tcp", "cidr": "203.0.113.1/32", "port": 1514}]"#,
                    "[]",
                ),
                "telemetry",
            ),
            (
                SAMPLE.replace("172.30.99.10", "172.30.99.10; reboot"),
                "IPv4",
            ),
            (
                SAMPLE.replace(r#""action": "drop""#, r#""action": "accept""#),
                "unknown variant",
            ),
            (
                SAMPLE.replace(r#""proto": "all"}"#, r#""proto": "all", "port": 22}"#),
                "port needs",
            ),
            (
                SAMPLE.replace(
                    r#""proto": "all"}"#,
                    r#""proto": "all", "peerz": "1.2.3.4"}"#,
                ),
                "unknown field",
            ),
            (SAMPLE.replace("isolate-host", "isolate host"), "profile id"),
            (SAMPLE.replace("ast_decoy", "../etc"), "asset id"),
        ];
        for (text, want) in bad {
            let e = ExecutorConfig::from_json(&text).expect_err(want);
            assert!(e.contains(want), "{e} should mention {want}");
        }
    }

    #[test]
    fn cidr_normalization() {
        assert_eq!(parse_cidr("10.0.0.1"), Ok("10.0.0.1/32".into()));
        assert!(parse_cidr("10.0.0.0/33").is_err());
        assert!(parse_cidr("::1").is_err());
    }
}
