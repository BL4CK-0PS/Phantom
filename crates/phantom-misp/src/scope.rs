//! Which indicators may be sent to MISP at all.
//!
//! Lab-internal and special-purpose indicators are not threat intelligence: a
//! lookup could only reveal the lab's layout to whoever runs the MISP instance.
//! They are filtered out **before** any request is built, whatever MISP is
//! configured. On top of the built-in ranges, operators list the lab's own
//! networks and domain suffixes (which may be publicly routable):
//!
//! * `PHANTOM_MISP_INTERNAL_CIDRS`: IPv4/IPv6 CIDRs, separated by commas or spaces.
//! * `PHANTOM_MISP_INTERNAL_DOMAINS`: domain suffixes, separated by commas or spaces.
//!
//! Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
//! 2001:db8::/32) are *not* filtered: real traffic never carries them, and the
//! repository's fixtures use them as stand-ins for public addresses.

use std::net::{IpAddr, Ipv4Addr};

use crate::indicator::{Indicator, IndicatorType};

pub const ENV_INTERNAL_CIDRS: &str = "PHANTOM_MISP_INTERNAL_CIDRS";
pub const ENV_INTERNAL_DOMAINS: &str = "PHANTOM_MISP_INTERNAL_DOMAINS";

/// Suffixes that never name a public host (RFC 6761, RFC 8375, common LAN use).
pub const BUILTIN_INTERNAL_SUFFIXES: [&str; 12] = [
    "local",
    "localhost",
    "localdomain",
    "internal",
    "intranet",
    "lan",
    "home.arpa",
    "corp",
    "test",
    "invalid",
    "in-addr.arpa",
    "ip6.arpa",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    fn parse(s: &str) -> Result<Self, String> {
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = ip
            .parse()
            .map_err(|_| format!("{s:?} is not an IP address or CIDR"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{s:?} has an invalid prefix length"))?,
        };
        Ok(Self { addr, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// The lookup policy: what may leave PHANTOM as a MISP query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LookupScope {
    internal_nets: Vec<Net>,
    internal_suffixes: Vec<String>,
}

/// Special-purpose IPv4 ranges never looked up (besides private, loopback,
/// link-local, multicast, broadcast and unspecified, which std classifies).
const SPECIAL_V4: [(Ipv4Addr, u8); 5] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),     // "this network"
    (Ipv4Addr::new(100, 64, 0, 0), 10), // shared address space (CGNAT, Tailscale)
    (Ipv4Addr::new(192, 0, 0, 0), 24),  // IETF protocol assignments
    (Ipv4Addr::new(198, 18, 0, 0), 15), // benchmarking
    (Ipv4Addr::new(240, 0, 0, 0), 4),   // reserved
];

fn v4_in(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX << (32 - u32::from(prefix));
    u32::from(ip) & mask == u32::from(net) & mask
}

/// Built-in rule: public-looking addresses only.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || SPECIAL_V4.iter().any(|(n, p)| v4_in(v, *n, *p)))
        }
        IpAddr::V6(v) => {
            let seg0 = v.segments()[0];
            let unique_local = (seg0 & 0xfe00) == 0xfc00;
            let link_local = (seg0 & 0xffc0) == 0xfe80;
            let mapped_ok = v
                .to_ipv4_mapped()
                .is_none_or(|m| is_public_ip(IpAddr::V4(m)));
            // 64:ff9b::/96 (NAT64) carries an IPv4 address; judge that address.
            let nat64_ok = if v.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let o = v.octets();
                is_public_ip(IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])))
            } else {
                true
            };
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || unique_local
                || link_local)
                && mapped_ok
                && nat64_ok
        }
    }
}

fn split_list(s: &str) -> impl Iterator<Item = &str> {
    s.split([',', ' ', '\t', '\n'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
}

impl LookupScope {
    /// Built-in rules plus the given lab networks and domain suffixes.
    pub fn new<'a>(
        internal_cidrs: impl IntoIterator<Item = &'a str>,
        internal_domains: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, String> {
        let internal_nets = internal_cidrs
            .into_iter()
            .map(Net::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let mut internal_suffixes = Vec::new();
        for d in internal_domains {
            let d = d
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if d.is_empty()
                || d.len() > 253
                || !d.split('.').all(|l| {
                    !l.is_empty()
                        && l.chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                })
            {
                return Err(format!("{d:?} is not a domain suffix"));
            }
            internal_suffixes.push(d);
        }
        Ok(Self {
            internal_nets,
            internal_suffixes,
        })
    }

    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let cidrs = get(ENV_INTERNAL_CIDRS).unwrap_or_default();
        let domains = get(ENV_INTERNAL_DOMAINS).unwrap_or_default();
        Self::new(split_list(&cidrs), split_list(&domains))
            .map_err(|e| format!("{ENV_INTERNAL_CIDRS}/{ENV_INTERNAL_DOMAINS}: {e}"))
    }

    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        is_public_ip(ip) && !self.internal_nets.iter().any(|n| n.contains(ip))
    }

    pub fn allows_domain(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        // A bare IP written as a "domain" is judged as an IP.
        if let Ok(ip) = d.parse::<IpAddr>() {
            return self.allows_ip(ip);
        }
        let under = |suffix: &str| d == suffix || d.ends_with(&format!(".{suffix}"));
        d.contains('.')
            && !BUILTIN_INTERNAL_SUFFIXES.iter().any(|s| under(s))
            && !self.internal_suffixes.iter().any(|s| under(s))
    }

    /// May this indicator be sent to MISP? Hashes carry no address and are allowed.
    pub fn allows(&self, i: &Indicator) -> bool {
        match i.kind() {
            IndicatorType::Ip => i
                .value()
                .parse::<IpAddr>()
                .is_ok_and(|ip| self.allows_ip(ip)),
            IndicatorType::Domain => self.allows_domain(i.value()),
            IndicatorType::Md5 | IndicatorType::Sha1 | IndicatorType::Sha256 => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect(s)
    }

    #[test]
    fn builtin_ranges_never_leave() {
        let s = LookupScope::default();
        for a in [
            "172.30.99.10",
            "10.0.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.9",
            "198.18.0.1",
            "198.19.255.1",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "ff02::1",
        ] {
            assert!(!s.allows_ip(ip(a)), "{a} must not be looked up");
        }
        for a in [
            "8.8.8.8",
            "198.51.100.7",
            "100.128.0.1",
            "2001:db8::1",
            "64:ff9b::808:808",
        ] {
            assert!(s.allows_ip(ip(a)), "{a} should be looked up");
        }
    }

    #[test]
    fn operator_lab_networks_and_domains_never_leave() {
        let s = LookupScope::from_lookup(|k| match k {
            ENV_INTERNAL_CIDRS => Some("203.0.113.0/24, 2001:db8:1::/48".into()),
            ENV_INTERNAL_DOMAINS => Some(".lab.example.org corp-net.io".into()),
            _ => None,
        })
        .expect("scope");
        assert!(!s.allows_ip(ip("203.0.113.9")));
        assert!(s.allows_ip(ip("198.51.100.7")));
        assert!(!s.allows_ip(ip("2001:db8:1::5")));
        assert!(s.allows_ip(ip("2001:db8:2::5")));
        for d in [
            "decoy.lab.example.org",
            "lab.example.org",
            "x.corp-net.io",
            "host.local",
            "printer.lan",
            "nas.home.arpa",
            "10.in-addr.arpa",
            "intranet",
            "a.internal",
            "db.test",
        ] {
            assert!(!s.allows_domain(d), "{d} must not be looked up");
        }
        for d in [
            "evil.example.com",
            "notlab.example.org",
            "corp-net.io.evil.com",
        ] {
            assert!(s.allows_domain(d), "{d} should be looked up");
        }
        assert!(
            !s.allows_domain("10.0.0.1"),
            "IP-shaped names are judged as IPs"
        );
    }

    #[test]
    fn indicators_and_bad_settings() {
        let s = LookupScope::default();
        assert!(s.allows(&Indicator::new(IndicatorType::Sha256, &"a".repeat(64)).expect("hash")));
        assert!(!s.allows(&Indicator::new(IndicatorType::Ip, "10.1.1.1").expect("ip")));
        assert!(!s.allows(&Indicator::new(IndicatorType::Domain, "web.lan").expect("dom")));
        assert!(LookupScope::new(["10.0.0.0/33"], []).is_err());
        assert!(LookupScope::new(["nonsense"], []).is_err());
        assert!(LookupScope::new([], ["bad domain"]).is_err());
    }
}
