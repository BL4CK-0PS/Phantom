//! Prefixed, time-sortable identifiers: `evt_01J...`.

use ulid::Ulid;

pub const EVENT: &str = "evt";
pub const RAW_EVENT: &str = "raw";
pub const INVESTIGATION: &str = "inv";
pub const LINK: &str = "lnk";
pub const RISK: &str = "rsk";
pub const POLICY: &str = "pol";
pub const EXECUTION: &str = "exe";
pub const AUDIT: &str = "aud";
pub const USER: &str = "usr";
pub const SESSION: &str = "ses";
/// REVIEW(Kishanth): added by Dharshan for the MISP and Arkime writers.
pub const ENRICHMENT: &str = "enr";
pub const PCAP_REF: &str = "pcp";

pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", Ulid::generate())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_have_prefix_and_are_unique() {
        let a = new_id(EVENT);
        let b = new_id(EVENT);
        assert!(a.starts_with("evt_"));
        assert_eq!(a.len(), 4 + 26);
        assert_ne!(a, b);
    }
}
