# Dharshan's components: implementation status

> **Superseded for the latest pass (2026-12-05):** see [dharshan-implementation-completion-report.md](dharshan-implementation-completion-report.md), which adds the three firewall profiles, executor idempotency, read-back rollback and BlackSpider hook ordering, the Wazuh foreign-sensor guard and archive-rotation following, MISP lookup scope and hash lookups, and Arkime availability and config hardening. The table below is the 2026-12-04 state.

**Branch:** `dharshan/final-integration` · **Updated:** 2026-12-04 · Evidence: [dharshan-final-verification-report.md](dharshan-final-verification-report.md) · Earlier audits: [repository audit](dharshan-repository-audit.md), [integration audit](dharshan-integration-audit.md).

Status values: `planned`, `in_progress`, `implemented`, `verified`, `blocked_pending_contract`. `verified` means a repeatable test in this repository demonstrates it; the "Kind" column says what that test exercises.

| Component | Status | Kind of evidence | Open |
|---|---|---|---|
| Suricata config (`sensors/suricata/deploy/`) | `verified` | Real Suricata 8.0.8: `-T`, merged config, all 4 local rules fire on replay (27/27) | Live capture on `br-honeynet` |
| Suricata adapter (`crates/phantom-sensor-suricata`) | `verified` | Recorded EVE through `phantom_ingestion::process_line` and the real worker into PostgreSQL | Schema sign-off (D1) |
| Wazuh decoder, rules, manager/agent config (`sensors/wazuh/deploy/`) | `implemented` | XML well-formed; config checker tests; FIM narrowed to decoy paths | `wazuh-logtest` not run: Docker disk full (B1) |
| Wazuh adapter (`crates/phantom-sensor-wazuh`) | `implemented` | Through `process_line` and the real worker, on **hand-written** alerts | Real recorded alerts (B1); firewall-log ownership (D3) |
| Rotation-safe tailing (`crates/phantom-ingestion/src/rotation.rs`) | `verified` (rename, dateext, copytruncate, restart) | Unit tests with controlled rotation; worker test rotates mid-stream | Wazuh's archive layout not followed (D7); Kishanth review (D2) |
| Raw source registration (`suricata-eve`, `wazuh-alerts`) | `verified` | Worker config tests; `raw_sensors.rs` | Kishanth review (D2) |
| Sensor health → `sensor_health` | `verified` | `raw_sensors.rs`: ok, degraded (all quarantined), down (missing); rule test incl. stale and unknown | Kishanth review of `Adapter::observe_health` (D2) |
| UFW perimeter (`sensors/ufw/`) | `verified` (container namespace) | 47 offline + 40 isolated-netns: apply, verify, tamper, reboot recovery, exact rollback, live-session `ss` guard, sshd-port guard | Isolation tests from a second machine on the lab VM |
| Firewall executor + verifier (`crates/phantom-firewall-executor`) | `blocked_pending_contract` | Mechanism verified: real iptables in a namespace; real policy run through the controller with PostgreSQL (iptables modelled); `firewall_state` written | Input contract and profile source (D4, D5), verifier choice (D6) |
| MISP enrichment (`crates/phantom-misp`, `apps/phantom-worker/src/intel.rs`) | `verified` (MISP mocked) | Writes `enrichments`, read back via the API's storage path; outage/backoff; no private IPs sent | Live check against the team's MISP |
| Arkime references (`crates/phantom-arkime`, `intel.rs`) | `verified` (no live Arkime) | `pcap_refs` one per flow, read back via `pcap_for` | Confirm `communityId`/time parameters on a real Arkime |
| Duplicate firewall ingestion | `verified` | `BLACKSPIDER_EGRESS_DROP` quarantined, raw kept; exactly one `firewall_block` per UFW block | Final ownership (D3) |

Regression status: 196 Rust tests pass with all database tests (baseline before this work: 132). See the report §5.
