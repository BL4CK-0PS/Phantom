# osquery Integration Guide

**Owner:** Kesivarshni · **Phase:** P2 (Phase A) · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine), [§5.7](../PHANTOM_Complete_Architecture.md#57-adaptive-deception-controller)

This document describes PHANTOM's `osquery` host-state collection and controller action verification integration.

---

## 1. Integration Architecture

PHANTOM consumes `osquery` in two strictly separated ways:

1. **Passive Host-State Telemetry (`phantom-sensor-osquery::OsqueryAdapter`)**
   - `osqueryd` runs scheduled queries on the Linux lab VM and logs NDJSON rows to `/var/log/osquery/osqueryd.results.log` via `logger_plugin: "filesystem"`.
   - `phantom-worker` reads the mounted file rotation-safely under `PHANTOM_SOURCES` (`<sensor_id>=osquery:osquery-results:<path>`), normalizing rows to `SensorKind::Osquery`, `EventType::HostState`, and `EvidenceType::Observed`.
2. **Active Controller Verification (`phantom-sensor-osquery::OsqueryVerifier`)**
   - Implements `phantom_controller::ActionVerifier` using fixed, non-interpolated read-only queries (`FixedQueryId::{Listening, Processes, Iptables}`) executed through `osqueryi --json` without a shell.
   - Registered opt-in via `PHANTOM_OSQUERY_VERIFIER_CONFIG` **after** `FirewallVerifier` in [main.rs](../../apps/phantom-worker/src/main.rs), so existing `FirewallVerifier` behavior for `ApplyFirewallProfile` remains intact whenever `PHANTOM_FIREWALL_EXECUTOR_CONFIG` is configured.

---

## 2. Target Version & Platform Assumptions

- **osquery version:** Linux `osquery` 5.x (`osqueryd` + `osqueryi`).
- **Host platform:** Ubuntu/Debian Linux lab VM (or Linux container host sharing kernel procfs/socket tables).
- **`iptables` vs `nf_tables`:** Core osquery reads legacy netfilter tables via kernel `/proc/net/ip_tables_names`. On modern Linux 5.x/6.x hosts using pure `nf_tables` without legacy tables populated, `SELECT ... FROM iptables` may return `no such table: iptables` or empty (`[]`).
  - Run `sensors/osquery/check-osquery.sh` on the lab VM before relying on osquery firewall checks.
  - When the `iptables` table is unavailable or returns zero rows, `OsqueryVerifier` reports `VerificationStatus::Unsupported` (`Verification::Unknown` -> `ExecutionStatus::Uncertain`), never `Confirmed`.

---

## 3. Scheduled Queries & SQL Compatibility

Configuration lives at [sensors/osquery/osquery.conf](../../sensors/osquery/osquery.conf) (validated by [check_osquery_conf.py](../../sensors/osquery/check_osquery_conf.py)):

| Query Name | Mode & Interval | SQL & Purpose |
|---|---|---|
| `listening_ports` | Differential (`60s`) | `SELECT lp.pid, lp.port, lp.protocol, lp.family, lp.address, lp.net_namespace, p.name AS process_name, p.path AS process_path, p.cmdline AS process_cmdline FROM listening_ports AS lp LEFT JOIN processes AS p ON lp.pid = p.pid WHERE lp.port > 0;` — Tracks opened/closed listening sockets without dropping rows lacking process visibility. |
| `processes` | Snapshot (`120s`) | `SELECT pid, name, path, cmdline, state, uid, gid, parent, on_disk, start_time FROM processes;` — Periodic process inventory including `on_disk` for deleted-executable checks. |
| `iptables` | Snapshot (`300s`) | `SELECT filter_name, chain, policy, target, protocol, src_ip, dst_ip, src_port, dst_port FROM iptables;` — Periodic firewall table visibility where legacy `iptables` is exposed. |

Verified osquery 5.x Linux columns:
- `listening_ports`: `pid`, `port`, `protocol` (`6`=TCP, `17`=UDP), `family`, `address`, `net_namespace`.
- `processes`: `pid`, `name`, `path`, `cmdline`, `state`, `uid`, `gid`, `parent`, `on_disk`, `start_time`.
- `iptables`: `filter_name`, `chain`, `policy`, `target`, `protocol`, `src_ip`, `dst_ip`, `src_port`, `dst_port`.

---

## 4. Configuration & Worker Registration

1. Install [sensors/osquery/osquery.conf](../../sensors/osquery/osquery.conf) to `/etc/osquery/osquery.conf` on the Linux lab VM (`filesystem` logger writing to `/var/log/osquery`, `utc: true`, log rotation enabled, zero host mutation).
2. Mount `/var/log/osquery` read-only into `phantom-worker` and configure:
   ```bash
   export PHANTOM_SOURCES="osquery-01=osquery:osquery-results:/var/log/osquery/osqueryd.results.log"
   ```
   The `osquery-results` format is locked strictly to `SensorKind::Osquery` in [config.rs](../../apps/phantom-worker/src/config.rs).
3. Optional controller verification configuration (`PHANTOM_OSQUERY_VERIFIER_CONFIG=/etc/phantom/osquery-verifier.json`):
   ```json
   {
     "expected_host": "lab-vm-01",
     "max_age_secs": 120,
     "verify_firewall_profiles": true,
     "decoys": {
       "ast_decoy_ssh": { "port": 2222, "protocol": "tcp", "process_name": "python3" }
     },
     "decoy_profiles": {
       "high-interaction": { "port": 2222, "protocol": "tcp", "process_name": "cowrie" }
     }
   }
   ```

---

## 5. Adapter Normalization, Timestamps & Deduplication

Implemented in [crates/phantom-sensor-osquery/src/lib.rs](../../crates/phantom-sensor-osquery/src/lib.rs):

- **Formats handled:**
  - Differential records (`action` = `"added"` | `"removed"`, `columns` object) -> 1 `NormalizedEvent`.
  - Snapshot records (`action` = `"snapshot"` or omitted, `snapshot` array) -> 1 `NormalizedEvent` per row; empty `snapshot: []` -> `Ok(vec![])`.
  - Failed query lines (`status != 0` or non-empty `error`), missing fields, non-objects, invalid `pid`/IP/port types, and invalid actions return `NormalizeError` so `phantom_ingestion::process_line` quarantines them with the raw payload preserved.
- **Canonical fields:**
  - `SensorKind::Osquery`, `EventType::HostState`, `EvidenceType::Observed`, `asset_id: None` (host resolution belongs to the asset registry).
  - `ProcessInfo` populated from `pid`, `name`/`process_name`, `path`/`process_path`, `cmdline`/`process_cmdline`.
  - `NetworkInfo` populated from `address`/`src_ip`, `port`/`src_port`, `dst_ip`, `dst_port`, `protocol` (`6`->`tcp`, `17`->`udp`, `1`->`icmp`); CIDR/port-range `iptables` fields remain verbatim in `data.columns`.
  - `data` retains `query_name`, `query_action`, `host_identifier`, `calendar_time` (when present), `counter`, `decorations`, and `columns`.
- **Timestamps:** Positive Unix epoch seconds in `unixTime` parse to `DateTime<Utc>` with the original numeric string preserved in `source_time_raw`; falls back to `calendarTime` only if it carries an explicit RFC 3339 / ISO 8601 UTC offset. Current time is never substituted.
- **Deduplication:** `dedup_key(SensorKind::Osquery, &[query_name, host_identifier, source_time_raw, action, row_hash])` where `row_hash` is `sha256_hex(canonical_json(columns))`.

---

## 6. Controller Verification Semantics

Implemented in [crates/phantom-sensor-osquery/src/verify.rs](../../crates/phantom-sensor-osquery/src/verify.rs):

- **Supported actions:** `ActivateDecoy`, `SwitchDecoyProfile`, and (when `verify_firewall_profiles: true`) `ApplyFirewallProfile`. `supports()` returns `false` for `IncreaseMonitoring` and `PreserveEvidence`.
- **Outcome mapping:**
  - `verified` -> `Verification::Confirmed` (`ExecutionStatus::Success`)
  - `failed` -> `Verification::Mismatch` (`ExecutionStatus::Failed`)
  - `uncertain` -> `Verification::Unknown` (`ExecutionStatus::Uncertain`)
  - `unsupported` -> `Verification::Unknown` (`ExecutionStatus::Uncertain`, `"status": "unsupported"` in detail payload)
- **Safety rules enforced:**
  - Observation freshness validated against `max_age_secs`, clock skew (`<= 60s`), and receipt `executed_at`.
  - Host identity validated against `expected_host` when configured.
  - Non-zero query status, JSON parse error, or missing expectations always produce `uncertain` (`Unknown`).
  - Empty `processes` or `listening_ports` results never pass verification (`uncertain` when namespace visibility is 0 rows).
  - Empty or erroring `iptables` results return `unsupported` (`Unknown`), never `verified`.
  - Structured detail payload preserves `status`, `action`, `action_id`, `query_id`, `host`, `observed_at`, `expected`, `observed`, and `reason`.

---

## 7. Fixtures, Testing & Live Validation

- **Synthetic fixtures** (under [tests/fixtures/osquery/](../../tests/fixtures/osquery/)):
  `listening-ports.jsonl`, `processes-snapshot.jsonl`, `iptables-rules.jsonl`, `iptables-unsupported.jsonl`, `empty-snapshot.jsonl`, `failed-query.jsonl`, `malformed.jsonl`, `duplicate.jsonl`, `verification-results.json`. All are synthetic test fixtures, not live host captures.
- **Static & Python validation (verified locally on Windows and on Linux CI):**
  ```bash
  python -m unittest discover -s sensors/osquery/tests -v
  ```
- **Rust formatting, tests & Clippy (verified on Linux CI via [`.github/workflows/ci-linux.yml`](../../.github/workflows/ci-linux.yml)):**
  ```bash
  cargo fmt -p phantom-sensor-osquery -p phantom-sensor-falco -p phantom-sensor-zeek -p phantom-sensor-sysmon -- --check
  cargo check --workspace --all-targets
  cargo test -p phantom-sensor-osquery -- --nocapture
  cargo test -p phantom-worker --lib -- --nocapture
  cargo test -p phantom-worker --test raw_sensors -- --nocapture
  cargo test -p phantom-worker --test zeek_sysmon -- --nocapture
  cargo test --workspace -- --nocapture
  cargo clippy --workspace --all-targets -- -D warnings
  ```
  - On Linux CI (`ubuntu-latest`), `phantom-sensor-osquery` (12 unit/fixture tests), `phantom-worker` (5 lib tests; 2 non-DB `raw_sensors` and 2 non-DB `zeek_sysmon` tests, with PostgreSQL-backed integration tests `#[ignore]`d without `PHANTOM_TEST_DATABASE_URL`), full workspace offline tests, and `cargo clippy --workspace --all-targets -- -D warnings` all pass. `cargo fmt --all -- --check` currently fails only on pre-existing unformatted workspace files outside our sensor crates.
  - On the Windows development workstation, Rust build scripts and `rustfmt` remain blocked by Windows Application Control (`os error 4551`), so Rust validation runs on the Linux CI workflow.
- **Live Linux lab VM validation (pending until deployed on Linux VM):**
  1. Run `bash sensors/osquery/check-osquery.sh sensors/osquery/osquery.conf` on the lab VM and verify `osqueryd --config_check` passes and record whether `iptables` uses legacy netfilter or `nf_tables`.
  2. Start `osqueryd` with `/etc/osquery/osquery.conf`, verify `/var/log/osquery/osqueryd.results.log` emits valid JSON lines for `listening_ports`, `processes`, and `iptables`, and capture recorded lines to supplement synthetic fixtures.
  3. Run a test `ActivateDecoy` / `ApplyFirewallProfile` execution and inspect `verification_result` in PostgreSQL `policy_executions`.

---

## 8. Known Limitations

- `osquery`'s built-in Linux `iptables` table cannot inspect pure `nf_tables` rulesets when legacy netfilter tables are unused; in those deployments `FirewallVerifier`'s direct `iptables -S` read-back (`crates/phantom-firewall-executor`) remains authoritative.
- Container filesystem isolation or rootless namespaces on the host can restrict `processes`/`listening_ports` visibility if `osqueryd` lacks host PID/network namespace scope.
- `osqueryd.results.log` tailing reports health observations (`observe_health`), but missing files or all-quarantined lines mark health degraded/down only when lines are read or missed.
