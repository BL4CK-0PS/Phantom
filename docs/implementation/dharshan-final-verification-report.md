# Dharshan: final integration and verification report

**Branch:** `dharshan/final-integration` (from `main` at `fdf7ca0`; remote unchanged when work started) · **Date:** 2026-12-04 · **Nothing committed or pushed.**

## 1. Outcome

Four of the five components are integrated with Kishanth's real backend and verified by repeatable tests. **Wazuh** is integrated and tested on hand-written fixtures, but its **real-manager verification is blocked by this machine's disk**: Docker stores images on the root filesystem, which is 99% full, so the 1 GB `wazuh/wazuh-manager:4.14.11` image cannot be pulled. The firewall executor works end to end, but its **input contract is a proposal awaiting Kishanth's approval**, so it is registered only when explicitly configured.

| Acceptance criterion | Status | Evidence |
|---|---|---|
| 1. Suricata raw events accepted by the real pipeline | `verified` | §4: `phantom-sensor-suricata` fixtures through `process_line`; `raw_sensors.rs` through the worker into PostgreSQL |
| 2. Wazuh raw events accepted by the real pipeline | `implemented` | Same path, hand-written alerts only. Real `alerts.json` not yet captured (§6, B1) |
| 3. Adapters use Kishanth's types and interfaces | `verified` | `impl phantom_ingestion::Adapter`; `phantom_domain::NormalizedEvent`; local schema mirror deleted |
| 4. Dedup matches the backend fingerprint exactly | `verified` | `phantom_domain::fingerprint::dedup_key`; cross-implementation vector `sha256:3d92a1f4…5daf` |
| 5. Timestamps handle real sensor formats | `verified` | `+0000` (recorded Suricata 8.0.8), `+00:00`, `Z`, missing zone rejected |
| 6. Rotation does not silently lose records | `verified` (rename, dateext, copytruncate) · `implemented` with stated limit (Wazuh's own archive layout, compressed copies) | `rotation.rs` tests; worker test rotates mid-stream |
| 7. UFW passes safety and rollback tests | `verified` (container namespace) | 47 offline + 40 isolated-netns, incl. live-session `ss` guard and exact rollback |
| 8. Firewall executor registered and verified | `blocked_pending_contract` for production · mechanism `verified` | Real iptables in a namespace; real policy run with PostgreSQL (iptables modelled) |
| 9. MISP enrichments written and retrievable | `verified` (MISP mocked) | `intel.rs` test via `events::enrichments` (the API's read path) |
| 10. Arkime references persisted and retrievable | `verified` (no live Arkime) | `intel.rs` test via `events::pcap_for` (the API's read path) |
| 11. Sensor health reaches the backend | `verified` | `raw_sensors.rs`: ok / degraded / down rows in `sensor_health` |
| 12. Duplicate firewall ingestion prevented | `verified` | `BLACKSPIDER_EGRESS_DROP` quarantined (raw kept), exactly 2 `firewall_block` stored |
| 13. Existing tests still pass | `verified` | Baseline 132 → 196 passed, 0 failed, all DB tests included |
| 14. No unresolved critical security findings | `verified` for scanned items | §7 |
| 15. Documentation reflects implementation | done | this file, status, audit resolution, guides |

## 2. Files

### Created

| Path | Purpose |
|---|---|
| `crates/phantom-sensor-util/` | Sensor timestamp parser (`+0000`), typed field access returning `NormalizeError` |
| `crates/phantom-sensor-suricata/` | Suricata EVE adapter on `phantom_ingestion::Adapter` (+ health observation) |
| `crates/phantom-sensor-wazuh/` | Wazuh alerts adapter on `phantom_ingestion::Adapter`, time-basis handling |
| `crates/phantom-firewall-executor/` | `ActionExecutor` + `ActionVerifier` for `ApplyFirewallProfile`; config format (proposed) |
| `crates/phantom-misp/` | MISP client (moved from `sensors/misp/client`, times now `DateTime<Utc>`) |
| `crates/phantom-arkime/` | Arkime link/ref builder (moved from `sensors/arkime/links`, times now `DateTime<Utc>`) |
| `crates/phantom-ingestion/src/rotation.rs` | `read_following_rotation` (REVIEW: Kishanth's crate) |
| `apps/phantom-worker/src/intel.rs` | MISP enrichment and Arkime reference worker step (REVIEW) |
| `apps/phantom-worker/tests/{raw_sensors,firewall_policy,intel}.rs` | Database-backed integration tests |
| `crates/phantom-firewall-executor/tests/{executor,real_iptables}.rs` | Executor tests (model) and real-iptables test (feature `netns-tests`) |
| `sensors/ufw/tests/run-executor-netns-test.sh` | Runs the executor against real iptables in a throwaway container |
| `docs/implementation/dharshan-final-verification-report.md` | This report |

### Modified (Kishanth-owned files, each change marked `REVIEW(Kishanth)`)

| Path | Change | Why |
|---|---|---|
| `crates/phantom-ingestion/src/adapter.rs` | Default method `Adapter::observe_health` + `HealthObservation` | Health hook (audit F5); default keeps existing adapters unchanged |
| `crates/phantom-ingestion/src/{lib,tailer}.rs` | Export rotation API, `identity_of`, `ResetReason::Rotated` | Rotation (F6) |
| `crates/phantom-storage/src/ingest.rs` | `ensure_sensor` | Health for a sensor whose file is missing |
| `crates/phantom-storage/src/events.rs` | `insert_enrichment`, `enrichment_candidates`, `upsert_pcap_ref` | Missing writers (F11, F12) |
| `crates/phantom-storage/src/control.rs` | `record_firewall_state` | Missing writer (F10) |
| `crates/phantom-domain/src/ids.rs` | `ENRICHMENT = "enr"`, `PCAP_REF = "pcp"` | ID prefixes for the new rows |
| `apps/phantom-worker/src/config.rs` | Formats `suricata-eve`, `wazuh-alerts`, locked to their sensor kind | Raw source registration (F4) |
| `apps/phantom-worker/src/runner.rs` | Adapters, rotation-aware reads, per-source health, read errors isolated per source, `tick_with_intel`, `firewall_state` after verified success | F4, F5, F6, F10–F12; `tick` keeps its signature |
| `apps/phantom-worker/src/{main,lib}.rs`, `Cargo.toml` | Opt-in executor and intel registration | F10–F12 |
| `.gitignore`, `Cargo.lock` | Dharshan paths; new crates (`url`, `ureq`) | — |

### Modified (Dharshan-owned)

`sensors/ufw/phantom-firewall.sh` (live-session `ss` guard, sshd-port check, exact admin-rule rollback), `sensors/ufw/tests/run-isolated-netns-test.sh` (new scenarios), `sensors/wazuh/deploy/agent/ossec-agent-phantom.xml` (FIM on decoy path only, `/etc` removed), `sensors/wazuh/deploy/health.sh`, `sensors/run-all-tests.sh`, `sensors/wazuh/tests/validate-logtest.sh` (4.14.11).

### Removed (Dharshan's own, superseded)

The separate `sensors/` Cargo workspace: `sensors/common` (local schema mirror), `sensors/{suricata,wazuh}/adapter`, `sensors/cli`, `sensors/{Cargo.toml,Cargo.lock,clippy.toml}`. There is now one schema (`phantom-domain`) and one workspace.

## 3. Backend interfaces used

`phantom_ingestion::{Adapter, RawRecord, NormalizeError, process_line, read_new_lines, Cursor, TailLine}` · `phantom_domain::{NormalizedEvent, NetworkInfo, RuleInfo, EventType, EvidenceType, SensorKind, fingerprint::{dedup_key, dedup_key_from_record}, policy::{ResolvedAction, ActionKind, ExecutionStatus}}` · `phantom_controller::{ActionExecutor, ActionVerifier, ExecError, Verification, run}` · `phantom_storage::{ingest::commit_batch, views::record_sensor_health, events::{enrichments, pcap_for}, control::*}` · `phantom_api_contracts::{SensorHealthRecord, SensorStatus}` · worker `Executors`, `tick`.

## 4. Integration flow per sensor

- **Suricata:** `eve.json` → `PHANTOM_SOURCES=suricata-01=suricata:suricata-eve:<path>` → `read_following_rotation` → `process_line(SuricataAdapter)` → `NormalizedEvent::validate` → `commit_batch` (raw + events + cursor, dedup on `dedup_key`) → correlation (Community ID links alert, flow and protocol records) → risk. `stats` lines: no event; `observe_health` → `sensor_health` (drops > 0 = degraded).
- **Wazuh:** `alerts.json` → `wazuh-alerts` format → same path. `[UFW BLOCK]` rules 100100/100101 → `firewall_block`; syscheck → `file_integrity_change`; others → `host_alert`. `BLACKSPIDER_EGRESS_DROP` → quarantined (ownership open).
- **UFW perimeter:** `sensors/ufw/phantom-firewall.sh` (host scripts, independent of the backend).
- **Firewall profiles:** policy → `phantom_controller::evaluate` (safety guard checks synthetic target, approved `(id, version)` in `firewall_profiles`, cooldown, limits) → `FirewallExecutor::execute` (atomic chain swap) → `FirewallVerifier::verify` (read-back) → `finish_execution` + audit → `record_firewall_state` on confirmed success.
- **MISP:** new network events → public IPs and DNS/HTTP/TLS names → `MispClient::lookup` (blocking, off the runtime) → `insert_enrichment` → `GET /events/{id}/enrichments`. Never creates events, never read by risk or policy.
- **Arkime:** new events with a Community ID → `pcap_ref_for_event` (±60 s) → `upsert_pcap_ref` (one row per flow) → `GET /events/{id}/pcap`. The UI builds the link (format in `crates/phantom-arkime`).

## 5. Tests executed (this session, after all changes)

Environment for Rust: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0` (smaller build output only). PostgreSQL 18 (`postgres:18`, docs ask for 17) on `127.0.0.1:55439` with host networking, because Docker port publishing on this host resets connections.

| Command | Result | Kind |
|---|---|---|
| Baseline before any change: `cargo test --workspace --no-fail-fast -- --include-ignored` | **132 passed, 0 failed** | unit + DB |
| `cargo clippy --workspace --all-targets -- -D warnings` | **clean** | static |
| `cargo test --workspace --no-fail-fast -- --include-ignored` | **196 passed, 0 failed, 0 ignored** | unit, fixture, mocked-integration, real-DB integration |
| `rustfmt --edition 2024 --check` on the 26 Dharshan-authored Rust files | clean | format |
| `cargo fmt --all -- --check` | **fails, pre-existing**: 50 of Kishanth's files on `main` were never rustfmt-formatted; not reformatted here to keep his diff reviewable | format |
| `sensors/ufw/tests/run-offline-tests.sh` | **47 passed** | unit |
| `sensors/ufw/tests/run-isolated-netns-test.sh` | **40 passed, 0 failed** | container (real ufw/iptables, own netns) |
| `sensors/ufw/tests/run-executor-netns-test.sh` | **PASS** (apply, switch, old chain deleted, tamper → mismatch, BlackSpider chain untouched, no ACCEPT) | container (real iptables) |
| `sensors/suricata/tests/validate-config.sh` | **27 passed** on Suricata 8.0.8 | container (real Suricata) |
| `python3 -m unittest discover -s sensors/wazuh/tests` | **6 passed** | unit |
| `python3 -m unittest discover -s sensors/arkime/tests` | **4 passed** | unit |
| `xmllint` on Wazuh decoder, rules, manager and agent fragments | well-formed | static |
| `shellcheck -x` on all scripts | clean | static |
| `sensors/wazuh/tests/validate-logtest.sh` | **not run**: image not available (§6 B1) | — |

New Rust tests by area (all in the 196): sensor-util 3 · Suricata 6 · Wazuh 7 · rotation 7 · worker config 1 · raw-sensor worker 2 · firewall executor 9 · firewall policy e2e 1 · MISP 20 · Arkime 6 · intel 2.

**Real vs mocked.** Real: Suricata binary and its EVE output, PostgreSQL, ufw/iptables (inside a container namespace), the worker, storage and controller code. Mocked or modelled: MISP (mock `Enricher` and mock transport; the real ureq transport is tested only against local sockets), Arkime (no instance; links follow the doc format), iptables inside the database-backed policy test (in-memory model; the same executor code runs on real iptables separately). No test touched this machine's own firewall.

**Regressions:** none. One earlier claim was corrected: the old separate workspace had 64 Rust tests, not 92.

## 6. Blockers and decisions required

| # | Blocker / decision | Owner | Effect today | Files affected |
|---|---|---|---|---|
| B1 | Root filesystem 99% full (Docker data). `wazuh-manager:4.14.11` (1 GB) cannot be pulled, so `wazuh-logtest` and real `alerts.json` capture are not done | You (machine) | Wazuh decoder/rules and adapter verified only on hand-written alerts | `sensors/wazuh/tests/validate-logtest.sh`, `tests/fixtures/wazuh/` |
| D1 | Schema v1 sign-off (checklist item still open) | Kishanth | Adapters built on the code as it is at `fdf7ca0` | `crates/phantom-domain/src/event.rs` |
| D2 | Approve the review-marked changes to shared crates (§2) | Kishanth | Integration depends on them | listed in §2 |
| D3 | Firewall-log ownership (§19 item 11) | Kishanth + team | `BLACKSPIDER_EGRESS_DROP` quarantined by the Wazuh adapter; no other path exists until BlackSpider's adapter lands. Option A (BlackSpider owns it): no change. Option B (Wazuh owns it): add a decoder in `local_decoder.xml`, map it in `phantom-sensor-wazuh`, and BlackSpider must not set `BLACKSPIDER_FIREWALL_LOG` | `crates/phantom-sensor-wazuh/src/lib.rs`, `sensors/wazuh/deploy/manager/*.xml` |
| D4 | Firewall executor input contract: the file format, "profiles only restrict", the two sources of truth (DB `(id, version)` vs executor file), `vm` targets | Kishanth | Executor registered only if `PHANTOM_FIREWALL_EXECUTOR_CONFIG` is set | `crates/phantom-firewall-executor/src/config.rs`, `apps/phantom-worker/src/main.rs` |
| D5 | `firewall_profiles` writer (no API or seed exists); tests insert rows directly | Kishanth | Policies can only reference profiles inserted by hand | `crates/phantom-storage`, `apps/phantom-api` |
| D6 | `ApplyFirewallProfile` verifier choice: this read-back verifier, or Kesivarshni's osquery verifier | Kishanth + Kesivarshni | This verifier is registered with the executor | `apps/phantom-worker/src/main.rs` |
| D7 | Wazuh's archive rotation (`logs/alerts/<y>/<m>/…gz`) is not followed; lines written after the last read on the rotation day can be lost | Kishanth (tailer) / Dharshan (Wazuh config) | Reported as `Replaced` in the worker log | `crates/phantom-ingestion/src/rotation.rs` |
| D8 | BlackSpider adapter (needed so the inbound-SSH Suricata alert joins the session's investigation via Community ID) | Kishanth | Each alerted flow and each FIM change opens its own investigation (standalone seeds) | — |
| D9 | `cargo fmt` policy for the repo (50 files unformatted on `main`) | Kishanth | Workspace `cargo fmt --check` fails before and after this work | — |

## 7. Security review (all changed and created files)

| Check | Result |
|---|---|
| Hardcoded secrets | None (scan of 104 files; only test placeholders) |
| Machine-specific paths | None |
| Shell execution / command injection | Rust runs only `iptables` with argument vectors; every value validated at config load (IPv4/CIDR, port, enums, IDs). No `sh -c` anywhere |
| Unsafe firewall operations | Executor creates/flushes/deletes only its own chains; atomic swap; no `ACCEPT`; telemetry exempted; refuses non-synthetic and `vm` targets; `DOCKER-USER` missing → fail. UFW script: never flushes foreign chains, never `ufw reset`, refuses when live SSH peers are outside `ADMIN_IP` or `ss` is unavailable, exact admin-rule rollback |
| Config file permissions | Executor config refused if group- or other-writable; Arkime render writes mode 600 |
| Path traversal | Executor/asset IDs restricted to `[A-Za-z0-9_-]`; worker paths come from admin config only |
| Unauthenticated sensor ingestion | Unchanged design: sensors are read from read-only mounts; no network ingest endpoint added |
| Sensitive data in logs | MISP key redacted in `Debug`; MISP failures log the indicator and error only |
| Unsafe URL generation | Arkime base URL rejects credentials, query and fragment; values percent-encoded |
| Tailing races | Rotation waits for the writer to reopen before moving on; unterminated final fragments kept, not dropped |
| Duplicate ingestion | Backend dedup keys; egress drops quarantined; re-reads and duplicated content tested |
| Unbounded work | Per tick: 20 batches/source, 50 events and 20 MISP lookups, 500 events for Arkime refs; MISP reply ≤ 4 MiB; line ≤ 256 KiB; data ≤ 64 KiB |
| Uncontrolled alerting | Suricata local rules thresholded 1/source/minute; FIM limited to decoy paths |
| Insecure defaults | Executor, MISP and Arkime off unless configured; invalid configuration refuses to start |

Residual (not critical): the DB policy test models iptables; MISP TLS verified only by design (no live instance); `unwrap_used` is a warning (not deny) in Kishanth's workspace lints.

## 8. Deployment commands

```bash
# Worker sources (one per sensor; formats are locked to their sensor kind)
export PHANTOM_SOURCES="suricata-01=suricata:suricata-eve:/srv/phantom/suricata/logs/eve.json;wazuh-01=wazuh:wazuh-alerts:/srv/phantom/wazuh/logs/alerts/alerts.json"
export PHANTOM_SENSOR_STALE_SECS=300

# Optional context (unset = off; set but invalid = worker refuses to start)
export PHANTOM_MISP_URL=https://<misp>  PHANTOM_MISP_API_KEY=<secret from env/secret store>  # PHANTOM_MISP_CA_CERT=/path/ca.pem
export PHANTOM_ARKIME_BASE_URL=http://<analyst-zone addr>:8005  PHANTOM_ARKIME_WINDOW_SECS=60

# Optional firewall executor (proposed contract; root-owned, not group/other-writable)
export PHANTOM_FIREWALL_EXECUTOR_CONFIG=/etc/phantom/firewall-executor.json

cargo run --release -p phantom-worker

# Sensors and perimeter
docker compose -f sensors/suricata/deploy/compose.yaml --env-file sensors/suricata/deploy/.env up -d
docker compose -f sensors/wazuh/deploy/compose.yaml --env-file sensors/wazuh/deploy/.env up -d
sudo sensors/ufw/phantom-firewall.sh plan --config /etc/phantom/firewall.env      # review
sudo sensors/ufw/phantom-firewall.sh apply --config /etc/phantom/firewall.env --confirm-host "$(hostname)"
```

## 9. Verification commands

```bash
export PHANTOM_TEST_DATABASE_URL=postgres://phantom:<pw>@127.0.0.1:<port>/phantom   # PostgreSQL 17/18, CREATE DATABASE allowed
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast -- --include-ignored
sensors/ufw/tests/run-offline-tests.sh
sensors/ufw/tests/run-isolated-netns-test.sh
sensors/ufw/tests/run-executor-netns-test.sh
sensors/suricata/tests/validate-config.sh
WAZUH_IMAGE=wazuh/wazuh-manager:4.14.11 sensors/wazuh/tests/validate-logtest.sh   # after `docker pull`, needs ~3 GB free on Docker's disk
python3 -m unittest discover -s sensors/wazuh/tests
python3 -m unittest discover -s sensors/arkime/tests
sudo sensors/ufw/phantom-firewall.sh verify --config /etc/phantom/firewall.env    # on the lab VM, then the isolation tests from another machine
```

## 10. Remaining work

1. Free space on the Docker disk, pull `wazuh/wazuh-manager:4.14.11`, run `validate-logtest.sh`, record real `alerts.json` (UFW, FIM, sshd) into `tests/fixtures/wazuh/recorded-*.jsonl`, add a fixture test on them (B1).
2. Kishanth's decisions D1–D9, especially D3 (firewall-log ownership) and D4/D5 (executor contract, profile writer).
3. Live MISP and Arkime checks on the lab (lookups against the team's MISP; open one generated link in Arkime and confirm `communityId` and the time parameters).
4. Isolation tests from a second machine on the real lab VM (docs/operations/testing.md); nothing here replaces them.
