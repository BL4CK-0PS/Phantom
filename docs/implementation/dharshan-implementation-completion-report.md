# Dharshan: implementation completion report

**Branch:** `dharshan/complete-implementation`, created from `origin/main` at `4007e2b` (includes `710eede`). Backup ref `backup/pre-dharshan-completion` points at the same commit. **Nothing committed, pushed or merged.** Date: 2026-12-05.

**Scope of this pass:** implementation only. No services were deployed, no images were downloaded, and the host firewall was not touched. Container tests ran only from images already cached locally, in throwaway `--rm` containers with their own network namespaces.

Earlier evidence (live PostgreSQL runs, the B1 disk blocker): [dharshan-final-verification-report.md](dharshan-final-verification-report.md).

## 1. Status of every §21.2 requirement

Statuses: `IMPLEMENTED`, `PARTIALLY_IMPLEMENTED`, `BLOCKED_BY_TEAM_APPROVAL`, `NOT_IMPLEMENTED`. **"Live" says whether the behaviour was ever shown on a real deployment. It never was in this pass**, and no row claims it.

### P0: perimeter (UFW)

| # | Requirement | Status | Files | What exists | Validation (this pass) | Remaining / external |
|---|---|---|---|---|---|---|
| 1 | Admin SSH allowed **first**; lockout prevention | IMPLEMENTED | `sensors/ufw/phantom-firewall.sh` | Admin rule added before any default change; live-session `ss` guard; refuses if `sshd` listens on another port | offline 54/54; netns 40/40 | Live: lab VM |
| 2 | Default deny incoming (and routed) | IMPLEMENTED | same | `ufw default deny incoming/routed`; `verify` checks both | netns 40/40 | — |
| 3 | Outbound policy (deny once setup is finished) | IMPLEMENTED | same, `firewall.env.example` | `OUTBOUND_LOCKDOWN` + typed `OUTBOUND_ALLOW` | offline | Lab's real allow list |
| 4 | Firewall logging on | IMPLEMENTED | same | `low`/`medium` only; `verify` fails when off | netns | — |
| 5 | Bind every published port | IMPLEMENTED | sensor compose files; `check_published_ports` in the script | Wazuh binds `WAZUH_BIND_ADDR`; Suricata host-mode, no ports; `verify` flags `0.0.0.0` publishes | netns | Live: lab VM |
| 6 | `PHANTOM_DOCKER_IN` chain (conntrack original port) | IMPLEMENTED | same | Chain + hook on `EXT_IF`; **new** `DECOY_EXTRA_PORTS` (SIM_NET only; admin, API, decoy and Wazuh ports refused) | offline: 7 new cases | — |
| 7 | Coexistence with BlackSpider chains after reload/reboot | IMPLEMENTED | same, `systemd/phantom-docker-in.service` | Never touches `BS_EGRESS_*`; systemd re-hook after Docker | netns (simulated reboot) | Real reboot on lab VM |
| 8 | Exact rollback; safe state on failure | IMPLEMENTED | same | Backup per apply; admin rule compared exactly | netns 40/40 | — |
| 9 | **Done when:** isolation tests pass from another machine | NOT_IMPLEMENTED (cannot be done here) | `docs/operations/testing.md` | Procedure only | — | Lab VM + second machine |

### P1: Suricata

| # | Requirement | Status | Files | What exists | Validation | Remaining / external |
|---|---|---|---|---|---|---|
| 10 | Capture on `br-honeynet` | IMPLEMENTED | `sensors/suricata/deploy/compose.yaml`, `suricata.env.example` | `-i ${SURICATA_CAPTURE_IFACE:-br-honeynet}`, host network, `HOME_NET` override | `validate-config.sh` 27/27 | Live capture |
| 11 | IDS mode only | IMPLEMENTED | same | AF_PACKET `-i`; no NFQ, no copy-mode | config dump check | — |
| 12 | EVE JSON with Community ID | IMPLEMENTED | `deploy/phantom.yaml` | Complete `outputs` section (the include replaces sections) | 27/27 on Suricata 8.0.8 | — |
| 13 | ET Open via `suricata-update` | IMPLEMENTED | **new** `deploy/update-rules.sh`, `update/disable.conf` | Update → `suricata -T` → `SIGUSR2` reload only if the test passes | shellcheck | Not run: needs a running sensor and egress to the ET mirror |
| 14 | Local decoy rules (1000001–1000004) | IMPLEMENTED | `deploy/rules/phantom-local.rules` | Thresholded; all four fire on replay | 27/27 | — |
| 15 | Adapter on the real `Adapter` trait | IMPLEMENTED | `crates/phantom-sensor-suricata` | `phantom_domain` types, backend `dedup_key`, `+0000` times, `stats` → health | 6 tests | Schema sign-off (D1) |
| 16 | Fixtures and adapter tests | IMPLEMENTED | `tests/fixtures/suricata/` | Recorded by Suricata 8.0.8 from a synthetic pcap | pass | — |
| 17 | **Done when:** a decoy probe produces an alert in PHANTOM | PARTIALLY_IMPLEMENTED | worker, `raw_sensors.rs` | Pipeline path proven earlier with recorded EVE into PostgreSQL | DB tests not run this pass (no PostgreSQL allowed) | Live probe on the lab |

### P1: Wazuh

| # | Requirement | Status | Files | What exists | Validation | Remaining / external |
|---|---|---|---|---|---|---|
| 18 | Manager only (no indexer/dashboard) | IMPLEMENTED | `sensors/wazuh/deploy/compose.yaml` | Agent ports only, bound; API not published | YAML reviewed | — |
| 19 | Agents on lab hosts | IMPLEMENTED (config) | `deploy/agent/ossec-agent-phantom.xml`, `check_ossec_conf.py` | UFW log once, FIM on decoy paths, AR off | checker 6/6; well-formed | Installing agents on lab hosts |
| 20 | Active response off | IMPLEMENTED | agent + manager fragments | Checker enforces both | 6/6 | — |
| 21 | Decoder/rules for `[UFW BLOCK]` | IMPLEMENTED, not logtest-validated | `deploy/manager/local_decoder.xml`, `local_rules.xml` | 100100 (ports), 100101 (ICMP) | well-formed XML | `wazuh-logtest` needs the 1 GB image (B1) |
| 22 | Decoder for `BLACKSPIDER_EGRESS_DROP` | BLOCKED_BY_TEAM_APPROVAL (D3) | `crates/phantom-sensor-wazuh` | Deliberately not decoded; quarantined with raw kept | fixture test | Team decision on ownership |
| 23 | Wazuh adapter | IMPLEMENTED | `crates/phantom-sensor-wazuh` | Time basis (log line vs manager), `firewall_block`/FIM/`host_alert`, dedup by alert `id` | 8/8 | Real recorded alerts (B1) |
| 24 | Wazuh does not forward Suricata or Sysmon | IMPLEMENTED (**new adapter guard**) | `crates/phantom-sensor-wazuh/src/lib.rs`, `tests/fixtures/wazuh/foreign-sensors.jsonl` | Checker rejects such `<localfile>`; adapter quarantines `suricata`/`sysmon` groups and `eve.json`/Sysmon locations | new test | — |
| 25 | Rotation-safe ingestion of `alerts.json` | IMPLEMENTED (**new**) | `crates/phantom-ingestion/src/rotation.rs`, `deploy/manager/local_internal_options.conf` | Drains `alerts/<YYYY>/<Mon>/ossec-alerts-<DD>.json` by identity; `monitord.compress=0` keeps it readable | new rotation test; ingestion 26/26 | Verify the option on a real manager |
| 26 | Health | PARTIALLY_IMPLEMENTED | worker `runner.rs`, `deploy/health.sh` | Ingestion health (`ok`/`unknown`/`down`/`degraded`) in `sensor_health`; agent state via `agent_control -l` | earlier DB test | Agent-disconnect alerts not ingested: real format unrecorded (B1) |
| 27 | **Done when:** firewall blocks appear once each as `firewall_block` | PARTIALLY_IMPLEMENTED | adapter + worker | One event per alert `id`; egress drops quarantined | earlier DB test, hand-written alerts | Real manager (B1); D3 |

### P2: firewall profiles and typed executor

| # | Requirement | Status | Files | What exists | Validation | Remaining / external |
|---|---|---|---|---|---|---|
| 28 | Profiles `baseline`, `isolate-host`, `expose-decoy` | IMPLEMENTED (**new**) for container targets | `sensors/ufw/profiles/firewall-executor.example.json`, `README.md` | Three versioned profiles; telemetry exempted first; required-profile check | all 3 cycled on **real iptables** in a netns container | VM targets: D4 |
| 29 | Schema validation, typed actions, no shell | IMPLEMENTED | `crates/phantom-firewall-executor/src/config.rs`, `iptables.rs` | `deny_unknown_fields`, IPv4/CIDR/port/ID checks; argv only; no ACCEPT | 5 config tests | — |
| 30 | Targets limited to approved synthetic assets | IMPLEMENTED | `iptables.rs` `plan` + controller safety guard | Non-synthetic, unknown, `vm` refused before running anything | unit + real | Asset registry source (D5) |
| 31 | Idempotency | IMPLEMENTED (**new at the executor level**) | `iptables.rs` `apply_profile` | Re-applying the profile in force changes nothing (`unchanged: true`); the controller's idempotency key and cooldown remain | unit + real `iptables -C` | — |
| 32 | Cooldown, rate limit, concurrency | IMPLEMENTED | `phantom-controller` (cooldown, caps); executor mutex (**new**) | Apply and read-back serialized per executor | unit | One worker per deployment assumed |
| 33 | Read-back verification | IMPLEMENTED | `iptables.rs` `verify` | Rule count, each rule `-C`, dispatch, hook, **new hook-order check** | unit + real | Osquery cross-check (D6) |
| 34 | Exact rollback on failure | IMPLEMENTED (**new read-back before commit**) | `iptables.rs` | A new generation is read back while the old one still exists; on mismatch it is discarded and the old profile stays | unit test asserts identical state | — |
| 35 | Never cut telemetry; never hide BlackSpider evidence | IMPLEMENTED (**defect fixed**) | `iptables.rs` `ensure_hook` | The hook was at position 1, so `isolate-host` hid `BLACKSPIDER_EGRESS_DROP`; now always after `BS_EGRESS_*`, corrected without a gap | unit + real (listing shows BS first) | Traffic-level test on the lab |
| 36 | Audit and execution outcome | IMPLEMENTED | controller `finish_execution`, `record_firewall_state` | Unchanged | earlier DB test | — |
| 37 | Disabled by default | IMPLEMENTED | worker `main.rs` | Only with `PHANTOM_FIREWALL_EXECUTOR_CONFIG`; invalid = refuse to start | — | — |
| 38 | Executor contract / profile source of truth | BLOCKED_BY_TEAM_APPROVAL (D4, D5, D6) | `config.rs`, worker `main.rs`, **new** CLI `phantom-firewall-profiles` | Worker warns at startup about approved DB profiles the file lacks; `db-rows` prints proposed `firewall_profiles` rows and writes nothing | CLI run | Kishanth decides |

### P2: MISP

| # | Requirement | Status | Files | What exists | Validation | Remaining / external |
|---|---|---|---|---|---|---|
| 39 | MISP instance, feeds, no outbound sharing | NOT_IMPLEMENTED (deployment) | `docs/sensors/misp.md` | Procedure documented; client is read-only (`restSearch` only, User role) | — | Deploy `MISP/misp-docker` with enough disk |
| 40 | Enrichment client | IMPLEMENTED | `crates/phantom-misp` | Validation, timeouts, cache, 401/429/5xx handling, `Retry-After`, key redacted | 11 unit + 9 mock + 3 socket tests | Live MISP |
| 41 | Never send internal indicators | IMPLEMENTED (**extended**) | **new** `crates/phantom-misp/src/scope.rs`, `apps/phantom-worker/src/intel.rs` | Adds CGNAT/Tailscale `100.64/10`, `0/8`, `192.0.0/24`, `198.18/15`, `240/4`, NAT64, internal TLDs, and lab `PHANTOM_MISP_INTERNAL_CIDRS`/`_DOMAINS` | 3 scope tests + worker test | — |
| 42 | IPs, domains, hashes | IMPLEMENTED (**hashes new**) | `intel.rs`, `crates/phantom-storage/src/events.rs` | FIM `sha256_after` → `sha1` → `md5`; FIM events now candidates | worker test | — |
| 43 | Persist and expose; context, never evidence | IMPLEMENTED | `events.rs` writers; `GET /api/v1/events/{id}/enrichments` | No events, not read by risk or controller | earlier DB test | UI display: Amirtha P2 |

### P3: Arkime

| # | Requirement | Status | Files | What exists | Validation | Remaining / external |
|---|---|---|---|---|---|---|
| 44 | Capture and viewer configuration | IMPLEMENTED (config) | `sensors/arkime/deploy/` | **New:** BPF limited to the honeynet, `maxFileSizeG`, `rotateIndex`, privilege drop, `authMode=digest`; validated, mode 600 | renderer 4/4 | Deployment (needs OpenSearch + disk) |
| 45 | Retention | IMPLEMENTED (config + docs) | template, `docs/sensors/arkime.md` | `freeSpaceG` + `db.pl expire`; `PHANTOM_ARKIME_RETENTION_HOURS` | — | Live |
| 46 | `pcap_refs` keyed by Community ID | IMPLEMENTED | `crates/phantom-arkime`, `intel.rs`, `events.rs` | One row per flow, widened on overlap | earlier DB test | — |
| 47 | Missing/expired sessions | PARTIALLY_IMPLEMENTED | `phantom_arkime::availability` (**new**) | `pending`/`retained`/`possibly_expired`/`unknown` with analyst wording | 2 new tests | Not in the API response: D10 |
| 48 | Health | IMPLEMENTED (script) | **new** `sensors/arkime/deploy/health.sh` | Services, free space, newest PCAP age | shellcheck | Not ingested into `sensor_health` |
| 49 | **Done when:** "Open in Arkime" works for a demo flow | PARTIALLY_IMPLEMENTED | link builder | Documented URL format | unit | Live Arkime; UI link (Amirtha P3) |
| 50 | Lead the final isolation run | NOT_IMPLEMENTED (cannot be done here) | `docs/operations/testing.md` | Procedure | — | Lab + second machine |

### §21.3 and "to confirm"

| # | Item | Status | Notes |
|---|---|---|---|
| 51 | Docker Compose, lab networks, VM sizing (proposed owner Dharshan) | PARTIALLY_IMPLEMENTED / BLOCKED_BY_TEAM_APPROVAL | Per-sensor compose files exist; no combined lab compose or network definitions. Ownership not confirmed |
| 52 | Synthetic enterprise model (with Kishanth) | NOT_IMPLEMENTED | Kishanth leads |
| 53 | Deployment ownership | BLOCKED_BY_TEAM_APPROVAL | §21.3 |
| 54 | Firewall-log ingestion split | BLOCKED_BY_TEAM_APPROVAL (D3) | Recommendation: BlackSpider owns `BLACKSPIDER_EGRESS_DROP`; Wazuh owns `[UFW BLOCK]` |

## 2. Files

### New

| Path | Purpose |
|---|---|
| `sensors/ufw/profiles/firewall-executor.example.json`, `README.md` | The three profiles and their guarantees |
| `crates/phantom-firewall-executor/src/bin/phantom-firewall-profiles.rs` | `validate` / `plan` / `db-rows`; never runs iptables |
| `crates/phantom-misp/src/scope.rs` | What may be sent to MISP |
| `sensors/wazuh/deploy/manager/local_internal_options.conf` | `monitord.compress=0` for rotation-safe ingestion |
| `sensors/suricata/deploy/update-rules.sh` | ET Open update, test, reload |
| `sensors/arkime/deploy/health.sh` | Read-only Arkime health |
| `sensors/ufw/tests/fixtures/extra-decoy-ports{,-bad}.env`, `tests/fixtures/wazuh/foreign-sensors.jsonl` | Test fixtures (hand-written, documented) |
| this report | — |

### Modified: Dharshan-owned

`crates/phantom-firewall-executor/{src/lib.rs,src/config.rs,src/iptables.rs,tests/executor.rs,tests/real_iptables.rs}`, `crates/phantom-sensor-wazuh/{src/lib.rs,tests/fixtures.rs}`, `crates/phantom-misp/src/lib.rs`, `crates/phantom-arkime/{src/lib.rs,tests/links.rs}`, `apps/phantom-worker/src/intel.rs`, `apps/phantom-worker/tests/{intel.rs,raw_sensors.rs}`, `crates/phantom-ingestion/src/rotation.rs` (Dharshan's file in Kishanth's crate, REVIEW), `sensors/ufw/{phantom-firewall.sh,firewall.env.example,tests/*.sh}`, `sensors/wazuh/deploy/compose.yaml`, `sensors/arkime/{deploy/*,tests/test_render_config.py}`, `tests/fixtures/wazuh/README.md`, the five sensor guides, `docs/operations/{deployment,testing}.md`.

### Modified: other owners (minimal, for review)

| Path | Owner | Change | Why |
|---|---|---|---|
| `crates/phantom-sensor-osquery/src/lib.rs` | Kesivarshni | `details: Value::Object(details)` → `details` (marked `FIX(Dharshan)`) | **On `origin/main` this crate's library does not compile, so `phantom-worker` does not compile either.** No behaviour change |
| `apps/phantom-worker/tests/raw_sensors.rs` | Dharshan's file; Kesivarshni's added test | Wrap three fixture lines in `TailLine` | Her osquery test called `process_line` with `&str`; the file did not compile |
| `apps/phantom-worker/src/main.rs` | Kishanth | Startup warning when approved DB profiles are missing from the executor file | Prevents silent always-failing executions (REVIEW) |
| `crates/phantom-storage/src/events.rs` | Kishanth | `file_integrity_change` added to `enrichment_candidates` | Hash lookups (REVIEW) |
| `.gitignore` | shared | `__pycache__/` | Bytecode noise |

## 3. Validation performed

Environment: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`; every cargo command used `--offline` (cached crates only).

| Command | Result |
|---|---|
| `cargo test --offline --workspace --exclude phantom-sensor-osquery --no-fail-fast` | **196 passed, 0 failed, 15 ignored** (PostgreSQL tests and container-only tests) |
| `cargo clippy --offline --workspace --exclude phantom-sensor-osquery --all-targets -- -D warnings` | clean |
| `cargo clippy --offline -p phantom-sensor-osquery --lib -- -D warnings` | clean |
| `cargo clippy --offline -p phantom-firewall-executor --features netns-tests --all-targets -- -D warnings` | clean |
| `rustfmt --edition 2024 --check` on every changed `.rs` file | clean, except 3 files that were unformatted on `main` and were left as they were (worker `main.rs`, `raw_sensors.rs`, storage `events.rs`) |
| `sensors/ufw/tests/run-offline-tests.sh` | **54 passed, 0 failed** (47 before + 7 new) |
| `sensors/ufw/tests/run-isolated-netns-test.sh` (cached `phantom-ufw-test:local`) | **40 passed, 0 failed** |
| `sensors/ufw/tests/run-executor-netns-test.sh` | **PASS**: 2 real-iptables tests; shipped profiles cycled; BS chain untouched; no ACCEPT |
| `SURICATA_IMAGE=jasonish/suricata:latest sensors/suricata/tests/validate-config.sh` (cached, 8.0.8) | **27 passed, 0 failed** |
| `python3 -m unittest discover -s sensors/wazuh/tests` / `sensors/arkime/tests` | 6 OK / 4 OK |
| Wazuh XML (decoder, rules, manager, agent): Python parser + `xmllint` | well-formed |
| `check_ossec_conf.py agent` on the repo fragment | 5 PASS, 1 expected FAIL (`MANAGER_ADDRESS` placeholder) |
| `shellcheck -x` on every tracked and new script | clean |
| `phantom-firewall-profiles validate` on the shipped profiles | all required present; 7/6/8 rules |
| `gitleaks dir . --redact` | 1 finding: the renderer test's dummy `ARKIME_PASSWORD_SECRET` (pre-existing fixture value, not a secret) |
| `cargo deny --offline check advisories` (advisory DB cached 2026-11-25) | 1: RUSTSEC-2026-0543 `chrono` unmaintained (pre-existing; `Cargo.lock` unchanged) |

**Not run, and why:**

| Check | Reason |
|---|---|
| PostgreSQL tests (`--include-ignored`) | Would need a new PostgreSQL container. Not allowed in this pass, and Aeris/SolarVision databases must not be used |
| `phantom-sensor-osquery` unit tests | 7 compile errors on `origin/main` (Kesivarshni's tests use an old `process_line` signature and a non-existent `error` field) |
| `wazuh-logtest`, real `alerts.json` | Manager image not present; about 330 MB free on Docker's disk (B1) |
| MISP and Arkime live checks | No instances; deployment out of scope |
| `cargo fmt --all --check` | Fails on `main` before this work (unformatted files owned by others) |

## 4. Decisions and blockers

| # | Item | Owner |
|---|---|---|
| B1 | Root filesystem about 99% full: no Wazuh manager image, no PostgreSQL test container | Machine owner |
| D1 | Schema v1 sign-off | Kishanth |
| D2 | Approve REVIEW-marked changes in shared crates (§2 tables, and the earlier report) | Kishanth |
| D3 | Firewall-log ownership (`BLACKSPIDER_EGRESS_DROP`) | Team |
| D4 | Executor input contract and file format; `vm` targets need a remote-execution contract | Kishanth |
| D5 | Source of truth and writer for `firewall_profiles` (`db-rows` shows the proposal) | Kishanth |
| D6 | Verifier for `ApplyFirewallProfile`: read-back (registered first) and/or osquery | Kishanth, Kesivarshni |
| D8 | BlackSpider adapter, so Suricata alerts join session investigations | Kishanth |
| D9 | Workspace `cargo fmt` policy | Kishanth |
| D10 | Add `availability` / `availability_note` to `GET /events/{id}/pcap` (needs `PcapRef` DTO and API config) | Kishanth, Amirtha |
| D11 | Accept the one-line osquery build fix and repair the osquery unit tests | Kesivarshni |
| D12 | Three `.pyc` files are tracked on `main`; remove with `git rm --cached` | Team |
| D13 | Wazuh tag: `wazuh.env.example` says `4.14.1`, test scripts default to `4.14.11`; confirm when pulling | Dharshan |

## 5. Known limitations

- Nothing in this pass ran against a live sensor, manager, MISP, Arkime or lab network. Fixtures test parsers; netns containers test iptables mechanics; neither proves lab behaviour.
- Profiles are checked at the rule level on real iptables. Traffic behaviour (packets dropped or allowed, telemetry still flowing) needs the lab.
- `expose-decoy`'s extra port (8080) is an example; it must match a real decoy service, its compose publish, and `DECOY_EXTRA_PORTS`.
- The executor serializes within one worker process; two workers on one host are not supported.
- Wazuh agent connection state is not ingested into `sensor_health`.
- Arkime key names and URL parameters follow the docs, unverified on a real release.

## 6. Reproduce

```bash
git switch dharshan/complete-implementation
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo test --offline --workspace --exclude phantom-sensor-osquery
cargo clippy --offline --workspace --exclude phantom-sensor-osquery --all-targets -- -D warnings
sensors/ufw/tests/run-offline-tests.sh
sensors/ufw/tests/run-isolated-netns-test.sh        # builds phantom-ufw-test:local only if missing
sensors/ufw/tests/run-executor-netns-test.sh
SURICATA_IMAGE=jasonish/suricata:8.0.8 sensors/suricata/tests/validate-config.sh
python3 -m unittest discover -s sensors/wazuh/tests
python3 -m unittest discover -s sensors/arkime/tests
cargo run -q --offline -p phantom-firewall-executor --bin phantom-firewall-profiles -- validate sensors/ufw/profiles/firewall-executor.example.json
# With a throwaway PostgreSQL 17/18 (not done here):
PHANTOM_TEST_DATABASE_URL=postgres://... cargo test --workspace --exclude phantom-sensor-osquery -- --include-ignored
```
