# Integration audit: Dharshan's components vs Kishanth's backend

**Audited commit:** `fdf7ca0` (`origin/main`, "docs: sync docs with the implemented backend"), 11 commits after `2d71308`.
**Audited against:** branch `dharshan/independent-components` (uncommitted work in `sensors/`, `tests/fixtures/`, `docs/implementation/`).
**Date:** 2026-12-04 · **Mode:** read-only. The only file written is this report. Local `main` was fast-forwarded to `origin/main` (ref only; the working tree was not switched). Compilation ran in scratch copies, offline, with no new dependencies downloaded.

## 0. Resolution status (updated after integration, branch `dharshan/final-integration`)

The findings below describe `fdf7ca0` before the integration work. Current state, with evidence in [dharshan-final-verification-report.md](dharshan-final-verification-report.md):

| Finding | Resolution | Status |
|---|---|---|
| F1 adapters not on the real trait | Ported to `phantom_ingestion::Adapter` and `phantom_domain` types; local schema mirror deleted | `verified` (Suricata) · `implemented` (Wazuh, hand-written fixtures) |
| F2 dedup key format | `fingerprint::dedup_key` / `dedup_key_from_record`; cross-implementation vector test | `verified` |
| F3 timestamp helper rejects `+0000` | `phantom-sensor-util::time::parse_sensor_time`; shared parser untouched | `verified` |
| F4 worker has no raw formats | `suricata-eve`, `wazuh-alerts`, locked to sensor kind (REVIEW: Kishanth) | `verified` |
| F5 no health path | `Adapter::observe_health` (default no-op) + worker health from ingestion activity | `verified` |
| F6 rotation loses lines | `read_following_rotation` (REVIEW: Kishanth) | `verified`; Wazuh archive layout open (D7) |
| F7 size limits | Local limit removed; backend limits apply; oversized `data` quarantined with raw kept | `verified` |
| F8 field types | `String` IPs, `i64` pid, `Map` quality, `DateTime<Utc>` | `verified` |
| F9 firewall-log ownership | Still undecided; egress drops quarantined, no duplicate path | `blocked_pending_contract` (D3) |
| F10 firewall executor | Executor + verifier, opt-in registration, `firewall_state` writer | `blocked_pending_contract` (D4–D6); mechanism verified |
| F11 MISP write path | Storage writer, ID prefix `enr`, worker step | `verified` (MISP mocked) |
| F12 Arkime write path | `upsert_pcap_ref` (one row per flow), ID prefix `pcp`, worker step | `verified` (no live Arkime) |
| F13 investigation noise | FIM narrowed to decoy paths; Suricata rules thresholded; standalone seeds unchanged (Kishanth's design) | `implemented`; BlackSpider adapter needed (D8) |
| F14 sensor ID charset | Worker's `[a-z0-9_-]` rule applies (old local rule removed with the mirror) | `verified` |
| F15 docs drift / schema sign-off | Doc-parsing test removed with the mirror; adapters test against `phantom_domain` | open (D1) |
| F16 layout and `.gitignore` | One workspace; `.gitignore` merged | `verified` |

## 1. Summary

| Component | Fits Kishanth's code today? | Main gap |
|---|---|---|
| Suricata adapter | **No.** It does not implement `phantom_ingestion::Adapter`, and its types and dedup keys differ | Port to the real trait (F1–F3); worker has no `suricata` source format (F4) |
| Wazuh adapter | **No.** Same as Suricata | Same, plus firewall-log ownership is still undecided (F9) |
| UFW perimeter scripts | Independent of the backend, unaffected | — |
| UFW firewall-profile executor | **Missing.** The trait exists, but the data it needs has no producer | F10: the executor gets only IDs; no profile writer, no `rules` schema, no `firewall_state` writer, no registration hook, no verifier |
| MISP client | Partly: the record shape matches `enrichments` | No writer, no trigger, no ID prefix (F11) |
| Arkime links | Partly: `PcapRef` matches `pcap_refs` and the `pcap_for` lookup | No writer, no ID prefix; link building belongs to the frontend (F12) |

**Schema v1 is implemented but not formally frozen.** `crates/phantom-domain/src/event.rs` is the real contract. However, `docs/team/kishanth.md` still has "Get Dharshan's and Amirtha's review of schema v1" unchecked, and `docs/reference/event-schema.md` was **not updated** in this push. It still documents the old per-sensor dedup recipes, which the code does not use (F15).

**The adapter interface is usable.** `phantom_ingestion::Adapter` (`crates/phantom-ingestion/src/adapter.rs`) is a small, pure trait with clear quarantine semantics. Porting the Suricata and Wazuh adapters to it is a mechanical change. Wiring them into the worker requires changes to Kishanth's files (F4).

## 2. What the real contracts are

| Contract | Location | Facts that matter for Dharshan |
|---|---|---|
| Adapter trait | `crates/phantom-ingestion/src/adapter.rs` `trait Adapter { sensor(), version() -> &'static str, normalize(&RawRecord) -> Result<Vec<NormalizedEvent>, NormalizeError> }` | `Err` quarantines the line. `Ok(vec![])` accepts the raw record with no events. Must be pure (no I/O, no clock for event times) |
| Raw input | `RawRecord<'a> { sensor_id, source_file, source_offset, payload: &Value }` | The pipeline parses the JSON before the adapter is called |
| Adapter output | `crates/phantom-domain/src/event.rs` `NormalizedEvent` | `timestamp: DateTime<Utc>`, `network.{src_ip,dst_ip}: Option<String>`, `process.pid: Option<i64>`, `quality: Map` (not `Option`), `dedup_key: String`. No `source`, `schema_version` or `provenance`: the pipeline adds them |
| Validation | `NormalizedEvent::validate` | Evidence type is forced per event type (`tactic_prediction`→predicted, `behavior_detection`→inferred, all else observed). IPs must parse. Strings ≤ 512 bytes. `data` ≤ 64 KiB serialized |
| Line limits | `crates/phantom-ingestion/src/pipeline.rs` `MAX_LINE_BYTES = 256 KiB` | Longer lines are quarantined before the adapter sees them |
| Dedup key | `crates/phantom-domain/src/fingerprint.rs` `dedup_key(sensor, parts)` = `"sha256:" + hex(SHA-256(sensor ␟ part1 ␟ part2 …))` with `␟` = U+001F. `dedup_key_from_record(sensor, &Value)` = `dedup_key(sensor, [canonical_json(record)])` | The sensor is part of the key, so the namespacing question (audit D4) is answered. Stored in `events.dedup_key UNIQUE` |
| Timestamp helper | `adapter::parse_timestamp` (RFC 3339 string or epoch number) | **Rejects** Suricata and Wazuh timestamps (`+0000`); see F3 |
| Tailer | `crates/phantom-ingestion/src/tailer.rs` `read_new_lines` | File identity is the SHA-256 of the first line. On replacement or truncation it restarts at offset 0 of the **current** file; rotated files are not followed |
| Worker sources | `apps/phantom-worker/src/config.rs` `PHANTOM_SOURCES="<sensor_id>=<kind>:<format>:<path>;…"`, `SourceFormat::Canonical` only; `runner.rs build_sources` | No Suricata or Wazuh format. Sensor ID must match `[a-z0-9_-]{1,64}` |
| Controller | `crates/phantom-controller/src/execute.rs` `trait ActionExecutor { supports(ActionKind), execute(&ResolvedAction) -> Result<Value, ExecError> }`, `trait ActionVerifier` | Synchronous; run in `spawn_blocking`. Success requires a verifier's `Confirmed`. No verifier gives `uncertain`, no executor gives `failed` |
| Action | `crates/phantom-domain/src/policy.rs` `ResolvedAction::ApplyFirewallProfile { asset_id, profile_id, profile_version: i32 }` | Only IDs, no addresses or rules |
| Tables | `crates/phantom-storage/migrations/0001_init.sql` | `enrichments`, `pcap_refs`, `firewall_profiles`, `firewall_state`, `sensor_health` exist. **No code inserts into any of them** except `sensor_health` via `views::record_sensor_health`, **which nothing calls** |

## 3. Findings

Severity: **critical** blocks integration, **high** produces wrong or lost evidence, **medium** degrades quality or needs coordination, **low** is cleanup.

### F1 · Adapters do not implement the real `Adapter` trait — critical
- **Where:** `sensors/suricata/adapter/src/lib.rs` `SuricataAdapter::process_line/normalize`; `sensors/wazuh/adapter/src/lib.rs` `WazuhAdapter`; local mirror `sensors/common/src/schema.rs` `NormalizedEvent`. Real: `crates/phantom-ingestion/src/adapter.rs` `Adapter`, `crates/phantom-domain/src/event.rs` `NormalizedEvent`.
- **Current:** each adapter parses its own lines and returns `(RawRecord, Outcome::{Accepted,Quarantined,Health})` built on a local schema mirror. That mirror has `source`, `schema_version` and `provenance` (adapter_version, source_file, source_offset, dedup_key), `Option<IpAddr>` IPs, `u32` pid and `Option` quality.
- **Required:**
  - `impl phantom_ingestion::Adapter for SuricataAdapter` and `for WazuhAdapter`: `sensor()` returns `SensorKind::Suricata` or `Wazuh`, `version()` returns `env!("CARGO_PKG_VERSION")`.
  - `normalize(&RawRecord)` returns `Vec<phantom_domain::NormalizedEvent>`: IPs as `String`, `quality: Map::new()`, `dedup_key` at top level, no `source` or `provenance`.
  - Map errors to `NormalizeError` (`MissingField`, `InvalidField`, `Unsupported`).
  - Delete `sensors/common/src/{schema,raw}.rs` and the local line parsing; the pipeline parses JSON and enforces size.
  - Keep the field-mapping logic, which is unaffected.
- **Dependency:** Kishanth to confirm schema v1 is frozen (review item unchecked). Agreement on the crate location (inside `crates/phantom-ingestion` or a new crate `crates/phantom-sensor-suricata` depending on it).
- **Verification:** a new test in the ported crate that runs every line of `tests/fixtures/suricata/demo-eve.jsonl` through `phantom_ingestion::process_line`. Expected: 11 lines, 11 `Accepted`, 10 events, every `ev.validate()` passes; `malformed.jsonl` gives 10 `Quarantined`. The same for Wazuh with `ufw-block`, `syscheck`, `host-alert`, `egress-drop` and `malformed`.

### F2 · Dedup key format differs — high
- **Where:** `sensors/suricata/adapter/src/lib.rs` (keys `"{flow_id}:{sid}:{ts}"`, `"{flow_id}:flow"`, `sensors/common/src/dedup.rs canonical_hash_key`); `sensors/wazuh/adapter/src/lib.rs` (key = raw alert `id`). Real: `crates/phantom-domain/src/fingerprint.rs` `dedup_key`, `dedup_key_from_record`.
- **Current:** raw text keys and `sha256:<hex of canonical JSON>` without the sensor.
- **Required:**
  - Suricata alert: `dedup_key(SensorKind::Suricata, &[flow_id, signature_id, timestamp_raw])`.
  - Suricata flow: `dedup_key(Suricata, &[flow_id, "flow"])`.
  - Suricata protocol and anomaly records, and alerts without `flow_id`: `dedup_key_from_record(Suricata, payload)`.
  - Wazuh: `dedup_key(SensorKind::Wazuh, &[alert_id])`.
  - Worked example: the fixture alert gives `sha256:3d92a1f41e693ba3f904a06c28d381ba8bf77e4c4714ed464883944a3b0a5daf` (computed with the recipe above).
- **Dependency:** none. The function is public. `docs/reference/event-schema.md` should be updated to say keys are hashed through `dedup_key` (F15).
- **Verification:** a golden test asserting that key for the first alert of `demo-eve.jsonl`. Run `process_line` twice on the same file and check the keys are identical. A DB test (`PHANTOM_TEST_DATABASE_URL`) that ingests the fixture twice and asserts `IngestStats.duplicates == 10`.

### F3 · Shared timestamp helper rejects real sensor timestamps — high
- **Where:** `crates/phantom-ingestion/src/adapter.rs` `parse_timestamp` (calls `DateTime::parse_from_rfc3339`).
- **Current (tested):** `2026-12-04T06:00:01.250000+0000` (recorded Suricata 8.0.8) and `2026-12-04T06:00:05.120+0000` (Wazuh format) are both **rejected** ("input contains invalid characters"); the `+00:00` and `Z` forms are accepted.
- **Required:** the ported adapters keep their own parser (`sensors/common/src/time.rs` `parse_offset_timestamp`, which accepts `%z`), return `DateTime<Utc>` for `timestamp`, and store the original string in `source_time_raw`. Do not call `parse_timestamp` for Suricata or Wazuh. Optionally, Kishanth extends `parse_timestamp` to accept `%z`.
- **Dependency:** none for Dharshan. Extending the helper is a Kishanth decision.
- **Verification:** the F1 test, plus a unit test feeding both timestamp forms. A Suricata line must come out with `timestamp == 2026-12-04T06:00:01.250Z` and `source_time_raw == "2026-12-04T06:00:01.250000+0000"`.

### F4 · Worker cannot select a Suricata or Wazuh adapter — critical
- **Where:** `apps/phantom-worker/src/config.rs` `enum SourceFormat { Canonical }`, `parse_sources`; `apps/phantom-worker/src/runner.rs` `build_sources`. Status line: `docs/team/kishanth.md` "[ ] Sensor adapters other than the canonical replay adapter (… the rest belong to each sensor owner)".
- **Current:** only `canonical` (`ReplayAdapter`), which needs lines that are already `NormalizedEvent` JSON. Raw EVE or alerts JSON fed to it is quarantined ("not a schema-v1 normalized event"), by code reading of `replay.rs`.
- **Required:** new `SourceFormat` variants (proposal: `suricata-eve`, `wazuh-alerts`) mapped in `build_sources` to the ported adapters. These are **Kishanth's files**: agree on a registration hook or submit a reviewed PR.
- **Dependency:** Kishanth (file ownership); F1.
- **Verification:** a `config.rs` unit test parsing `suricata-01=suricata:suricata-eve:/var/log/suricata/eve.json`, plus an `apps/phantom-worker/tests/pipeline.rs`-style test ingesting `demo-eve.jsonl` (needs PostgreSQL).

### F5 · No path for sensor health — medium
- **Where:** `Adapter::normalize` returns only events. `crates/phantom-storage/src/views.rs` `record_sensor_health(&PgPool, &SensorHealthRecord)` exists with **no caller**. DTO: `crates/phantom-api-contracts/src/dto.rs` `SensorHealthRecord { observed_at: DateTime<Utc>, status: SensorStatus{Ok,Degraded,Down,Unknown}, capture_drops: Option<i64>, details: Value }`.
- **Current:** my adapters emit `Outcome::Health` for Suricata `stats`, and the CLI `phantom-sensors {suricata,wazuh} health` prints a sample with string timestamps and `u64` drops.
- **Required:** under the real trait, `stats` lines return `Ok(vec![])` (raw kept, no event). Health needs a hook that is **missing**: either an optional trait method (e.g. `fn health(&self, &RawRecord) -> Option<SensorHealthRecord>`) or a separate health task in the worker that calls `record_sensor_health`. Convert to `DateTime<Utc>` and `i64`.
- **Dependency:** Kishanth (trait or worker change).
- **Verification:** a test that a `stats` line with `capture.kernel_drops = 37` yields an accepted raw record with zero events, plus a `SensorHealthRecord { status: Degraded, capture_drops: Some(37) }` from the agreed hook. A DB test that `/sensors/{id}/health` returns it.

### F6 · Rotation: the tailer does not follow rotated files — high
- **Where:** `crates/phantom-ingestion/src/tailer.rs` `read_new_lines` (`ResetReason::Replaced` → offset 0 on the new file). Mine: `sensors/suricata/deploy/logrotate/suricata` (rename + `delaycompress` + SIGHUP).
- **Current:** after `logrotate` renames `eve.json` to `eve.json.1`, the worker sees a new first line and restarts at 0 in the new file. Lines written to the old file after the last committed cursor are **never read**. Wazuh's daily rotation of `alerts.json` has the same effect. My logrotate comment ("so the adapter can finish reading it") assumes behaviour the tailer does not have.
- **Required:** either (a) Kishanth adds rotated-file draining (read `<path>.1` from the stored offset when identity changes), or (b) rotation runs only while the worker is caught up, which is unreliable. `copytruncate` is not a fix: lines written between the copy and the truncate are lost.
- **Dependency:** Kishanth (tailer).
- **Verification:** a tailer unit test: write lines, read part, rename the file, append to the old name's new file; assert every line is returned exactly once.

### F7 · Size limits differ — medium
- **Where:** `sensors/common/src/lib.rs` `MAX_RECORD_BYTES = 1 MiB` vs `pipeline.rs MAX_LINE_BYTES = 256 KiB`; `event.rs MAX_DATA_BYTES = 64 KiB`. The Wazuh adapter copies `full_log` **and** the decoded `data`. The Suricata adapter copies whole protocol objects (`http` with `extended: yes`).
- **Required:** drop the local limit (the pipeline enforces it). Keep `data` small: store `full_log` once, not twice; for very large protocol objects keep the fields PHANTOM uses. Otherwise `validate` quarantines the whole record.
- **Dependency:** none.
- **Verification:** a test feeding a Wazuh alert with a 70 KiB `full_log` and a Suricata `http` record with a 70 KiB `http_user_agent`. Assert the documented outcome (accepted with trimmed data, or quarantined with `TooLarge`) rather than a silent loss.

### F8 · Field type mismatches — low
- **Where:** `sensors/common/src/schema.rs` vs `crates/phantom-domain/src/event.rs`.
- **Current → required:** `Network.src_ip/dst_ip: Option<IpAddr>` → `Option<String>` (validate before converting). `Process.pid: Option<u32>` → `Option<i64>`. `quality: Option<Map>` → `Map`. `timestamp: String` → `DateTime<Utc>`. `Rule` is unchanged (all `Option<String>`).
- **Verification:** covered by the F1 test (`validate()` passes on every fixture event).

### F9 · Firewall event ownership is still undecided; risk of duplicate storage — high
- **Where:** `docs/PHANTOM_Complete_Architecture.md` §19 item 11 (unchanged in this push). Code: `crates/phantom-correlation/src/links.rs` `destination_match` (anchors `NetworkAttempt | FirewallBlock`, different sensors only, 0.50 confidence). `crates/phantom-risk/src/rules.rs` rule `R-OUTBOUND` (keyed by destination, cap 1). Mine: `sensors/wazuh/adapter/src/lib.rs` `EgressDropHandling::QuarantinePendingDecision`.
- **Current:**
  - No BlackSpider adapter exists in `main`, so **neither** path ingests `BLACKSPIDER_EGRESS_DROP` today.
  - The Wazuh adapter quarantines those lines and ingests only `[UFW BLOCK]` via rules 100100/100101.
  - Risk would not double-count a duplicated block, because R-OUTBOUND caps per destination. But two `firewall_block` events would still be stored and linked: duplicate evidence in the timeline.
- **Required:** Kishanth decides. If BlackSpider owns the egress drops (the recommendation in `docs/sensors/wazuh.md`), keep the Wazuh quarantine (or convert it to a level-0 silence rule) and verify that no other Wazuh rule turns them into `host_alert`. If Wazuh owns them, add a decoder and map them to `firewall_block`, and BlackSpider must not set `BLACKSPIDER_FIREWALL_LOG`.
- **Dependency:** Kishanth (decision and BlackSpider adapter).
- **Verification:** an end-to-end test feeding one dropped connection through both the BlackSpider and Wazuh fixtures. Assert exactly one `firewall_block` event for it.

### F10 · UFW firewall-profile executor: the contract exists, its inputs do not — critical
- **Where:** `crates/phantom-controller/src/execute.rs` `ActionExecutor`, `ActionVerifier`, `run`. `crates/phantom-domain/src/policy.rs` `ResolvedAction::ApplyFirewallProfile`. `apps/phantom-worker/src/actions.rs` `Executors`, `perform`. `apps/phantom-worker/src/main.rs` (`let registry = Executors::default(); // Firewall and decoy executors are registered here once their owners provide them.`). Tables `firewall_profiles(id, version, name, target_kind vm|container, rules jsonb, …)` and `firewall_state`.
- **Current:**
  - Dharshan has **no executor implementation**.
  - On the backend side, the executor receives only `asset_id`, `profile_id` and `profile_version`.
  - Nothing writes `firewall_profiles`: there is no API route, no storage function and no seed. `control::firewall_profile_keys` only reads (id, version) for the safety check.
  - The `rules jsonb` format is **undefined**.
  - Nothing writes `firewall_state`.
  - No executor is registered.
  - No `ApplyFirewallProfile` verifier exists (osquery, Kesivarshni). Every run would end `uncertain` at best.
- **Required from Dharshan:**
  1. An `ActionExecutor` that supports only `ActionKind::ApplyFirewallProfile`. It runs fixed programs with argument arrays: UFW on `vm` targets, its own `PHANTOM_PROFILE` chain on `container` targets. It never touches `BS_EGRESS_*`, `PHANTOM_DOCKER_IN` or UFW's chains, and it keeps the sensor telemetry path open. It returns a receipt JSON with the applied rules.
  2. A read-back `ActionVerifier`, or an agreement that Kesivarshni's osquery verifier is the one registered.
  3. A proposed `rules` JSON schema and the three profiles (`baseline`, `isolate-host`, `expose-decoy`).
- **Required from Kishanth (missing):**
  - A way for the executor to get the asset's `address` and `kind` and the profile's `rules` and `target_kind`: the trait is synchronous with no DB handle. Either `ResolvedAction` carries them, or the worker passes a snapshot.
  - A writer for `firewall_profiles` (admin API or seed migration).
  - A writer for `firewall_state` after verification.
  - Registration in `main.rs`.
- **Verification:**
  - Unit tests with a fake command runner: the exact argv for each profile; refusal of non-synthetic or unknown assets; no shell.
  - The existing isolated-netns harness (`sensors/ufw/tests/run-isolated-netns-test.sh`) extended to apply `isolate-host` and check the telemetry port is still open.
  - A `phantom_controller::run` test asserting `Success` only with the verifier's `Confirmed`.

### F11 · MISP: the table and read API fit, the write path is missing — high
- **Where:** `crates/phantom-storage/migrations/0001_init.sql` `enrichments`; `crates/phantom-storage/src/events.rs` `enrichments()` (read); `apps/phantom-api/src/routes.rs` `GET /events/{id}/enrichments`; DTO `phantom_api_contracts::Enrichment`. Mine: `sensors/misp/client/src/client.rs` `Enrichment`, `LookupResult`, `MispAttributeMatch`.
- **Current:**
  - My `Enrichment` matches the columns (`indicator`, `indicator_type`, `provider="misp"`, `matched`, `misp_event_ids`, `tags`, `looked_up_at`, `expires_at`). It lacks `id` and `event_id` and uses RFC 3339 strings for the times.
  - The backend has **no insert function, no ID prefix** (`crates/phantom-domain/src/ids.rs` has none for enrichments), and **no trigger** deciding when to look up.
  - Risk rules do not read `enrichments`, which matches "context, never evidence".
- **Required:**
  - Kishanth: an `insert_enrichment` storage function, an ID prefix (proposal `enr`), and a worker step that collects indicators from newly ingested `network_attempt`, `firewall_block` and `protocol_record` events and calls the client.
  - Dharshan: convert times to `DateTime<Utc>`, take `event_id` from the caller, and keep the `indicator_type` vocabulary (`ip`, `domain`, `md5`, `sha1`, `sha256`; the column is free text). `MispAttributeMatch` has **no column**: drop it, or propose a `details jsonb` column.
  - The lookup is blocking (`ureq`), so it must run in `spawn_blocking` and must never fail the tick.
- **Dependency:** Kishanth (storage, worker step).
- **Verification:** the existing 20 client tests. A DB test inserting an enrichment and reading it through `GET /events/{id}/enrichments`. A worker test with a MISP outage (mock transport) asserting ingestion still commits and no enrichment row is written.

### F12 · Arkime: shape and lookup fit, the write path is missing — medium
- **Where:** `pcap_refs(id, community_id, start_time, end_time CHECK ≥ start, arkime_node, created_at)`, index on `community_id`, no unique key. `crates/phantom-storage/src/events.rs` `pcap_for` (`community_id = $1 AND start_time <= event.ts AND end_time >= event.ts`). DTO `PcapRef { community_id, start_time: DateTime<Utc>, end_time, arkime_node }` ("The API never proxies packet data"). Mine: `sensors/arkime/links/src/lib.rs` `PcapRef` (string times), `pcap_ref_for_event`, `session_link`.
- **Current:**
  - My ±window ref always contains the event time, so `pcap_for` finds it.
  - Nothing writes `pcap_refs`, and there is no ID prefix.
  - Several events of one flow (alert, flow, ssh) would each insert a row; there is no unique constraint.
  - Link building is the frontend's job per the DTO comment, so my Rust `session_link` serves the CLI and documents the format Amirtha must use.
- **Required:**
  - Kishanth: a storage insert, an ID prefix, and a worker step for events with `community_id`. Deduplicate per (`community_id`, window), e.g. extend the existing row.
  - Dharshan: `DateTime<Utc>` times, and hand the link format to Amirtha.
  - Verify `communityId` and the time parameters on a real Arkime.
- **Dependency:** Kishanth (storage, worker); Amirtha (UI link); a live Arkime.
- **Verification:** a DB test that ingesting `demo-eve.jsonl` creates one `pcap_refs` row per Community ID, and that `GET /events/{id}/pcap` returns it for every event of that flow. The existing link golden tests (`sensors/arkime/links/tests/links.rs`).

### F13 · Investigation noise from standalone seeds — medium
- **Where:** `crates/phantom-correlation/src/assign.rs` `STANDALONE_SEEDS = [RuntimeAlert, FileIntegrityChange, IdsAlert, BehaviorDetection]`. Mine: `sensors/wazuh/deploy/agent/ossec-agent-phantom.xml` (syscheck on `/srv/decoy-share` **and `/etc`**); `sensors/suricata/deploy/rules/phantom-local.rules` (1 alert per source per minute).
- **Current:**
  - Each Suricata alert and each Wazuh file-integrity alert that does not link to an existing event opens a **new investigation**.
  - The inbound-SSH alert (sid 1000001) cannot link to the BlackSpider session: the session carries no Community ID, and destination matching needs a `network_attempt` or `firewall_block` anchor.
  - Watching `/etc` creates investigations for routine package updates.
- **Required:** restrict syscheck to decoy paths (remove `/etc`, or move it to a non-alerting group). Ask Kishanth whether the BlackSpider adapter can compute the inbound Community ID from the client address and port, so that sid 1000001 joins the session's investigation.
- **Dependency:** Kishanth (BlackSpider adapter, which is missing).
- **Verification:** a pipeline test ingesting `demo-eve.jsonl` plus a BlackSpider session fixture. Assert the inbound alert lands in the session's investigation, and the count of investigations equals the expected scenario count.

### F14 · Sensor ID charset — low
- **Where:** `sensors/common/src/fields.rs` `validate_sensor_id` (`[A-Za-z0-9._-]`) vs `apps/phantom-worker/src/config.rs` `valid_sensor_id` (`[a-z0-9_-]`).
- **Required:** the worker's rule wins. Remove `.` and uppercase from mine. `--sensor-id` examples (`suricata-01`, `wazuh-01`) already comply.
- **Verification:** a unit test that `suricata.01` and `Suricata-01` are rejected.

### F15 · Documentation drift; schema not signed off — medium
- **Where:** `docs/reference/event-schema.md` (unchanged at `fdf7ca0`); `docs/team/kishanth.md` "[ ] Get Dharshan's and Amirtha's review of schema v1".
- **Current:** the doc still gives per-sensor dedup keys as raw field combinations ("alert `id`", "`uid`"), while the code hashes them through `dedup_key(sensor, parts)`. My schema-compatibility test (`sensors/common/tests/schema_compat.rs`) checks the **doc**, so it still passes and no longer proves compatibility with the code.
- **Required:** Kishanth updates `event-schema.md` (dedup recipe, `quality` as an object, `ingested_at` assignment). Dharshan reviews it and ticks the review. Replace `schema_compat.rs` with tests against `phantom_domain` types once ported (F1).
- **Verification:** after the port, delete the doc-parsing test. `cargo test` must still pass with `phantom-domain` as the only schema source.

### F16 · Repository layout and merge conflicts — low
- **Where:** root `.gitignore` added on `main` (`/target`, `.ruff_cache/`, `.env`, `.env.*`); my branch adds an untracked root `.gitignore` (`sensors/target/`, `.env`, `*.local.env`, `sensors/arkime/deploy/config.ini`). Root `Cargo.toml` members `["crates/*", "apps/*"]`; my nested workspace `sensors/Cargo.toml`.
- **Current:** merging `main` into my branch gives an add/add conflict on `.gitignore`. The nested workspace builds alongside the root one (tested, §4).
- **Required:** merge the two `.gitignore` files. When porting (F1), move the adapters into `crates/` (they become root workspace members) or depend on `phantom-domain`/`phantom-ingestion` by path from `sensors/`. Two workspaces would compile two dependency trees (`sha2` 0.10 vs 0.11): pick one.
- **Verification:** `cargo build --workspace` at the root and in `sensors/` both succeed after the merge.

## 4. Commands executed and results

| # | Command (summary) | Result |
|---|---|---|
| 1 | `git fetch --all --prune` | `2d71308..fdf7ca0 main -> origin/main` |
| 2 | `git log --oneline main..origin/main`; `git diff --stat 2d71308 origin/main` | 11 commits; 94 files, +13 175 / −68 |
| 3 | `git fetch origin main:main` | Local `main` fast-forwarded to `fdf7ca0` (working tree not switched) |
| 4 | `git archive main \| tar -x` into scratch; read `crates/*`, `apps/*`, migration, docs diffs | Contracts in §2 |
| 5 | `cargo test --offline --workspace` on `main` (scratch copy) | **Not runnable:** `error: no matching package named 'ulid' found`. Kishanth's dependencies are not in the local cache, and downloading was out of scope. His suite's baseline is unverified here |
| 6 | `cargo test --offline -q --workspace` in `sensors/` inside the merged scratch tree | **64 passed, 0 failed** (10+15+3+4+6+8+9+9). No regression from sitting beside the root workspace |
| 7 | `cargo clippy --offline -q --workspace --all-targets -- -D warnings` in the same tree | No warnings |
| 8 | Probe crate calling `chrono::DateTime::parse_from_rfc3339` (the call inside `parse_timestamp`) | `…+0000` (Suricata, Wazuh): **REJECTED**; `…+00:00`, `…Z`: accepted (F3) |
| 9 | Python reimplementation of `fingerprint::dedup_key` on the fixture alert | `sha256:3d92a1f4…5daf` vs current `510794112446330:1000001:2026-…+0000` (F2) |
| 10 | `grep` for `INSERT INTO (enrichments\|pcap_refs\|firewall_state\|firewall_profiles\|assets)` in `crates apps` | None (F10–F12) |
| 11 | `grep record_sensor_health` | Defined in `views.rs`, no caller (F5) |

**Correction to earlier reports:** the Rust test total for my workspace is **64**, not 92 as stated in an earlier summary. Docker-based checks from the previous audit (UFW netns 27/27, Suricata 27/27) were not re-run here; nothing they test changed on `main`.

**Not verified in this audit:** Kishanth's own tests (offline build impossible); whether the port in F1 passes `validate()` on every fixture (needs `ulid` and the other dependencies to compile `phantom-domain`); `wazuh-logtest` (still never run, see the previous audit).

## 5. Changes to existing files vs missing implementations

| Existing Dharshan file | Change |
|---|---|
| `sensors/suricata/adapter/src/lib.rs` | Implement `phantom_ingestion::Adapter`; `phantom_domain` types; `dedup_key`; keep own timestamp parser; `stats` → `Ok(vec![])` (F1–F3, F5, F7, F8) |
| `sensors/wazuh/adapter/src/lib.rs` | Same; `dedup_key(Wazuh, [id])`; store `full_log` once (F1, F2, F7) |
| `sensors/common/src/{schema,raw,dedup,fields,health}.rs` | Remove the mirror, raw parsing and dedup; keep `time.rs`; align the sensor-ID rule (F1, F14) |
| `sensors/common/tests/schema_compat.rs` | Replace with tests against `phantom_domain` (F15) |
| `sensors/misp/client/src/client.rs` | `DateTime<Utc>` times; `event_id` from the caller; decide on `MispAttributeMatch` (F11) |
| `sensors/arkime/links/src/lib.rs` | `DateTime<Utc>` in `PcapRef` (F12) |
| `sensors/wazuh/deploy/agent/ossec-agent-phantom.xml` | Narrow syscheck to decoy paths (F13) |
| `sensors/suricata/deploy/logrotate/suricata` | Fix the comment and approach once the tailer behaviour is decided (F6) |
| `sensors/cli/src/main.rs` | Rebuild on the ported adapters (`process_line`) |
| `.gitignore` | Merge with `main`'s (F16) |

| Missing implementation | Owner |
|---|---|
| UFW `ApplyFirewallProfile` executor (+ read-back verifier or osquery agreement), `rules` JSON schema, three profiles | Dharshan (F10) |
| Executor input path (asset address/kind, profile rules), `firewall_profiles` writer, `firewall_state` writer, registration in `main.rs` | Kishanth (F10) |
| Worker source formats for Suricata and Wazuh | Kishanth's files; Dharshan's adapters (F4) |
| Health hook and `record_sensor_health` caller | Kishanth (F5) |
| Rotated-file draining in the tailer | Kishanth (F6) |
| `enrichments` insert, ID prefix, MISP worker step | Kishanth; Dharshan client (F11) |
| `pcap_refs` insert, ID prefix, worker step, dedup per flow | Kishanth; Dharshan builder (F12) |
| BlackSpider adapter (needed for F9 and F13) | Kishanth |
| Firewall-log ownership decision | Kishanth + team (F9) |

## 6. Implementation plan for Dharshan's five components

1. **Ask Kishanth** (one message) for decisions on: schema v1 freeze (F15), crate location (F16), firewall-log ownership (F9), worker format registration (F4), the health hook (F5), the executor input path (F10) and rotation (F6).
2. **Port the Suricata adapter** to `Adapter` (F1–F3, F7, F8, F14). Exit: the F1 verification test passes on the recorded fixture, with the golden dedup key from F2.
3. **Port the Wazuh adapter** the same way. Run `wazuh/tests/validate-logtest.sh` (never yet run) and record real `alerts.json` fixtures from a manager. Narrow syscheck (F13).
4. **Write the UFW executor** against `ActionExecutor` once the input path is agreed (F10). Reuse `phantom-firewall.sh` validation rules in Rust, and extend the isolated-netns harness to cover profiles.
5. **Adapt MISP and Arkime** to `DateTime<Utc>` and the DTO shapes. Wire them in once Kishanth's storage functions exist (F11, F12).
6. **Re-run everything:** `sensors/run-all-tests.sh --with-docker`, plus root `cargo test --workspace -- --include-ignored` against PostgreSQL 17 (needs the dependencies fetched), then update `dharshan-implementation-status.md` from the results.
