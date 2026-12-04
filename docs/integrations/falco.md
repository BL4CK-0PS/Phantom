# Falco Integration Guide

**Owner:** Kesivarshni · **Phase:** P2 (Phase B) · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine), [Sensor spec](../sensors/falco.md)

This document covers PHANTOM's Falco container runtime telemetry configuration, rule tuning, adapter normalization, worker registration, and validation status.

---

## 1. Architecture & Safety Guarantees

- **Detection & telemetry only:** Falco observes Linux kernel syscall activity across lab containers and emits structured JSON lines to `/var/log/falco/events.json`.
- **Zero automated side effects:** `program_output`, `http_output`, `grpc`, and `grpc_output` are explicitly disabled in [sensors/falco/falco.yaml](../../sensors/falco/falco.yaml). Only `phantom-controller` executes response actions.
- **Ingestion path:** `phantom-worker` tails `/var/log/falco/events.json` (mounted read-only) using `PHANTOM_SOURCES` with format `falco-json`, locked strictly to `SensorKind::Falco`.

---

## 2. Deployment Configuration & Rule Tuning

1. **Falco daemon configuration** ([sensors/falco/falco.yaml](../../sensors/falco/falco.yaml)):
   - `engine.kind: modern_ebpf` (CO-RE modern eBPF driver; host kernel must expose `/sys/kernel/btf/vmlinux`).
   - `json_output: true`, `json_include_output_property: true`, `json_include_tags_property: true`, `time_format_iso_8601: true`.
   - `file_output.enabled: true`, `keep_alive: false`, `filename: /var/log/falco/events.json`.
   - `syscall_event_drops.actions: [log, alert]` (drop telemetry only).
2. **PHANTOM rule tuning** ([sensors/falco/rules.d/phantom.yaml](../../sensors/falco/rules.d/phantom.yaml)):
   - **Honeypot shell exception (`phantom_honeypot`):** Appends an exception on `"Terminal shell in container"` for `container.name` matching `honeypot` or `blackspider` (verify exact container name on the lab VM via `docker ps`). All container-escape, privilege-escalation, and sensitive host-file rules remain active on the honeypot.
   - **`PHANTOM Sensitive Host Path Access from Container`:** Alerts (`WARNING`, MITRE `T1003`) on containerized reads of `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers*`, `/var/run/docker.sock`, or `/root/.ssh/`.
   - **`PHANTOM Unexpected Outbound Connection from Lab Container`:** Alerts (`NOTICE`, MITRE `T1059`, `T1105`) on outbound `connect` syscalls from shell or transfer tools (`nc`, `curl`, `wget`, `python3`, `sh`, `bash`, etc.) inside lab containers, populating socket tuples for cross-sensor correlation.

---

## 3. Worker Registration

Configure `phantom-worker` with `/var/log/falco` mounted read-only:

```bash
export PHANTOM_SOURCES="falco-01=falco:falco-json:/var/log/falco/events.json"
```

- `SourceFormat::FalcoJson` (`falco-json`) is registered in [config.rs](../../apps/phantom-worker/src/config.rs) and [runner.rs](../../apps/phantom-worker/src/runner.rs) and rejected for any `SensorKind` other than `Falco`.
- Because Falco writes `events.json` only when a rule fires (unlike periodic heartbeat sensors such as Suricata `stats`), quiet intervals transition health to `Unknown` rather than falsely marking `Down`, while missing files mark `Down` and all-quarantined reads or reported `n_drops > 0` mark `Degraded`.

---

## 4. Adapter Normalization, Deduplication & Correlation

Implemented in [crates/phantom-sensor-falco/src/lib.rs](../../crates/phantom-sensor-falco/src/lib.rs) (`FalcoAdapter`):

| Falco JSON Field | Canonical Field | Notes |
|---|---|---|
| `time` | `timestamp`, `source_time_raw` | Strictly parsed as RFC 3339 / ISO 8601 with UTC offset (`parse_sensor_time`). Never substitutes `Utc::now()`. |
| `rule`, `priority` | `rule.name`, `rule.severity` | Priority validated against Falco syslog severities (`Emergency`..`Debug`). |
| `tags` | `data.tags` | Preserves MITRE ATT&CK and custom tags for P3 views. |
| `hostname`, `output`, `source` | `data.hostname`, `data.output`, `data.falco_source` | Only `source == "syscall"` (or omitted) is accepted as host/container runtime telemetry; non-syscall streams are quarantined as `Unsupported`. |
| `output_fields["proc.*"]` | `process.{pid, name, exe, cmdline}` | `proc.exepath` preferred with `proc.exe` fallback; `pid` parsed as integer or decimal string. |
| `output_fields["container.id"]`, `["container.name"]` | `process.container_id`, `data.container_name` | Literal `"host"` scope is kept in `data.output_fields` and omitted from `container_id`. |
| `output_fields["fd.*"]` | `network.{src_ip, src_port, dst_ip, dst_port, proto}` | Populated when valid socket endpoints are present (`fd.cip`/`fd.sip`, `fd.rip`/`fd.dip`, `fd.l4proto`). |
| Full `output_fields` map | `data.output_fields` | Retained verbatim so paths like `fd.name` and parent process context are preserved. |

- **Evidence & classification:** `SensorKind::Falco`, `EventType::RuntimeAlert`, `EvidenceType::Observed`, `asset_id: None`.
- **Deduplication:** `dedup_key(SensorKind::Falco, &[time, rule, canonical_json(output_fields)])`, deterministic regardless of JSON key ordering in `output_fields`.
- **Correlation:** `EventType::RuntimeAlert` is in `phantom_correlation::STANDALONE_SEEDS` ([assign.rs](../../crates/phantom-correlation/src/assign.rs)), so every Falco alert seeds or joins an investigation, and outbound socket events link across sensors via `DestinationTimeWindow` (`phantom_correlation::find_links`).

---

## 5. Fixtures & Validation Status

- **Synthetic fixtures** ([tests/fixtures/falco/](../../tests/fixtures/falco/)): `shell-non-honeypot.jsonl`, `sensitive-file-read.jsonl`, `outbound-connection.jsonl`, `duplicate.jsonl`, `unsupported.jsonl`, and `malformed.jsonl` (`SYNTHETIC_FIXTURE_NOT_LIVE_TELEMETRY`).
- **Python configuration & rules tests (PASSED locally on Windows and on Linux CI run `47430358716`, commit `4025e3c`):**
  ```bash
  python -m unittest discover -s sensors/falco/tests -v
  ```
  Verified 5 tests checking JSON output, ISO-8601 timestamps, disabled response outputs, `phantom_honeypot` shell exception, and custom PHANTOM rules.
- **Rust crate formatting, compilation, tests & Clippy (PASSED on Linux CI run `47430358716`, commit `4025e3c`):**
  - `cargo fmt -p phantom-sensor-osquery -p phantom-sensor-falco -- --check` (**Passed**)
  - `cargo check -p phantom-sensor-osquery -p phantom-sensor-falco --all-targets` (**Passed**)
  - `cargo test -p phantom-sensor-falco -- --nocapture` (**Passed** — 6 passed, 0 failed, including cross-sensor correlation & investigation assignment)
  - `cargo clippy -p phantom-sensor-osquery -p phantom-sensor-falco --all-targets -- -D warnings` (**Passed** — 0 warnings/errors)
- **Worker & workspace-wide Rust build on current `main` (Blocked by unrelated upstream change):**
  - `cargo check --workspace --all-targets`, `cargo test -p phantom-worker`, `cargo test --workspace`, and `cargo clippy --workspace --all-targets -- -D warnings` currently fail compiling upstream `crates/phantom-sensor-zeek/src/lib.rs` (added in `33b0109`), which imports `phantom_ingestion::{parse_timestamp, raw_time_text}` from the crate root instead of `phantom_ingestion::adapter`.
- **Live Linux lab VM validation (Not tested / Pending deployment):**
  1. Run `bash sensors/falco/check-falco.sh sensors/falco/falco.yaml sensors/falco/rules.d/phantom.yaml` on the Linux lab VM host to confirm `/sys/kernel/btf/vmlinux` support, `falco --validate`, and exact running container names (`docker ps`).
  2. Start Falco with `/etc/falco/falco.yaml` and `/etc/falco/rules.d/phantom.yaml`.
  3. Trigger a shell inside a non-honeypot container (`docker exec -it comm-agent sh`) and verify `/var/log/falco/events.json` emits `"Terminal shell in container"` and ingests into PHANTOM.
  4. Connect to the BlackSpider honeypot (`honeypot`) and verify no `"Terminal shell in container"` alert fires while sensitive host-path reads still alert.
  5. Record real `/var/log/falco/events.json` captures to supplement synthetic fixtures.
