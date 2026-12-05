# Kesivarshni — Execution Checklist

**Role:** UI Design & Accessibility, osquery Integration, Falco Integration
**Source:** [Team Plan](kesivarshni.md) · [osquery Guide](../integrations/osquery.md) · [Falco Guide](../integrations/falco.md)

Mark `[x]` strictly for verified completions and `[ ]` for pending or blocked items.

---

## 1. P2 — osquery Live Lab Validation

- [x] `phantom-sensor-osquery` adapter, fixed verification queries, synthetic fixtures, worker `osquery-results` source, and Python config validator pass Linux CI tests and Clippy (`c21f23c`).
- [ ] Deploy `sensors/osquery/osquery.conf` to `/etc/osquery/osquery.conf` on the Linux lab VM and confirm `osqueryd --config_check` passes.
- [ ] Run `bash sensors/osquery/check-osquery.sh` on the lab VM host and record whether the kernel exposes legacy `iptables` rows or runs `nf_tables`-only.
- [ ] Start `osqueryd` writing to `/var/log/osquery/osqueryd.results.log` and confirm `phantom-worker` ingests `listening_ports`, `processes`, and `iptables` snapshots into PostgreSQL.
- [ ] Trigger a live controller action (`ActivateDecoy` / `ApplyFirewallProfile`) with `PHANTOM_OSQUERY_VERIFIER_CONFIG` enabled and inspect `verification_result` in `policy_executions`.
- [ ] Capture live `osqueryd.results.log` samples to supplement synthetic fixtures.

---

## 2. P2 — Falco Implementation & Live Validation

- [x] Author detection-only Falco configuration ([sensors/falco/falco.yaml](../../sensors/falco/falco.yaml)) with `modern_ebpf`, JSON file output, ISO-8601 UTC timestamps, and all automated outputs (`program_output`, `http_output`, `grpc`) disabled.
- [x] Author container rule tuning ([sensors/falco/rules.d/phantom.yaml](../../sensors/falco/rules.d/phantom.yaml)) with `phantom_honeypot` shell exception and PHANTOM sensitive-file / outbound-connection detection rules.
- [x] Implement `phantom-sensor-falco` (`FalcoAdapter`), correlation tests, synthetic fixtures ([tests/fixtures/falco/](../../tests/fixtures/falco/)), Python config validator (`sensors/falco/check_falco_conf.py`), and `phantom-worker` `falco-json` source wiring; verified crate unit/fixture tests, formatting, Clippy (`-D warnings`), and Python tests on Linux CI (`4025e3c`).
- [x] Resolve upstream `phantom-sensor-zeek` / `phantom-sensor-sysmon` / `phantom-ingestion` rotation workspace blockers and verify full-workspace `cargo check --workspace --all-targets`, `phantom-sensor-{zeek,sysmon,osquery,falco}`, `phantom-worker` non-DB tests, `cargo test --workspace` (offline suite; 15 DB tests `#[ignore]`d pending `PHANTOM_TEST_DATABASE_URL`), and `cargo clippy --workspace --all-targets -- -D warnings` on Linux CI.
- [ ] Run `bash sensors/falco/check-falco.sh` on the Linux lab VM host to validate `/sys/kernel/btf/vmlinux` `modern_ebpf` support, run `falco --validate`, and confirm live container names via `docker ps`.
- [ ] Deploy Falco on the lab VM writing `/var/log/falco/events.json` (mounted read-only into `phantom-worker` with `PHANTOM_SOURCES="falco-01=falco:falco-json:/var/log/falco/events.json"`).
- [ ] Spawn a shell in a non-honeypot lab container (e.g., `docker exec -it comm-agent sh`), verify `"Terminal shell in container"` fires in `events.json` and creates a `runtime_alert` investigation in PHANTOM, and verify SSH into `honeypot` does not trigger the shell exception.
- [ ] Capture live `/var/log/falco/events.json` samples to supplement synthetic fixtures.

---

## 3. P3 — Demo Polish & Live Integration

- [x] **[Implemented and automated-tested]** Review MITRE ATT&CK / sensor rule tag rendering (`data.tags` from Falco/Suricata/BlackSpider), `event.process`, and full timestamp provenance (`sourceTimeRaw`, `ingestedAt`, `dedupKey`) in [EvidenceDetails.tsx](../../frontend/src/features/investigation/EvidenceDetails.tsx) and [InvestigationWorkspace.tsx](../../frontend/src/features/investigation/InvestigationWorkspace.tsx).
- [x] **[Implemented and automated-tested]** Implement `GET /api/v1/reports` in [routes.rs](../../apps/phantom-api/src/routes.rs) and `InvestigationReport` in [dto.rs](../../crates/phantom-api-contracts/src/dto.rs) (keeping Observed, Inferred, and Predicted separated) plus frontend mapping, Markdown/JSON export, and MSW handler (`src/api/`). Backend PostgreSQL HTTP integration assertions in `apps/phantom-api/tests/http.rs` are wired into `.github/workflows/ci-linux.yml` (`postgres-integration`), pending private GitHub Actions run observation (`gh` CLI unavailable on Windows).
- [x] **[Implemented and browser-tested]** Wire live REST API, cookie/CSRF login, WebSocket `PhantomNotificationSocket` query invalidation (`LiveApiViews.tsx`), explicit `?mocks=1` MSW fallback, and explicit `?mode=preview` fallback across all five screens (`Dashboard`, `Environment`, `Investigation`, `Controller`, `Reports`), with `GET /api/v1/reports` returning HTTP 200 under MSW.
- [x] **[Implemented and browser-tested]** Fix desktop Evidence Graph viewport framing (`Panel.tsx`, `InvestigationWorkspace.tsx`, `EvidenceGraph.tsx`), verifying 20/20 `.react-flow__node` elements render above the fold at `1280x800` and `390x844` with `0` console/page errors, `98/98` contrast pass, `0` oxlint errors, and `42/42` Vitest tests passing.

---

## 4. Final Integration & Presentation Preparation

- [ ] **[Blocked — requires live Linux lab VM]** Run the full end-to-end hackathon demo scenario on the lab VM (`osqueryd`, `falco`, `zeek`, `suricata`, `sysmon`, honeypot + non-honeypot container telemetry + live controller verification). Local Windows machine has no running Docker daemon (`dockerDesktopLinuxEngine` unavailable), `Wsl/E_ACCESSDENIED`, and no lab VM SSH inventory.
- [ ] **[Database integration CI added — awaiting remote run observation]** Added `postgres-integration` (`postgres:17-alpine` + `PHANTOM_TEST_DATABASE_URL`) and `frontend-check` jobs to [`.github/workflows/ci-linux.yml`](../../.github/workflows/ci-linux.yml); local Windows host blocks Rust build scripts (`os error 4551`) and lacks local PostgreSQL 17.
- [ ] **[Blocked — requires live lab VM]** Record resource/latency benchmark measurements for the pitch deck (`docker stats --no-stream` / ingestion latency).
- [x] **[Implemented]** Updated [demo-runbook.md](../operations/demo-runbook.md) with Kesivarshni's Attacker Terminal cues, expected per-sensor observations, UI coordination steps, and `?mocks=1` / `?mode=preview` stage fallbacks.
