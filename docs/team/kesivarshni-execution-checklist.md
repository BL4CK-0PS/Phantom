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

## 3. P3 — Demo Polish

- [x] **[Implemented and tested]** Review MITRE ATT&CK / sensor rule tag rendering (`data.tags` from Falco/Suricata/BlackSpider), `event.process`, and full timestamp provenance (`sourceTimeRaw`, `ingestedAt`, `dedupKey`) in [EvidenceDetails.tsx](../../frontend/src/features/investigation/EvidenceDetails.tsx) and [InvestigationWorkspace.tsx](../../frontend/src/features/investigation/InvestigationWorkspace.tsx).
- [x] **[Implemented and tested]** Finalize report layout and executive summary view in [ReportsScreen.tsx](../../frontend/src/features/reports/ReportsScreen.tsx) (epistemic composition strip, separated Risk & Confidence, chronological event provenance table, correlation & structural graph relationships, controller action verification status, JSON export & print view). **Note:** Server-side `GET /api/v1/reports` remains `501 not_implemented` (**Blocked** on backend endpoint; reports are synthesized client-side from API/fixture state).
- [x] **[Implemented and tested]** Finalize dashboard metrics view in [DashboardScreen.tsx](../../frontend/src/features/dashboard/DashboardScreen.tsx) (total/open/closed investigation counts, sensor availability filters, loaded sample events by sensor & evidence type, separated risk vs. confidence distributions, filterable recent activity, loading/error states). Live lab telemetry wiring (`src/api/`) remains **[Not started / pending API integration]**.
- [x] **[Implemented and tested]** Verify light/dark theme contrast (`npm run check:contrast`: 98/98 pairs pass), responsive mobile/desktop layout across all five screens (`Dashboard`, `Environment`, `Investigation`, `Controller`, `Reports`), keyboard navigation, and zero console errors in headless browser verification.

---

## 4. Final Integration & Presentation Preparation

- [ ] **[Not started — requires live lab VM]** Run the full end-to-end hackathon demo scenario on the lab VM (honeypot + non-honeypot container telemetry + cross-sensor correlation + controller verification + Falco `runtime_alert`).
- [ ] **[Not started — requires PostgreSQL / live stack]** Capture end-to-end live-stack walkthrough screenshots and verify DB-backed `PHANTOM_TEST_DATABASE_URL` test suite on Linux.
- [ ] **[Not started — requires live lab VM]** Record resource/latency benchmark measurements for the pitch deck (`docker stats --no-stream` / ingestion latency).
- [ ] **[Not started]** Finalize slide deck, live demo script, fallback recordings, and judge Q&A talking points covering evidence boundaries (`observed` / `inferred` / `predicted`) and sensor safety guarantees.
