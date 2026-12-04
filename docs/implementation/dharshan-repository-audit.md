# Repository audit: Dharshan's components

**Date:** 2026-12-04 · **Branch:** `dharshan/independent-components` · **Base commit:** `2d71308`

This audit was completed before any implementation work on this branch. It covers UFW, Suricata, Wazuh, MISP and Arkime.

## 1. Existing implementation status

The repository contained **documentation only**. There was no source code, build file, Cargo workspace, `package.json`, compose file, migration, fixture, CI configuration, `.gitignore` or `LICENSE`.

| Path | Content |
|---|---|
| `README.md` | Project summary; "Status: planning. No Phantom code has been written yet." |
| `docs/PHANTOM_Complete_Architecture.md` | Source of truth (v2.1) |
| `docs/reference/{event-schema,data-model,api}.md` | Drafts, status `planned` |
| `docs/sensors/*.md` | Ten sensor how-to guides |
| `docs/operations/{deployment,testing,demo-runbook}.md` | Operations |
| `docs/frontend/*.md`, `docs/team/*.md`, `docs/pitch-script.md` | Frontend, team, pitch |
| `.clawness/` | Local tool state (not project content) |

## 2. Interfaces actually discovered

| Interface | Owner | Status | What exists |
|---|---|---|---|
| Canonical event schema v1 | Kishanth | Draft document only | Field table, event-type registry, per-sensor mapping in `docs/reference/event-schema.md` |
| Adapter interface | Kishanth | **Does not exist** | Architecture §5.2.2 lists what an adapter must do; no trait or signature is published |
| `phantom-ingestion` crate | Kishanth | **Does not exist** | Named in architecture §8.3 and team README |
| Tables (`raw_events`, `events`, `sensor_health`, `enrichments`, `pcap_refs`, `firewall_profiles`, `firewall_state`) | Kishanth | Draft document only | Columns in `docs/reference/data-model.md`; no migrations |
| API (`/events/{id}/enrichments`, `/events/{id}/pcap`) | Kishanth | Draft document only | `docs/reference/api.md` |
| Controller firewall executor interface | Dharshan → Kishanth handoff | **Not designed** | Only the typed action `ApplyFirewallProfile { host_id, profile_id, profile_version }` |
| BlackSpider egress firewall (`deploy/egress-firewall.sh`, chains `BS_EGRESS_*`) | Kishanth | External repo | Described in `docs/sensors/blackspider.md`; not in this repo |

## 3. Dependencies of each component

| Component | Needs from others | Can be built independently? |
|---|---|---|
| UFW baseline + `PHANTOM_DOCKER_IN` | Real addresses (`ADMIN_IP`, `SIM_NET`, `ANALYST_NET`, `LAB_NET`, `EXT_IF`); BlackSpider chains for the coexistence check | **Yes** (scripts, plan/dry-run, verification) |
| Firewall profiles + executor | Controller interface (Kishanth); VM vs container decision (architecture §19 item 12) | **No**: `blocked_pending_contract` |
| Suricata deployment + adapter | Schema v1 freeze; adapter interface | Config: yes. Adapter: yes, against the draft schema behind a local boundary |
| Wazuh deployment + adapter | Firewall-log ingestion decision (§19 item 11); schema v1 | Yes for `[UFW BLOCK]`, FIM and generic alerts; `BLACKSPIDER_EGRESS_DROP` handling is blocked |
| MISP enrichment client | `enrichments` table and worker job interface | Client: yes. Persistence: blocked |
| Arkime link generation | `pcap_refs` table and `/events/{id}/pcap` endpoint | Link builder: yes. Persistence and API: blocked |

## 4. Documentation conflicts found

| # | Conflict | Locations | Impact on this work |
|---|---|---|---|
| D1 | **Firewall-log ownership.** Architecture §11.4 and Dharshan's §21.2 task say Wazuh decodes both `[UFW BLOCK]` and `BLACKSPIDER_EGRESS_DROP`. `wazuh.md` and `blackspider.md` recommend BlackSpider ingest its own drop lines and Wazuh only `[UFW BLOCK]`. | `PHANTOM_Complete_Architecture.md:805`, `:1120`; `docs/sensors/wazuh.md` § Firewall log ingestion path | Only the part both designs agree on (`[UFW BLOCK]` → Wazuh) is implemented. No decoder for `BLACKSPIDER_EGRESS_DROP` is shipped. Decision needed from Kishanth. |
| D2 | **Authenticated ingestion.** Architecture §11.3/§13.1 require authenticated sensor ingestion; `deployment.md` forwards remote sensors over plain rsyslog TCP. | `PHANTOM_Complete_Architecture.md:764`, `:861`; `docs/operations/deployment.md:42` | Not used by Dharshan's sensors as designed (Suricata, Wazuh manager on the lab VM via read-only mounts). Recorded as a blocker for the team. |
| D3 | **`flow_id` placement.** `suricata.md` says copy `flow_id` into `network`; the schema's `network` object has no `flow_id` field. | `docs/sensors/suricata.md` § Adapter; `docs/reference/event-schema.md` | Adapter puts `flow_id` in `data.flow_id` and does not add a field to `network`. |
| D4 | **Dedup keys are not namespaced** by sensor, but `events.dedup_key` is globally unique. A Wazuh alert `id` could collide with another sensor's key. | `event-schema.md` § Per-sensor mapping; `data-model.md` | Adapters emit keys exactly as documented. Namespacing is a question for Kishanth. |
| D5 | **`rule.severity` type** is not specified (Suricata gives an integer 1–4, Wazuh a level 0–15). | `event-schema.md` | Emitted as the source value converted to a string, with the scale named in `data`. Needs confirmation. |
| D6 | **`rule.author_source`** meaning is not defined. | `event-schema.md` | Left empty rather than guessed. |
| D7 | **`indicator_type` vocabulary** for `enrichments` is not defined. | `data-model.md` | The client uses `ip`, `domain`, `md5`, `sha1`, `sha256`; marked as a proposal. |
| D8 | **Arkime "session identifier".** PHANTOM stores Community ID + time range in `pcap_refs`, not Arkime's own session ID. | `docs/sensors/arkime.md`; `data-model.md` | Links are built from Community ID and time range only, as documented. |
| D9 | **`blackspider.md` cites a local Windows path** for the BlackSpider repository; the README cites GitHub. | `docs/sensors/blackspider.md:5` | Not Dharshan's file; reported, not changed. |

## 5. Integration blockers

1. No adapter interface or `phantom-ingestion` crate (Kishanth).
2. Schema v1 is a draft; `id`, `ingested_at` and `provenance.raw_event_ref` are assigned at persistence, which doesn't exist.
3. Firewall-log ownership (D1) is undecided.
4. Controller executor interface and the VM-vs-container decision are undecided.
5. Real lab addresses and the demo host (laptop VM or Raspberry Pi) aren't fixed.

## 6. Environment available for testing

| Tool | Available | Use |
|---|---|---|
| Rust 1.99.1, rustfmt, clippy | Yes | Adapters, MISP client, Arkime links |
| ShellCheck, xmllint, jq, Python 3 | Yes | Script and XML checks |
| Docker 29 | Yes | Isolated network namespaces for firewall tests; Suricata and Wazuh images for config validation |
| `ufw`, `iptables` (nf_tables) on the developer host | Present | **Never used to change the developer host.** Read-only checks only |
| `suricata`, `wazuh-logtest` native | No | Run from containers instead |
| MISP, Arkime | No | Mocked in unit tests; live tests not executable |

## 7. Implementation order

1. UFW scripts (plan/dry-run by default, verification, rollback), tested in a throwaway container network namespace.
2. Shared adapter boundary (`sensors/common`): a local mirror of the draft schema, clearly marked as not the contract.
3. Suricata deployment files + adapter; fixtures recorded from a real Suricata run on synthetic traffic.
4. Wazuh deployment files (UFW decoder/rules checked with `wazuh-logtest`) + adapter.
5. MISP client with mocked transport.
6. Arkime link builder.
7. Status, contracts and testing documents.

## 8. Layout decision

The architecture places adapters in `crates/phantom-ingestion`, which Kishanth owns and hasn't created. To avoid creating or claiming that crate, Dharshan's work lives in a separate Cargo workspace under `sensors/`. When the real workspace exists, each adapter can move into `phantom-ingestion` (or be depended on by it), and `sensors/common` is replaced by the real schema types. The root workspace must then either list these crates or `exclude = ["sensors"]`.
