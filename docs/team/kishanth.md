# Kishanth: BlackSpider and evidence pipeline

Source: [architecture §21.2](../PHANTOM_Complete_Architecture.md#212-tasks-by-member-and-phase). Guides: [BlackSpider](../sensors/blackspider.md), [event schema](../reference/event-schema.md), [data model](../reference/data-model.md), [API](../reference/api.md).

## P0: working evidence pipeline

- [ ] Confirm BlackSpider's real output formats and record sample lines (architecture §19 items 1–2).
- [ ] Run BlackSpider with `egress-firewall.sh apply`; pass the decoy egress tests.
- [x] Publish event schema v1 and the adapter interface (`phantom-domain`, `phantom-ingestion::Adapter`).
- [ ] Get Dharshan's and Amirtha's review of schema v1.
- [x] Publish API contracts and mocks for Amirtha (`crates/phantom-api-contracts/mocks/`).
- [ ] BlackSpider adapter: restart-safe tailing, rotation, partial lines, quarantine, quality flags.
- [x] Persistence and deduplication (`raw_events`, `events`, `ingest_cursors`).
- [x] Investigation records.
- [ ] **Done when:** a real BlackSpider event shows in a PHANTOM investigation, and the decoy can't reach the internet or management services.

## P1: explainable investigations

- [x] Session correlation; evidence links with method and confidence. No link on a shared asset, IP or time alone, by design.
- [x] Deterministic risk and confidence, stored separately.
- [x] Correlation tests, including the "must not merge" cases.
- [ ] Review Suricata, Zeek and Wazuh adapters against the schema.

## P2: cross-sensor and controller

- [x] Cross-sensor correlation: Community ID, `command_id`, firewall logs (destination + time window, weak link).
- [x] Controller core: allowlist, synthetic-target check, idempotency, cooldowns, audit.
- [ ] Integrate Dharshan's firewall executor and Kesivarshni's osquery verification.
- [ ] **Done when:** one policy runs once, is verified, and is audited.

## P3

- [ ] ATT&CK context from BlackSpider's pinned mappings.

## Core backend

- [x] `phantom-worker`: tail → normalize → store → correlate → assess risk → apply policies, restart-safe.
- [x] `phantom-api`: sessions, RBAC, CSRF header, every endpoint in the [API reference](../reference/api.md), WebSocket with resume.
- [x] Storage and migrations (`crates/phantom-storage`), with database tests.
- [ ] Sensor adapters other than the canonical replay adapter (BlackSpider is mine; the rest belong to each sensor owner).

## To confirm with the team

- [ ] Core backend ownership (architecture §21.3).
