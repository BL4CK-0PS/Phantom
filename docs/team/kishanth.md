# Kishanth: BlackSpider and evidence pipeline

Source: [architecture §21.2](../PHANTOM_Complete_Architecture.md#212-tasks-by-member-and-phase). Guides: [BlackSpider](../sensors/blackspider.md), [event schema](../reference/event-schema.md), [data model](../reference/data-model.md), [API](../reference/api.md).

## P0: working evidence pipeline

- [ ] Confirm BlackSpider's real output formats and record sample lines (architecture §19 items 1–2).
- [ ] Run BlackSpider with `egress-firewall.sh apply`; pass the decoy egress tests.
- [ ] Publish event schema v1 and the adapter interface; get Dharshan's and Amirtha's review.
- [ ] Publish API contracts and mocks for Amirtha.
- [ ] BlackSpider adapter: restart-safe tailing, rotation, partial lines, quarantine, quality flags.
- [ ] Persistence and deduplication (`raw_events`, `events`, `ingest_cursors`).
- [ ] Investigation records.
- [ ] **Done when:** a real BlackSpider event shows in a PHANTOM investigation, and the decoy can't reach the internet or management services.

## P1: explainable investigations

- [ ] Session and asset correlation; evidence links with method and confidence.
- [ ] Deterministic risk and confidence, stored separately.
- [ ] Correlation tests, including the "must not merge" cases.
- [ ] Review Suricata, Zeek and Wazuh adapters against the schema.

## P2: cross-sensor and controller

- [ ] Cross-sensor correlation: Community ID, `command_id`, firewall logs.
- [ ] Controller core: allowlist, synthetic-target check, idempotency, cooldowns, audit.
- [ ] Integrate Dharshan's firewall executor and Kesivarshni's osquery verification.
- [ ] **Done when:** one policy runs once, is verified, and is audited.

## P3

- [ ] ATT&CK context from BlackSpider's pinned mappings.

## To confirm with the team

- [ ] Core backend ownership (architecture §21.3).
