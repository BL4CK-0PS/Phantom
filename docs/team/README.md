# Team working agreement

**Architecture:** [§21](../PHANTOM_Complete_Architecture.md#21-team-ownership-and-task-split) is the source of truth for ownership. This page covers how we work together.

## Who owns what

| Member | Owns | Task list |
|---|---|---|
| Kishanth | BlackSpider; core backend (proposed) | [kishanth.md](kishanth.md) |
| Dharshan | Wazuh, Suricata, UFW, MISP, Arkime; firewall profiles; deployment (proposed) | [dharshan.md](dharshan.md) |
| Amirtha | Frontend app; Zeek, Sysmon | [amirtha.md](amirtha.md) |
| Kesivarshni | UI design and components; osquery, Falco | [kesivarshni.md](kesivarshni.md) |

The "proposed" items (architecture §21.3) need a team yes before work starts.

**Frontend vs UI:** if a change touches data or state, it's Amirtha's; if it touches only appearance, it's Kesivarshni's.

## Every sensor owner delivers

1. Deployment configuration, with capability exceptions written down.
2. An adapter in `phantom-ingestion` mapping to the [event schema](../reference/event-schema.md).
3. Recorded fixtures and adapter tests ([testing](../operations/testing.md#fixture-conventions)).
4. A health and last-seen signal.

## Handoffs

| From → To | Deliverable | Needed by |
|---|---|---|
| Kishanth → all sensor owners | Event schema v1 and adapter interface | Start of P0 |
| Kishanth → Amirtha | API contracts and mocks | Start of P0 |
| Kesivarshni → Amirtha | Tokens and components with props | Mid P0 |
| Sensor owners → Kishanth | Adapter, fixtures, tests | End of the sensor's phase |
| Dharshan → Kishanth | Firewall profiles and executor interface | Start of P2 |
| Kesivarshni → Kishanth | osquery verification queries | Start of P2 |
| Dharshan → Amirtha | Arkime link format | Start of P3 |

If a handoff will be late, say so the day you know.

## How we work

- **Branches:** `<name>/<topic>`, for example `dharshan/suricata-adapter`. Never commit straight to `main`.
- **Reviews:** every PR gets one reviewer who didn't write it.
  - Adapters and schema changes: Kishanth.
  - Firewall, network and deployment: Dharshan.
  - Frontend logic: Amirtha. Visuals: Kesivarshni.
- **Secrets:** never in git. Use `.env` (git-ignored) or Docker secrets.
- **Docs:** a change that makes a doc wrong updates that doc in the same PR. Decisions update architecture §19.
- **Status words** (architecture Appendix B): `planned`, `in progress`, `implemented`, `verified`. Use `verified` only after a repeatable test shows it working.

## Definition of done

A task is done when its code is merged, its tests pass, its doc is current, and the "done when" in your task list is true.
