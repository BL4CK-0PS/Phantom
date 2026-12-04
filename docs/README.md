# PHANTOM documentation

PHANTOM is an adaptive cyber-deception and evidence-correlation platform. It turns sensor observations from an isolated synthetic enterprise into explainable, evidence-backed investigations, and adapts the lab only through bounded, audited policies.

> **Status:** Everything here describes the **planned** system. Nothing is implemented until the project tracker marks it `implemented` or `verified` (architecture Appendix B).
>
> **Source of truth:** [`PHANTOM_Complete_Architecture.md`](PHANTOM_Complete_Architecture.md). If a page here disagrees with it, the architecture doc wins: fix the page.

## Start here by role

| You are | Read first | Then |
|---|---|---|
| **Kishanth** (BlackSpider, core backend) | [Your task list](team/kishanth.md) | [BlackSpider](sensors/blackspider.md), [Event schema](reference/event-schema.md), [Data model](reference/data-model.md), [API](reference/api.md) |
| **Dharshan** (Wazuh, Suricata, UFW, MISP, Arkime) | [Your task list](team/dharshan.md) | [UFW](sensors/ufw.md), [Suricata](sensors/suricata.md), [Wazuh](sensors/wazuh.md), [MISP](sensors/misp.md), [Arkime](sensors/arkime.md), [Deployment](operations/deployment.md) |
| **Amirtha** (frontend, Zeek, Sysmon) | [Your task list](team/amirtha.md) | [Frontend guide](frontend/frontend-guide.md), [API](reference/api.md), [Zeek](sensors/zeek.md), [Sysmon](sensors/sysmon.md) |
| **Kesivarshni** (UI, osquery, Falco) | [Your task list](team/kesivarshni.md) | [UI design system](frontend/ui-design-system.md), [osquery](sensors/osquery.md), [Falco](sensors/falco.md) |

Everyone reads the [team working agreement](team/README.md) and architecture Sections 1–5.

## Document map

| Area | Page | Type |
|---|---|---|
| Architecture | [PHANTOM_Complete_Architecture.md](PHANTOM_Complete_Architecture.md) | Explanation: design, decisions, threat model |
| Reference | [reference/event-schema.md](reference/event-schema.md) | Canonical event fields, event types, per-sensor mapping |
| Reference | [reference/data-model.md](reference/data-model.md) | PostgreSQL tables and key columns |
| Reference | [reference/api.md](reference/api.md) | REST endpoints, WebSocket notifications, roles |
| Sensors | [sensors/](sensors/) | How-to: deploy and integrate each sensor |
| Frontend | [frontend/frontend-guide.md](frontend/frontend-guide.md) | App structure, state, data flow |
| Frontend | [frontend/ui-design-system.md](frontend/ui-design-system.md) | Visual rules, tokens, components |
| Operations | [operations/deployment.md](operations/deployment.md) | Compose services, networks, startup order |
| Operations | [operations/testing.md](operations/testing.md) | Test plan and isolation test procedures |
| Operations | [operations/demo-runbook.md](operations/demo-runbook.md) | Step-by-step demo |
| Pitch | [pitch-script.md](pitch-script.md) | Spoken pitch script and Raspberry Pi vs BeagleBone Black benchmark plan |
| Team | [team/README.md](team/README.md) | Ownership, handoffs, working agreement |

## Sensor guides

| Sensor | Owner | Priority | Guide |
|---|---|---:|---|
| BlackSpider | Kishanth | P0 | [blackspider.md](sensors/blackspider.md) |
| UFW | Dharshan | P0 | [ufw.md](sensors/ufw.md) |
| Suricata | Dharshan | P1 | [suricata.md](sensors/suricata.md) |
| Zeek | Amirtha | P1 | [zeek.md](sensors/zeek.md) |
| Wazuh | Dharshan | P1 | [wazuh.md](sensors/wazuh.md) |
| osquery | Kesivarshni | P2 | [osquery.md](sensors/osquery.md) |
| Falco | Kesivarshni | P2 | [falco.md](sensors/falco.md) |
| Sysmon | Amirtha | P2 | [sysmon.md](sensors/sysmon.md) |
| MISP | Dharshan | P2 | [misp.md](sensors/misp.md) |
| Arkime | Dharshan | P3 | [arkime.md](sensors/arkime.md) |

## Third-party versions

These docs do not pin versions of third-party tools. Before installing one, check its official documentation for the current release, and confirm any config key or file path quoted here against that release. Where a page says *verify*, treat the detail as unconfirmed until someone on the team has checked it.
