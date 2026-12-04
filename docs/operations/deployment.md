# Deployment

**Owner:** Dharshan (proposed, architecture §21.3) · **Architecture:** [§11](../PHANTOM_Complete_Architecture.md#11-deployment-architecture-and-network-security)

How the services fit together on the lab VM, and the order to bring them up.

## Topology

- **Lab VM:** one Linux VM running Docker Compose: BlackSpider, PHANTOM, the capture sensors and the Wazuh manager.
- **Lab hosts:** synthetic hosts as containers on the lab VM, or as extra VMs (architecture §19, item 12).
- **Optional second machine:** MISP and Arkime, if the lab VM lacks memory.

## Networks

| Network | Members | Rules |
|---|---|---|
| `honeynet` (`br-honeynet`, `172.30.99.0/24`) | BlackSpider honeypot, container lab hosts | Defined by BlackSpider: no inter-container traffic, no outbound NAT, IPv6 off, egress dropped |
| `phantom-internal` | PostgreSQL, `phantom-api`, `phantom-worker`, search backend | `internal: true`; nothing published except the API |
| Host network | Suricata, Zeek, Arkime capture, Falco | Needed for capture on `br-honeynet` |

## Services

| Service | Published on | Capability exceptions | Phase | Owner |
|---|---|---|---|---|
| `honeypot`, `comm-agent` | decoy SSH on `<sim-facing addr>:2222` | as shipped by BlackSpider | P0 | Kishanth |
| `phantom-db` | — | — | P0 | Kishanth |
| `phantom-api` | HTTPS on `<analyst addr>` | — | P0 | Kishanth |
| `phantom-worker` | — | — | P0 | Kishanth |
| `frontend` | served by `phantom-api` or a static server on `<analyst addr>` | — | P0 | Amirtha |
| `suricata` | — | `NET_ADMIN`, `NET_RAW`, `SYS_NICE` | P1 | Dharshan |
| `zeek` | — | `NET_ADMIN`, `NET_RAW` | P1 | Amirtha |
| `wazuh-manager` | `1514`, `1515` on `<lab addr>` | — | P1 | Dharshan |
| `osquery`, `falco`, `sysmon` | — (host agents) | Falco: per its least-privilege guide | P2 | Kesivarshni, Amirtha |
| `misp` | web UI on `<analyst addr>` | — | P2 | Dharshan |
| `arkime` + search backend | viewer `8005` on `<analyst addr>` | capture privileges | P3 | Dharshan |

Bind every published port to one address. Docker-published ports bypass UFW ([UFW](../sensors/ufw.md#restrict-docker-published-ports)).

## Getting sensor output to the worker

- **Sensors on the lab VM:** mount each output directory into `phantom-worker` **read-only**: BlackSpider `agent_output/`, Suricata logs, Zeek logs, Wazuh `logs/alerts/`, osquery and Falco log directories.
- **Sensors on other lab VMs** (osquery, Sysmon): forward their log lines with rsyslog over TCP to a dedicated file per sensor on the lab VM, and allow that port from `<LAB_NET>` only. The adapter reads that file. This keeps one ingestion path per record.

## Secrets

Keep these in a git-ignored `.env` or Docker secrets; never in compose files or docs:

`DECOY_SSH_PASSWORD`, `PHANTOM_DB_PASSWORD`, `PHANTOM_SESSION_SECRET`, `PHANTOM_MISP_API_KEY`, the Arkime admin password, and `BLACKSPIDER_INTEGRITY_KEY` if HMAC integrity is used.

## Startup order

1. **Firewalls:** BlackSpider `egress-firewall.sh apply`, UFW baseline, `PHANTOM_DOCKER_IN` chain. Run the coexistence check.
2. **PHANTOM core:** `phantom-db`, then `phantom-api` and `phantom-worker`.
3. **Sensors:** Suricata, Zeek, Wazuh manager and agents, then osquery, Falco and Sysmon.
4. **Heavy services:** MISP, then Arkime, only if resources allow.
5. **Run the [isolation tests](testing.md#isolation-tests).**
6. **BlackSpider honeypot last.** The decoy is exposed only after every test passes.

## Resources

Measure with `docker stats --no-stream` after each step. If memory runs short, stop adding services at that point (P3 first to go) rather than starving the core pipeline. The [benchmark plan](../pitch-script.md#benchmark-plan) records results on the Raspberry Pi and the BeagleBone Black.

## Emergency stop

1. Cut attacker access first: `docker compose stop honeypot`.
2. Leave the firewalls in place.
3. Stop the remaining services if needed, and record what happened in the audit log.

## Worker settings for Dharshan's components

| Variable | Meaning |
|---|---|
| `PHANTOM_SOURCES` | Add `suricata-01=suricata:suricata-eve:<eve.json>` and `wazuh-01=wazuh:wazuh-alerts:<alerts.json>`. Raw formats are locked to their sensor kind. |
| `PHANTOM_SENSOR_STALE_SECS` | Silence after which a source is reported stale (default 300). |
| `PHANTOM_MISP_URL`, `PHANTOM_MISP_API_KEY`, `PHANTOM_MISP_CA_CERT` | Enable MISP enrichment. Unset = off; invalid = the worker refuses to start. |
| `PHANTOM_ARKIME_BASE_URL`, `PHANTOM_ARKIME_WINDOW_SECS`, `PHANTOM_ARKIME_NODE` | Enable Arkime references. |
| `PHANTOM_FIREWALL_EXECUTOR_CONFIG` | Register the firewall executor (proposed contract). The file must not be group- or other-writable. |
