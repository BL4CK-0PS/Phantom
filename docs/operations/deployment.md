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
| `PHANTOM_SOURCES` | Add `suricata-01=suricata:suricata-eve:<eve.json>`, `wazuh-01=wazuh:wazuh-alerts:<alerts.json>`, Zeek JSON streams (`zeek-conn=zeek:zeek-json:<conn.log>`, `zeek-loss=zeek:zeek-capture-loss:<capture_loss.log>`), and Sysmon (`sysmon-01=sysmon:sysmon-json:<sysmon.jsonl>`). Raw formats are locked to their sensor kind. |
| `PHANTOM_SENSOR_STALE_SECS` | Silence after which a source is reported stale (default 300). |
| `PHANTOM_MISP_URL`, `PHANTOM_MISP_API_KEY`, `PHANTOM_MISP_CA_CERT` | Enable MISP enrichment. Unset = off; invalid = the worker refuses to start. |
| `PHANTOM_MISP_INTERNAL_CIDRS`, `PHANTOM_MISP_INTERNAL_DOMAINS` | The lab's own (possibly public) networks and domain suffixes, never sent to MISP. Built-in private and special-purpose ranges are always excluded. |
| `PHANTOM_MISP_TIMEOUT_SECS`, `PHANTOM_MISP_CACHE_TTL_SECS`, `PHANTOM_MISP_LIMIT` | MISP request timeout (1-120), result cache (0-7 days), `restSearch` limit (1-1000). |
| `PHANTOM_ARKIME_BASE_URL`, `PHANTOM_ARKIME_WINDOW_SECS`, `PHANTOM_ARKIME_NODE` | Enable Arkime references. |
| `PHANTOM_ARKIME_RETENTION_HOURS` | Optional; how long Arkime keeps PCAP and sessions, for "packets may have expired" (1-87600). |
| `PHANTOM_FIREWALL_EXECUTOR_CONFIG` | Register the firewall executor (proposed contract). Start from `sensors/ufw/profiles/firewall-executor.example.json`; the file must not be group- or other-writable. The worker warns at startup about approved `firewall_profiles` rows the file lacks. |

### Dharshan's components: files and commands

| Component | Configuration | Start / apply | Health |
|---|---|---|---|
| UFW perimeter | `/etc/phantom/firewall.env` from `sensors/ufw/firewall.env.example` | `sudo sensors/ufw/phantom-firewall.sh plan`, then `apply --confirm-host "$(hostname)"`; `rollback --backup <dir>` | `sudo sensors/ufw/phantom-firewall.sh verify` |
| Suricata | `sensors/suricata/deploy/.env` from `suricata.env.example` | `docker compose -f sensors/suricata/deploy/compose.yaml --env-file sensors/suricata/deploy/.env up -d`; rules: `sensors/suricata/deploy/update-rules.sh` | `sensor_health` (`GET /api/v1/sensors/{id}/health`) |
| Wazuh manager | `sensors/wazuh/deploy/.env` from `wazuh.env.example`; agents: `agent/ossec-agent-phantom.xml` | `docker compose --env-file .env up -d` in `sensors/wazuh/deploy/` | `sensors/wazuh/deploy/health.sh`; `sensor_health` |
| Firewall profiles | `/etc/phantom/firewall-executor.json` | Applied by policies through the controller | Execution status and audit (`GET /api/v1/actions`) |
| MISP | Official `MISP/misp-docker`; key in `PHANTOM_MISP_API_KEY` | see [MISP](../sensors/misp.md) | Worker log; `enrichments` rows |
| Arkime | `sensors/arkime/deploy/arkime.env.example` → `render_config.py` | `systemctl enable --now arkimecapture arkimeviewer` | `sensors/arkime/deploy/health.sh` |

Log locations: `eve.json` in `SURICATA_LOG_DIR`; `alerts.json` in `WAZUH_LOG_DIR/alerts/`; `[UFW BLOCK]` in `/var/log/ufw.log`; UFW script backups in `BACKUP_ROOT`; Arkime PCAP in `ARKIME_PCAP_DIR`.

Shutdown: `docker compose ... down` per sensor (volumes are kept); never `ufw reset` or flush chains by hand: use `phantom-firewall.sh rollback`.
