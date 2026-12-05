# Suricata: network IDS

**Owner:** Dharshan · **Priority:** P1 · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine)

Suricata watches the lab bridge and answers "did this traffic match a known-bad or decoy-specific signature?". It runs in IDS mode only: it alerts and never blocks.

SSH is encrypted, so Suricata sees SSH banners and connection metadata, not the attacker's commands. BlackSpider covers the commands.

## Deploy

1. Run Suricata on the lab VM with host networking, capturing on `br-honeynet` (BlackSpider's bridge, `172.30.99.0/24`). A common choice is the `jasonish/suricata` image, maintained by a Suricata developer. *Verify* that it is current before adopting it.
   ```yaml
   suricata:
     image: jasonish/suricata:<current tag>
     network_mode: host
     cap_add: [NET_ADMIN, NET_RAW, SYS_NICE]
     command: -i br-honeynet
     volumes:
       - ./suricata/etc:/etc/suricata
       - ./suricata/logs:/var/log/suricata
       - ./suricata/lib:/var/lib/suricata
   ```
   Record these capabilities as a deployment exception (architecture §5.2.2).
2. In `suricata.yaml`, set the networks:
   ```yaml
   vars:
     address-groups:
       HOME_NET: "[172.30.99.0/24]"
       EXTERNAL_NET: "!$HOME_NET"
   ```
3. Enable EVE JSON with Community ID:
   ```yaml
   outputs:
     - eve-log:
         enabled: yes
         filetype: regular
         filename: eve.json
         community-id: true
         types:
           - alert
           - flow
           - dns
           - http
           - tls
           - ssh
           - anomaly
           - stats
   ```
4. Fetch rules (ET Open is the default source):
   ```bash
   docker compose exec suricata suricata-update
   ```
5. Add `local.rules` to `rule-files:` in `suricata.yaml`, with decoy-specific rules. Use SIDs from the local range `1000000–1999999`. Because no legitimate traffic goes to or from a decoy, these rules are high-signal:
   ```text
   alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"PHANTOM inbound SSH to decoy"; flags:S; threshold:type limit, track by_src, count 1, seconds 60; sid:1000001; rev:1;)
   alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"PHANTOM decoy outbound TCP attempt"; flags:S; threshold:type limit, track by_src, count 1, seconds 60; sid:1000002; rev:1;)
   alert udp $HOME_NET any -> $EXTERNAL_NET any (msg:"PHANTOM decoy outbound UDP attempt"; threshold:type limit, track by_src, count 1, seconds 60; sid:1000003; rev:1;)
   ```
6. Test the configuration, then restart:
   ```bash
   docker compose exec suricata suricata -T -c /etc/suricata/suricata.yaml
   docker compose restart suricata
   ```
7. Check it works: connect to the decoy from the simulator, then look for `sid 1000001` in `eve.json`.

## Rules for PHANTOM

- **IDS only.** Capture with AF_PACKET (`-i`). Do not configure NFQUEUE or AF_PACKET IPS copy mode.
- **One ingestion path.** The Wazuh agent must not read `eve.json` ([Wazuh](wazuh.md)).

## Adapter

| EVE `event_type` | PHANTOM `event_type` |
|---|---|
| `alert` | `ids_alert` (`rule.id` = `alert.signature_id`, `rule.name` = `alert.signature`) |
| `flow` | `network_flow` |
| `dns`, `http`, `tls`, `ssh` | `protocol_record` with `data.protocol` |
| `anomaly` | `protocol_record` with `data.protocol = "anomaly"` |
| `stats` | not an event; feeds `sensor_health` |

- Copy `community_id`, `flow_id` and the 5-tuple into `network`.
- Report `stats.capture.kernel_drops` as `capture_drops`. Dropped packets mean missing evidence; show it.
- Fixtures: record `eve.json` lines from one simulator session (alert, flow, ssh, stats) and commit them under the adapter's test fixtures.

## Implementation in this repository

- Deployment: `sensors/suricata/deploy/` (`phantom.yaml` is loaded with `--include`, which **replaces** whole top-level sections on Suricata 8.0.8, so it carries complete `vars` and `outputs`). Validation: `sensors/suricata/tests/validate-config.sh`.
- Adapter: `crates/phantom-sensor-suricata` (`phantom_ingestion::Adapter`). Worker source: `<id>=suricata:suricata-eve:<path to eve.json>`.
- Dedup keys use `phantom_domain::fingerprint`: alert `[flow_id, signature_id, timestamp]`, flow `[flow_id, "flow"]`, others the record's canonical JSON.
- `stats` lines produce no event; capture drops are reported to `sensor_health` (drops > 0 = degraded).
- Rotation: rename-based logrotate (`delaycompress`, `sensors/suricata/deploy/logrotate/suricata`) is followed by the worker; compressed copies are not read.
- Rule updates: `sensors/suricata/deploy/update-rules.sh` runs `suricata-update` (ET Open, groups in `update/disable.conf` disabled), tests the merged config with `suricata -T`, and reloads rules with `SIGUSR2` only if the test passes. Needs outbound HTTPS to the ET Open mirror (an `OUTBOUND_ALLOW` entry once outbound lockdown is on).
- Health: `stats` every 30 s; the worker reports the source `down` when it is silent for `PHANTOM_SENSOR_STALE_SECS`, `degraded` when `kernel_drops` > 0 or every recent record was quarantined.
- Validation: `SURICATA_IMAGE=jasonish/suricata:8.0.8 sensors/suricata/tests/validate-config.sh` (27 checks; reads a synthetic pcap offline, no capture).

### Troubleshooting

| Symptom | Check |
|---|---|
| No alerts for `sid 1000001` | Docker's userland proxy hides the client address: set `"userland-proxy": false` (see the rule file) |
| Sensor `down` in PHANTOM | `docker logs phantom-suricata`; is `eve.json` still written (`stats` lines)? |
| Sensor `degraded`, drops > 0 | Raise `SURICATA_MEM_LIMIT` or reduce ET Open groups; dropped packets are missing evidence |
| `suricata -T` fails after an update | `update-rules.sh` leaves the running rules in place; check the new rule's error in its output |
