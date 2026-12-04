# Wazuh: host monitoring

**Owner:** Dharshan · **Priority:** P1 · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine)

Wazuh agents on lab hosts watch logs and files and raise rule-based alerts. In PHANTOM, Wazuh is also the collector for `[UFW BLOCK]` firewall lines. PHANTOM is the analyst UI, so only the Wazuh **manager** is needed; the Wazuh indexer and dashboard are not.

## Deploy the manager

1. Run the `wazuh/wazuh-manager` image on the lab VM. *Verify* the current tag.
2. Publish only the agent ports, bound to the lab-facing address (`<addr>:1514:1514`, `<addr>:1515:1515`). Never publish the Wazuh API (`55000`). Restrict sources with `PHANTOM_DOCKER_IN` ([UFW](ufw.md#restrict-docker-published-ports)).
3. Mount `/var/ossec/logs` to a host directory so `phantom-worker` can read `/var/ossec/logs/alerts/alerts.json` read-only.
4. The manager image bundles Filebeat, which ships alerts to the indexer. With no indexer it has nowhere to send them. *Verify* how to disable it for your version, or accept its connection errors.
5. Remove every `<active-response>` command binding from the manager's `ossec.conf`.

## Deploy agents

1. On each lab host (including the lab VM itself), add Wazuh's package repository, then install with the manager address:
   ```bash
   sudo WAZUH_MANAGER="<manager address>" apt-get install wazuh-agent
   sudo systemctl enable --now wazuh-agent
   ```
2. In the agent's `ossec.conf`, disable active response and collect UFW's log:
   ```xml
   <active-response>
     <disabled>yes</disabled>
   </active-response>

   <localfile>
     <log_format>syslog</log_format>
     <location>/var/log/ufw.log</location>
   </localfile>
   ```
3. Add file-integrity monitoring for decoy paths, for example:
   ```xml
   <syscheck>
     <directories realtime="yes">/srv/decoy-share,/etc</directories>
   </syscheck>
   ```
4. Do **not** add `<localfile>` entries for Suricata's `eve.json` or for Sysmon. Check the agent's default `<localfile>` entries too: if it reads syslog or journald on a host running Sysmon, Sysmon events will come through Wazuh as well. Silence them with a level-0 rule (level-0 rules raise no alerts) or stop collecting that source.

## Make sure Wazuh decodes UFW lines

1. Take a real `[UFW BLOCK]` line from `/var/log/ufw.log`.
2. Run `/var/ossec/bin/wazuh-logtest` in the manager container and paste the line.
3. If a decoder and rule match, note the rule ID for the adapter. If not, add a custom decoder to `/var/ossec/etc/decoders/local_decoder.xml` and a rule to `/var/ossec/etc/rules/local_rules.xml`. Use rule IDs from the custom range `100000–120000`. A starting point to test (ICMP lines have no ports and need a second child decoder):
   ```xml
   <decoder name="phantom-ufw">
     <prematch>[UFW BLOCK]</prematch>
   </decoder>
   <decoder name="phantom-ufw-fields">
     <parent>phantom-ufw</parent>
     <regex>SRC=(\S+) DST=(\S+) \.+PROTO=(\S+) SPT=(\d+) DPT=(\d+)</regex>
     <order>srcip,dstip,protocol,srcport,dstport</order>
   </decoder>
   ```
   ```xml
   <group name="phantom,firewall,">
     <rule id="100100" level="5">
       <decoded_as>phantom-ufw</decoded_as>
       <description>PHANTOM: UFW blocked $(srcip) to $(dstip):$(dstport)</description>
     </rule>
   </group>
   ```
4. Re-run `wazuh-logtest` until the line decodes, then restart the manager.

## Firewall log ingestion path

Each firewall line must enter PHANTOM once.

| Log prefix | Ingested by | Why |
|---|---|---|
| `[UFW BLOCK]` | Wazuh adapter → `firewall_block` | Wazuh already collects host logs |
| `BLACKSPIDER_EGRESS_DROP` | BlackSpider (`BLACKSPIDER_FIREWALL_LOG`) → `network_attempts.jsonl` → `firewall_block` | Arrives already linked to decoy context |

This split is the recommendation for architecture §19, item 11. Confirm it as a team. If you adopt it, Wazuh must not raise alerts for `BLACKSPIDER_EGRESS_DROP` lines (silence them with a level-0 rule).

## Adapter

Read `alerts.json` (one JSON alert per line).

| Condition | PHANTOM `event_type` |
|---|---|
| `rule.groups` contains `syscheck` | `file_integrity_change` |
| `rule.id` is the UFW rule (for example `100100`) | `firewall_block` |
| anything else | `host_alert` |

- Dedup key: the alert's `id`.
- `rule.id`, `rule.description` and `rule.level` map to `rule.id`, `rule.name` and `rule.severity`. Keep `rule.mitre` in `data` for ATT&CK context (P3).
- `agent.name` identifies the host. Map it to `asset_id` only through the explicit asset registry.
- Health: report agent connection state (`/var/ossec/bin/agent_control -l` on the manager) and the last alert time.
- Fixtures: a syscheck alert, a UFW alert and one ordinary log alert.

## Implementation in this repository

- Deployment: `sensors/wazuh/deploy/` (decoder and rules 100100/100101, manager and agent fragments, `check_ossec_conf.py`). File-integrity monitoring watches decoy paths only: every FIM alert opens its own investigation.
- Adapter: `crates/phantom-sensor-wazuh`. Worker source: `<id>=wazuh:wazuh-alerts:<path to alerts.json>`. Dedup key `dedup_key(Wazuh, [alert id])`.
- **Time basis.** An alert's `timestamp` is when the manager processed the line. If `full_log` starts with an ISO 8601 time with an offset, that is used as the event time and the manager time is kept in `data.manager_timestamp`. A classic syslog time (no year, no zone) cannot be placed reliably: the event keeps the manager time, `data.time_basis = "manager_processing"`, and the quality flag `timestamp_basis` tells the UI.
- `BLACKSPIDER_EGRESS_DROP` lines are quarantined (raw kept) until the firewall-log ownership above is decided.
- Not yet verified with a real manager (`sensors/wazuh/tests/validate-logtest.sh` needs the `wazuh/wazuh-manager:4.14.11` image).
- Wazuh's own archive rotation (`logs/alerts/<year>/<month>/`, compressed) is not followed by the worker's tailer.
