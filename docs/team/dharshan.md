# Dharshan: Wazuh, Suricata, UFW, MISP, Arkime

Source: [architecture §21.2](../PHANTOM_Complete_Architecture.md#212-tasks-by-member-and-phase). Guides: [UFW](../sensors/ufw.md), [Suricata](../sensors/suricata.md), [Wazuh](../sensors/wazuh.md), [MISP](../sensors/misp.md), [Arkime](../sensors/arkime.md), [deployment](../operations/deployment.md).

## P0: perimeter

- [ ] UFW baseline: admin SSH first, then default deny; logging on.
- [ ] Bind every published port; add the `PHANTOM_DOCKER_IN` chain.
- [ ] Coexistence check with BlackSpider's egress chains, after reload and reboot.
- [ ] **Done when:** the [isolation tests](../operations/testing.md#isolation-tests) pass from another machine.

## P1: network and host detection

- [ ] Suricata on `br-honeynet`, IDS mode, EVE JSON with Community ID, ET Open plus local decoy rules.
- [ ] Suricata adapter and fixtures.
- [ ] Wazuh manager (no indexer or dashboard), agents, active response off.
- [ ] UFW lines decode in `wazuh-logtest`; custom decoder and rule if needed.
- [ ] Wazuh adapter; Wazuh does not forward Suricata or Sysmon events.
- [ ] **Done when:** a decoy probe produces a Suricata alert in PHANTOM, and firewall blocks appear once each.

## P2: profiles and enrichment

- [ ] Firewall profiles `baseline`, `isolate-host`, `expose-decoy`, plus the typed executor.
- [ ] MISP deployed, feeds enabled, no outbound sharing; enrichment client.
- [ ] **Done when:** profiles apply, read back, and never cut telemetry; enrichment shows as context.

## P3

- [ ] Arkime capture and viewer; `pcap_refs`.
- [ ] Lead the final isolation test run.

## To confirm with the team

- [ ] Deployment ownership (architecture §21.3).
- [ ] Firewall log ingestion split ([Wazuh](../sensors/wazuh.md#firewall-log-ingestion-path)).
