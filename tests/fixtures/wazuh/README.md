# Wazuh fixtures

**Provenance: hand-written, not recorded.** No Wazuh manager was available when
these were made. They follow the `alerts.json` structure Wazuh 4.x writes
(one JSON alert per line), using documentation addresses only. The UFW line
inside `ufw-block.jsonl` was checked with `wazuh-logtest` against this repo's
decoder and rules when that was possible; see
docs/implementation/dharshan-testing-report.md for whether it was.

Replace them with lines recorded from the lab's real manager (architecture
§14.1, testing.md "Fixture conventions") before calling the adapter `verified`.

| File | Case |
|---|---|
| `ufw-block.jsonl` | `[UFW BLOCK]` TCP and ICMP lines decoded by `phantom-ufw` (rules 100100, 100101) |
| `syscheck.jsonl` | File-integrity change on the decoy share |
| `host-alert.jsonl` | Ordinary sshd authentication-failure alert |
| `egress-drop.jsonl` | `BLACKSPIDER_EGRESS_DROP` line (ownership undecided: must be quarantined) |
| `foreign-sensors.jsonl` | A Suricata alert (group `suricata`, location `eve.json`), a Sysmon alert (group `sysmon`) and an alert read from a Sysmon log path: all must be quarantined (Wazuh must not forward other sensors) |
| `malformed.jsonl` | Broken JSON, non-object, missing id, bad timestamp, bad IP |
| `duplicate.jsonl` | The same alert twice (same `id`) |
