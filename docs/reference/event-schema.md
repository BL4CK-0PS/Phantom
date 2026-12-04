# Canonical event schema (v1, draft)

Reference for the normalized event every adapter produces. Expands [architecture §6](../PHANTOM_Complete_Architecture.md#6-event-model-and-data-contracts).

**Owner:** Kishanth. **Reviewers:** Dharshan, Amirtha. **Status:** planned. Finalize field names against real sensor payloads before any adapter is merged.

## Fields

| Field | Type | Required | Meaning |
|---|---|:---:|---|
| `id` | string | yes | PHANTOM-assigned ID, `evt_` + ULID |
| `schema_version` | string | yes | `"1.0"` for this schema |
| `timestamp` | RFC 3339 UTC | yes | When the source says the event happened, converted to UTC |
| `source_time_raw` | string | yes | The source timestamp exactly as written by the sensor |
| `ingested_at` | RFC 3339 UTC | yes | When PHANTOM durably stored the event |
| `source.sensor` | enum | yes | `blackspider`, `suricata`, `zeek`, `wazuh`, `osquery`, `falco`, `sysmon` |
| `source.sensor_id` | string | yes | Registered sensor instance, e.g. `bs-01` |
| `event_type` | enum | yes | One value from the [event type registry](#event-type-registry) |
| `evidence_type` | enum | yes | `observed`, `inferred` or `predicted` (see below) |
| `asset_id` | string | no | Synthetic asset, only when explicitly known, never guessed from an IP |
| `session_id` | string | no | Sensor session, e.g. BlackSpider session |
| `command_id` | string | no | BlackSpider command ID |
| `network` | object | no | `src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`, `community_id` |
| `process` | object | no | `pid`, `name`, `exe`, `cmdline`, `guid` (Sysmon `ProcessGuid`), `container_id` |
| `rule` | object | no | `id`, `name`, `version`, `severity`, `author_source` for rule-based alerts |
| `data` | object | yes | Sensor-specific normalized fields; may be empty |
| `quality` | object | no | Sensor-quality flags, e.g. `trace_truncated`, `trace_status`, `capture_dropped` |
| `provenance.raw_event_ref` | string | yes | ID of the stored raw record in `raw_events` |
| `provenance.adapter_version` | string | yes | Adapter semver |
| `provenance.source_file` | string | no | File the record came from |
| `provenance.source_offset` | integer | no | Byte offset in that file |
| `provenance.dedup_key` | string | yes | Stable key used for deduplication |

## Evidence types on events

| Value | Use for | Example |
|---|---|---|
| `observed` | Something a sensor directly recorded, including "this rule fired" | SSH login, Suricata alert, Falco rule match |
| `inferred` | A sensor's own rule-based conclusion drawn from several observations | BlackSpider `detections.jsonl` record |
| `predicted` | Model output about possible behavior | BlackSpider intent tactic prediction |

`correlated` is not an event type. It belongs to evidence links between events ([data model](data-model.md), `evidence_links`).

A rule firing is `observed`. What the rule's name implies (for example "scan") is the rule author's interpretation; keep it in `rule.name` and display it as such.

## Event type registry

| `event_type` | Meaning |
|---|---|
| `auth_attempt` | SSH login attempt, success or failure |
| `session_start` / `session_end` | Interactive session boundaries |
| `command_observation` | A command was received, before execution |
| `command_completed` | Command finished: exit code, duration, trace status |
| `network_attempt` | Outbound network syscall from inside the decoy |
| `firewall_block` | A firewall dropped a packet |
| `behavior_detection` | Sensor rule-based detection over several events |
| `tactic_prediction` | Model-predicted ATT&CK tactic |
| `ids_alert` | Network signature match |
| `network_flow` | Network connection or flow summary |
| `protocol_record` | Protocol metadata; `data.protocol` is `dns`, `http`, `tls`, `ssh`, … |
| `host_alert` | Host log-analysis rule match |
| `file_integrity_change` | Monitored file created, changed or deleted |
| `host_state` | Result row from a scheduled host-state query |
| `runtime_alert` | Container or kernel runtime rule match |
| `process_start` / `process_end` | Process created or terminated |
| `network_connection` | Host-observed outbound or inbound connection |

Add a type only by changing this table in a reviewed PR.

## Per-sensor mapping

| Sensor | Raw source | `event_type` | `evidence_type` | Dedup key |
|---|---|---|---|---|
| BlackSpider | `auth_events.jsonl` (`auth_result` `failed`/`success`) | `auth_attempt` | observed | `event_id` |
| BlackSpider | `auth_events.jsonl` (`disconnected`/`session_end`) | `session_end` | observed | `event_id` |
| BlackSpider | `clean_events.jsonl` | `command_observation` | observed | `command_id` + `command` |
| BlackSpider | `command_telemetry.jsonl` | `command_completed` | observed | `command_id` + `command_end` |
| BlackSpider | `network_attempts.jsonl`, `source: syscall_trace` | `network_attempt` | observed | hash of record |
| BlackSpider | `network_attempts.jsonl`, `source: host_firewall` | `firewall_block` | observed | hash of record |
| BlackSpider | `detections.jsonl` | `behavior_detection` | inferred | detection ID field (verify name) |
| BlackSpider | `intent_output_log.jsonl` | `tactic_prediction` | predicted | `command_id` + model version |
| Suricata | `eve.json`, `event_type: alert` | `ids_alert` | observed | `flow_id` + `alert.signature_id` + `timestamp` |
| Suricata | `eve.json`, `flow` | `network_flow` | observed | `flow_id` + `flow` |
| Suricata | `eve.json`, `dns`/`http`/`tls`/`ssh` | `protocol_record` | observed | hash of record |
| Zeek | `conn.log` | `network_flow` | observed | `uid` |
| Zeek | `dns.log`, `http.log`, `ssl.log`, `ssh.log` | `protocol_record` | observed | `uid` + log name + `ts` |
| Zeek | `notice.log` | `ids_alert` | observed | hash of record |
| Wazuh | `alerts.json`, `[UFW BLOCK]` rule | `firewall_block` | observed | alert `id` |
| Wazuh | `alerts.json`, syscheck | `file_integrity_change` | observed | alert `id` |
| Wazuh | `alerts.json`, other rules | `host_alert` | observed | alert `id` |
| osquery | `osqueryd.results.log` | `host_state` | observed | `name` + `hostIdentifier` + `unixTime` + row hash |
| Falco | Falco JSON output | `runtime_alert` | observed | hash of `time` + `rule` + `output_fields` |
| Sysmon | Event ID 1 / 5 | `process_start` / `process_end` | observed | `Computer` + `EventRecordID` |
| Sysmon | Event ID 3 | `network_connection` | observed | `Computer` + `EventRecordID` |

When a source has no stable ID, the dedup key is the SHA-256 of the raw record's canonical JSON. Keep `firewall_block` events from **one** path only; see [Wazuh](../sensors/wazuh.md#firewall-log-ingestion-path).

MISP and Arkime do not produce events. MISP writes `enrichments` records; Arkime is referenced through `pcap_refs` ([data model](data-model.md)).

## Example

```json
{
  "id": "evt_01JEXAMPLE0000000000000000",
  "schema_version": "1.0",
  "timestamp": "2026-12-04T06:00:02.100000Z",
  "source_time_raw": "2026-12-04T06:00:02.100000Z",
  "ingested_at": "2026-12-04T06:00:02.410000Z",
  "source": { "sensor": "blackspider", "sensor_id": "bs-01" },
  "event_type": "network_attempt",
  "evidence_type": "observed",
  "session_id": "1a22ae6fdd5-4d68",
  "command_id": "1a22ae6fdd5-4d68-c0003",
  "network": { "dst_ip": "198.51.100.7", "dst_port": 443, "proto": "tcp" },
  "process": { "pid": 205, "name": "curl", "exe": "/usr/bin/curl" },
  "data": { "syscall": "connect", "outcome": "timed_out" },
  "provenance": {
    "raw_event_ref": "raw_01JEXAMPLE",
    "adapter_version": "0.1.0",
    "source_file": "network_attempts.jsonl",
    "dedup_key": "sha256:…"
  }
}
```

The raw record above comes from BlackSpider's documented `network_attempts.jsonl` sample.
