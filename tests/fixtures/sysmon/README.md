# Sysmon fixtures

Synthetic-lab format fixtures for Sysmon for Linux (Event IDs 1, 3, 5) wrapped in the rsyslog JSON envelope (`sensors/sysmon/deploy/rsyslog-sysmon.conf`) consumed by `phantom-ingestion::process_line` and `phantom-sensor-sysmon`.

- `sysmon.jsonl`: Event ID 1 (`process_start`), Event ID 3 (`network_connection`), and Event ID 5 (`process_end`) sharing `ProcessGuid`, plus a non-Sysmon syslog line (`program: "systemd"`).
- `duplicate.jsonl`: two records sharing the same `Computer` (`lab-app-01`) and `EventRecordID` (`1044`).
- `malformed.jsonl`: invalid JSON, missing `raw`, truncated XML, missing `ProcessGuid`, invalid `SourceIp`, invalid `UtcTime`, and unsupported Event ID `11`.
