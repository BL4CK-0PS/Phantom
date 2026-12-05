# Falco Test Fixtures

> **Provenance Notice (`SYNTHETIC_FIXTURE_NOT_LIVE_TELEMETRY`):** All files in this directory are synthetic offline test fixtures modeled after Falco JSON file output (`json_output: true`, `time_format_iso_8601: true`) for `phantom-sensor-falco` and `phantom-worker` automated tests. Replace or supplement with captured `/var/log/falco/events.json` lines once Falco runs on the Linux lab VM.

- `shell-non-honeypot.jsonl`: `"Terminal shell in container"` alert from non-honeypot container `comm-agent`.
- `sensitive-file-read.jsonl`: `"PHANTOM Sensitive Host Path Access from Container"` alert reading `/etc/shadow`.
- `outbound-connection.jsonl`: `"PHANTOM Unexpected Outbound Connection from Lab Container"` alert carrying socket endpoints (`fd.cip`/`fd.cport`/`fd.rip`/`fd.rport`/`fd.l4proto`) for cross-sensor correlation tests.
- `duplicate.jsonl`: Identical event emitted twice (second line has reordered `output_fields` keys) to verify canonical `dedup_key` stability.
- `unsupported.jsonl`: Non-syscall Falco plugin record (`source: "aws_cloudtrail"`) quarantined as unsupported runtime telemetry.
- `malformed.jsonl`: Invalid JSON, JSON array, missing `time`, missing timezone offset, missing `rule`, invalid `priority`, missing `output_fields`, and invalid `proc.pid` for quarantine safety testing.
