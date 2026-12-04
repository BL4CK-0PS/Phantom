# BlackSpider: deploy and integrate

**Owner:** Kishanth · **Priority:** P0 · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine), [§13.2](../PHANTOM_Complete_Architecture.md#132-blackspider-integration-considerations)

BlackSpider is PHANTOM's primary sensor: an SSH honeypot written in Rust that records logins, every command, the system calls behind each command, outbound network attempts, rule-based detections and ML tactic predictions. Repository: `C:\Users\Kishanth\Music\Blackspider` (MIT). Everything below is taken from its README; re-check it if the repository changes.

> **The honeypot runs attacker commands for real.** Run it only in an isolated VM, with the egress firewall applied before anyone connects.

## Deploy on the lab VM

1. Put the model assets in `assets/` (`models/minilm/`, `trained_models/classifier.json`, `data/transition_matrix.json`, `data/enterprise-attack.json`). Without them the honeypot and cleaner still run, but the intent worker stops and `blackspider run` exits, and Docker restarts it.
2. Set the decoy password in a git-ignored `.env`. The build fails without it.
   ```bash
   echo 'DECOY_SSH_PASSWORD=<weak password, used nowhere else>' > .env
   ```
3. Create the output directory for the agent (it runs as UID 10001):
   ```bash
   mkdir -p agent_output && sudo chown 10001 agent_output
   ```
4. Apply the egress firewall and confirm it is active:
   ```bash
   sudo ./deploy/egress-firewall.sh apply
   sudo ./deploy/egress-firewall.sh status
   ```
5. Start the research profile, binding the decoy to the attack-simulator-facing address only. Never leave the default `0.0.0.0`.
   ```bash
   export BLACKSPIDER_RESEARCH_BIND_IP=<lab VM address on the simulator network>
   docker compose -f docker-compose.research.yml up --build -d
   docker ps   # expect: honeypot, comm-agent
   ```
   For local development, use the default `docker-compose.yml`, which binds to `127.0.0.1:2222`.
6. Check it works. From the simulator, connect and run a few commands:
   ```bash
   ssh deploy@<decoy address> -p 2222
   whoami; id; curl -m 5 https://example.com
   ```
   Then on the VM, `curl` must have failed, and these must show records:
   ```bash
   tail -n 3 agent_output/command_telemetry.jsonl
   tail -n 3 agent_output/network_attempts.jsonl
   ```

## Files PHANTOM reads

Mount `agent_output/` into `phantom-worker` **read-only**. Never mount it into the honeypot.

| File | PHANTOM `event_type` | Notes |
|---|---|---|
| `auth_events.jsonl` | `auth_attempt`, `session_end` | Has `event_id`, `session_id`, `auth_result` |
| `clean_events.jsonl` | `command_observation` | Decoded command before execution |
| `command_telemetry.jsonl` | `command_completed` | `trace_status`, `trace_truncated` → `quality` |
| `network_attempts.jsonl` | `network_attempt`, or `firewall_block` when `source` is `host_firewall` | Has `session_id`, `command_id`, destination |
| `detections.jsonl` | `behavior_detection` (inferred) | Pinned ATT&CK mapping, rule version, supporting event IDs |
| `intent_output_log.jsonl` | `tactic_prediction` (predicted) | Model output; never display as observed |
| `clean_syscalls.jsonl` | none: stored as raw evidence, referenced by `trace_ref` | Large; do not normalize every syscall |
| `integrity_manifest.jsonl` | none: used for sensor health | Hash chain of output batches |
| `storage_status.json` | none: used for sensor health | Disk budget usage |

Full field mapping: [event schema](../reference/event-schema.md#per-sensor-mapping).

## Adapter requirements

- **Restart-safe tailing.** Store a cursor (file identity + byte offset) per file in `ingest_cursors`, and advance it in the same transaction as the events read.
- **Follow rotation.** BlackSpider rotates files to `<stem>.<ts_ms>-<seq>.<ext>` and prunes old archives. Finish reading a rotated file before moving to the new active file. A test fixture must cover a rotation.
- **Wait for whole lines.** Leave a partial last line for the next poll.
- **Quarantine, don't crash.** A malformed line goes to `raw_events` with `validation_status = quarantined` and a reason.
- **Carry quality flags.** Copy `trace_status`, `trace_truncated` and similar fields into `quality` so the UI and risk engine can see degraded evidence.
- **Health.** Report last event time, `storage_status.json` usage, and the result of `blackspider verify-integrity`:
  ```bash
  docker compose exec comm-agent /usr/local/bin/blackspider storage
  ```

## Firewall drop lines

BlackSpider can read its own `BLACKSPIDER_EGRESS_DROP` kernel log lines through `BLACKSPIDER_FIREWALL_LOG` (a read-only host file mounted into `comm-agent` only) and emit them in `network_attempts.jsonl` with `source: host_firewall`. Recommended: use this path for those lines and keep Wazuh for `[UFW BLOCK]` lines only. See [Wazuh](wazuh.md#firewall-log-ingestion-path).

## Architecture §13.2 points, checked against the README

| Concern | What the README now says | Status |
|---|---|---|
| Syscalls not tied to commands | Syscalls are JSONL `TraceEnvelope`s tagged with `session_id` and `command_id` | Confirm with a fixture |
| Session-end events lost | `auth_events.jsonl` records `disconnected` and `session_end` | Confirm with a fixture |
| Base64 mangles short commands | Decoded only when the encoded string is the whole command | Confirm with a fixture |
| Model assets needed at runtime | Yes; the intent worker stops without them | Known |
| Intent failure affects workers | `blackspider run` exits and Docker restarts it | Known; monitor restarts |
| Predictions vs facts | Intent output is "non-authoritative"; detections are deterministic rules | Map as predicted / inferred |
| Truncated telemetry | `trace_status` and `trace_truncated` mark it; integrity manifest records truncations | Carry into `quality` |

Known blind spots (from the README): commands inside SFTP, scripts piped to `bash -s` or heredocs, and subshells such as `python3 -c 'pty.spawn(...)'` are not parsed per command; traces over 4 MiB are truncated. Show these as limits, not as "no activity".
