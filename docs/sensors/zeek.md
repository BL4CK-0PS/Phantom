# Zeek: network metadata

**Owner:** Amirtha · **Priority:** P1 · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine)

Zeek turns lab-bridge traffic into structured protocol logs. It answers "what conversation happened?", while Suricata answers "did it match a signature?". Both emit Community ID, which is how PHANTOM joins their records.

## Deploy

1. Run Zeek on the lab VM with host networking, capturing on `br-honeynet`. The Zeek project publishes the `zeek/zeek` image; *verify* the current tag.
   ```yaml
   zeek:
     image: zeek/zeek:<current tag>
     network_mode: host
     cap_add: [NET_ADMIN, NET_RAW]
     working_dir: /logs
     command: zeek -i br-honeynet -C local
     volumes:
       - ./zeek/site:/usr/local/zeek/share/zeek/site/phantom:ro
       - ./zeek/logs:/logs
   ```
   `-C` ignores checksum errors, which are common on bridges with checksum offloading. Record the capabilities as a deployment exception.
2. In your site policy (loaded from `local.zeek`), enable JSON logs, ISO timestamps, Community ID and capture-loss reporting:
   ```zeek
   @load policy/tuning/json-logs
   @load policy/protocols/conn/community-id-logging
   @load policy/misc/capture-loss
   redef LogAscii::json_timestamps = JSON::TS_ISO8601;
   redef Site::local_nets += { 172.30.99.0/24 };
   ```
   *Verify* these script paths against the installed Zeek version. Community ID logging is built in to recent releases.
3. Decide on rotation. Set `Log::default_rotation_interval = 1 hr;` without moving rotated files into a subdirectory (`sensors/zeek/deploy/site/local.zeek`), so `phantom_ingestion::rotation::read_following_rotation` can drain rotated files (`conn.<ts>.log`) in the same directory before advancing to the new active log.
4. Reference deployment files live in `sensors/zeek/deploy/compose.yaml` and `sensors/zeek/deploy/site/local.zeek`.
5. Check it works: connect to the decoy from the simulator, then confirm that `conn.log` has a record with a `community_id` matching Suricata's `flow` record for the same connection.

## Worker configuration

Configure each Zeek JSON log stream in `PHANTOM_SOURCES` (`apps/phantom-worker`):

```text
zeek-conn=zeek:zeek-json:/logs/conn.log;zeek-dns=zeek:zeek-json:/logs/dns.log;zeek-http=zeek:zeek-json:/logs/http.log;zeek-ssl=zeek:zeek-json:/logs/ssl.log;zeek-ssh=zeek:zeek-json:/logs/ssh.log;zeek-notice=zeek:zeek-json:/logs/notice.log;zeek-loss=zeek:zeek-capture-loss:/logs/capture_loss.log
```

`zeek-capture-loss` marks `capture_loss.log` as a periodic health source (no events emitted; `observe_health` reports `percent_lost` and `gaps`), whereas traffic logs (`zeek-json`) stay non-periodic so idle periods report `unknown` rather than falsely marking Zeek `down`.

## Logs PHANTOM reads

| Log | PHANTOM `event_type` | Useful fields |
|---|---|---|
| `conn.log` | `network_flow` | `uid`, `community_id`, 5-tuple, `duration`, `conn_state`, bytes |
| `dns.log` | `protocol_record` (`dns`) | `query`, `qtype_name`, `answers` |
| `http.log` | `protocol_record` (`http`) | `host`, `uri`, `user_agent`, `status_code` |
| `ssl.log` | `protocol_record` (`tls`) | `server_name`, `version` |
| `ssh.log` | `protocol_record` (`ssh`) | `client`, `server`, `auth_success`, `auth_attempts` |
| `notice.log` | `ids_alert` | `note`, `msg` |
| `capture_loss.log` | not an event; feeds `sensor_health` | `percent_lost` |

`ssh.log`'s `auth_success` is Zeek's guess from encrypted traffic, not an observed login. Store it in `data` labeled as heuristic. BlackSpider's `auth_events.jsonl` is the authority for logins.

## Adapter (`crates/phantom-sensor-zeek`)

- Dedup keys use `phantom_domain::fingerprint`: `[uid]` for `conn.log`, `[uid, "<proto>", ts]` for `dns`/`http`/`ssl`/`ssh`, and `dedup_key_from_record` for `notice.log`.
- Keep the original `ts` string in `source_time_raw`; parse RFC 3339, ISO-8601 offsets, and decimal epoch numbers without `f64` rounding loss.
- Copy `community_id` and the 5-tuple into `network` (`id.orig_h`/`id.orig_p`/`id.resp_h`/`id.resp_p`, or `src`/`dst`/`p` on `notice.log`); reject invalid IPs or out-of-range ports explicitly so malformed records are quarantined.
- Fixtures (`tests/fixtures/zeek/`): `conn.log`, `dns.log`, `http.log`, `ssl.log`, `ssh.log`, `notice.log`, `capture_loss.log`, `duplicate.jsonl`, and `malformed.jsonl`.
