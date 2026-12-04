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
3. Decide on rotation. Run under `zeekctl`, or set `Log::default_rotation_interval` and `Log::default_rotation_dir`. The adapter must follow whichever scheme you choose.
4. Check it works: connect to the decoy from the simulator, then confirm that `conn.log` has a record with a `community_id` matching Suricata's `flow` record for the same connection.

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

## Adapter

- Use `uid` + log name + `ts` as the dedup key (`uid` alone for `conn.log`).
- Keep the original `ts` string in `source_time_raw`.
- Copy `community_id` and the 5-tuple into `network`; the `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p` fields map to `src_ip`, `src_port`, `dst_ip`, `dst_port`.
- Fixtures: one simulator session's `conn`, `ssh` and `dns` lines, plus a `capture_loss` line.
