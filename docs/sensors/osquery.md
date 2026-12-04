# osquery: host state and verification

**Owner:** Kesivarshni · **Priority:** P2 · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine), [§5.7](../PHANTOM_Complete_Architecture.md#57-adaptive-deception-controller)

osquery exposes the host as SQL tables. PHANTOM uses it two ways: scheduled snapshots of host state as evidence, and fixed verification queries the controller runs after an action.

## Deploy

1. Install `osqueryd` from the official osquery packages on the lab VM and on any VM-based lab host. *Verify* that a build exists for the host's architecture.
2. Write `/etc/osquery/osquery.conf`:
   ```json
   {
     "options": {
       "logger_plugin": "filesystem",
       "logger_path": "/var/log/osquery",
       "schedule_splay_percent": "10"
     },
     "schedule": {
       "listening_ports": {
         "query": "SELECT p.name, p.path, lp.pid, lp.port, lp.protocol, lp.address FROM listening_ports lp JOIN processes p USING (pid);",
         "interval": 60
       },
       "firewall_rules": {
         "query": "SELECT filter_name, chain, policy, target, protocol, src_ip, dst_ip, src_port, dst_port FROM iptables;",
         "interval": 300,
         "snapshot": true
       },
       "local_users": {
         "query": "SELECT uid, username, shell FROM users;",
         "interval": 600
       },
       "cron_jobs": {
         "query": "SELECT command, path FROM crontab;",
         "interval": 600
       }
     }
   }
   ```
3. Start the daemon and confirm results are written:
   ```bash
   sudo systemctl enable --now osqueryd
   sudo tail -n 2 /var/log/osquery/osqueryd.results.log
   ```
4. Check the `iptables` table on the lab VM:
   ```bash
   sudo osqueryi --json "SELECT chain, target FROM iptables WHERE chain = 'DOCKER-USER';"
   ```
   If it returns nothing while `sudo iptables -S DOCKER-USER` shows rules, the host probably uses the nftables backend, which this table may not read. In that case, firewall verification reads the rules back directly ([UFW](ufw.md#firewall-profiles-for-the-controller-p2)) and osquery covers only ports and processes.

On a lab VM running containers, osquery sees the host. Container processes appear in `processes` because they share the kernel.

## Verification queries for the controller

The controller never builds SQL from input. It runs one of a fixed set of queries by ID, then checks the result in code:

| ID | Query | Checked in code |
|---|---|---|
| `listening` | `SELECT port, address, protocol, pid FROM listening_ports;` | Expected decoy port is (or is not) listening |
| `firewall` | `SELECT chain, target, src_ip, dst_ip, dst_port FROM iptables;` | Profile's rules are present |
| `processes` | `SELECT pid, name, path FROM processes;` | Expected decoy service is running |

```bash
osqueryi --json "<fixed query for the ID>"
```

The architecture's design rule applies: verification that cannot confirm the expected state records the action as `failed` or `uncertain`.

## Adapter

Each line of `osqueryd.results.log` is a JSON object with `name`, `hostIdentifier`, `unixTime`, and either `action` + `columns` (differential results) or `snapshot` (snapshot results).

- One PHANTOM `host_state` event per result row; `data` holds `name`, `action` and the row's columns.
- Dedup key: `name` + `hostIdentifier` + `unixTime` + hash of the row.
- Health: last result time; `SELECT version FROM osquery_info;` for the version.
- Fixtures: one differential `listening_ports` line (added and removed) and one `firewall_rules` snapshot.
