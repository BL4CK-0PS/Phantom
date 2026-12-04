# UFW: host firewall

**Owner:** Dharshan · **Priority:** P0 · **Architecture:** [§11.4](../PHANTOM_Complete_Architecture.md#114-host-firewall-ufw)

UFW sets the lab VM's deny-by-default perimeter, and its block logs become `firewall_block` evidence. BlackSpider's `deploy/egress-firewall.sh` stays in charge of decoy egress; do not replace it with UFW.

Placeholders: `<ADMIN_IP>` (your management machine), `<SIM_NET>` (attack simulator), `<ANALYST_NET>` (analyst browsers), `<LAB_NET>` (lab hosts running Wazuh agents), `<EXT_IF>` (the VM's external interface).

## Know which services UFW actually controls

Docker publishes container ports with its own NAT rules, which take effect before UFW's `INPUT` rules. **A `ufw` rule does not control a Docker-published port.**

| Service | Runs as | Where access is enforced |
|---|---|---|
| Admin SSH (`22/tcp`) | host `sshd` | UFW |
| Decoy SSH (`2222/tcp`) | Docker-published | Bind address + `PHANTOM_DOCKER_IN` chain |
| Dashboard/API (HTTPS) | Docker-published | Bind address + `PHANTOM_DOCKER_IN` chain |
| Wazuh agent ports (`1514`, `1515/tcp`) | Docker-published | Bind address + `PHANTOM_DOCKER_IN` chain |
| MISP, Arkime viewer (`8005/tcp`) | Docker-published or host | Bind address; UFW if host-native |
| PostgreSQL, OpenSearch, Wazuh API | Docker, **not published** | Not reachable from outside the host |

Ports are the products' usual defaults; confirm each against the deployed config.

## Apply the UFW baseline

1. Allow admin SSH **first**, so enabling UFW cannot lock you out. Keep VM console access as a fallback.
   ```bash
   sudo ufw allow from <ADMIN_IP> to any port 22 proto tcp comment 'admin ssh'
   ```
2. Set the defaults:
   ```bash
   sudo ufw default deny incoming
   sudo ufw default deny routed
   ```
3. Allow any host-native management services from the analyst network only, for example:
   ```bash
   sudo ufw allow from <ANALYST_NET> to any port 8005 proto tcp comment 'arkime viewer'
   ```
4. Turn on block logging. Use `medium` only while debugging.
   ```bash
   sudo ufw logging low
   ```
5. Enable UFW and review the result:
   ```bash
   sudo ufw enable
   sudo ufw status verbose
   ```
6. Outbound: once setup is finished, move to `sudo ufw default deny outgoing` and allow only what the host needs (DNS resolver, package mirrors, Suricata rule updates, MISP feeds), by IP. Record each exception in the deployment notes.

## Restrict Docker-published ports

1. In every compose file, bind published ports to one address, never all interfaces: `"<address>:2222:22"`, not `"2222:22"`.
2. Restrict sources in a dedicated chain hooked from `DOCKER-USER`. Because Docker has already rewritten the destination port by the time packets reach `DOCKER-USER`, match the original published port with `conntrack`:
   ```bash
   sudo iptables -N PHANTOM_DOCKER_IN
   sudo iptables -I DOCKER-USER -i <EXT_IF> -j PHANTOM_DOCKER_IN
   sudo iptables -A PHANTOM_DOCKER_IN -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
   sudo iptables -A PHANTOM_DOCKER_IN -s <SIM_NET> -p tcp -m conntrack --ctorigdstport 2222 -j RETURN
   sudo iptables -A PHANTOM_DOCKER_IN -s <ANALYST_NET> -p tcp -m conntrack --ctorigdstport 443 -j RETURN
   sudo iptables -A PHANTOM_DOCKER_IN -s <LAB_NET> -p tcp -m conntrack --ctorigdstport 1514:1515 -j RETURN
   sudo iptables -A PHANTOM_DOCKER_IN -j LOG --log-prefix "[PHANTOM DOCKER BLOCK] " -m limit --limit 10/min
   sudo iptables -A PHANTOM_DOCKER_IN -j DROP
   ```
3. Check the chain order alongside BlackSpider's `BS_EGRESS_FWD` hook (`sudo iptables -S DOCKER-USER`). *Verify* on the lab VM that the decoy still accepts SSH from `<SIM_NET>` and that decoy egress is still dropped.
4. Persist these rules (for example in `/etc/ufw/after.rules` or a systemd unit that runs after Docker), and re-check after a reboot.

## Coexistence check (run after every `ufw enable`, `ufw reload` and reboot)

```bash
sudo ./deploy/egress-firewall.sh status   # from the BlackSpider repo
sudo iptables -S DOCKER-USER
sudo ufw status verbose
```

All three firewalls (UFW, `BS_EGRESS_*` and `PHANTOM_DOCKER_IN`) must be present.

## Logs

Block lines carry the prefix `[UFW BLOCK]`. On Ubuntu they go to the kernel log and to `/var/log/ufw.log`. The Wazuh agent collects them; see [Wazuh](wazuh.md#firewall-log-ingestion-path).

## Firewall profiles for the controller (P2)

The controller applies only predefined, versioned profiles from `firewall_profiles` (architecture §11.4): `baseline`, `isolate-host`, `expose-decoy`.

- **VM lab hosts:** not implemented. The executor refuses `vm` targets until a remote-execution contract exists (decision D4).
- **Container lab hosts:** the executor rebuilds only its own `PHANTOM_PROFILE` chain in `DOCKER-USER`. It never touches `BS_EGRESS_*`, `PHANTOM_DOCKER_IN` or UFW's chains, and it places its `DOCKER-USER` hook **after** BlackSpider's egress hook, so BlackSpider still sees and logs decoy egress (`BLACKSPIDER_EGRESS_DROP`) even while a profile drops it.
- **Addresses** come from the `assets` table, never from telemetry, and must belong to a synthetic asset.
- **Every profile** keeps the sensor telemetry path open.
- **Verification:** read the rules back (`ufw status numbered` or `iptables -S PHANTOM_PROFILE`), compare them with the profile, and confirm with osquery's `iptables` table ([osquery](osquery.md)). A mismatch is `failed` or `uncertain`.

### The three profiles

Defined in `sensors/ufw/profiles/firewall-executor.example.json` (details and guarantees in `sensors/ufw/profiles/README.md`):

| Profile | Effect on a container decoy |
|---|---|
| `baseline` | Inbound only to the decoy service; other inbound dropped; outbound left to BlackSpider |
| `isolate-host` | All inbound and outbound dropped, except the telemetry paths |
| `expose-decoy` | `baseline` plus one more decoy port. That port must also be published by the decoy and listed in `DECOY_EXTRA_PORTS`; a profile can only open what the perimeter permits |

Every apply is idempotent (re-applying the profile in force changes nothing), reads the new rules back **before** removing the previous ones, and restores the previous profile exactly if the read-back does not match. Check a profile file offline, without running iptables:

```bash
cargo run -q -p phantom-firewall-executor --bin phantom-firewall-profiles -- validate /etc/phantom/firewall-executor.json
cargo run -q -p phantom-firewall-executor --bin phantom-firewall-profiles -- plan /etc/phantom/firewall-executor.json ast_decoy_ssh isolate-host 1
```

## Tests

Run the network tests in [testing](../operations/testing.md#isolation-tests) from a second machine. Reading `ufw status` is not proof.

## Implementation in this repository

- `sensors/ufw/phantom-firewall.sh` (`plan` by default; `apply`, `verify`, `status`, `rollback`, `ensure-docker-chain`), example config `firewall.env.example`, systemd unit for reboot recovery.
- Lockout protection reads live SSH sessions with `ss` (not only `SSH_CONNECTION`, which `sudo` strips) and refuses if any peer is outside `ADMIN_IP`, if `ss` is unavailable, or if `sshd` listens on a port other than `ADMIN_SSH_PORT`.
- Rollback recognises the admin rule by exact comparison with the rule saved in the backup.
- Firewall profiles for the controller: `crates/phantom-firewall-executor` (proposed contract; see docs/implementation/dharshan-final-verification-report.md §6 D4). Profiles can only restrict (no ACCEPT) and always exempt the telemetry path.
- `DECOY_EXTRA_PORTS` (optional): extra published decoy ports allowed from `SIM_NET` only; admin, API, decoy and Wazuh ports are refused.
- Tests: `sensors/ufw/tests/run-offline-tests.sh` (54), `run-isolated-netns-test.sh` (40, builds its image only if missing), `run-executor-netns-test.sh` (executor and the three shipped profiles on real iptables). All run in container network namespaces only; none touches the host firewall.

### Troubleshooting

| Symptom | Check |
|---|---|
| `verify` fails `PHANTOM_DOCKER_IN` after a reboot | `systemctl status phantom-docker-in`; it must run after Docker (`sensors/ufw/systemd/`) |
| Executor verification: "evaluated before BlackSpider's egress chain" | BlackSpider was re-applied with `-A`; re-apply the profile (the executor moves its hook) |
| Executor refuses a profile the policy names | The worker logs a startup warning for every approved `firewall_profiles` row missing from the executor file (decision D5) |
| `apply` refuses with "live SSH peers outside ADMIN_IP" | Connect from `ADMIN_IP`, or fix `ADMIN_IP`; the guard prevents lockout |
