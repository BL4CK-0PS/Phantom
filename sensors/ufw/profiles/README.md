# Firewall profiles for the controller (PROPOSED contract)

`firewall-executor.example.json` defines PHANTOM's three firewall profiles in the
executor's configuration format (`crates/phantom-firewall-executor/src/config.rs`).
Copy it to `/etc/phantom/firewall-executor.json` (root-owned, mode 600 or 644),
replace the documentation addresses with the lab's real ones, and set
`PHANTOM_FIREWALL_EXECUTOR_CONFIG` for `phantom-worker`. Unset = no executor.

| Profile | v | What it does on a container decoy (`DOCKER-USER` → `PHANTOM_PROFILE`) |
|---|---|---|
| `baseline` | 1 | Inbound only to the decoy service (container port 22); all other inbound dropped. Outbound left to BlackSpider's egress chain. |
| `isolate-host` | 1 | All inbound and outbound dropped, **except the telemetry paths**, which every profile exempts first. |
| `expose-decoy` | 1 | `baseline` plus one additional decoy service (container port 8080). The port must also be published by the decoy's compose file and allowed by `DECOY_EXTRA_PORTS` in the UFW perimeter config: a profile can only open what the perimeter already permits. |

Guarantees enforced by the executor, not by this file:

* Rules compile to `DROP` or `RETURN`, never `ACCEPT`. `allow` means "this profile
  does not restrict it"; `PHANTOM_DOCKER_IN`, BlackSpider's `BS_EGRESS_*` chains
  and Docker's own rules still decide.
* The `PHANTOM_PROFILE` hook is placed **after** BlackSpider's egress hook, so
  BlackSpider still sees and logs (`BLACKSPIDER_EGRESS_DROP`) decoy egress.
* Telemetry rules come first in every profile (both directions).
* Only synthetic `container` assets listed here can be targeted; `vm` targets are
  refused until a remote-execution contract exists.
* Applying the profile already in force changes nothing; a new generation is read
  back before the old one is removed, and discarded if it does not match.

Passive capture (Suricata, Zeek, Arkime on `br-honeynet`) is not a network path a
profile can cut: packets that reach the bridge are captured before `FORWARD`
filtering. Traffic a profile drops on the way *in* from the external interface
never reaches the bridge, so it appears only in the perimeter's logs.

Check the file and see exactly which iptables rules each profile produces,
without running anything:

```bash
cargo run -q -p phantom-firewall-executor --bin phantom-firewall-profiles -- validate sensors/ufw/profiles/firewall-executor.example.json
cargo run -q -p phantom-firewall-executor --bin phantom-firewall-profiles -- plan sensors/ufw/profiles/firewall-executor.example.json ast_decoy_ssh isolate-host 1
cargo run -q -p phantom-firewall-executor --bin phantom-firewall-profiles -- db-rows sensors/ufw/profiles/firewall-executor.example.json
```

**Open decisions (Kishanth):** D4 the executor input contract and this format;
D5 which source is authoritative for `firewall_profiles` (the database table has
no writer; `db-rows` prints the rows this file implies, for review, and writes
nothing). The worker logs a warning at startup for every approved database
profile this file lacks, because the executor would refuse it.
