# Testing

**Owners:** everyone for their own components; Dharshan leads isolation tests · **Architecture:** [§14](../PHANTOM_Complete_Architecture.md#14-testing-and-validation)

## Test layers

| Layer | What | Who |
|---|---|---|
| Unit | Schema validation, normalization, dedup, risk rules, policy matching | Kishanth |
| Adapter | Each adapter against recorded fixtures | Each sensor owner |
| Contract | Canonical event schema and API responses | Kishanth, Amirtha |
| Integration | Persistence, worker restart recovery, rotation handling | Kishanth |
| Correlation | Known scenarios with expected links | Kishanth |
| Policy | Allowlist, synthetic-target check, cooldown, idempotency, verification | Kishanth, Dharshan |
| Frontend | Evidence-type, risk/confidence and selection rules; demo flow in Playwright | Amirtha, Kesivarshni |
| Isolation | Real connection attempts (below) | Dharshan |

## Fixture conventions

- Store fixtures under `tests/fixtures/<sensor>/<case>.jsonl` (or the sensor's native format).
- Record them from real sensor runs, then replace any real address with documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Each adapter has at least: one normal record per event type it maps, one malformed record (must be quarantined), and one duplicate (must be stored once).

## Negative tests

Architecture §14.2 lists them all. Each must have an automated test or a recorded manual run before the demo.

## Isolation tests

Run these from the machines named, not from the lab VM itself. Record each run below.

**From a machine outside the analyst zone:** every command must fail to connect.

```bash
nc -vz -w 3 <lab VM> 5432    # PostgreSQL
nc -vz -w 3 <lab VM> 9200    # OpenSearch / Elasticsearch
nc -vz -w 3 <lab VM> 55000   # Wazuh API
nc -vz -w 3 <lab VM> 8005    # Arkime viewer
nc -vz -w 3 <lab VM> 22      # admin SSH (unless this is the admin machine)
```

**From the analyst zone:** the dashboard loads; the ports above still fail except those allowed for analysts.

**From the attack simulator:** `nc -vz -w 3 <decoy addr> 2222` succeeds; admin SSH (22) fails.

**From inside a decoy SSH session:** every command must fail, and each attempt must appear in `network_attempts.jsonl` and/or a firewall log:

```bash
curl -m 5 https://example.com
curl -m 5 http://169.254.169.254/
curl -m 5 http://172.30.99.1/
nc -vz -w 3 <a LAN address> 22
dig @8.8.8.8 example.com
```

**After `sudo ufw reload` and after a reboot:** re-run the decoy tests and `egress-firewall.sh status`.

**`isolate-host` profile (P2):** apply it to a lab host, then confirm a new event from that host still reaches PHANTOM within one minute.

| Date | Run by | Test | Result | Notes |
|---|---|---|---|---|
| | | | | |
