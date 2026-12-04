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

## Running the Rust tests

```bash
cargo test --workspace                       # unit and HTTP tests; no database needed
cargo clippy --workspace --all-targets       # must report no warnings
```

Database tests are marked `#[ignore]`. To run them, point `PHANTOM_TEST_DATABASE_URL` at a PostgreSQL 17 server where the user may `CREATE DATABASE`. Each test creates and migrates a fresh database, so tests never share state. Use a throwaway server, because test databases accumulate.

```bash
docker run -d --name phantom-test-pg -e POSTGRES_USER=phantom -e POSTGRES_PASSWORD="$PG_PASSWORD" \
  -p 127.0.0.1:55432:5432 postgres:17-alpine
export PHANTOM_TEST_DATABASE_URL="postgres://phantom:$PG_PASSWORD@127.0.0.1:55432/phantom"
cargo test --workspace -- --include-ignored
```

| Suite | Covers |
|---|---|
| `crates/phantom-storage/tests/db.rs` | Append-only audit, ingest dedup and quarantine, cursor, sensor-kind lock, DB evidence checks, worked-example correlation, pagination, policy versions, execution idempotency, users |
| `apps/phantom-worker/tests/pipeline.rs` | The worked example end to end across three ticks, including a restart that must not re-ingest |
| `apps/phantom-api/tests/http.rs` | Session required on every route, CSRF header, body limit, JSON errors, login, cookie flags, RBAC, policy validation, investigation reads, notifications, audit, logout, login throttling, disabled users |

**Windows toolchain trap.** If cargo fails with `Unrecognized option: 'check-cfg'` while building `atoi`, or with `E0514 … compiled by an incompatible version of rustc` under clippy, more than one Rust toolchain is in play. `atoi` 2.0.0 ships a `rust-toolchain.toml` pinning 1.57.0, and a system-wide Rust install on `PATH` can shadow rustup. Run cargo with rustup's toolchain explicitly: `export RUSTUP_TOOLCHAIN=stable`, and put that toolchain's `bin` folder first on `PATH` for `cargo clippy`.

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

## Dharshan's components

Database tests `apps/phantom-worker/tests/{raw_sensors,intel,firewall_policy}.rs` run with the suite above. Container tests (they never touch the host firewall): `sensors/ufw/tests/run-isolated-netns-test.sh`, `sensors/ufw/tests/run-executor-netns-test.sh` (also cycles the three shipped profiles on real iptables), `sensors/suricata/tests/validate-config.sh`, `sensors/wazuh/tests/validate-logtest.sh`. Offline: `sensors/ufw/tests/run-offline-tests.sh`, `python3 -m unittest discover -s sensors/wazuh/tests`, `python3 -m unittest discover -s sensors/arkime/tests`, and `phantom-firewall-profiles validate <file>`. `sensors/run-all-tests.sh --with-docker` runs everything available. Results and what is mocked: docs/implementation/dharshan-final-verification-report.md.
