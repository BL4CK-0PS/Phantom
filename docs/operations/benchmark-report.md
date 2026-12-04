# PHANTOM Benchmark Report

**Date:** 2026-12-04  
**Scope:** Compact (<2-page) report covering (1) **measured** in-memory Rust pipeline benchmarks on an `x86_64` baseline host, and (2) the **pending** Raspberry Pi 5 vs. BeagleBone Black Rev C hardware comparison template from [pitch-script.md](../pitch-script.md#benchmark-plan).

---

## 1. Measured Baseline: Rust Pipeline (`x86_64` Linux Host)

- **Environment:** Linux `7.2.11-arch1-1` (`x86_64`), 13th Gen Intel Core i5-13420H (12 logical CPUs), 15 GiB RAM.
- **Harness:** [`apps/phantom-worker/examples/pipeline_bench.rs`](../../apps/phantom-worker/examples/pipeline_bench.rs) (`--release`, 7 timed iterations + 1 warmup per stage), using recorded fixtures from [`tests/fixtures/`](../../tests/fixtures/suricata/README.md).
- **Exclusions:** In-memory only (no PostgreSQL disk/network I/O, no live container/network sensors, and no ARM board hardware).
- **Pre-run static check:** `cargo clippy --offline --workspace --all-targets -- -D warnings` passed with 0 warnings.

| Stage | Batch | Min (ms) | p50 (ms) | p95 (ms) | Throughput (ev/s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1. Suricata EVE ingest + normalize | 100 | 1.902 | 2.800 | 3.090 | 35,720 |
| 2. Wazuh alerts ingest + normalize | 100 | 1.343 | 1.413 | 1.960 | 70,770 |
| 3. Correlation + graph build | 96 | 1.298 | 1.346 | 1.455 | 71,344 |
| 4. Deterministic risk + confidence | 96 | 0.022 | 0.023 | 0.026 | 4,164,498 |
| 5. Controller safety guard (1 inv) | 1 | 0.002 | 0.003 | 0.003 | 389,712 |
| 6. End-to-end in-memory pipeline | 100 | 3.132 | 3.161 | 3.270 | 31,639 |
| 1. Suricata EVE ingest + normalize | 1,000 | 19.795 | 20.443 | 20.906 | 48,918 |
| 2. Wazuh alerts ingest + normalize | 1,000 | 12.518 | 12.836 | 13.033 | 77,903 |
| 3. Correlation + graph build | 955 | 98.308 | 101.870 | 106.690 | 9,375 |
| 4. Deterministic risk + confidence | 955 | 0.357 | 0.378 | 0.388 | 2,525,560 |
| 5. Controller safety guard (1 inv) | 1 | 0.003 | 0.003 | 0.004 | 323,939 |
| 6. End-to-end in-memory pipeline | 1,000 | 132.571 | 138.154 | 142.282 | 7,238 |
| 1. Suricata EVE ingest + normalize | 5,000 | 95.452 | 101.729 | 109.201 | 49,150 |
| 2. Wazuh alerts ingest + normalize | 5,000 | 66.622 | 70.682 | 76.649 | 70,739 |
| 3. Correlation + graph build | 4,773 | 2,168.930 | 2,218.124 | 2,321.190 | 2,152 |
| 4. Deterministic risk + confidence | 4,773 | 1.555 | 1.820 | 1.919 | 2,621,941 |
| 5. Controller safety guard (1 inv) | 1 | 0.002 | 0.003 | 0.003 | 399,202 |
| 6. End-to-end in-memory pipeline | 5,000 | 2,312.491 | 2,319.938 | 2,344.327 | 2,155 |

- **Peak process RSS (`VmHWM`):** `1914.02 MiB` (`1959956 KiB`).
- **Observed bottleneck:** Ingestion (`~49k–78k ev/s`), risk scoring (`>2.5M ev/s`), and controller evaluation (`~3 µs`) scale linearly. **Correlation + graph construction** dominates at larger batches (`1.35 ms` at `96` events → `101.87 ms` at `955` → `2,218.12 ms` at `4,773`) and drives the `1.91 GiB` peak RSS because `phantom_correlation::find_links` generates pairwise candidate links within shared `community_id` and `dst_ip:dst_port` buckets when fixtures repeat the same flow keys. On memory-constrained boards such as the 512 MB BeagleBone Black Rev C, correlation batching (`CORRELATION_BATCH = 500` in [`runner.rs`](../../apps/phantom-worker/src/runner.rs#L36)) and/or per-bucket link caps are essential.

---

## 2. Raspberry Pi 5 vs. BeagleBone Black Rev C *(Pending Hardware Runs)*

Hardware runs have not been executed on the target boards yet. Run [`tests/benchmark/run_board_benchmark.sh`](../../tests/benchmark/run_board_benchmark.sh) on each board to populate the table below.

| Metric / Component | Raspberry Pi 5 (`arm64`) | BeagleBone Black Rev C (`armhf`) |
| --- | --- | --- |
| **Hardware** | Broadcom BCM2712, 4× Cortex-A76 @ 2.4 GHz | TI AM3358, 1× Cortex-A8 @ 1.0 GHz, 512 MB DDR3 |
| **BlackSpider (honeypot + cleaner)** | `[PENDING]` | `[PENDING]` |
| **BlackSpider intent model** | `[PENDING]` | `[PENDING]` |
| **`phantom-api` + `phantom-worker` + PostgreSQL** | `[PENDING]` | `[PENDING]` |
| **Suricata / Zeek (drops / loss)** | `[PENDING]` | `[PENDING]` |
| **Wazuh agent / manager** | `[PENDING]` | `[PENDING]` |
| **osquery / Falco / Sysmon** | `[PENDING]` | `[PENDING]` |
| **MISP / Arkime + search backend** | `[PENDING]` | `[PENDING]` |
| **PostgreSQL latency (`ingested_at - ts` p50 / p95)** | `[PENDING]` | `[PENDING]` |
| **Power draw (idle / load) & temp** | `[PENDING]` | `[PENDING]` |

### Reproducing on Target Boards

```bash
# Run on Raspberry Pi 5 and BeagleBone Black Rev C:
./tests/benchmark/run_board_benchmark.sh --out board-report.md

# Or run the Rust pipeline benchmark standalone:
cargo run --release --package phantom-worker --example pipeline_bench
```
