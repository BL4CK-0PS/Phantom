#!/usr/bin/env bash
# Portable PHANTOM benchmark runner for Raspberry Pi 5, BeagleBone Black Rev C,
# or any Linux host. Implements the methodology in docs/pitch-script.md.
#
# Usage:
#   ./tests/benchmark/run_board_benchmark.sh [--out <path>]
#
# Optional environment variables:
#   PHANTOM_DATABASE_URL   If set, runs the PostgreSQL p50/p95 ingestion latency query
#   RUN_START / RUN_END    ISO-8601 window for the PostgreSQL query (defaults: last 10m)

set -Eeuo pipefail

OUT_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      OUT_FILE=${2:-}
      shift 2
      ;;
    *)
      echo "usage: $0 [--out <markdown-file>]" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$REPO_ROOT"

HOST_ARCH=$(uname -m)
OS_DESC=$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || uname -s)
KERNEL=$(uname -r)
CPU_CORES=$(nproc 2>/dev/null || echo "unknown")
RAM_MB=$(free -m | awk '/^Mem:/ {print $2}')

TEMP_C="n/a"
if command -v vcgencmd >/dev/null 2>&1; then
  TEMP_C=$(vcgencmd measure_temp 2>/dev/null || echo "n/a")
fi

DOCKER_MEM="docker not running or unavailable"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  DOCKER_MEM=$(docker stats --no-stream --format '{{.Name}}: {{.MemUsage}} ({{.CPUPerc}})' 2>/dev/null || echo "no running containers")
fi

RUST_BENCH_OUT=""
if command -v cargo >/dev/null 2>&1; then
  RUST_BENCH_OUT=$(cargo run --release --package phantom-worker --example pipeline_bench 2>&1) || true
else
  RUST_BENCH_OUT="cargo not installed on this board"
fi

PG_LATENCY="PHANTOM_DATABASE_URL not set; skipped PostgreSQL p50/p95 latency query"
if [[ -n ${PHANTOM_DATABASE_URL:-} ]] && command -v psql >/dev/null 2>&1; then
  RUN_START=${RUN_START:-"now() - interval '10 minutes'"}
  RUN_END=${RUN_END:-"now()"}
  PG_LATENCY=$(psql "$PHANTOM_DATABASE_URL" -Atc \
    "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY ingested_at - ts) AS p50,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY ingested_at - ts) AS p95
     FROM events
     WHERE ingested_at BETWEEN '$RUN_START'::timestamptz AND '$RUN_END'::timestamptz;" 2>&1) || true
fi

REPORT=$(cat <<EOF
# PHANTOM Board Benchmark Report

- **Date (UTC):** $(date -u +"%Y-%m-%dT%H:%M:%SZ")
- **Architecture:** $HOST_ARCH
- **OS / Kernel:** $OS_DESC / $KERNEL
- **CPU Cores:** $CPU_CORES
- **Total RAM:** ${RAM_MB} MiB
- **Temperature:** $TEMP_C

## 1. Rust Pipeline Benchmark (\`pipeline_bench\`)

\`\`\`text
$RUST_BENCH_OUT
\`\`\`

## 2. Container Memory Snapshot (\`docker stats --no-stream\`)

\`\`\`text
$DOCKER_MEM
\`\`\`

## 3. PostgreSQL Event Latency (\`ingested_at - ts\`)

\`\`\`text
$PG_LATENCY
\`\`\`
EOF
)

if [[ -n $OUT_FILE ]]; then
  printf '%s\n' "$REPORT" > "$OUT_FILE"
  echo "Wrote benchmark report to $OUT_FILE"
else
  printf '%s\n' "$REPORT"
fi
