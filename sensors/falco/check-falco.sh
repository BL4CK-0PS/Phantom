#!/usr/bin/env bash
# Check local Linux lab VM readiness for PHANTOM Falco runtime telemetry.
# Read-only: never modifies host firewall, kernel driver, or running containers.
set -euo pipefail

FALCO_CONF="${1:-/etc/falco/falco.yaml}"
PHANTOM_RULES="${2:-/etc/falco/rules.d/phantom.yaml}"
EVENTS_FILE="${3:-/var/log/falco/events.json}"

if ! command -v falco >/dev/null 2>&1; then
  echo "UNSUPPORTED: falco binary is not installed on this host" >&2
  exit 2
fi

echo "Falco version: $(falco --version | head -n 1)"
echo "Kernel release: $(uname -r) ($(uname -m))"

if [[ -e /sys/kernel/btf/vmlinux ]]; then
  echo "PASS: kernel exposes /sys/kernel/btf/vmlinux for modern eBPF"
else
  echo "WARN: /sys/kernel/btf/vmlinux missing; modern_ebpf driver may be unsupported on this kernel"
fi

if [[ -f "$FALCO_CONF" && -f "$PHANTOM_RULES" ]]; then
  falco -c "$FALCO_CONF" --validate "$PHANTOM_RULES"
  echo "PASS: falco validated $PHANTOM_RULES against $FALCO_CONF"
else
  echo "SKIP: $FALCO_CONF or $PHANTOM_RULES not present for live falco --validate"
fi

if command -v docker >/dev/null 2>&1; then
  echo "Running container names (verify honeypot exception matches):"
  docker ps --format "  - {{.Names}} ({{.Image}})" || true
fi

if [[ -f "$EVENTS_FILE" ]]; then
  echo "PASS: Falco events file exists at $EVENTS_FILE ($(wc -l < "$EVENTS_FILE") lines)"
else
  echo "INFO: $EVENTS_FILE does not exist yet (will be created when Falco writes alerts)"
fi
