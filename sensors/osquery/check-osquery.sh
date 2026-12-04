#!/usr/bin/env bash
# Check local Linux host compatibility for PHANTOM osquery integration.
# Read-only: never modifies host firewall or osquery state.
set -euo pipefail

CONF_PATH="${1:-/etc/osquery/osquery.conf}"

if ! command -v osqueryi >/dev/null 2>&1; then
  echo "UNSUPPORTED: osqueryi not installed on this host" >&2
  exit 2
fi

echo "osquery version: $(osqueryi --version)"

if [[ -f "$CONF_PATH" ]] && command -v osqueryd >/dev/null 2>&1; then
  osqueryd --config_check --config_path "$CONF_PATH"
  echo "PASS: osqueryd config_check passed for $CONF_PATH"
else
  echo "SKIP: $CONF_PATH or osqueryd not present for config_check"
fi

# Check whether host iptables uses nftables or legacy tables and whether osquery can see rules.
if command -v iptables >/dev/null 2>&1; then
  IPT_VER="$(iptables --version || true)"
  echo "iptables version: $IPT_VER"
  OSQUERY_IPT="$(osqueryi --json "SELECT filter_name, chain, target FROM iptables LIMIT 5;" 2>&1 || true)"
  if echo "$OSQUERY_IPT" | grep -qiE "no such table|error|failed"; then
    echo "UNSUPPORTED: osquery iptables table query failed: $OSQUERY_IPT"
    exit 3
  fi
  if echo "$IPT_VER" | grep -qi "nf_tables"; then
    if [[ "$OSQUERY_IPT" == "[]" ]]; then
      echo "WARN: iptables uses nf_tables backend and osquery iptables table returned empty; firewall verification via osquery iptables may be unsupported on this kernel."
    fi
  fi
else
  echo "WARN: iptables binary not present on host"
fi
