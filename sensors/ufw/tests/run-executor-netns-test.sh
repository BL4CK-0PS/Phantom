#!/usr/bin/env bash
# Runs phantom-firewall-executor against REAL iptables inside a throwaway
# container (its own network namespace). Never touches this machine's firewall.
# Requires: Docker, the phantom-ufw-test:local image (built by
# run-isolated-netns-test.sh), and the workspace built on this machine.
set -euo pipefail
cd "$(dirname "$0")/../../.."
BIN=$(cargo test -q -p phantom-firewall-executor --test real_iptables --features netns-tests --no-run --message-format=json 2>/dev/null \
  | jq -r 'select(.executable != null) | .executable' | tail -1)
[[ -x $BIN ]] || { echo "FAIL  test binary not built" >&2; exit 1; }
docker image inspect phantom-ufw-test:local >/dev/null 2>&1 || sensors/ufw/tests/run-isolated-netns-test.sh >/dev/null
OUT=$(docker run -i --rm --hostname phantom-fw-test --cap-add NET_ADMIN --cap-add NET_RAW \
  -v "$BIN:/opt/real_iptables:ro" -e PHANTOM_EXECUTOR_NETNS_TEST=1 phantom-ufw-test:local bash -s <<'INNER' 2>&1
set -e
# What Docker and BlackSpider create on the lab VM.
iptables -N DOCKER-USER && iptables -A DOCKER-USER -j RETURN && iptables -I FORWARD -j DOCKER-USER
iptables -N BS_EGRESS_FWD && iptables -A BS_EGRESS_FWD -s 172.30.99.0/24 -j DROP
iptables -I DOCKER-USER -i br-honeynet -j BS_EGRESS_FWD
BEFORE=$(iptables -S BS_EGRESS_FWD)
/opt/real_iptables --ignored --nocapture --test-threads 1
echo "--- live rules after the run"
iptables -S DOCKER-USER; iptables -S PHANTOM_PROFILE
[ "$(iptables -S BS_EGRESS_FWD)" = "$BEFORE" ] && echo "BLACKSPIDER-CHAIN-UNTOUCHED"
iptables -S | grep -q -- '-j ACCEPT' && echo "ACCEPT-FOUND" || echo "NO-ACCEPT-RULES"
INNER
) || { echo "$OUT"; echo "FAIL  executor real-iptables test"; exit 1; }
echo "$OUT"
if grep -q REAL-IPTABLES-OK <<<"$OUT" && grep -q SHIPPED-PROFILES-OK <<<"$OUT" && grep -q BLACKSPIDER-CHAIN-UNTOUCHED <<<"$OUT" && grep -q NO-ACCEPT-RULES <<<"$OUT"; then
  echo "executor netns test: PASS"
else
  echo "executor netns test: FAIL"
  exit 1
fi
