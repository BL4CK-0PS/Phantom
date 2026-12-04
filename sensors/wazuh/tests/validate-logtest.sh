#!/usr/bin/env bash
# Check PHANTOM's UFW decoder and rules with the real wazuh-logtest, inside a
# throwaway wazuh-manager container (no agents, no network exposure).
#
# Usage: tests/validate-logtest.sh      WAZUH_IMAGE (default wazuh/wazuh-manager:4.14.11)
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${WAZUH_IMAGE:-wazuh/wazuh-manager:4.14.11}
NAME=phantom-wazuh-logtest-$$
# shellcheck disable=SC2329  # invoked by trap
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

PASSED=0; FAILED=0
ok()  { PASSED=$((PASSED + 1)); echo "ok    $1"; }
bad() { FAILED=$((FAILED + 1)); echo "FAIL  $1"; }
indent() { local l; while IFS= read -r l; do printf "      %s\n" "$l"; done <<<"$1"; }

# No published ports: the container is only used for wazuh-logtest.
docker run -d --name "$NAME" \
  -v "$PWD/deploy/manager/local_decoder.xml:/var/ossec/etc/decoders/local_decoder.xml:ro" \
  -v "$PWD/deploy/manager/local_rules.xml:/var/ossec/etc/rules/local_rules.xml:ro" \
  "$IMAGE" >/dev/null

echo "waiting for wazuh-analysisd..."
for _ in $(seq 1 90); do
  if docker exec "$NAME" sh -c 'test -S /var/ossec/queue/sockets/logtest' 2>/dev/null; then break; fi
  sleep 2
done
docker exec "$NAME" /var/ossec/bin/wazuh-control info 2>/dev/null | grep -E 'VERSION' || true

# logtest LINE -> prints the logtest output
logtest() { printf '%s\n' "$1" | docker exec -i "$NAME" /var/ossec/bin/wazuh-logtest 2>&1; }

expect() { # name line rule_id field=value...
  local name=$1 line=$2 rule=$3 out kv; shift 3
  out=$(logtest "$line")
  if grep -qE "^\s*id: '$rule'" <<<"$out"; then ok "$name: rule $rule"; else bad "$name: rule $rule not matched"; indent "$out"; return; fi
  for kv in "$@"; do
    if grep -qE "^\s*${kv%%=*}: '${kv#*=}'" <<<"$out"; then ok "$name: ${kv%%=*}=${kv#*=}"; else bad "$name: ${kv%%=*} != ${kv#*=}"; indent "$out"; fi
  done
}

TCP='Dec  4 06:00:05 lab-vm kernel: [12345.678901] [UFW BLOCK] IN=eth0 OUT= MAC=02:42:ac:11:00:02:02:42:ac:11:00:01:08:00 SRC=198.51.100.44 DST=192.0.2.20 LEN=60 TOS=0x00 PREC=0x00 TTL=63 ID=4242 DF PROTO=TCP SPT=51515 DPT=5432 WINDOW=64240 RES=0x00 SYN URGP=0'
UDP='Dec  4 06:00:05 lab-vm kernel: [12345.700000] [UFW BLOCK] IN=eth0 OUT= MAC=02:42:ac:11:00:02:02:42:ac:11:00:01:08:00 SRC=198.51.100.44 DST=192.0.2.20 LEN=58 TOS=0x00 PREC=0x00 TTL=63 ID=999 PROTO=UDP SPT=40000 DPT=161 LEN=38'
ICMP='Dec  4 06:00:06 lab-vm kernel: [12346.001122] [UFW BLOCK] IN=eth0 OUT= MAC=02:42:ac:11:00:02:02:42:ac:11:00:01:08:00 SRC=198.51.100.44 DST=192.0.2.20 LEN=84 TOS=0x00 PREC=0x00 TTL=63 ID=0 DF PROTO=ICMP TYPE=8 CODE=0 ID=7 SEQ=1'

expect "UFW TCP"  "$TCP"  100100 srcip=198.51.100.44 dstip=192.0.2.20 protocol=TCP srcport=51515 dstport=5432
expect "UFW UDP"  "$UDP"  100100 protocol=UDP dstport=161
expect "UFW ICMP" "$ICMP" 100101 srcip=198.51.100.44 dstip=192.0.2.20 protocol=ICMP

EGRESS='Dec  4 06:00:03 lab-vm kernel: [12343.100000] BLACKSPIDER_EGRESS_DROP: IN=br-honeynet OUT=eth0 SRC=172.30.99.10 DST=198.51.100.7 LEN=60 PROTO=TCP SPT=40000 DPT=80 SYN'
out=$(logtest "$EGRESS")
if grep -qE "^\s*id: '10010[01]'" <<<"$out"; then bad "BLACKSPIDER_EGRESS_DROP must not match PHANTOM's UFW rules"; else ok "BLACKSPIDER_EGRESS_DROP not decoded as UFW"; fi
echo "      (what stock Wazuh does with it: $(grep -E "^\s*(name|id|description):" <<<"$out" | tr -s ' ' | tr '\n' ' '))"

echo
echo "wazuh logtest: $PASSED passed, $FAILED failed"
(( FAILED == 0 ))
