#!/usr/bin/env bash
# Validate PHANTOM's Suricata configuration with the real Suricata binary
# (in its container), and optionally record EVE fixtures from a synthetic pcap.
#
# Usage: tests/validate-config.sh [--record-fixtures]
#   SURICATA_IMAGE  image to test (default jasonish/suricata:latest)
#
# Checks:
#   1. `suricata -T` loads phantom.yaml + phantom-local.rules without errors.
#   2. --dump-config shows the include kept every stock vars key, the eve-log
#      settings PHANTOM needs, and that --set overrides HOME_NET.
#   3. Replaying tests/make_demo_pcap.py output fires each local rule and
#      writes the expected EVE record types.
# Nothing here touches the host's network: the pcap is read offline (-r).
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${SURICATA_IMAGE:-jasonish/suricata:latest}
RECORD=no
[[ ${1:-} == --record-fixtures ]] && RECORD=yes
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/rules" "$WORK/out"
: >"$WORK/rules/suricata.rules"   # stand-in for suricata-update output (ET Open not downloaded here)
chmod -R a+rwX "$WORK"

PASSED=0; FAILED=0
ok()  { PASSED=$((PASSED + 1)); echo "ok    $1"; }
bad() { FAILED=$((FAILED + 1)); echo "FAIL  $1"; }
check() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

suri() {
  docker run --rm --entrypoint suricata \
    -v "$PWD/deploy/phantom.yaml:/etc/suricata/phantom/phantom.yaml:ro" \
    -v "$PWD/deploy/rules/phantom-local.rules:/etc/suricata/phantom/phantom-local.rules:ro" \
    -v "$WORK/rules:/var/lib/suricata/rules" \
    -v "$WORK:/work" \
    "$IMAGE" --include /etc/suricata/phantom/phantom.yaml "$@"
}

echo "Suricata: $(docker run --rm --entrypoint suricata "$IMAGE" -V)"

echo "--- 1. configuration test"
if suri -T -v >"$WORK/T.log" 2>&1; then ok "suricata -T passes"; else bad "suricata -T failed"; tail -20 "$WORK/T.log"; fi
rules_loaded=$(grep -oE '[0-9]+ rules successfully loaded' "$WORK/T.log" | head -1 || true)
check "all 4 local rules load (${rules_loaded:-none})" test "${rules_loaded%% *}" = 4
check "no rule errors" bash -c "! grep -qiE 'error.*(rule|signature)' '$WORK/T.log'"

echo "--- 2. merged configuration"
suri --dump-config >"$WORK/dump.txt" 2>/dev/null
docker run --rm --entrypoint suricata "$IMAGE" --dump-config >"$WORK/stock.txt" 2>/dev/null
stock_vars=$(grep -oE '^vars\.[a-z-]+\.[A-Za-z0-9_]+' "$WORK/stock.txt" | sort -u)
ours_vars=$(grep -oE '^vars\.[a-z-]+\.[A-Za-z0-9_]+' "$WORK/dump.txt" | sort -u)
missing=$(comm -23 <(echo "$stock_vars") <(echo "$ours_vars"))
check "include keeps every stock vars key${missing:+ (missing: ${missing//$'\n'/ })}" test -z "$missing"
check "HOME_NET is the lab bridge" grep -qx 'vars.address-groups.HOME_NET = \[172.30.99.0/24\]' "$WORK/dump.txt"
check "only eve-log output is configured" bash -c "[ \"\$(grep -cE '^outputs\.[0-9]+ = ' '$WORK/dump.txt')\" = 1 ] && grep -qx 'outputs.0 = eve-log' '$WORK/dump.txt'"
check "community-id enabled" grep -qx 'outputs.0.eve-log.community-id = true' "$WORK/dump.txt"
for t in alert flow dns http tls ssh anomaly stats; do
  check "eve type $t enabled" grep -qE "^outputs\.0\.eve-log\.types\.[0-9]+(\.$t)? = $t\$|^outputs\.0\.eve-log\.types\.[0-9]+\.$t = \(null\)\$" "$WORK/dump.txt"
done
suri --set 'vars.address-groups.HOME_NET=[10.99.0.0/24]' --dump-config >"$WORK/dump2.txt" 2>/dev/null
check "--set overrides HOME_NET after the include" grep -qx 'vars.address-groups.HOME_NET = \[10.99.0.0/24\]' "$WORK/dump2.txt"

echo "--- 3. replay the synthetic demo pcap"
python3 -I tests/make_demo_pcap.py "$WORK/demo.pcap" >/dev/null
suri -r /work/demo.pcap -k none -l /work/out >"$WORK/run.log" 2>&1 || { bad "replay failed"; tail -20 "$WORK/run.log"; }
EVE=$WORK/out/eve.json
check "eve.json written" test -s "$EVE"
for sid in 1000001 1000002 1000003 1000004; do
  check "local rule $sid fired" bash -c "jq -e 'select(.event_type==\"alert\" and .alert.signature_id==$sid)' '$EVE' >/dev/null"
done
check "threshold: retransmitted SYNs alert once" test "$(jq -c 'select(.alert.signature_id==1000002)' "$EVE" | wc -l)" = 1
for t in flow ssh dns stats; do
  check "eve has $t records" bash -c "jq -e 'select(.event_type==\"$t\")' '$EVE' >/dev/null"
done
cid=$(jq -r 'select(.event_type=="flow" and .dest_port==22) | .community_id' "$EVE" | head -1)
expect=$(python3 -I ../arkime/tools/community_id.py tcp 198.51.100.20 51000 172.30.99.10 22)
check "Suricata community_id matches the independent implementation ($cid)" test "$cid" = "$expect"

if [[ $RECORD == yes ]]; then
  dest=../../tests/fixtures/suricata
  mkdir -p "$dest"
  cp "$EVE" "$dest/demo-eve.jsonl"
  docker run --rm --entrypoint suricata "$IMAGE" -V >"$dest/RECORDED_WITH.txt"
  echo "recorded $(wc -l <"$EVE") EVE lines to $dest/demo-eve.jsonl"
fi

echo
echo "suricata config tests: $PASSED passed, $FAILED failed"
(( FAILED == 0 ))
