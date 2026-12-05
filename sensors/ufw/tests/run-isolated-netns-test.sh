#!/usr/bin/env bash
# Runs apply -> verify -> ensure-docker-chain -> rollback for real, inside a
# throwaway Docker container. The container has its own network namespace, so
# every ufw/iptables change happens there and never on this machine.
#
# What this proves: the script's apply, verify, reboot-recovery and rollback
# logic against real ufw and iptables. What it does NOT prove: that packets
# from another machine are blocked on the real lab VM. That still needs the
# isolation tests in docs/operations/testing.md.
#
# Requires: Docker, network access to build the test image (ubuntu + ufw).
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=phantom-ufw-test:local
NAME=phantom-ufw-test-$$

# Built only when missing (set PHANTOM_UFW_TEST_REBUILD=1 to force), so a run
# never downloads packages unexpectedly. Host networking for the build only
# (apt needs DNS); the test container below gets its own network namespace.
if [[ ${PHANTOM_UFW_TEST_REBUILD:-0} == 1 ]] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
docker build --network host -q -t "$IMAGE" -f - . >/dev/null <<'EOF'
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw iptables iproute2 netcat-openbsd >/dev/null \
 && rm -rf /var/lib/apt/lists/*
EOF
fi

# shellcheck disable=SC2329  # invoked by trap
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# NET_ADMIN/NET_RAW apply only to the container's own network namespace.
# -i is required: the test body is passed on stdin.
LOG=$(mktemp)
set +e
docker run -i --rm --name "$NAME" --hostname phantom-fw-test \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  -v "$PWD:/opt/fw:ro" "$IMAGE" bash -s <<'INNER' | tee "$LOG"
set -uo pipefail
FW=/opt/fw/phantom-firewall.sh
PASSED=0; FAILED=0
ok()  { PASSED=$((PASSED + 1)); echo "ok    $1"; }
bad() { FAILED=$((FAILED + 1)); echo "FAIL  $1"; }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
snap() { iptables -S DOCKER-USER; iptables -S BS_EGRESS_FWD; }

# Test-environment adaptation: /proc/sys is read-only in an unprivileged
# container, so ufw's sysctl step is pointed at an empty file. Not done on real hosts.
: > /etc/ufw/sysctl-empty.conf
sed -i 's|^IPT_SYSCTL=.*|IPT_SYSCTL=/etc/ufw/sysctl-empty.conf|' /etc/default/ufw

# Simulate what Docker and BlackSpider create on the lab VM.
iptables -N DOCKER-USER && iptables -A DOCKER-USER -j RETURN && iptables -I FORWARD -j DOCKER-USER
iptables -N BS_EGRESS_FWD && iptables -A BS_EGRESS_FWD -s 172.30.99.0/24 -j DROP
iptables -I DOCKER-USER -i br-honeynet -j BS_EGRESS_FWD

# A rule the operator added before PHANTOM: rollback must not delete it.
ufw allow from 192.0.2.10 to any port 22 proto tcp >/dev/null

sed -e 's/^EXT_IF=.*/EXT_IF=eth0/' -e 's|^BACKUP_ROOT=.*|BACKUP_ROOT=/var/lib/phantom-firewall/backups|' \
  /opt/fw/firewall.env.example > /tmp/fw.env
BEFORE_RULES=$(snap)
BEFORE_BS=$(iptables -S BS_EGRESS_FWD)
BEFORE_DEFAULTS=$(cat /etc/default/ufw)
BEFORE_UFWCONF=$(grep -E '^(ENABLED|LOGLEVEL)=' /etc/ufw/ufw.conf)

echo "--- guard: wrong --confirm-host"
$FW apply --config /tmp/fw.env --confirm-host other-host --non-interactive >/dev/null 2>&1
check "apply refuses a wrong --confirm-host" test $? -eq 2
echo "--- guard: SSH client outside ADMIN_IP"
SSH_CONNECTION="203.0.113.99 50000 10.0.0.2 22" $FW apply --config /tmp/fw.env \
  --confirm-host phantom-fw-test --non-interactive >/tmp/lockout.txt 2>&1
check "apply refuses when it would lock out the SSH client" test $? -eq 2
check "  and says why" grep -q 'lock you out' /tmp/lockout.txt
check "  and changed nothing" test "$(snap)" = "$BEFORE_RULES"
check "  ufw still inactive" bash -c 'ufw status | grep -q "Status: inactive"'

echo "--- apply"
SSH_CONNECTION="192.0.2.10 50000 10.0.0.2 22" $FW apply --config /tmp/fw.env \
  --confirm-host phantom-fw-test --non-interactive >/tmp/apply.txt 2>&1
check "apply succeeds from an ADMIN_IP SSH session" test $? -eq 0
BACKUP=$(ls -d /var/lib/phantom-firewall/backups/* | tail -n1)
check "  backup directory written" test -f "$BACKUP/prior.env"
check "  backup is private (mode 700)" test "$(stat -c %a "$BACKUP")" = 700
check "  pre-existing admin rule not recorded as ours" bash -c "! grep -q 'port 22' '$BACKUP/ufw-rules.applied'"
check "  pre-existing admin rule left unchanged (no comment added)" \
  bash -c 'ufw show added | grep -qx "ufw allow from 192.0.2.10 to any port 22 proto tcp"'

echo "--- verify"
$FW verify --config /tmp/fw.env >/tmp/verify.txt 2>&1; code=$?
cat /tmp/verify.txt
check "verify has no FAIL lines" bash -c '! grep -q "^FAIL" /tmp/verify.txt'
check "verify exit is 3 (only the Docker published-ports check is skipped here)" test $code -eq 3
check "BlackSpider chain untouched" test "$(iptables -S BS_EGRESS_FWD)" = "$BEFORE_BS"

echo "--- apply twice is refused"
$FW apply --config /tmp/fw.env --confirm-host phantom-fw-test --non-interactive >/dev/null 2>&1
check "second apply refuses (chain exists)" test $? -eq 2

echo "--- verify detects tampering"
iptables -D PHANTOM_DOCKER_IN -j DROP
$FW verify --config /tmp/fw.env >/tmp/verify2.txt 2>&1
check "verify fails when the DROP rule is removed" test $? -eq 1
check "  and names it" grep -q 'FAIL  PHANTOM_DOCKER_IN missing: -j DROP' /tmp/verify2.txt
iptables -A PHANTOM_DOCKER_IN -j DROP

echo "--- reboot recovery: chain lost, ensure-docker-chain restores it"
iptables -D DOCKER-USER -i eth0 -j PHANTOM_DOCKER_IN; iptables -F PHANTOM_DOCKER_IN; iptables -X PHANTOM_DOCKER_IN
$FW ensure-docker-chain --config /tmp/fw.env --confirm-host phantom-fw-test >/dev/null 2>&1
check "ensure-docker-chain succeeds" test $? -eq 0
$FW verify --config /tmp/fw.env >/tmp/verify3.txt 2>&1
check "verify passes again after recovery" bash -c '! grep -q "^FAIL" /tmp/verify3.txt'
$FW ensure-docker-chain --config /tmp/fw.env --confirm-host phantom-fw-test >/dev/null 2>&1
check "ensure-docker-chain is idempotent" test "$(iptables -S DOCKER-USER | grep -c PHANTOM_DOCKER_IN)" -eq 1

echo "--- rollback"
$FW rollback --backup "$BACKUP" --confirm-host phantom-fw-test --non-interactive >/tmp/rollback.txt 2>&1
check "rollback succeeds" test $? -eq 0
check "  PHANTOM_DOCKER_IN removed" bash -c '! iptables -S PHANTOM_DOCKER_IN >/dev/null 2>&1'
check "  DOCKER-USER and BlackSpider chains as before" test "$(snap)" = "$BEFORE_RULES"
check "  /etc/default/ufw as before" test "$(cat /etc/default/ufw)" = "$BEFORE_DEFAULTS"
check "  ufw enabled/logging as before" test "$(grep -E '^(ENABLED|LOGLEVEL)=' /etc/ufw/ufw.conf)" = "$BEFORE_UFWCONF"
check "  ufw inactive again" bash -c 'ufw status | grep -q "Status: inactive"'
check "  operator's own rule kept, unchanged" bash -c 'ufw show added | grep -qx "ufw allow from 192.0.2.10 to any port 22 proto tcp"'
check "  no phantom rules left" bash -c '! ufw show added | grep -q phantom'

echo "--- lockout guard reads live sessions with ss (SSH_CONNECTION stripped, as under sudo)"
nc -l 22 </dev/null >/dev/null 2>&1 &
LISTENER=$!
sleep 0.5
(sleep 60 | nc 127.0.0.1 22 >/dev/null 2>&1) &
CLIENT=$!
sleep 0.5
check "  ss sees the live session" bash -c 'ss -Htn state established "( sport = :22 )" | grep -q 127.0.0.1'
env -u SSH_CONNECTION $FW apply --config /tmp/fw.env --confirm-host phantom-fw-test --non-interactive >/tmp/ss-guard.txt 2>&1
check "apply refuses: live SSH peer outside ADMIN_IP" test $? -eq 2
check "  and names the peer" grep -q 'live SSH session from 127.0.0.1 is outside ADMIN_IP' /tmp/ss-guard.txt
check "  and changed nothing" test "$(snap)" = "$BEFORE_RULES"
kill "$CLIENT" "$LISTENER" 2>/dev/null; pkill -x nc 2>/dev/null; sleep 0.3

echo "--- lockout guard: sshd on a port the admin rule does not cover"
cp "$(command -v nc)" /usr/local/sbin/sshd
/usr/local/sbin/sshd -l 2200 </dev/null >/dev/null 2>&1 &
FAKE_SSHD=$!
sleep 0.5
$FW apply --config /tmp/fw.env --confirm-host phantom-fw-test --non-interactive >/tmp/port-guard.txt 2>&1
check "apply refuses: sshd listens on 2200, ADMIN_SSH_PORT=22" test $? -eq 2
check "  and says why" grep -q 'sshd listens on port(s) 2200 but ADMIN_SSH_PORT=22' /tmp/port-guard.txt
kill "$FAKE_SSHD" 2>/dev/null; rm -f /usr/local/sbin/sshd; sleep 0.3

echo "--- exact rollback: ufw already enabled, live admin session, look-alike rule"
ufw --force enable >/dev/null
ip addr add 192.0.2.11/32 dev lo
sed -e 's/^ADMIN_IP=.*/ADMIN_IP=192.0.2.11/' -e 's|^HOST_ANALYST_PORTS=.*|HOST_ANALYST_PORTS=8005/tcp|' /tmp/fw.env > /tmp/fw2.env
nc -l 22 </dev/null >/dev/null 2>&1 &
LISTENER=$!
sleep 0.5
(sleep 120 | nc -s 192.0.2.11 192.0.2.11 22 >/dev/null 2>&1) &
CLIENT=$!
sleep 0.5
env -u SSH_CONNECTION $FW apply --config /tmp/fw2.env --confirm-host phantom-fw-test --non-interactive >/tmp/apply2.txt 2>&1
check "apply allowed: the only live session is from ADMIN_IP" test $? -eq 0
BACKUP2=$(ls -d /var/lib/phantom-firewall/backups/* | tail -n1)
check "  exact admin rule saved in the backup" test "$(cat "$BACKUP2/admin-rule.spec")" = "allow from 192.0.2.11 to any port 22 proto tcp"
env -u SSH_CONNECTION $FW rollback --backup "$BACKUP2" --confirm-host phantom-fw-test --non-interactive >/tmp/rollback2.txt 2>&1
check "rollback succeeds" test $? -eq 0
check "  keeps exactly the admin rule (live session)" bash -c 'ufw show added | grep -qx "ufw allow from 192.0.2.11 to any port 22 proto tcp comment .phantom-admin-ssh."'
check "  removes the look-alike analyst rule" bash -c '! ufw show added | grep -q "port 8005"'
check "  says it kept the admin rule" grep -q 'Keeping admin SSH rule (allow from 192.0.2.11 to any port 22 proto tcp)' /tmp/rollback2.txt
check "  operator's original rule still unchanged" bash -c 'ufw show added | grep -qx "ufw allow from 192.0.2.10 to any port 22 proto tcp"'
kill "$CLIENT" "$LISTENER" 2>/dev/null

echo
echo "isolated netns tests: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
INNER
status=${PIPESTATUS[0]}
set -e
# Guard against a run that silently executed nothing.
if ! grep -q '^isolated netns tests: ' "$LOG"; then
  echo "FAIL  the test body did not run (no summary line)" >&2
  status=1
fi
rm -f "$LOG"
exit "$status"
