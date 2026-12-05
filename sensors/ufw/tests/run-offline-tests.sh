#!/usr/bin/env bash
# `cond && ok || bad` is intended: ok/bad always return 0.
# shellcheck disable=SC2015
# Offline tests for phantom-firewall.sh. They need no root and change nothing:
# only validate, plan, argument checks and the pure helper functions run.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
SCRIPT=./phantom-firewall.sh
F=tests/fixtures
PASSED=0; FAILED=0

ok()   { PASSED=$((PASSED + 1)); printf 'ok    %s\n' "$1"; }
bad()  { FAILED=$((FAILED + 1)); printf 'FAIL  %s\n' "$1"; [[ -n ${2:-} ]] && printf '      %s\n' "${2//$'\n'/$'\n'      }"; }
expect_exit() { # name expected_code cmd...
  local name=$1 want=$2 out code; shift 2
  out=$("$@" 2>&1); code=$?
  if [[ $code == "$want" ]]; then ok "$name"; else bad "$name (exit $code, want $want)" "$out"; fi
  LAST=$out
}
expect_contains() { [[ $LAST == *"$2"* ]] && ok "$1" || bad "$1" "missing: $2"; }
expect_absent()   { [[ $LAST != *"$2"* ]] && ok "$1" || bad "$1" "unexpected: $2"; }

# --- config validation
expect_exit "valid example config passes"     0 "$SCRIPT" validate --config firewall.env.example
expect_exit "invalid config is rejected"      2 "$SCRIPT" validate --config $F/invalid.env
expect_contains "  rejects 0.0.0.0/0 admin"   "ADMIN_IP must be one address or a /24"
expect_contains "  rejects bad CIDR"          "SIM_NET is not an IPv4 address"
expect_contains "  rejects bad port"          "DECOY_PORT is not a port"
expect_contains "  rejects logging off"       "UFW_LOGGING must be low or medium"
expect_exit "shell syntax in config is not executed" 2 "$SCRIPT" validate --config $F/injection.env
[[ ! -e /tmp/pwned ]] && ok "  no command ran from the config" || bad "  config executed code"
expect_exit "unknown key is rejected"         2 "$SCRIPT" validate --config $F/unknown-key.env
expect_contains "  names the key"             "unknown key NOT_A_KEY"
expect_exit "missing config file is rejected" 2 "$SCRIPT" validate --config $F/does-not-exist.env

# --- plan
expect_exit "plan with full config"           0 "$SCRIPT" plan --config $F/full.env
expect_contains "  says it is a plan"         "PLAN ONLY"
admin_line=$(grep -n 'comment phantom-admin-ssh' <<<"$LAST" | cut -d: -f1)
enable_line=$(grep -n 'ufw --force enable' <<<"$LAST" | cut -d: -f1)
[[ -n $admin_line && -n $enable_line && $admin_line -lt $enable_line ]] &&
  ok "  admin SSH is allowed before ufw is enabled" || bad "  admin SSH rule order" "$LAST"
deny_out=$(grep -n 'ufw default deny outgoing' <<<"$LAST" | cut -d: -f1)
last_allow_out=$(grep -n 'ufw allow out' <<<"$LAST" | tail -n1 | cut -d: -f1)
[[ $last_allow_out -lt $deny_out ]] && ok "  outbound allows come before deny outgoing" || bad "  outbound order"
expect_absent  "  never resets ufw"           "ufw reset"
expect_absent  "  never flushes any chain"    "iptables -F"
expect_absent  "  never changes chain policies" "iptables -P"
expect_absent  "  never touches BlackSpider chains" "BS_EGRESS"
expect_contains "  restricts decoy port to SIM_NET" "-s 198.51.100.0/24 -p tcp -m conntrack --ctorigdstport 2222 -j RETURN"
expect_contains "  ends the chain with DROP"  "iptables -A PHANTOM_DOCKER_IN -j DROP"
expect_contains "  hooks DOCKER-USER on EXT_IF" "iptables -I DOCKER-USER 1 -i eth0 -j PHANTOM_DOCKER_IN"
expect_exit "plan is the default command"     0 "$SCRIPT" --config firewall.env.example
expect_contains "  default is plan"           "PLAN ONLY"
expect_absent  "  no outbound lockdown by default" "deny outgoing"
expect_exit "plan refuses an invalid config"  2 "$SCRIPT" plan --config $F/invalid.env
expect_exit "extra decoy port plans"          0 "$SCRIPT" plan --config $F/extra-decoy-ports.env
expect_contains "  extra decoy port from SIM_NET only" "-s 198.51.100.0/24 -p tcp -m conntrack --ctorigdstport 8080 -j RETURN"
expect_contains "  chain still ends with DROP" "iptables -A PHANTOM_DOCKER_IN -j DROP"
expect_exit "bad extra decoy ports rejected"  2 "$SCRIPT" validate --config $F/extra-decoy-ports-bad.env
expect_contains "  refuses the admin SSH port" "must not repeat the admin, API, decoy or Wazuh ports: 22"
expect_contains "  refuses a Wazuh agent port" "must not repeat the admin, API, decoy or Wazuh ports: 1514"
expect_contains "  refuses a non-port"        "DECOY_EXTRA_PORTS entry is not a port: 80x"

# --- guards (non-root runs must refuse before changing anything)
if (( EUID != 0 )); then
  expect_exit "apply refuses without root"    2 "$SCRIPT" apply --config firewall.env.example
  expect_contains "  says why"                "must run as root"
  expect_exit "rollback refuses without --backup" 2 "$SCRIPT" rollback
  expect_exit "rollback refuses a non-backup dir"  2 "$SCRIPT" rollback --backup $F
else
  printf 'skip  root-guard tests (running as root)\n'
fi
expect_exit "unknown command is rejected"     2 "$SCRIPT" frobnicate --config firewall.env.example

# --- pure helpers
# shellcheck source=SCRIPTDIR/../phantom-firewall.sh
source "$SCRIPT"
for v in 192.0.2.1 10.0.0.0/8 255.255.255.255/32; do is_ipv4_cidr "$v" && ok "is_ipv4_cidr accepts $v" || bad "is_ipv4_cidr $v"; done
for v in 256.1.1.1 1.2.3 1.2.3.4/33 ::1 "1.2.3.4 ; id" ""; do is_ipv4_cidr "$v" && bad "is_ipv4_cidr accepted '$v'" || ok "is_ipv4_cidr rejects '$v'"; done
ip_in_cidr 192.0.2.10 192.0.2.10 && ok "ip_in_cidr exact /32" || bad "ip_in_cidr exact"
ip_in_cidr 192.0.2.77 192.0.2.0/24 && ok "ip_in_cidr inside /24" || bad "ip_in_cidr inside"
ip_in_cidr 192.0.3.1 192.0.2.0/24 && bad "ip_in_cidr outside accepted" || ok "ip_in_cidr outside /24"
is_port_or_range 1514:1515 && ok "port range accepted" || bad "port range"
is_port_or_range 1515:1514 && bad "reversed range accepted" || ok "reversed range rejected"
is_iface "eth0" && ok "iface eth0" || bad "iface eth0"
is_iface "eth0;id" && bad "iface injection accepted" || ok "iface injection rejected"

echo
echo "offline tests: $PASSED passed, $FAILED failed"
(( FAILED == 0 ))
