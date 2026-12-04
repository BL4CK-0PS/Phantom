#!/usr/bin/env bash
# Run every test for Dharshan's components that this machine can run.
#
#   ./run-all-tests.sh                 offline: lint, unit, fixture and config-file tests
#   ./run-all-tests.sh --with-docker   also: real ufw/iptables in a throwaway network
#                                      namespace, real `suricata -T` + pcap replay,
#                                      real `wazuh-logtest`
# Nothing here changes this machine's firewall or contacts MISP/Arkime.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
DOCKER=no
[[ ${1:-} == --with-docker ]] && DOCKER=yes
declare -a RESULTS=()
step() {
  local name=$1; shift
  echo "=== $name"
  if "$@"; then RESULTS+=("PASS  $name"); else RESULTS+=("FAIL  $name"); fi
}
skip() { RESULTS+=("SKIP  $1 ($2)"); }

step "shellcheck" shellcheck -x ufw/phantom-firewall.sh ufw/tests/*.sh suricata/tests/*.sh wazuh/tests/*.sh wazuh/deploy/health.sh run-all-tests.sh
step "ufw offline tests" ufw/tests/run-offline-tests.sh
# Rust lives in the root workspace now (crates/phantom-sensor-*, phantom-misp,
# phantom-arkime, phantom-firewall-executor). Database tests need PHANTOM_TEST_DATABASE_URL.
step "cargo clippy -D warnings" bash -c 'cd .. && cargo clippy -q --workspace --all-targets -- -D warnings'
# shellcheck disable=SC2016  # expanded by the inner bash
step "cargo test (DB tests need PHANTOM_TEST_DATABASE_URL)" bash -c 'cd .. && if [[ -n ${PHANTOM_TEST_DATABASE_URL:-} ]]; then cargo test -q --workspace -- --include-ignored; else cargo test -q --workspace; fi'
step "wazuh ossec.conf checker tests" python3 -m unittest discover -s wazuh/tests
step "arkime render_config tests" python3 -m unittest discover -s arkime/tests
# shellcheck disable=SC2016  # expanded by the inner bash
step "wazuh XML well-formed" bash -c 'for f in wazuh/deploy/*/*.xml; do (echo "<r>"; cat "$f"; echo "</r>") | xmllint --noout - || exit 1; done'

if [[ $DOCKER == yes ]]; then
  step "ufw apply/verify/rollback in isolated netns" ufw/tests/run-isolated-netns-test.sh
  step "firewall executor on real iptables in isolated netns" ufw/tests/run-executor-netns-test.sh
  step "suricata -T, merged config, pcap replay" suricata/tests/validate-config.sh
  if docker image inspect "${WAZUH_IMAGE:-wazuh/wazuh-manager:4.14.11}" >/dev/null 2>&1; then
    step "wazuh-logtest decoder/rules" wazuh/tests/validate-logtest.sh
  else
    skip "wazuh-logtest decoder/rules" "image ${WAZUH_IMAGE:-wazuh/wazuh-manager:4.14.11} not present; docker pull it first"
  fi
else
  skip "docker-based tests" "run with --with-docker"
fi

echo
printf '%s\n' "${RESULTS[@]}"
! printf '%s\n' "${RESULTS[@]}" | grep -q '^FAIL'
