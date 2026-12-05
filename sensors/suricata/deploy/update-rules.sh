#!/usr/bin/env bash
# Update ET Open with suricata-update inside the running phantom-suricata
# container, test the merged configuration, then reload rules without a restart.
# Usage: sensors/suricata/deploy/update-rules.sh [CONTAINER]   (default phantom-suricata)
#
# * ET Open is suricata-update's default source; no other source is enabled.
# * Groups listed in update/disable.conf (mounted at /etc/suricata/disable.conf,
#   suricata-update's default path) are disabled.
# * Rules are reloaded (SIGUSR2) only if `suricata -T` accepts the new set; if the
#   test fails the running engine keeps its current rules and this exits 1.
# Needs outbound HTTPS from the lab VM to the ET Open mirror (an OUTBOUND_ALLOW
# entry in the UFW config once OUTBOUND_LOCKDOWN=yes).
set -euo pipefail
CONTAINER=${1:-phantom-suricata}
[[ $CONTAINER =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "invalid container name" >&2; exit 2; }
docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null | grep -qx true ||
  { echo "container $CONTAINER is not running" >&2; exit 1; }

echo "== suricata-update (ET Open)"
docker exec "$CONTAINER" suricata-update --no-test --no-reload
echo "== suricata -T with PHANTOM's include"
if ! docker exec "$CONTAINER" suricata -T --include /etc/suricata/phantom/phantom.yaml; then
  echo "FAIL  new rule set rejected; running rules unchanged" >&2
  exit 1
fi
echo "== reload rules (SIGUSR2)"
docker kill --signal=USR2 "$CONTAINER" >/dev/null
echo "ok    rules updated and reloaded; check eve.json/suricata.log for 'rule reload complete'"
