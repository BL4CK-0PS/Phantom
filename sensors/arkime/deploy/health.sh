#!/usr/bin/env bash
# Read-only Arkime health on the capture host: services, free space against the
# freeSpaceG floor, and the newest PCAP file's age. Changes nothing.
# Usage: sensors/arkime/deploy/health.sh [PCAP_DIR] [MIN_FREE_PERCENT]
#   defaults: /opt/arkime/raw 10
# Exit 0 = healthy, 1 = degraded or down.
set -euo pipefail
PCAP_DIR=${1:-/opt/arkime/raw}
MIN_FREE=${2:-10}
[[ $MIN_FREE =~ ^[0-9]{1,2}$ ]] || { echo "MIN_FREE_PERCENT must be 0-99" >&2; exit 2; }
status=0
for svc in arkimecapture arkimeviewer; do
  if systemctl is-active --quiet "$svc"; then echo "ok    $svc active"; else echo "FAIL  $svc not active"; status=1; fi
done
if [[ -d $PCAP_DIR ]]; then
  used=$(df --output=pcent "$PCAP_DIR" | tail -1 | tr -dc '0-9')
  free=$((100 - used))
  if (( free >= MIN_FREE )); then echo "ok    $free% free on $PCAP_DIR"; else echo "WARN  $free% free on $PCAP_DIR (floor $MIN_FREE%): oldest PCAP is being deleted"; status=1; fi
  newest=$(find "$PCAP_DIR" -maxdepth 1 -type f -name '*.pcap' -printf '%T@\n' 2>/dev/null | sort -n | tail -1)
  if [[ -n $newest ]]; then
    age=$(( $(date +%s) - ${newest%.*} ))
    if (( age <= 3600 )); then echo "ok    newest PCAP written ${age}s ago"; else echo "WARN  newest PCAP is ${age}s old: is anything being captured?"; status=1; fi
  else
    echo "WARN  no PCAP files in $PCAP_DIR yet"; status=1
  fi
else
  echo "FAIL  $PCAP_DIR not found"; status=1
fi
exit "$status"
