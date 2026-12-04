#!/usr/bin/env bash
# Wazuh agent connection state from the manager. Ingestion health (last records,
# quarantines, missing alerts.json) is recorded by phantom-worker in sensor_health
# and served at GET /api/v1/sensors/{id}/health.
# Usage: deploy/health.sh [CONTAINER]   (default phantom-wazuh-manager)
set -euo pipefail
CONTAINER=${1:-phantom-wazuh-manager}
docker exec "$CONTAINER" /var/ossec/bin/agent_control -l
