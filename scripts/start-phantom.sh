#!/usr/bin/env bash
# Start, inspect, or stop the PHANTOM Docker Compose stack
# (phantom-db, phantom-api, phantom-worker, and phantom-frontend).
#
# Usage:
#   ./scripts/start-phantom.sh          # build & start all services
#   ./scripts/start-phantom.sh status   # show container & health status
#   ./scripts/start-phantom.sh stop     # stop all services

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

STATE_DIR="$ROOT_DIR/.run"

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: required command '$1' not found in PATH" >&2
        exit 1
    fi
}

ensure_env_file() {
    if [[ ! -f "$ROOT_DIR/.env" ]]; then
        local gen_db_pw
        gen_db_pw="$(openssl rand -hex 20 2>/dev/null || head -c 20 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
        sed -i "s/^PHANTOM_DB_PASSWORD=.*/PHANTOM_DB_PASSWORD=$gen_db_pw/" "$ROOT_DIR/.env"
        chmod 600 "$ROOT_DIR/.env"
        echo "[setup] Created .env with generated PHANTOM_DB_PASSWORD"
    fi

    set -a
    # shellcheck disable=SC1091
    source "$ROOT_DIR/.env"
    set +a

    if [[ -z "${PHANTOM_DB_PASSWORD:-}" || "$PHANTOM_DB_PASSWORD" == "replace-with-strong-postgres-password" ]]; then
        echo "error: set a strong PHANTOM_DB_PASSWORD in $ROOT_DIR/.env" >&2
        exit 1
    fi
}

do_start() {
    require_cmd docker
    ensure_env_file

    local sensor_dir="${BLACKSPIDER_OUTPUT_DIR:-$ROOT_DIR/../Blackspider/agent_output}"
    mkdir -p "$sensor_dir" "$STATE_DIR"
    chmod 700 "$STATE_DIR"

    echo "[1/4] Validating Docker Compose config..."
    docker compose -f "$ROOT_DIR/docker-compose.yml" config --quiet

    echo "[2/4] Building & starting PHANTOM services..."
    docker compose up --build -d

    local bind_ip="${PHANTOM_BIND_IP:-127.0.0.1}"
    local http_port="${PHANTOM_HTTP_PORT:-8080}"
    local health_url="http://${bind_ip}:${http_port}/healthz"

    echo "[3/4] Waiting for phantom-api health check ($health_url)..."
    local ready=0
    for _ in $(seq 1 45); do
        if command -v curl >/dev/null 2>&1 && curl -fsS "$health_url" >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 1
    done
    if [[ "$ready" -ne 1 ]]; then
        echo "[warn] /healthz did not respond yet; check 'docker compose logs phantom-api'"
    fi

    echo "[4/4] Checking initial admin account..."
    local creds_file="$STATE_DIR/admin.creds"
    if [[ ! -f "$creds_file" ]]; then
        local admin_pw
        admin_pw="$(openssl rand -base64 18 2>/dev/null || head -c 24 /dev/urandom | base64)"
        if printf '%s\n' "$admin_pw" | docker compose exec -T phantom-api phantom-api create-user admin admin >/dev/null 2>&1; then
            {
                printf 'username=admin\n'
                printf 'password=%s\n' "$admin_pw"
            } > "$creds_file"
            chmod 600 "$creds_file"
            echo "[setup] Created initial admin user (saved in $creds_file)"
        else
            echo "[info] Skipped auto-creating 'admin' (may already exist; use 'docker compose exec -T phantom-api phantom-api create-user <user> admin')."
        fi
    fi

    echo ""
    echo "PHANTOM is running:"
    echo "  - Web Console : http://${bind_ip}:${http_port}/"
    if [[ -f "$creds_file" ]]; then
        echo "  - Admin Creds : $creds_file"
    fi
    echo ""
    echo "Commands: $0 status | $0 stop"
}

do_status() {
    docker compose ps
}

do_stop() {
    docker compose down
    echo "[stop] PHANTOM services stopped."
}

case "${1:-start}" in
    start|up)
        do_start
        ;;
    status)
        do_status
        ;;
    stop|down)
        do_stop
        ;;
    *)
        echo "Usage: $0 [start|stop|status]" >&2
        exit 1
        ;;
esac
