#!/usr/bin/env bash
# scripts/dev/run-client.sh — POSIX dev runner for the LDAP-CLIENT portal.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CLIENT_DIR="$REPO_ROOT/LDAP-CLIENT"
cd "$CLIENT_DIR"

RUNTIME_DIR="$CLIENT_DIR/.runtime"
DATA_DIR="$RUNTIME_DIR/data"
LOG_DIR="$RUNTIME_DIR/logs"
mkdir -p "$DATA_DIR" "$LOG_DIR"

export APP_ENV="${APP_ENV:-development}"
export LOG_FORMAT="${LOG_FORMAT:-text}"
export CLIENT_DB_PATH="${CLIENT_DB_PATH:-$DATA_DIR/client.db}"
export DB_PATH="$CLIENT_DB_PATH"
export LOG_DIR

if [ -z "${APP_SECRET_KEY:-}" ] || [ "${#APP_SECRET_KEY}" -lt 24 ]; then
    export APP_SECRET_KEY="dev-only-app-secret-DO-NOT-USE-IN-PROD-aaaaaaaaaaaaaa"
fi
if [ -z "${PROXY_ADMIN_SECRET:-}" ] || [ "${#PROXY_ADMIN_SECRET}" -lt 24 ]; then
    export PROXY_ADMIN_SECRET="dev-only-admin-secret-DO-NOT-USE-IN-PROD-aaaaaaaaaaa"
fi

APP_PORT="${APP_PORT:-8000}"

echo "[dev] LDAP-CLIENT starting on http://127.0.0.1:${APP_PORT}"
echo "[dev] CLIENT_DB_PATH=${CLIENT_DB_PATH}"
echo "[dev] LOG_DIR=${LOG_DIR}"
echo "[dev] reload watching only ./app"

exec python -m uvicorn app.main:app \
    --host 0.0.0.0 \
    --port "${APP_PORT}" \
    --reload \
    --reload-dir app \
    --reload-exclude '.runtime/*' \
    --reload-exclude 'data/*' \
    --reload-exclude 'logs/*' \
    --reload-exclude '*.db' \
    --reload-exclude '*.db-wal' \
    --reload-exclude '*.db-shm' \
    --reload-exclude '*.log' \
    --proxy-headers \
    --forwarded-allow-ips '*'
