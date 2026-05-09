#!/usr/bin/env bash
# scripts/dev/run-proxy.sh — POSIX dev runner for the LDAP-Proxy.
# Mirrors run-proxy.ps1: pins reload to ./app, routes data/logs to .runtime/.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PROXY_DIR="$REPO_ROOT/LDAP-Proxy"
cd "$PROXY_DIR"

RUNTIME_DIR="$PROXY_DIR/.runtime"
DATA_DIR="$RUNTIME_DIR/data"
LOG_DIR="$RUNTIME_DIR/logs"
mkdir -p "$DATA_DIR" "$LOG_DIR"

export APP_ENV="${APP_ENV:-development}"
export LOG_FORMAT="${LOG_FORMAT:-text}"
export DB_PATH="${DB_PATH:-$DATA_DIR/broker.db}"
export LOG_DIR

if [ -z "${ADMIN_SECRET:-}" ] || [ "${#ADMIN_SECRET}" -lt 24 ]; then
    export ADMIN_SECRET="dev-only-admin-secret-DO-NOT-USE-IN-PROD-aaaaaaaaaaa"
fi
if [ -z "${LDAP_BACKEND_ADMIN_PASSWORD:-}" ]; then
    export LDAP_BACKEND_ADMIN_PASSWORD="dev-only-ldap-admin-password"
fi

ADMIN_PORT="${ADMIN_PORT:-4000}"

echo "[dev] LDAP-Proxy starting on http://127.0.0.1:${ADMIN_PORT}"
echo "[dev] DB_PATH=${DB_PATH}"
echo "[dev] LOG_DIR=${LOG_DIR}"
echo "[dev] reload watching only ./app"

exec python -m uvicorn app.main:app \
    --host 0.0.0.0 \
    --port "${ADMIN_PORT}" \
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
