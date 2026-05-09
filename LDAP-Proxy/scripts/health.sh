#!/usr/bin/env bash
# Quick health check against the admin API liveness endpoint.
set -euo pipefail

PORT="${ADMIN_PORT:-4000}"
HOST="${ADMIN_HEALTH_HOST:-127.0.0.1}"

curl -fsS "http://${HOST}:${PORT}/api/healthz"
echo
