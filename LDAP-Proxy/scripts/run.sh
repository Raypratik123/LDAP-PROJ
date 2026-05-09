#!/usr/bin/env bash
# Start the LDAP Auth Broker (production mode, no auto-reload).
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ ! -d .venv ]]; then
  echo "[run.sh] Creating .venv ..."
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -r requirements.txt
fi

if [[ ! -f .env ]]; then
  echo "[run.sh] .env missing — copy .env.example to .env and edit it." >&2
  exit 1
fi

: "${APP_ENV:=production}"
export APP_ENV

ADMIN_PORT="${ADMIN_PORT:-4000}"
ADMIN_HOST="${ADMIN_HOST:-0.0.0.0}"

exec .venv/bin/python -m uvicorn app.main:app \
  --host "${ADMIN_HOST}" \
  --port "${ADMIN_PORT}"
