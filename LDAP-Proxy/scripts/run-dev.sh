#!/usr/bin/env bash
# Start the LDAP Auth Broker in development mode (auto-reload, debug logs).
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ ! -d .venv ]]; then
  echo "[run-dev.sh] Creating .venv ..."
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -r requirements.txt
fi

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "[run-dev.sh] Created .env from .env.example — edit secrets before use."
fi

export APP_ENV=development
export LOG_LEVEL="${LOG_LEVEL:-DEBUG}"

exec .venv/bin/python -m app.main
