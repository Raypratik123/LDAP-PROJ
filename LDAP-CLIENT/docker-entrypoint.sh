#!/bin/sh
# Production entrypoint: run pending migrations, then hand off to the app.
set -eu

if [ "${SKIP_MIGRATIONS:-false}" = "true" ] || [ "${1:-}" = "--no-migrate" ]; then
    [ "${1:-}" = "--no-migrate" ] && shift
    echo "[entrypoint] migrations disabled, starting app directly"
else
    echo "[entrypoint] running alembic upgrade head"
    alembic upgrade head
fi

if [ "$#" -eq 0 ]; then
    exec python -m uvicorn app.main:app \
        --host 0.0.0.0 --port "${APP_PORT:-8000}" \
        --proxy-headers --forwarded-allow-ips '*'
fi

exec "$@"
