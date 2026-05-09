#!/bin/sh
# Production entrypoint: run pending migrations, then hand off to the app.
# Override with `--no-migrate` for emergency starts that must skip Alembic
# (e.g. when the DB is locked or already at head from another instance).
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
        --host 0.0.0.0 --port "${ADMIN_PORT:-4000}" \
        --proxy-headers --forwarded-allow-ips '*'
fi

exec "$@"
