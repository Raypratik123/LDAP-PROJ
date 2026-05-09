# Operations Runbook

This document covers the day-2 tasks the on-call engineer needs to keep the
LDAP authentication stack healthy. The primary surface is the
`docker compose up` deployment described in the top-level
[`README.md`](../README.md); the same commands work on a bare-metal install.

## Service inventory

| Service       | Listens on              | Purpose                                                                |
|---------------|-------------------------|------------------------------------------------------------------------|
| `ldap-proxy`  | 389/tcp (LDAP), 4000/tcp (admin API) | Bind broker with MFA, lockout, risk engine, admin dashboard |
| `ldap-client` | 8000/tcp (HTTP)         | User-facing portal (login, MFA enrolment, self-service)                |
| `caddy`       | 80/tcp, 443/tcp         | Reverse proxy with auto-TLS in front of the two services               |

## Healthchecks

Every service exposes both a liveness and a readiness probe:

```bash
curl -fsS http://localhost:4000/api/healthz   # proxy liveness
curl -fsS http://localhost:4000/api/readyz    # proxy LDAP listener readiness
curl -fsS http://localhost:4000/api/metrics   # prometheus metrics
curl -fsS http://localhost:8000/healthz       # client portal liveness
curl -fsS http://localhost:8000/readyz        # confirms admin-API reachability
```

The `/api/readyz` probe surfaces the LDAP listener state — if it returns 503,
the broker is up but isn't currently accepting LDAP traffic, which usually
means the configured port is in use or the certificate failed to load.

## Daily operations

### Rotate the admin secret

The admin secret unlocks the dashboard, the cookie session signer, and the
client-to-proxy admin API. Always rotate it on the proxy and on the client at
the same time, otherwise the client's mirrored audit log calls will start
failing with 401s.

```bash
NEW_SECRET=$(python -c "import secrets;print(secrets.token_urlsafe(48))")
sed -i.bak "s|^ADMIN_SECRET=.*|ADMIN_SECRET=${NEW_SECRET}|" LDAP-Proxy/.env
sed -i.bak "s|^PROXY_ADMIN_SECRET=.*|PROXY_ADMIN_SECRET=${NEW_SECRET}|" LDAP-CLIENT/.env
docker compose up -d --force-recreate ldap-proxy ldap-client
```

### Rotate the MFA encryption key

`MFA_SECRET_ENCRYPTION_KEY` decrypts every TOTP secret stored in the broker
DB. Rotating it without re-enrolling users will invalidate every existing
TOTP token, so plan a maintenance window:

```bash
NEW_KEY=$(python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())")
echo "MFA_SECRET_ENCRYPTION_KEY=${NEW_KEY}" >> LDAP-Proxy/.env
docker compose up -d --force-recreate ldap-proxy
# Force every user back through enrollment:
curl -X POST -H "Authorization: Bearer ${ADMIN_SECRET}" http://localhost:4000/api/mfa/reset-all
```

### Unlock a locked-out user

Per-user lockouts live in the broker DB and are surfaced on the dashboard.
Unlock from the CLI when the dashboard isn't reachable:

```bash
curl -X POST -H "Authorization: Bearer ${ADMIN_SECRET}" \
     -H "Content-Type: application/json" \
     -d '{"username":"alice"}' \
     http://localhost:4000/api/lockouts/unlock
```

Browser-cookie locks live in the **client** DB and need the client's unlock
secret instead:

```bash
curl -X POST -H "X-Admin-Unlock-Secret: ${ADMIN_UNLOCK_SECRET}" \
     -d "lock_id=<id>&username=alice" \
     http://localhost:8000/admin/unlock
```

### Trust an IP / CIDR for MFA bypass

```bash
curl -X POST -H "Authorization: Bearer ${ADMIN_SECRET}" \
     -H "Content-Type: application/json" \
     -d '{"username":"*","ip_cidr":"10.42.0.0/16","label":"Office VPN"}' \
     http://localhost:4000/api/trusted-ips
```

Set `username` to `*` for an organisation-wide rule or to a `uid` for a single
user. End users can do this themselves from the dashboard's "Trusted IPs"
panel after a TOTP challenge.

### Tail logs

```bash
# JSON logs land in the data volume, not on stdout, so the writer is
# rotating-safe. Use jq for ad-hoc filtering:
docker compose exec ldap-proxy sh -c 'tail -F /data/logs/broker.log' | jq -c .
docker compose exec ldap-client sh -c 'tail -F /data/logs/auth.log'   | jq -c .
```

When `LOG_FORMAT=text` (development) the same paths emit plain log lines.

### Backup the SQLite stores

Both services store their state in SQLite using WAL mode, so an online copy
is safe as long as the source file is closed cleanly. In Docker:

```bash
docker compose exec ldap-proxy sh -c \
  'sqlite3 /data/broker.db ".backup /data/broker.bak"' \
  && docker cp $(docker compose ps -q ldap-proxy):/data/broker.bak ./broker.bak

docker compose exec ldap-client sh -c \
  'sqlite3 /data/client.db ".backup /data/client.bak"' \
  && docker cp $(docker compose ps -q ldap-client):/data/client.bak ./client.bak
```

Restore by stopping the container, replacing the file in the named volume,
then starting the container again.

## Scheduled maintenance

| Cadence | Task                                                                       |
|---------|----------------------------------------------------------------------------|
| Hourly  | `purge_replay_state` (TOTP replay + rate-limit sweep)                      |
| 5 min   | `purge_sessions` (expired web/auth sessions on both services)              |
| 1 hour  | `purge_expired_ips` (trusted IP entries past their `expires_at`)           |
| Weekly  | `pip-audit` against both `requirements.txt` files (CI also runs this)      |
| Monthly | Rotate `ADMIN_SECRET`, `APP_SECRET_KEY`, and `PROXY_ADMIN_SECRET`          |
| Yearly  | Rotate the LDAP backend admin password and re-issue TLS certificates       |

## Common incidents

### "Loops of `PermissionError` from `multiprocessing` on Windows"

You're running `python -m app.main` on Windows in development mode. The
in-process uvicorn runner still sees `APP_ENV=development` and tries to spawn
`watchfiles`. Either set `APP_ENV=production` for the local run or use the
provided dev runner:

```powershell
pwsh ./scripts/dev/run-proxy.ps1
pwsh ./scripts/dev/run-client.ps1
```

The runner pins `--reload-dir app` and excludes the `data/` and `logs/`
directories so SQLite/log writes don't trigger reload spam.

### "Admin dashboard 401 after rotating secrets"

You forgot to update the **client's** `PROXY_ADMIN_SECRET` to the same value
as the proxy's `ADMIN_SECRET`. Both services log this on startup —
`config.validate()` warns when the two halves of the shared secret look
mismatched. Fix the env file and `docker compose up -d --force-recreate`.

### "`/api/readyz` 503: listening=false"

The proxy bound the admin port (4000) but the LDAP listener (default 389 in
prod, 3890 in dev) failed to start. Check `last_listen_error` in the
response — most often it's a port collision with another LDAP server, or a
bad TLS cert path.

### Recovery if a runaway error log fills disk

The Docker logging driver is set to `json-file` with `max-size: 10m`, but a
**bare-metal** runaway from `proxy.err.log`/`proxy.out.log` (created by some
older shell wrappers) is not bounded. The fix is to delete the wrapper and
use the dev runner above. Emergency cleanup:

```powershell
Remove-Item LDAP-Proxy/proxy.err.log,LDAP-Proxy/proxy.out.log,
            LDAP-CLIENT/client.stderr.log,LDAP-CLIENT/client.stdout.log `
            -ErrorAction SilentlyContinue
```
