# LDAP-PROJ

LDAP-PROJ is a two-service LDAP authentication stack.

| Service | Purpose | Default ports |
| --- | --- | --- |
| `LDAP-Proxy` | LDAP auth broker, admin API, and admin dashboard in front of a backend LDAP server. | `389`, `4000` |
| `LDAP-CLIENT` | User login portal with MFA, email OTP, and self-service dashboard. | `8000` |

The proxy adds rate limiting, account lockout, MFA/TOTP replay protection, trusted IP rules, device tracking, risk checks, and Prometheus metrics. The client handles the browser login flow and talks to the proxy admin API.

## Features

- LDAP-bind interception with per-IP/per-user rate limits + persistent account lockout.
- TOTP MFA with replay protection and Fernet-encrypted secrets at rest.
- Email OTP fallback with structured logging (no `print()` of secrets — see `LDAP-CLIENT/app/mailer.py`).
- Risk engine + trusted-IP allowlist for stepped-up auth decisions.
- Admin REST API + dashboard, gated by an HMAC-validated session cookie.
- `X-Request-ID` correlation header on every HTTP request, plus a structured access log line per request.
- Prometheus exposition at `/api/metrics` (proxy admin port).
- Strict config validation that refuses to start in production with placeholder/short secrets.

## Quick Start With Docker

Docker Compose is the simplest way to run the stack.

```bash
cp .env.example .env
cp LDAP-CLIENT/.env.example LDAP-CLIENT/.env
cp LDAP-Proxy/.env.example LDAP-Proxy/.env
```

Edit all three `.env` files and replace every placeholder secret. Generate strong secrets with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

The validators reject any value that starts with `change-me-`, `your-secret-`, `replace-me-`, etc. — that's deliberate.

Start the stack:

```bash
docker compose up -d --build
docker compose ps
```

Default service URLs:

| URL | Purpose |
| --- | --- |
| `http://localhost:8000` | Login portal |
| `http://localhost:4000` | Admin API and dashboard |
| `http://localhost:4000/api/metrics` | Prometheus exposition |
| `ldap://localhost:389` | LDAP proxy listener |

When public hostnames are configured, Caddy serves the login portal and admin API over HTTPS using `infra/Caddyfile`.

## Local Development (POSIX or Windows)

Create a project-wide virtualenv and install both services' dependencies:

```bash
python -m venv .venv
.venv/bin/pip install -r requirements-dev.txt -r LDAP-Proxy/requirements.txt -r LDAP-CLIENT/requirements.txt
```

(Windows: `.venv\Scripts\python.exe -m pip install ...`.)

Apply migrations:

```bash
cd LDAP-Proxy && ../.venv/bin/alembic upgrade head
cd ../LDAP-CLIENT && ../.venv/bin/alembic upgrade head
```

Run each service in its own terminal:

| Platform | Proxy | Client |
| --- | --- | --- |
| POSIX | `./scripts/dev/run-proxy.sh` | `./scripts/dev/run-client.sh` |
| Windows (PowerShell) | `./scripts/dev/run-proxy.ps1` | `./scripts/dev/run-client.ps1` |

The dev runners exist because `uvicorn --reload` on Windows reacts to writes inside the watched tree (SQLite WAL files, log rotations) and can spawn a multiprocessing-pipe error loop that fills the disk in minutes. The runners pin `--reload-dir` to `app/` and route databases + logs into a sibling `.runtime/` directory so writes never reach the watcher. **Do not run `python -m app.main` directly** — the entrypoint deliberately raises `SystemExit` with a hint to use these runners.

Use `APP_ENV=development` locally if you don't want strict production secret checks.

### Bundled test users

Three usernames (`testuser`, `demo`, `admin`) get a structured-log fall-back instead of SMTP delivery in non-production environments — useful when running locally without a working mail server. They are listed in `docs/SAMPLE_USERS.md`. The OTP code is logged at `DEBUG` level on the `ldap_client.mailer` logger and **never** printed to stdout. Production never takes that path.

## Tests And Dev Tools

Install development tooling:

```bash
.venv/bin/pip install -r requirements-dev.txt
```

Run checks:

```bash
.venv/bin/ruff check LDAP-CLIENT LDAP-Proxy tests
.venv/bin/mypy LDAP-CLIENT/app LDAP-Proxy/app
.venv/bin/pytest -q
```

`pyproject.toml` stores shared `ruff`, `mypy`, and `pytest` settings. `requirements-dev.txt` stores testing and development dependencies.

## Operations

Day-to-day commands:

```bash
docker compose config
docker compose up -d --build
docker compose ps
docker compose logs -f --tail=200
```

Health endpoints:

| Endpoint | Purpose |
| --- | --- |
| `/api/healthz` | Liveness (200 if the admin API answers) |
| `/api/readyz` | Readiness (200 only when the LDAP listener is serving) |
| `/api/version` | Build version + env |
| `/api/metrics` | Prometheus exposition (no auth, scrape-only) |
| `/api/health` | Authenticated admin health details |

Back up SQLite databases with SQLite's `.backup` command instead of copying live files:

```bash
docker exec ldap-proj-ldap-proxy-1 sqlite3 /data/broker.db ".backup '/data/broker.db.bak'"
docker cp ldap-proj-ldap-proxy-1:/data/broker.db.bak ./broker-backup.db

docker exec ldap-proj-ldap-client-1 sqlite3 /data/client.db ".backup '/data/client.db.bak'"
docker cp ldap-proj-ldap-client-1:/data/client.db.bak ./client-backup.db
```

Rotate secrets by updating `.env` files and restarting only the affected services:

```bash
docker compose up -d --no-deps ldap-proxy ldap-client
```

The full operational runbook lives in `docs/OPERATIONS.md` (incident recovery, secret rotation, log tailing, Windows-specific gotchas).

## Security Notes

- Never commit `.env`, database files, logs, credentials, private keys, or generated credential files (the `.gitignore` is wired for this).
- Replace all placeholder secrets before production use. The validators in `LDAP-Proxy/app/config.py` and `LDAP-CLIENT/app/config.py` refuse to start production with empty, short, or templated values (`change-me-*`, `placeholder*`, `password`, etc.).
- Keep `APP_ENV=production` in production.
- Keep `COOKIE_SECURE=true` when serving over HTTPS — otherwise validation refuses to start.
- Use long random values for `ADMIN_SECRET`, `PROXY_ADMIN_SECRET`, and `APP_SECRET_KEY` (≥ 24 chars). Generate with `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
- Back up `MFA_SECRET_ENCRYPTION_KEY`; losing it forces MFA re-enrolment for every user.
- Restrict `CORS_ALLOWED_ORIGINS` to real front-end hosts.
- Enable `PROXY_TLS_ENABLED=true` whenever LDAP traffic crosses untrusted networks. The validator refuses production without it.
- Run `pip-audit` and dependency updates regularly. CI runs `pip-audit` per push.

For security issues, report privately to the maintainer instead of opening a public issue.

## Database Migrations

Each service has Alembic migrations.

```bash
cd LDAP-Proxy
alembic upgrade head
alembic revision -m "change description"
alembic downgrade -1
```

The Docker entrypoints run `alembic upgrade head` automatically before starting Uvicorn. Set `SKIP_MIGRATIONS=true` only when another process handles migrations.

## Repo Layout

```text
.
|-- README.md
|-- docker-compose.yml         # Full Docker stack
|-- pyproject.toml             # Shared ruff/mypy/pytest config
|-- requirements-dev.txt       # Dev/test dependencies
|-- docs/                      # Operational runbook + sample users
|-- infra/Caddyfile            # Reverse proxy and HTTPS config
|-- scripts/
|   `-- dev/                   # Windows-safe + POSIX dev runners
|-- tests/                     # Cross-service tests
|-- LDAP-CLIENT/               # Login portal service
|   |-- app/
|   |-- migrations/
|   |-- Dockerfile
|   |-- docker-entrypoint.sh
|   `-- requirements.txt
`-- LDAP-Proxy/                # LDAP broker service
    |-- app/
    |-- migrations/
    |-- src/dashboard/
    |-- Dockerfile
    |-- docker-entrypoint.sh
    `-- requirements.txt
```
