"""FastAPI entrypoint for the LDAP Auth Broker.

Boots the admin API, mounts the dashboard, and runs the LDAP proxy server
as a background asyncio task. Also owns the periodic cleanup workers.
"""

import asyncio
import hmac
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Form, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.admin_auth import (
    ADMIN_SESSION_COOKIE,
    ADMIN_SESSION_TTL_SECONDS,
    create_admin_session_token,
    has_valid_admin_session,
)
from app.api.routes import APP_VERSION
from app.api.routes import router as api_router
from app.config import config
from app.db.database import init_db
from app.logging_setup import setup_logging
from app.middleware import install_request_id
from app.modules import mfa, rate_limiter, session, trusted_ip
from app.modules.ldap_backend import close_all_admin_connections
from app.proxy.server import start_proxy_server

setup_logging(level=config.LOG_LEVEL, log_filename="broker.log")
logger = logging.getLogger("app.main")


def _find_dashboard_path() -> str | None:
    proxy_root = os.path.dirname(os.path.dirname(__file__))
    candidates = [
        os.path.join(proxy_root, "src", "dashboard"),
        os.path.join(os.path.dirname(proxy_root), "src", "dashboard"),
    ]
    return next((p for p in candidates if os.path.isdir(p)), None)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Validate config — fail fast on misconfiguration.
    config.validate()

    init_db()

    tasks: list[asyncio.Task] = []

    async def purge_sessions():
        while True:
            try:
                removed = session.purge_expired()
                if removed:
                    logger.debug("Purged %d expired sessions", removed)
            except Exception as exc:
                logger.exception("Session purge failed: %s", exc)
            await asyncio.sleep(config.SESSION_PURGE_INTERVAL_SECONDS)

    async def purge_expired_ips():
        while True:
            try:
                removed = trusted_ip.purge_expired()
                if removed:
                    logger.info("Purged %d expired trusted IPs", removed)
            except Exception as exc:
                logger.exception("Trusted-IP purge failed: %s", exc)
            await asyncio.sleep(config.TRUSTED_IP_PURGE_INTERVAL_SECONDS)

    async def purge_replay_state():
        while True:
            try:
                used = mfa.purge_used_tokens()
                stale = rate_limiter.purge_stale()
                if used or stale:
                    logger.debug(
                        "Purged %d used TOTP tokens, %d stale rate entries", used, stale
                    )
            except Exception as exc:
                logger.exception("Replay/rate purge failed: %s", exc)
            await asyncio.sleep(300)

    tasks.append(asyncio.create_task(purge_sessions(), name="purge_sessions"))
    tasks.append(asyncio.create_task(purge_expired_ips(), name="purge_expired_ips"))
    tasks.append(asyncio.create_task(purge_replay_state(), name="purge_replay_state"))
    tasks.append(asyncio.create_task(start_proxy_server(), name="ldap_proxy"))

    banner = (
        "\n"
        "+------------------------------------------------------------+\n"
        "|               LDAP Auth Broker - Proxy Server              |\n"
        "+------------------------------------------------------------+\n"
        f"| Version    : {APP_VERSION:<46}|\n"
        f"| Env        : {config.APP_ENV:<46}|\n"
        f"| LDAP Proxy : {str(config.PROXY_LISTEN_PORT):<46}|\n"
        f"| Admin API  : {str(config.ADMIN_PORT):<46}|\n"
        f"| Backend    : {config.LDAP_BACKEND_URL:<46}|\n"
        "+------------------------------------------------------------+\n"
    )
    logger.info(banner)

    try:
        yield
    finally:
        logger.info("Shutting down background tasks...")
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        try:
            close_all_admin_connections()
        except Exception:
            logger.exception("Failed to close pooled admin LDAP connections")
        logger.info("Shutdown complete.")


app = FastAPI(
    title="LDAP Auth Broker API",
    version=APP_VERSION,
    description="Admin API + dashboard for the LDAP authentication broker.",
    lifespan=lifespan,
)


_DASHBOARD_CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "img-src 'self' data:; "
    "font-src 'self' data: https://cdn.jsdelivr.net https://fonts.gstatic.com; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = _DASHBOARD_CSP
        return response


class AdminRateLimitMiddleware(BaseHTTPMiddleware):
    """Per-IP rate limit applied to /api/* paths.

    Uses the persistent ``rate_limiter`` with the ``admin`` scope so the limits
    survive restarts. Trusted IPs (e.g. the application server) are exempt.
    Liveness/readiness endpoints are excluded so that container/LB health
    checks aren't accidentally throttled.
    """

    EXEMPT_PATHS = {"/api/healthz", "/api/readyz", "/api/version", "/api/metrics"}

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if not path.startswith("/api/") or path in self.EXEMPT_PATHS:
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        decision = rate_limiter.record_attempt(
            client_ip,
            scope="admin",
            per_minute=config.ADMIN_RATE_LIMIT_PER_MINUTE,
            per_hour=config.ADMIN_RATE_LIMIT_PER_MINUTE * 60,
            cooldown_seconds=config.ADMIN_RATE_LIMIT_COOLDOWN_SECONDS,
        )
        if not decision["allowed"]:
            return JSONResponse(
                status_code=429,
                content={"success": False, "detail": decision["reason"]},
                headers={"Retry-After": str(config.ADMIN_RATE_LIMIT_COOLDOWN_SECONDS)},
            )
        return await call_next(request)


class AdminDashboardAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path.rstrip("/") or "/"
        protected = path.startswith("/dashboard")
        if not protected:
            return await call_next(request)
        if has_valid_admin_session(request):
            return await call_next(request)
        return RedirectResponse(url="/admin/login", status_code=303)


app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AdminRateLimitMiddleware)
app.add_middleware(AdminDashboardAuthMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["X-Request-ID"],
)

# Request-ID + structured access logging. Installed last so that the
# correlation ID is set before any of the security/rate-limit/CORS
# middleware dispatch the request.
install_request_id(app)

app.include_router(api_router, prefix="/api")


def _render_login_page(error: str = "") -> HTMLResponse:
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Admin Login</title>
  <style>
    body {{ font-family: Arial, sans-serif; background:#0f172a; color:#e2e8f0; display:flex; min-height:100vh; align-items:center; justify-content:center; margin:0; }}
    .card {{ width:min(420px, 92vw); background:#111827; border:1px solid #334155; border-radius:16px; padding:28px; box-shadow:0 20px 45px rgba(0,0,0,.35); }}
    h1 {{ margin:0 0 10px; font-size:24px; }}
    p {{ color:#94a3b8; margin:0 0 18px; }}
    label {{ display:block; margin-bottom:8px; font-weight:600; }}
    input {{ width:100%; box-sizing:border-box; padding:12px; border-radius:10px; border:1px solid #475569; background:#0f172a; color:#e2e8f0; }}
    button {{ width:100%; margin-top:16px; padding:12px; border:none; border-radius:10px; background:#2563eb; color:white; font-weight:700; cursor:pointer; }}
    .error {{ min-height:20px; margin-top:12px; color:#fca5a5; }}
  </style>
</head>
<body>
  <form class="card" method="post" action="/admin/login">
    <h1>Admin Login</h1>
    <p>Use the admin secret to unlock the dashboard.</p>
    <label for="admin_secret">Admin Secret</label>
    <input id="admin_secret" name="admin_secret" type="password" autocomplete="current-password" required>
    <button type="submit">Sign In</button>
    <div class="error">{error}</div>
  </form>
</body>
</html>"""
    return HTMLResponse(content=body)


@app.get("/", include_in_schema=False)
async def root(request: Request):
    if has_valid_admin_session(request):
        return RedirectResponse(url="/dashboard/", status_code=303)
    return RedirectResponse(url="/admin/login", status_code=303)


@app.get("/admin/login", include_in_schema=False)
async def admin_login_page():
    return _render_login_page()


@app.post("/admin/login", include_in_schema=False)
async def admin_login(admin_secret: str = Form(...)):
    if not config.ADMIN_SECRET or not hmac.compare_digest(admin_secret, config.ADMIN_SECRET):
        return _render_login_page("Invalid admin secret.")
    response = RedirectResponse(url="/dashboard/", status_code=303)
    response.set_cookie(
        key=ADMIN_SESSION_COOKIE,
        value=create_admin_session_token(),
        httponly=True,
        secure=config.is_production,
        samesite="strict",
        max_age=ADMIN_SESSION_TTL_SECONDS,
    )
    return response


@app.get("/admin/logout", include_in_schema=False)
async def admin_logout():
    response = RedirectResponse(url="/admin/login", status_code=303)
    response.delete_cookie(ADMIN_SESSION_COOKIE)
    return response

dashboard_path = _find_dashboard_path()
if dashboard_path:
    app.mount("/dashboard", StaticFiles(directory=dashboard_path, html=True), name="dashboard")
else:
    logger.warning("Dashboard static files not found; UI will be unavailable.")


if __name__ == "__main__":
    # Production starts the app via the Docker entrypoint or a process
    # supervisor that calls `uvicorn app.main:app` directly. For local
    # development, use scripts/dev/run-proxy.ps1 (Windows) or
    # scripts/dev/run-proxy.sh (POSIX) — they pin --reload-dir to ``app``
    # and exclude data/logs so SQLite/log writes don't trigger a reload.
    #
    # We deliberately do NOT call uvicorn.run() here: doing so with
    # ``reload=True`` on Windows triggers a runaway loop in
    # ``watchfiles``+``multiprocessing`` whenever the app writes to its own
    # data directory (broker.db, broker.log), filling the disk with
    # PermissionError tracebacks within minutes.
    raise SystemExit(
        "Run via uvicorn directly:\n"
        "  uvicorn app.main:app --host 0.0.0.0 --port 4000\n"
        "or use scripts/dev/run-proxy.ps1 / .sh for the dev workflow."
    )
