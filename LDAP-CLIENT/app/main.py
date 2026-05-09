"""LDAP-CLIENT user portal.

All session and rate-limit state lives in SQLite (see ``app.db.database`` and
``app.store``) so the portal survives restarts and can run multiple workers.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from logging.handlers import RotatingFileHandler
from urllib.parse import quote_plus

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from starlette.middleware.base import BaseHTTPMiddleware

from app import config as cfg
from app import crypto, proxy_admin, store
from app.config import (
    ADMIN_UNLOCK_SECRET,
    COOKIE_SECURE,
    LDAP_BASE_DN,
    MAIL_DOMAIN,
    ROUNDCUBE_URL,
)
from app.db.database import init_db as init_client_db
from app.ldap_client import bind_user
from app.logging_setup import build_formatter
from app.mailer import send_otp_email
from app.middleware import install_request_id
from app.otp import generate_otp, verify_otp

# ── App / templates ────────────────────────────────────────────────────────

app = FastAPI(title="LDAP MFA Client")
BASE_DIR = os.path.dirname(__file__)
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
templates.env.filters["tojson"] = lambda v: Markup(  # noqa: S704 - JSON is escaped above
    json.dumps(v, default=str).replace("</script>", r"<\/script>")
)

# ── Logging (rotating file + stdout via uvicorn) ───────────────────────────

LOG_DIR = os.environ.get("LOG_DIR") or os.path.abspath(
    os.path.join(BASE_DIR, "..", "logs")
)
os.makedirs(LOG_DIR, exist_ok=True)

logger = logging.getLogger("ldap_client.auth")
if not logger.handlers:
    logger.setLevel(logging.INFO)
    file_handler = RotatingFileHandler(
        os.path.join(LOG_DIR, "auth.log"),
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(build_formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(file_handler)


_AUTH_LOG_KV_RE = re.compile(r"(\w+)=([^\s]+)")


def _parse_auth_log_message(message: str) -> dict[str, str]:
    return {k: v for k, v in _AUTH_LOG_KV_RE.findall(message or "")}


def _auth_result_from_event(event: str, level_name: str) -> str:
    event_map = {
        "login_ok": "ALLOW",
        "login_password_ok": "MFA_REQUIRED",
        "otp_verified": "ALLOW",
        "otp_verified_pending_enrollment": "MFA_ENROLLMENT_REQUIRED",
        "mfa_enrollment_required": "MFA_ENROLLMENT_REQUIRED",
        "mfa_enrollment_started": "MFA_ENROLLMENT_REQUIRED",
        "mfa_enrollment_completed": "ALLOW",
        "login_failed": "DENY",
        "otp_failed": "DENY",
        "login_blocked": "DENY",
        "otp_email_failed": "DENY",
    }
    if event in event_map:
        return event_map[event]
    if level_name in {"WARNING", "ERROR", "CRITICAL"}:
        return "DENY"
    return "ALLOW"


class ProxyAuditLogHandler(logging.Handler):
    """Mirror client auth events into the proxy's audit log (best effort)."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
            parsed = _parse_auth_log_message(message)
            event = parsed.get("event", "client_log")
            details = dict(parsed)
            details["message"] = message
            details["logger_level"] = record.levelname
            proxy_admin.ingest_auth_log_sync(
                action=event,
                result=_auth_result_from_event(event, record.levelname),
                username=parsed.get("username", ""),
                source_ip=parsed.get("ip", ""),
                details=details,
            )
        except Exception:
            pass


if not any(isinstance(h, ProxyAuditLogHandler) for h in logger.handlers):
    logger.addHandler(ProxyAuditLogHandler())

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")

_LOCK_COOKIE_NAME = "auth_lock_id"
_LOCK_COOKIE_MAX_AGE = 365 * 24 * 60 * 60
_SESSION_COOKIE_NAME = "session_id"
_BROWSER_TOKEN_COOKIE_NAME = "browser_token"
_BROWSER_TOKEN_MAX_AGE = 365 * 24 * 60 * 60


# ── Security headers / CSP ─────────────────────────────────────────────────

_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self' data:; "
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
        response.headers["Content-Security-Policy"] = _CSP
        if COOKIE_SECURE:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


app.add_middleware(SecurityHeadersMiddleware)

# Request-ID + access logging. Installed last so the correlation ID is
# minted before any other middleware runs.
install_request_id(app)


# ── Helpers ────────────────────────────────────────────────────────────────


def _is_rate_limited(key: str) -> bool:
    return store.rate_limited(key)


def _browser_fingerprint(request: Request, browser_token: str = "") -> str:
    ua = request.headers.get("user-agent", "")
    lang = request.headers.get("accept-language", "")
    return hashlib.sha256(f"{ua}|{lang}|{browser_token}".encode()).hexdigest()


def _browser_device_label(request: Request) -> str:
    ua = request.headers.get("user-agent", "")
    browser = "Browser"
    for marker, label in (
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Chrome/", "Chrome"),
        ("Firefox/", "Firefox"),
        ("Safari/", "Safari"),
    ):
        if marker in ua:
            browser = label
            break

    platform = "Unknown OS"
    for marker, label in (
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("Android", "Android"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Linux", "Linux"),
    ):
        if marker in ua:
            platform = label
            break
    return f"{browser} on {platform}"


def _get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _get_cookie_value(request: Request, cookie_name: str) -> str:
    return crypto.try_decrypt_value(request.cookies.get(cookie_name, ""))


def _get_or_create_lock_id(request: Request) -> tuple[str, bool]:
    lock_id = _get_cookie_value(request, _LOCK_COOKIE_NAME)
    if lock_id:
        return lock_id, False
    return secrets.token_urlsafe(24), True


def _get_or_create_browser_token(request: Request) -> tuple[str, bool]:
    browser_token = _get_cookie_value(request, _BROWSER_TOKEN_COOKIE_NAME)
    if browser_token:
        return browser_token, False
    return secrets.token_urlsafe(24), True


def _set_cookie(response, key: str, value: str, *, httponly: bool = True, max_age: int | None = None) -> None:
    cookie_value = value
    if key in {_LOCK_COOKIE_NAME, _SESSION_COOKIE_NAME, _BROWSER_TOKEN_COOKIE_NAME}:
        cookie_value = crypto.encrypt_value(value)
    response.set_cookie(
        key=key,
        value=cookie_value,
        httponly=httponly,
        samesite="lax",
        secure=COOKIE_SECURE,
        max_age=max_age,
    )


def _set_lock_cookie(response, lock_id: str) -> None:
    _set_cookie(response, _LOCK_COOKIE_NAME, lock_id, httponly=True, max_age=_LOCK_COOKIE_MAX_AGE)


def _set_browser_token_cookie(response, browser_token: str) -> None:
    _set_cookie(response, _BROWSER_TOKEN_COOKIE_NAME, browser_token, httponly=True, max_age=_BROWSER_TOKEN_MAX_AGE)


def _normalize_username(username: str) -> str:
    return (username or "").strip().lower()


def _is_auth_blocked(lock_id: str, username: str) -> int:
    return store.auth_blocked_seconds(lock_id, username)


def _record_auth_failure(lock_id: str, username: str) -> int:
    return store.record_auth_failure(lock_id, username)


def _clear_auth_failures(lock_id: str, username: str = "") -> None:
    store.clear_auth_failures(lock_id, username)


async def _user_email_for_verification(username: str) -> str:
    ok, email, _ = await proxy_admin.get_user_email(username)
    if ok and email:
        return email
    return f"{username}@{MAIL_DOMAIN}"


def _validate_ip_or_cidr(value: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError("IP/CIDR is required")
    if "/" in value:
        return str(ipaddress.ip_network(value, strict=False))
    return str(ipaddress.ip_address(value))


def _normalize_verification_email(raw_email: str, username: str) -> tuple[str, str]:
    email = (raw_email or "").strip().lower()
    if not email:
        email = f"{username}@{MAIL_DOMAIN}"
    elif "@" not in email:
        email = f"{email}@{MAIL_DOMAIN}"
    if not EMAIL_RE.match(email):
        return "", f"Invalid email format. Use an address like username@{MAIL_DOMAIN}"
    return email, ""


async def _is_mfa_verified(username: str) -> tuple[bool, str]:
    status_ok, status_data, status_err = await proxy_admin.get_mfa_status(username)
    if not status_ok:
        return False, f"MFA status check failed: {status_err}"
    return bool(status_data.get("enrolled") and status_data.get("verified")), ""


def _require_session(request: Request, *, require_auth: bool = False, redirect_to_mfa: bool = False) -> tuple[str | None, dict | None, RedirectResponse | None]:
    """Look up the active web session, return (session_id, sess, redirect_or_None)."""
    session_id = _get_cookie_value(request, _SESSION_COOKIE_NAME)
    sess = store.session_get(session_id) if session_id else None
    if not sess:
        return session_id, None, RedirectResponse(url="/", status_code=303)
    if require_auth and not sess.get("authenticated"):
        return session_id, sess, RedirectResponse(
            url="/mfa" if redirect_to_mfa else "/",
            status_code=303,
        )
    return session_id, sess, None


def _csrf_ok(request: Request, csrf_token: str) -> bool:
    cookie_token = request.cookies.get("csrf_token", "")
    return bool(csrf_token and cookie_token and hmac.compare_digest(csrf_token, cookie_token))


def _normalize_user_attrs(attrs: dict | None) -> dict:
    attrs = dict(attrs or {})
    department = (attrs.get("department") or "").strip()
    ou = (attrs.get("ou") or "").strip()
    if not department and ou:
        attrs["department"] = ou
    return attrs


# ── Health probes ─────────────────────────────────────────────────────────


@app.get("/healthz", include_in_schema=False)
async def healthz() -> dict:
    """Liveness probe — process is up and serving requests."""
    return {"status": "ok"}


@app.get("/readyz", include_in_schema=False)
async def readyz() -> dict:
    """Readiness probe — confirms the process can reach its dependencies.

    A quick admin-API ping against the LDAP-Proxy proves both that the
    proxy is reachable and that our shared secret is valid. We deliberately
    avoid touching LDAP from the readiness path to keep it fast.
    """
    try:
        ok, _, err = await proxy_admin.health_check()
    except Exception as exc:  # pragma: no cover - defensive
        ok, err = False, str(exc)
    if ok:
        return {"status": "ready", "proxy_admin": "ok"}
    return JSONResponse(
        status_code=503,
        content={"status": "not_ready", "proxy_admin": "unreachable", "error": err},
    )


# ── Login ──────────────────────────────────────────────────────────────────


@app.get("/", response_class=HTMLResponse)
async def login_page(request: Request):
    csrf_token = secrets.token_urlsafe(32)
    lock_id, created = _get_or_create_lock_id(request)
    browser_token, created_browser_token = _get_or_create_browser_token(request)
    response = templates.TemplateResponse(
        "login.html", {"request": request, "csrf_token": csrf_token}
    )
    _set_cookie(response, "csrf_token", csrf_token, httponly=False)
    if created:
        _set_lock_cookie(response, lock_id)
    if created_browser_token:
        _set_browser_token_cookie(response, browser_token)
    return response


@app.post("/login")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(default=""),
    totp_code: str = Form(default=""),
    login_method: str = Form(default="password"),
    csrf_token: str = Form(default=""),
):
    username = (username or "").strip()
    password = password or ""
    totp_code = (totp_code or "").strip()
    login_method = (login_method or "password").strip().lower()

    if not username:
        return templates.TemplateResponse(
            "error.html",
            {"request": request, "error": "Username is required", "retry_url": "/"},
        )

    lock_id, created_lock_cookie = _get_or_create_lock_id(request)
    browser_token, created_browser_token = _get_or_create_browser_token(request)
    client_ip = _get_client_ip(request)

    blocked_seconds = _is_auth_blocked(lock_id, username)
    if blocked_seconds != 0:
        if blocked_seconds < 0:
            blocked_message = "Account login is locked. Contact admin to unlock this browser session."
        else:
            blocked_message = f"Too many failed attempts. Try again in {blocked_seconds} seconds."
        logger.warning(
            "event=login_blocked ip=%s username=%s lock_id=%s remaining=%ss",
            client_ip, username, lock_id, blocked_seconds,
        )
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": blocked_message, "retry_url": "/"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    if not _csrf_ok(request, csrf_token):
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": "Invalid request.", "retry_url": "/"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    if _is_rate_limited(f"login:{client_ip}"):
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": "Too many attempts. Please wait.", "retry_url": "/"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    if login_method not in {"password", "totp"}:
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": "Invalid login method", "retry_url": "/"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    if login_method == "password" and not password:
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": "Password is required", "retry_url": "/"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    if login_method == "totp" and not totp_code:
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": "Authenticator code is required", "retry_url": "/"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    success = False
    bind_error = ""
    user_dn = ""
    display_name = ""
    user_attrs: dict = {}
    fingerprint = _browser_fingerprint(request, browser_token)

    if login_method == "totp":
        if not (totp_code.isdigit() and len(totp_code) == 6):
            response = templates.TemplateResponse(
                "error.html",
                {"request": request, "error": "Authenticator code must be 6 digits", "retry_url": "/"},
            )
            if created_lock_cookie:
                _set_lock_cookie(response, lock_id)
            return response

        status_ok, status_data, status_err = await proxy_admin.get_mfa_status(username)
        if not status_ok:
            response = templates.TemplateResponse(
                "error.html",
                {"request": request, "error": f"MFA status check failed: {status_err}", "retry_url": "/"},
            )
            if created_lock_cookie:
                _set_lock_cookie(response, lock_id)
            return response

        if not (status_data.get("enrolled") and status_data.get("verified")):
            response = templates.TemplateResponse(
                "error.html",
                {"request": request, "error": "TOTP login is not enabled for this user", "retry_url": "/"},
            )
            if created_lock_cookie:
                _set_lock_cookie(response, lock_id)
            return response

        totp_ok, totp_data, _ = await proxy_admin.verify_mfa_token(username, totp_code, fingerprint, client_ip)
        if totp_ok and totp_data.get("valid"):
            user_dn = f"cn={username},{LDAP_BASE_DN}"
            display_name = username
            profile_ok, profile_data, _ = await proxy_admin.get_user_ldap_profile(username)
            if profile_ok and profile_data:
                display_name = profile_data.get("display_name", username) or username
                user_dn = profile_data.get("dn", user_dn) or user_dn
                user_attrs = _normalize_user_attrs({
                    "department": profile_data.get("department", ""),
                    "ou": profile_data.get("ou", ""),
                    "title": profile_data.get("title", ""),
                    "mail": profile_data.get("mail", ""),
                })
            success = True
    else:
        success, user_dn, display_name, user_attrs, bind_error = await bind_user(username, password)
        user_attrs = _normalize_user_attrs(user_attrs)

    if not success:
        failure_count = _record_auth_failure(lock_id, username)
        logger.warning(
            "event=login_failed ip=%s username=%s lock_id=%s failures=%s",
            client_ip, username, lock_id, failure_count,
        )
        response = templates.TemplateResponse(
            "error.html",
            {
                "request": request,
                "error": bind_error or "Invalid username, password, or authenticator code",
                "retry_url": "/",
            },
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    session_id = secrets.token_urlsafe(32)
    mfa_enroll_required = False
    authenticated = login_method != "password"

    if login_method == "password":
        mfa_verified, mfa_err = await _is_mfa_verified(username)
        if mfa_err:
            response = templates.TemplateResponse(
                "error.html",
                {"request": request, "error": mfa_err, "retry_url": "/"},
            )
            if created_lock_cookie:
                _set_lock_cookie(response, lock_id)
            return response
        mfa_enroll_required = not mfa_verified

    store.session_create(
        session_id,
        username=username,
        display_name=display_name,
        user_dn=user_dn,
        user_attrs=user_attrs,
        authenticated=authenticated,
        login_method=login_method,
        browser_fingerprint=fingerprint,
        mfa_enroll_required=mfa_enroll_required,
    )

    _clear_auth_failures(lock_id, username)
    if login_method == "totp":
        logger.info("event=login_ok ip=%s username=%s method=%s", client_ip, username, login_method)
        await proxy_admin.trust_browser(
            username,
            fingerprint,
            client_ip,
            request.headers.get("user-agent", ""),
            request.headers.get("accept-language", ""),
            browser_token,
        )

    if login_method == "password":
        otp_code = generate_otp(username)
        email_addr = user_attrs.get("mail") or f"{username}@{MAIL_DOMAIN}"
        email_sent = await send_otp_email(email_addr, otp_code, username)
        if not email_sent:
            store.session_delete(session_id)
            logger.error("event=otp_email_failed ip=%s username=%s", client_ip, username)
            response = templates.TemplateResponse(
                "error.html",
                {"request": request, "error": "Failed to send OTP email", "retry_url": "/"},
            )
            if created_lock_cookie:
                _set_lock_cookie(response, lock_id)
            return response
        logger.info("event=login_password_ok ip=%s username=%s", client_ip, username)
        if mfa_enroll_required:
            logger.info("event=mfa_enrollment_required ip=%s username=%s reason=%s", client_ip, username, "MFA not enrolled")
        response = RedirectResponse(url="/mfa", status_code=303)
    else:
        response = RedirectResponse(url="/dashboard", status_code=303)

    _set_cookie(response, _SESSION_COOKIE_NAME, session_id, httponly=True)
    if created_lock_cookie:
        _set_lock_cookie(response, lock_id)
    if created_browser_token:
        _set_browser_token_cookie(response, browser_token)
    return response


# ── OTP verification ───────────────────────────────────────────────────────


@app.get("/mfa", response_class=HTMLResponse)
async def mfa_page(request: Request):
    _, sess, redirect = _require_session(request)
    if redirect:
        return redirect
    if sess.get("authenticated"):
        return RedirectResponse(url="/dashboard", status_code=303)
    csrf_token = secrets.token_urlsafe(32)
    browser_token, created_browser_token = _get_or_create_browser_token(request)
    uses_email_otp = bool(sess.get("mfa_enroll_required"))
    response = templates.TemplateResponse(
        "mfa.html",
        {
            "request": request,
            "roundcube_url": ROUNDCUBE_URL,
            "csrf_token": csrf_token,
            "uses_email_otp": uses_email_otp,
            "page_title": "Two-Factor Authentication" if uses_email_otp else "Authenticator Verification",
            "page_subtitle": (
                "Enter the 6-digit code from your email to continue with first-time MFA setup."
                if uses_email_otp
                else "Enter the 6-digit code from your authenticator app."
            ),
        },
    )
    _set_cookie(response, "csrf_token", csrf_token, httponly=False)
    if created_browser_token:
        _set_browser_token_cookie(response, browser_token)
    return response


@app.post("/verify-otp")
async def verify_otp_endpoint(
    request: Request,
    otp: str = Form(...),
    csrf_token: str = Form(default=""),
):
    session_id = _get_cookie_value(request, _SESSION_COOKIE_NAME)
    sess = store.session_get(session_id) if session_id else None
    if not sess:
        raise HTTPException(status_code=401, detail="Invalid session")

    if sess.get("authenticated"):
        return RedirectResponse(url="/dashboard", status_code=303)

    lock_id, created_lock_cookie = _get_or_create_lock_id(request)
    blocked_seconds = _is_auth_blocked(lock_id, sess["username"])
    if blocked_seconds != 0:
        if blocked_seconds < 0:
            blocked_message = "Account login is locked. Contact admin to unlock this browser session."
        else:
            blocked_message = f"Too many failed attempts. Try again in {blocked_seconds} seconds."
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": blocked_message, "retry_url": "/"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    if not _csrf_ok(request, csrf_token):
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": "Invalid request.", "retry_url": "/mfa"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    if _is_rate_limited(f"otp:{session_id}"):
        response = templates.TemplateResponse(
            "error.html",
            {
                "request": request,
                "error": "Too many OTP attempts. Please start over.",
                "retry_url": "/",
            },
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    client_ip = _get_client_ip(request)
    browser_token, created_browser_token = _get_or_create_browser_token(request)
    clean_otp = (otp or "").strip()
    code_is_six_digits = clean_otp.isdigit() and len(clean_otp) == 6

    enrollment_required = bool(sess.get("mfa_enroll_required"))
    email_otp_ok = enrollment_required and code_is_six_digits and verify_otp(sess["username"], clean_otp)

    fingerprint = _browser_fingerprint(request, browser_token)
    totp_verified = False
    if not email_otp_ok and code_is_six_digits:
        ok, totp_data, err = await proxy_admin.verify_mfa_token(
            sess["username"], clean_otp, fingerprint, client_ip
        )
        logger.debug(
            "TOTP verify user=%s ok=%s data=%s err=%s",
            sess["username"], ok, totp_data, err,
        )
        totp_verified = ok and totp_data.get("valid", False)

    if not email_otp_ok and not totp_verified:
        failure_count = _record_auth_failure(lock_id, sess["username"])
        logger.warning(
            "event=otp_failed ip=%s username=%s lock_id=%s failures=%s",
            client_ip, sess["username"], lock_id, failure_count,
        )
        error_message = "Invalid or expired OTP code"
        if not enrollment_required and code_is_six_digits:
            error_message = "Authenticator code required. Email OTP is only used during first-time MFA enrollment."
        response = templates.TemplateResponse(
            "error.html",
            {"request": request, "error": error_message, "retry_url": "/mfa"},
        )
        if created_lock_cookie:
            _set_lock_cookie(response, lock_id)
        return response

    store.session_update(
        session_id,
        authenticated=True,
        browser_fingerprint=fingerprint,
    )
    if enrollment_required:
        _clear_auth_failures(lock_id, sess["username"])
        logger.info(
            "event=otp_verified_pending_enrollment ip=%s username=%s method=%s",
            client_ip, sess["username"], "totp" if totp_verified else "email",
        )
        return RedirectResponse(url="/enroll?mandatory=1", status_code=303)

    _clear_auth_failures(lock_id, sess["username"])
    logger.info(
        "event=otp_verified ip=%s username=%s method=%s",
        client_ip, sess["username"], "totp" if totp_verified else "email",
    )
    await proxy_admin.trust_browser(
        sess["username"],
        fingerprint,
        client_ip,
        request.headers.get("user-agent", ""),
        request.headers.get("accept-language", ""),
        browser_token,
    )
    response = RedirectResponse(url="/dashboard", status_code=303)
    if created_browser_token:
        _set_browser_token_cookie(response, browser_token)
    return response


# ── Dashboard ──────────────────────────────────────────────────────────────


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    session_id, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    browser_token, created_browser_token = _get_or_create_browser_token(request)

    username = sess.get("username", "")
    if not username:
        return RedirectResponse(url="/logout", status_code=303)

    mfa_verified, mfa_err = await _is_mfa_verified(username)
    if mfa_err:
        return templates.TemplateResponse(
            "error.html",
            {"request": request, "error": mfa_err, "retry_url": "/logout"},
        )
    if not mfa_verified:
        store.session_update(session_id, mfa_enroll_required=True)
        return RedirectResponse(url="/enroll?mandatory=1", status_code=303)
    store.session_update(session_id, mfa_enroll_required=False)

    client_ip = _get_client_ip(request)
    notice = request.query_params.get("notice", "")
    error = request.query_params.get("error", "")

    browsers, proxy_warning = [], ""
    browsers_ok, browsers_data, browsers_err = await proxy_admin.get_known_browsers(username)
    if browsers_ok:
        browsers = browsers_data if isinstance(browsers_data, list) else []
        if not isinstance(browsers_data, list) and not proxy_warning:
            proxy_warning = "Invalid browser data received from proxy"
    else:
        proxy_warning = browsers_err

    trusted_ips = []
    trusted_ok, trusted_data, trusted_err = await proxy_admin.get_trusted_ips(username)
    if trusted_ok:
        trusted_ips = trusted_data if isinstance(trusted_data, list) else []
        if not isinstance(trusted_data, list) and not proxy_warning:
            proxy_warning = "Invalid trusted IP data received from proxy"
    elif not proxy_warning:
        proxy_warning = trusted_err

    login_activity = []
    auth_ok, auth_logs, auth_err = await proxy_admin.get_auth_logs(limit=300)
    if auth_ok:
        if not isinstance(auth_logs, list):
            auth_logs = []
            if not proxy_warning:
                proxy_warning = "Invalid auth activity data received from proxy"
        for row in auth_logs:
            if not isinstance(row, dict):
                continue
            if row.get("username") != username:
                continue
            details_raw = row.get("details")
            details = {}
            if isinstance(details_raw, str) and details_raw:
                try:
                    details = json.loads(details_raw)
                except Exception:
                    details = {}
            elif isinstance(details_raw, dict):
                details = details_raw
            login_activity.append({
                "created_at": row.get("created_at"),
                "source_ip": row.get("source_ip"),
                "action": row.get("action"),
                "result": row.get("result"),
                "reason": details.get("reason", ""),
                "session_id": details.get("sessionId", ""),
            })
    elif not proxy_warning:
        proxy_warning = auth_err

    login_counts = {
        "allowed": sum(1 for entry in login_activity if entry.get("result") == "ALLOW"),
        "denied": sum(1 for entry in login_activity if entry.get("result") == "DENY"),
        "mfa_required": sum(
            1
            for entry in login_activity
            if entry.get("result") in ["MFA_REQUIRED", "MFA_ENROLLMENT_REQUIRED"]
        ),
        "total": len(login_activity),
    }

    mfa_enrolled = False
    mfa_ok, mfa_status, _ = await proxy_admin.get_mfa_status(username)
    if mfa_ok:
        mfa_enrolled = mfa_status.get("verified", False)

    for device in browsers:
        if not isinstance(device, dict):
            continue
        if not isinstance(device.get("browser_fingerprint"), str):
            device["browser_fingerprint"] = "unknown"
        if not isinstance(device.get("last_seen"), str):
            device["last_seen"] = "unknown"
        if device.get("source_ip") is None:
            device["source_ip"] = ""

    display_name = sess.get("display_name") or username
    user_dn = sess.get("user_dn") or "N/A"
    attrs = _normalize_user_attrs(sess.get("user_attrs"))
    if not attrs.get("department") or not attrs.get("ou") or not attrs.get("title") or not attrs.get("mail"):
        profile_ok, profile_data, _ = await proxy_admin.get_user_ldap_profile(username)
        if profile_ok and profile_data:
            refreshed_attrs = _normalize_user_attrs({
                "department": profile_data.get("department", ""),
                "ou": profile_data.get("ou", ""),
                "title": profile_data.get("title", ""),
                "mail": profile_data.get("mail", ""),
            })
            attrs = {
                **attrs,
                **{key: value for key, value in refreshed_attrs.items() if value},
            }
            display_name = profile_data.get("display_name", display_name) or display_name
            user_dn = profile_data.get("dn", user_dn) or user_dn
            store.session_update(
                session_id,
                display_name=display_name,
                user_dn=user_dn,
                user_attrs=attrs,
            )

    csrf_token = secrets.token_urlsafe(32)
    response = templates.TemplateResponse("success.html", {
        "request": request,
        "username": username,
        "current_ip": client_ip,
        "display_name": display_name,
        "user_dn": user_dn,
        "department": attrs.get("department", ""),
        "ou": attrs.get("ou", ""),
        "title": attrs.get("title", ""),
        "user_mail": attrs.get("mail", ""),
        "browsers": browsers,
        "trusted_ips": trusted_ips,
        "login_activity": login_activity[:80],
        "login_counts": login_counts,
        "mfa_enrolled": mfa_enrolled,
        "dashboard_notice": notice,
        "dashboard_error": error,
        "proxy_warning": proxy_warning,
        "trusted_ip_pending": store.trusted_ip_get(session_id),
        "csrf_token": csrf_token,
    })
    _set_cookie(response, "csrf_token", csrf_token, httponly=False)
    if created_browser_token:
        _set_browser_token_cookie(response, browser_token)
    return response


# ── Trusted IP self-service ────────────────────────────────────────────────


@app.post("/dashboard/trusted-ip/request")
async def trusted_ip_request_code(
    request: Request,
    ip_cidr: str = Form(...),
    label: str = Form(default=""),
    csrf_token: str = Form(default=""),
):
    session_id, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not _csrf_ok(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=Invalid+request", status_code=303)

    username = sess["username"]
    try:
        normalized_ip = _validate_ip_or_cidr(ip_cidr)
    except ValueError as exc:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(str(exc))}", status_code=303)

    code = f"{secrets.randbelow(1_000_000):06d}"
    store.trusted_ip_create(
        session_id,
        username=username,
        ip_cidr=normalized_ip,
        label=label.strip(),
        code=code,
    )

    sent = await send_otp_email(await _user_email_for_verification(username), code, username)
    if not sent:
        return RedirectResponse(url="/dashboard?error=Failed+to+send+verification+code", status_code=303)
    return RedirectResponse(url="/dashboard?notice=Verification+code+sent+to+your+email", status_code=303)


@app.post("/dashboard/trusted-ip/verify-email")
async def trusted_ip_verify_email_code(
    request: Request,
    email_code: str = Form(...),
    csrf_token: str = Form(default=""),
):
    session_id, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not _csrf_ok(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=Invalid+request", status_code=303)

    pending = store.trusted_ip_get(session_id)
    if not pending or pending.get("username") != sess["username"]:
        store.trusted_ip_delete(session_id)
        return RedirectResponse(url="/dashboard?error=Click+Add+Trusted+IP+first", status_code=303)

    ok, err = store.trusted_ip_verify_email(session_id, (email_code or "").strip())
    if ok:
        return RedirectResponse(url="/dashboard?notice=Email+code+verified.+Now+enter+authenticator+code", status_code=303)

    error_messages = {
        "expired": "Verification code expired",
        "too-many": "Too many verification attempts",
        "bad-code": "Invalid email verification code",
        "no-pending": "Verification state expired",
    }
    return RedirectResponse(
        url=f"/dashboard?error={quote_plus(error_messages.get(err, 'Verification failed'))}",
        status_code=303,
    )


@app.post("/dashboard/trusted-ip/add")
async def trusted_ip_add(
    request: Request,
    authenticator_code: str = Form(...),
    csrf_token: str = Form(default=""),
):
    session_id, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not _csrf_ok(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=Invalid+request", status_code=303)

    pending = store.trusted_ip_get(session_id)
    if not pending or pending.get("username") != sess["username"]:
        store.trusted_ip_delete(session_id)
        return RedirectResponse(url="/dashboard?error=Verification+state+expired", status_code=303)

    if int(time.time()) > int(pending["expires_at_ts"]):
        store.trusted_ip_delete(session_id)
        return RedirectResponse(url="/dashboard?error=Verification+code+expired", status_code=303)

    if not pending.get("email_verified"):
        return RedirectResponse(url="/dashboard?error=Verify+email+code+first", status_code=303)

    normalized_ip = (pending.get("ip_cidr") or "").strip()
    if not normalized_ip:
        store.trusted_ip_delete(session_id)
        return RedirectResponse(url="/dashboard?error=Verification+state+expired", status_code=303)

    totp = (authenticator_code or "").strip()
    if not totp.isdigit() or len(totp) != 6:
        return RedirectResponse(url="/dashboard?error=Authenticator+code+must+be+6+digits", status_code=303)

    fingerprint = sess.get("browser_fingerprint") or _browser_fingerprint(request)
    verify_ok, verify_data, verify_err = await proxy_admin.verify_mfa_token(
        sess["username"], totp, fingerprint, _get_client_ip(request)
    )
    if not verify_ok or not verify_data.get("valid"):
        reason = verify_data.get("reason", verify_err) if verify_ok else verify_err
        return RedirectResponse(
            url=f"/dashboard?error={quote_plus('Invalid authenticator code: ' + reason)}",
            status_code=303,
        )

    final_label = (pending.get("label") or "").strip() or f"Self-service by {sess['username']}"
    add_ok, add_err = await proxy_admin.add_trusted_ip(normalized_ip, final_label, username=sess["username"])
    if not add_ok:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(add_err)}", status_code=303)

    store.trusted_ip_delete(session_id)
    return RedirectResponse(url="/dashboard?notice=Trusted+IP+added+successfully", status_code=303)


@app.post("/dashboard/trusted-ip/{entry_id}/remove")
async def remove_trusted_ip(
    request: Request,
    entry_id: int,
    csrf_token: str = Form(default=""),
):
    _, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not _csrf_ok(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=Invalid+request", status_code=303)

    username = sess["username"]
    trusted_ok, trusted_ips, trusted_err = await proxy_admin.get_trusted_ips(username)
    if not trusted_ok:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(trusted_err)}", status_code=303)
    if not any(t.get("id") == entry_id and t.get("username") == username for t in trusted_ips):
        return RedirectResponse(url="/dashboard?error=Trusted+IP+entry+not+found", status_code=303)

    remove_ok, remove_err = await proxy_admin.remove_trusted_ip(entry_id)
    if not remove_ok:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(remove_err)}", status_code=303)
    return RedirectResponse(url="/dashboard?notice=Trusted+IP+removed", status_code=303)


# ── Admin unlock (browser-cookie lockout) ──────────────────────────────────


@app.get("/admin/locked")
async def admin_list_locked(x_admin_unlock_secret: str = Header(default="")):
    if not ADMIN_UNLOCK_SECRET or not hmac.compare_digest(x_admin_unlock_secret, ADMIN_UNLOCK_SECRET):
        raise HTTPException(status_code=403, detail="Invalid unlock secret")
    return {"success": True, "data": store.list_blocked()}


@app.post("/admin/unlock")
async def admin_unlock(
    lock_id: str = Form(...),
    username: str = Form(default=""),
    x_admin_unlock_secret: str = Header(default=""),
):
    if not ADMIN_UNLOCK_SECRET or not hmac.compare_digest(x_admin_unlock_secret, ADMIN_UNLOCK_SECRET):
        raise HTTPException(status_code=403, detail="Invalid unlock secret")
    _clear_auth_failures(lock_id, username)
    logger.info("event=admin_unlock lock_id=%s username=%s", lock_id, _normalize_username(username))
    return {"success": True, "message": "Unlocked"}


# ── Known browser revocation ───────────────────────────────────────────────


@app.post("/dashboard/browser/{device_id}/remove")
async def remove_known_browser(
    request: Request,
    device_id: int,
    csrf_token: str = Form(default=""),
):
    _, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not _csrf_ok(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=Invalid+request", status_code=303)

    username = sess["username"]
    browsers_ok, browsers, browsers_err = await proxy_admin.get_known_browsers(username)
    if not browsers_ok:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(browsers_err)}", status_code=303)
    if not any(d.get("id") == device_id and d.get("username") == username for d in browsers):
        return RedirectResponse(url="/dashboard?error=Browser not found", status_code=303)

    delete_ok, delete_err = await proxy_admin.remove_known_browser(device_id)
    if not delete_ok:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(delete_err)}", status_code=303)
    return RedirectResponse(url="/dashboard?notice=Browser trust removed", status_code=303)


# ── MFA self-service enrollment ────────────────────────────────────────────


@app.get("/enroll", response_class=HTMLResponse)
async def enroll_page(request: Request):
    _, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect

    mfa_verified, mfa_err = await _is_mfa_verified(sess["username"])
    if mfa_err:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(mfa_err)}", status_code=303)
    if mfa_verified:
        store.session_update(_get_cookie_value(request, _SESSION_COOKIE_NAME), mfa_enroll_required=False)
        return RedirectResponse(url="/dashboard?notice=MFA+is+already+configured", status_code=303)

    logger.info(
        "event=mfa_enrollment_started ip=%s username=%s mandatory=%s",
        _get_client_ip(request),
        sess["username"],
        "1" if request.query_params.get("mandatory") else "0",
    )
    ok, data, err = await proxy_admin.start_enrollment(sess["username"])
    if not ok:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(err)}", status_code=303)

    csrf_token = secrets.token_urlsafe(32)
    response = templates.TemplateResponse("mfa_enroll.html", {
        "request": request,
        "username": sess["username"],
        "qr_data_url": data.get("qrDataUrl", ""),
        "secret": data.get("secret", ""),
        "csrf_token": csrf_token,
    })
    _set_cookie(response, "csrf_token", csrf_token, httponly=False)
    return response


@app.post("/enroll/verify")
async def enroll_verify(
    request: Request,
    token: str = Form(...),
    csrf_token: str = Form(default=""),
):
    session_id, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not _csrf_ok(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=Invalid+request", status_code=303)

    fingerprint = sess.get("browser_fingerprint") or _browser_fingerprint(request)
    client_ip = _get_client_ip(request)

    ok, data, err = await proxy_admin.verify_enrollment(sess["username"], token, fingerprint, client_ip)
    if not ok or not data.get("valid"):
        reason = data.get("reason", err) if ok else err
        return templates.TemplateResponse("mfa_enroll.html", {
            "request": request,
            "username": sess["username"],
            "qr_data_url": "",
            "secret": "",
            "error": f"Invalid code: {reason}. Please start enrollment again.",
            "csrf_token": csrf_token,
        })

    store.session_update(session_id, mfa_enroll_required=False)
    logger.info(
        "event=mfa_enrollment_completed ip=%s username=%s",
        client_ip,
        sess["username"],
    )
    return RedirectResponse(url="/dashboard?notice=MFA+set+up+successfully", status_code=303)


# ── MFA change flow ────────────────────────────────────────────────────────


@app.post("/dashboard/mfa/change/request")
async def mfa_change_request(
    request: Request,
    email: str = Form(...),
    csrf_token: str = Form(default=""),
):
    session_id, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not _csrf_ok(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=Invalid+request", status_code=303)

    normalized_email, email_err = _normalize_verification_email(email, sess["username"])
    if email_err:
        return RedirectResponse(url=f"/dashboard?error={quote_plus(email_err)}", status_code=303)

    await proxy_admin.set_user_email(sess["username"], normalized_email)

    code = f"{secrets.randbelow(1_000_000):06d}"
    store.mfa_change_create(session_id, sess["username"], code)

    sent = await send_otp_email(normalized_email, code, sess["username"])
    if not sent:
        return RedirectResponse(url="/dashboard?error=Failed+to+send+email+code", status_code=303)
    return RedirectResponse(url="/mfa-change", status_code=303)


@app.get("/mfa-change", response_class=HTMLResponse)
async def mfa_change_page(request: Request):
    session_id, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not store.mfa_change_get(session_id):
        return RedirectResponse(url="/dashboard?error=No+pending+MFA+change+request", status_code=303)

    csrf_token = secrets.token_urlsafe(32)
    response = templates.TemplateResponse("mfa_change.html", {
        "request": request,
        "username": sess["username"],
        "csrf_token": csrf_token,
    })
    _set_cookie(response, "csrf_token", csrf_token, httponly=False)
    return response


@app.post("/mfa-change/verify")
async def mfa_change_verify(
    request: Request,
    code: str = Form(...),
    csrf_token: str = Form(default=""),
):
    session_id, sess, redirect = _require_session(request, require_auth=True, redirect_to_mfa=True)
    if redirect:
        return redirect
    if not _csrf_ok(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=Invalid+request", status_code=303)

    ok, err = store.mfa_change_verify(session_id, (code or "").strip())
    if ok:
        await proxy_admin.remove_mfa_enrollment(sess["username"])
        return RedirectResponse(
            url="/enroll?notice=Old+MFA+removed.+Please+set+up+a+new+authenticator.",
            status_code=303,
        )

    if err == "expired":
        return RedirectResponse(
            url="/dashboard?error=Code+expired.+Please+request+a+new+one.",
            status_code=303,
        )
    if err == "no-pending":
        return RedirectResponse(
            url="/dashboard?error=No+pending+MFA+change",
            status_code=303,
        )
    return templates.TemplateResponse("mfa_change.html", {
        "request": request,
        "username": sess["username"],
        "error": "Wrong code. Please try again.",
        "csrf_token": csrf_token,
    })


# ── Logout ─────────────────────────────────────────────────────────────────


@app.get("/logout")
async def logout(request: Request):
    session_id = _get_cookie_value(request, _SESSION_COOKIE_NAME)
    if session_id:
        store.session_delete(session_id)

    response = RedirectResponse(url="/")
    response.delete_cookie(_SESSION_COOKIE_NAME)
    response.delete_cookie(_LOCK_COOKIE_NAME)
    return response


# ── Lifecycle ──────────────────────────────────────────────────────────────


@app.on_event("startup")
async def startup_event():
    cfg.validate()
    init_client_db()

    async def cleanup_task():
        while True:
            await asyncio.sleep(60)
            try:
                store.session_purge_expired()
            except Exception:
                logger.exception("cleanup_task failed")

    asyncio.create_task(cleanup_task())


@app.on_event("shutdown")
async def shutdown_event():
    try:
        await proxy_admin.aclose()
    except Exception:
        logger.exception("Failed to close proxy_admin client")


if __name__ == "__main__":
    # See LDAP-Proxy/app/main.py for the rationale — production starts the
    # app via the Docker entrypoint, dev should use the supplied runners
    # under scripts/dev/. Self-running with reload on Windows leaks file
    # handles + multiprocessing pipes when the app writes to its own DB or
    # log dir.
    raise SystemExit(
        "Run via uvicorn directly:\n"
        "  uvicorn app.main:app --host 0.0.0.0 --port 8000\n"
        "or use scripts/dev/run-client.ps1 / .sh for the dev workflow."
    )
