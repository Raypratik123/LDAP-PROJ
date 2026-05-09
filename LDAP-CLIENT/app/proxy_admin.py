"""Client for the LDAP-Proxy admin API.

Almost every call from the FastAPI portal happens inside an ``async`` request
handler, so the public API exposes coroutine functions that share a single
``httpx.AsyncClient`` (with HTTP keep-alive) for the life of the process.

A small synchronous fallback is provided for the audit-log handler — Python's
``logging.Handler.emit`` is required to be synchronous, and we don't want to
block the event loop chasing the proxy from inside a log emission.
"""

from __future__ import annotations

import json
import logging
from urllib import error, parse, request

import httpx

from app.config import PROXY_ADMIN_API_URL, PROXY_ADMIN_SECRET

logger = logging.getLogger(__name__)

_TIMEOUT_SECONDS = 5.0
_AUDIT_TIMEOUT_SECONDS = 2.0  # logging path: never block more than ~2s


# ── Shared async client (lazy, per-process) ────────────────────────────────

_async_client: httpx.AsyncClient | None = None


def _build_url(path: str) -> str:
    return f"{PROXY_ADMIN_API_URL.rstrip('/')}/{path.lstrip('/')}"


def _auth_headers() -> dict[str, str]:
    return {
        "Authorization": f"Bearer {PROXY_ADMIN_SECRET}",
        "Accept": "application/json",
    }


async def _get_async_client() -> httpx.AsyncClient:
    """Return the shared async HTTP client, creating it on first use."""
    global _async_client
    if _async_client is None or _async_client.is_closed:
        _async_client = httpx.AsyncClient(
            timeout=httpx.Timeout(_TIMEOUT_SECONDS),
            headers=_auth_headers(),
        )
    return _async_client


async def aclose() -> None:
    """Close the shared async client. Wire into FastAPI shutdown."""
    global _async_client
    if _async_client is not None and not _async_client.is_closed:
        try:
            await _async_client.aclose()
        finally:
            _async_client = None


async def _arequest_json(
    method: str, path: str, payload: dict | None = None
) -> tuple[bool, dict, str]:
    if not PROXY_ADMIN_SECRET:
        return False, {}, "Proxy admin secret is not configured"

    client = await _get_async_client()
    try:
        resp = await client.request(method, _build_url(path), json=payload)
    except httpx.HTTPError as exc:
        return False, {}, f"Proxy API request failed: {exc}"

    if resp.is_success:
        try:
            data = resp.json() if resp.content else {}
        except json.JSONDecodeError:
            data = {}
        return True, data, ""

    try:
        detail = resp.json()
    except json.JSONDecodeError:
        return False, {}, f"Proxy API error: HTTP {resp.status_code}"
    error_text = ""
    if isinstance(detail, dict):
        error_text = str(detail.get("detail") or "")
    if not error_text:
        error_text = f"HTTP {resp.status_code}"
    return False, detail if isinstance(detail, dict) else {}, f"Proxy API error: {error_text}"


def _request_json_sync(
    method: str, path: str, payload: dict | None = None
) -> tuple[bool, dict, str]:
    """Synchronous fallback for the audit-log handler only."""
    if not PROXY_ADMIN_SECRET:
        return False, {}, "Proxy admin secret is not configured"

    headers = _auth_headers()
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = request.Request(_build_url(path), data=body, headers=headers, method=method)  # noqa: S310 - URL is configured admin endpoint, never user-supplied
    try:
        with request.urlopen(req, timeout=_AUDIT_TIMEOUT_SECONDS) as resp:  # noqa: S310 - same as above
            raw = resp.read().decode("utf-8")
            data = json.loads(raw) if raw else {}
            return True, data, ""
    except error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8"))
            error_text = detail.get("detail") if isinstance(detail, dict) else ""
            if not error_text:
                error_text = f"HTTP {exc.code}"
            return False, detail, f"Proxy API error: {error_text}"
        except Exception:
            return False, {}, f"Proxy API error: HTTP {exc.code}"
    except Exception as exc:
        return False, {}, f"Proxy API request failed: {exc}"


# ── Health probes ──────────────────────────────────────────────────────────


async def health_check() -> tuple[bool, dict, str]:
    """Light-weight reachability check for the proxy admin API.

    Uses the unauthenticated ``/healthz`` endpoint so the readiness probe in
    the client never requires a configured secret to succeed.
    """
    try:
        client = await _get_async_client()
        resp = await client.get(_build_url("healthz"))
    except httpx.HTTPError as exc:
        return False, {}, f"Proxy admin unreachable: {exc}"
    if resp.is_success:
        try:
            return True, resp.json() if resp.content else {}, ""
        except json.JSONDecodeError:
            return True, {}, ""
    return False, {}, f"Proxy admin returned HTTP {resp.status_code}"


# ── MFA enrollment ─────────────────────────────────────────────────────────


async def start_enrollment(username: str) -> tuple[bool, dict, str]:
    ok, data, err = await _arequest_json("POST", "mfa/enroll", {"username": username})
    if not ok:
        return False, {}, err
    return True, data.get("data", {}), ""


async def verify_enrollment(
    username: str, token: str, browser_fingerprint: str, source_ip: str
) -> tuple[bool, dict, str]:
    payload = {
        "username": username,
        "token": token,
        "browser_fingerprint": browser_fingerprint,
        "source_ip": source_ip,
    }
    ok, data, err = await _arequest_json("POST", "mfa/verify", payload)
    if not ok:
        return False, {}, err
    return True, data.get("data", {}), ""


async def verify_mfa_token(
    username: str, token: str, browser_fingerprint: str, source_ip: str
) -> tuple[bool, dict, str]:
    return await verify_enrollment(username, token, browser_fingerprint, source_ip)


async def get_mfa_status(username: str) -> tuple[bool, dict, str]:
    ok, data, err = await _arequest_json("GET", f"mfa/status/{parse.quote(username)}")
    if not ok:
        return False, {}, err
    return True, data.get("data", {}), ""


async def remove_mfa_enrollment(username: str) -> tuple[bool, str]:
    ok, _, err = await _arequest_json(
        "DELETE", f"mfa/enrollments/{parse.quote(username)}"
    )
    return ok, err


# ── User email ─────────────────────────────────────────────────────────────


async def set_user_email(username: str, email: str) -> tuple[bool, str]:
    ok, _, err = await _arequest_json(
        "POST", "user/email", {"username": username, "email": email}
    )
    return ok, err


async def get_user_email(username: str) -> tuple[bool, str, str]:
    ok, data, err = await _arequest_json("GET", f"user/email/{parse.quote(username)}")
    if not ok:
        return False, "", err
    return True, data.get("data", {}).get("email", ""), ""


# ── Browser trust ──────────────────────────────────────────────────────────


async def trust_browser(
    username: str,
    browser_fingerprint: str,
    source_ip: str = "",
    user_agent: str = "",
    accept_language: str = "",
    browser_token: str = "",
) -> tuple[bool, str]:
    payload = {
        "username": username,
        "browser_fingerprint": browser_fingerprint,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "accept_language": accept_language,
        "browser_token": browser_token,
    }
    ok, _, err = await _arequest_json("POST", "browsers/trust", payload)
    return ok, err


async def is_browser_known(username: str, browser_fingerprint: str) -> bool:
    ok, data, _ = await _arequest_json(
        "GET",
        f"browsers/check/{parse.quote(username)}/{parse.quote(browser_fingerprint)}",
    )
    if not ok:
        return False
    return data.get("data", {}).get("known", False)


async def get_known_browsers(
    username: str, limit: int = 100
) -> tuple[bool, list[dict], str]:
    query = parse.urlencode({"username": username, "limit": limit})
    ok, data, err = await _arequest_json("GET", f"browsers?{query}")
    if not ok:
        return False, [], err
    return True, data.get("data", []), ""


async def remove_known_browser(device_id: int) -> tuple[bool, str]:
    ok, _, err = await _arequest_json("DELETE", f"browsers/{device_id}")
    return ok, err


# ── Auth logs ──────────────────────────────────────────────────────────────


async def get_auth_logs(limit: int = 200) -> tuple[bool, list[dict], str]:
    query = parse.urlencode({"limit": limit})
    ok, data, err = await _arequest_json("GET", f"auth/logs?{query}")
    if not ok:
        return False, [], err
    return True, data.get("data", []), ""


def ingest_auth_log_sync(
    action: str,
    result: str,
    username: str = "",
    source_ip: str = "",
    details: dict | None = None,
) -> tuple[bool, str]:
    """Synchronous audit-log forwarder. Used **only** by the logging handler.

    Best-effort: never raises; bounded by ``_AUDIT_TIMEOUT_SECONDS``.
    """
    payload = {
        "username": username,
        "source_ip": source_ip,
        "action": action,
        "result": result,
        "details": details or {},
    }
    ok, _, err = _request_json_sync("POST", "auth/logs/ingest", payload)
    return ok, err


# ── Trusted IPs ────────────────────────────────────────────────────────────


async def add_trusted_ip(
    ip_cidr: str,
    label: str = "",
    expires_at: str | None = None,
    username: str | None = None,
) -> tuple[bool, str]:
    payload: dict = {"ip_cidr": ip_cidr, "label": label, "expires_at": expires_at}
    if username:
        payload["username"] = username
    ok, _, err = await _arequest_json("POST", "trusted-ips", payload)
    return ok, err


async def get_trusted_ips(
    username: str | None = None,
) -> tuple[bool, list[dict], str]:
    query = f"?username={parse.quote(username)}" if username else ""
    ok, data, err = await _arequest_json("GET", f"trusted-ips{query}")
    if not ok:
        return False, [], err
    return True, data.get("data", []), ""


async def remove_trusted_ip(entry_id: int) -> tuple[bool, str]:
    ok, _, err = await _arequest_json("DELETE", f"trusted-ips/{entry_id}")
    return ok, err


async def check_trusted_ip(
    ip: str, username: str | None = None
) -> tuple[bool, dict, str]:
    query = f"?username={parse.quote(username)}" if username else ""
    ok, data, err = await _arequest_json(
        "GET", f"trusted-ips/check/{parse.quote(ip)}{query}"
    )
    if not ok:
        return False, {}, err
    return True, data.get("data", {}), ""


# ── LDAP user profile ──────────────────────────────────────────────────────


async def get_user_ldap_profile(username: str) -> tuple[bool, dict, str]:
    """Fetch LDAP directory attributes for a user via the proxy admin API.

    Returns (ok, attrs_dict, error_message). On failure returns (False, {}, error)
    — callers should treat this as best-effort and fall back to defaults.
    """
    ok, data, err = await _arequest_json(
        "GET", f"users/{parse.quote(username)}/profile"
    )
    if not ok:
        return False, {}, err
    return True, data.get("data", {}), ""


def get_user_ldap_profile_sync(username: str) -> tuple[bool, dict, str]:
    """Synchronous version of ``get_user_ldap_profile``.

    Used by code paths that cannot be async (or that already run in a thread),
    such as LDAP bind helpers that may need a DN lookup when anonymous binds
    are not permitted by the LDAP proxy.
    """
    ok, data, err = _request_json_sync(
        "GET", f"users/{parse.quote(username)}/profile"
    )
    if not ok:
        return False, {}, err
    return True, data.get("data", {}), ""
