"""Persistent state replacements for the LDAP-CLIENT in-memory dicts.

Everything that previously lived in process-local Python dicts (sessions,
OTPs, rate limits, lockouts, pending tickets) is now backed by SQLite so it
survives restarts and is consistent across requests.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import time

from app.config import (
    AUTH_FAILURE_BLOCK_MINUTES,
    AUTH_FAILURE_MAX_ATTEMPTS,
    AUTH_FAILURE_WINDOW_MINUTES,
    AUTH_LOCK_REQUIRES_ADMIN_UNLOCK,
    OTP_TTL_SECONDS,
    RATE_LIMIT_PER_MINUTE,
    SESSION_TTL_HOURS,
)
from app.db.database import get_db

logger = logging.getLogger(__name__)

# Serialize read-modify-write patterns across asyncio tasks. SQLite handles
# write atomicity itself but we want our compound counters to stay consistent.
_lock = threading.Lock()

_RATE_WINDOW = 60
_LOCK_SCOPE_SEPARATOR = "::"


def _hash(value: str) -> str:
    """Stable hash for storing OTPs / verification codes (we never need plaintext back)."""
    return hashlib.sha256(value.encode()).hexdigest()


# ── Web sessions ────────────────────────────────────────────────────────────

def session_create(
    session_id: str,
    *,
    username: str,
    display_name: str,
    user_dn: str,
    user_attrs: dict,
    authenticated: bool,
    login_method: str,
    browser_fingerprint: str,
    mfa_enroll_required: bool = False,
) -> None:
    db = get_db()
    now = int(time.time())
    expires = now + SESSION_TTL_HOURS * 3600
    db.execute(
        """
        INSERT OR REPLACE INTO web_sessions (
            id, username, display_name, user_dn, user_attrs_json,
            authenticated, login_method, browser_fingerprint,
            mfa_enroll_required, created_at_ts, expires_at_ts
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            session_id,
            username,
            display_name or username,
            user_dn or "",
            json.dumps(user_attrs or {}),
            1 if authenticated else 0,
            login_method,
            browser_fingerprint or "",
            1 if mfa_enroll_required else 0,
            now,
            expires,
        ),
    )


def session_get(session_id: str) -> dict | None:
    if not session_id:
        return None
    db = get_db()
    row = db.execute(
        "SELECT * FROM web_sessions WHERE id = ? AND expires_at_ts > ?",
        (session_id, int(time.time())),
    ).fetchone()
    if not row:
        return None
    try:
        attrs = json.loads(row["user_attrs_json"] or "{}")
    except json.JSONDecodeError:
        attrs = {}
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "user_dn": row["user_dn"],
        "user_attrs": attrs,
        "authenticated": bool(row["authenticated"]),
        "login_method": row["login_method"],
        "browser_fingerprint": row["browser_fingerprint"],
        "mfa_enroll_required": bool(row["mfa_enroll_required"]),
    }


def session_update(session_id: str, **fields) -> None:
    """Update mutable session fields (authenticated, browser_fingerprint, mfa_enroll_required, user_attrs)."""
    if not session_id:
        return
    db = get_db()
    cols = []
    params = []
    field_map = {
        "authenticated": ("authenticated", lambda v: 1 if v else 0),
        "browser_fingerprint": ("browser_fingerprint", str),
        "mfa_enroll_required": ("mfa_enroll_required", lambda v: 1 if v else 0),
        "display_name": ("display_name", str),
        "user_dn": ("user_dn", str),
        "user_attrs": ("user_attrs_json", lambda v: json.dumps(v or {})),
    }
    for key, value in fields.items():
        if key not in field_map:
            continue
        col, conv = field_map[key]
        cols.append(f"{col} = ?")
        params.append(conv(value))
    if not cols:
        return
    params.append(session_id)
    # ``cols`` is built from the closed ``field_map`` above, so there is no
    # user-controlled string interpolation here — only column = ? placeholders.
    sql = f"UPDATE web_sessions SET {', '.join(cols)} WHERE id = ?"  # noqa: S608 - controlled column allow-list
    db.execute(sql, params)


def session_delete(session_id: str) -> None:
    if not session_id:
        return
    db = get_db()
    db.execute("DELETE FROM web_sessions WHERE id = ?", (session_id,))
    db.execute("DELETE FROM mfa_change_pending WHERE session_id = ?", (session_id,))
    db.execute("DELETE FROM trusted_ip_pending WHERE session_id = ?", (session_id,))


def session_purge_expired() -> int:
    db = get_db()
    now = int(time.time())
    cur = db.execute("DELETE FROM web_sessions WHERE expires_at_ts <= ?", (now,))
    db.execute("DELETE FROM mfa_change_pending WHERE expires_at_ts <= ?", (now,))
    db.execute("DELETE FROM trusted_ip_pending WHERE expires_at_ts <= ?", (now,))
    db.execute("DELETE FROM otp_codes WHERE expires_at_ts <= ?", (now,))
    db.execute("DELETE FROM rate_attempts WHERE attempted_at_ts < ?", (now - 3600,))
    return cur.rowcount


# ── Email OTP for password login ────────────────────────────────────────────

def otp_store(username: str, code: str) -> None:
    db = get_db()
    now = int(time.time())
    db.execute(
        "INSERT OR REPLACE INTO otp_codes (username, code_hash, expires_at_ts, used, created_at_ts) "
        "VALUES (?, ?, ?, 0, ?)",
        (username, _hash(code), now + OTP_TTL_SECONDS, now),
    )


def otp_verify(username: str, code: str) -> bool:
    db = get_db()
    now = int(time.time())
    with _lock:
        row = db.execute(
            "SELECT * FROM otp_codes WHERE username = ? AND used = 0 AND expires_at_ts > ?",
            (username, now),
        ).fetchone()
        if not row:
            return False
        if not hmac.compare_digest(row["code_hash"], _hash(code)):
            return False
        db.execute("DELETE FROM otp_codes WHERE username = ?", (username,))
        return True


# ── MFA-change pending tickets ──────────────────────────────────────────────

def mfa_change_create(session_id: str, username: str, code: str) -> None:
    db = get_db()
    db.execute(
        "INSERT OR REPLACE INTO mfa_change_pending (session_id, username, code_hash, expires_at_ts) "
        "VALUES (?, ?, ?, ?)",
        (session_id, username, _hash(code), int(time.time()) + OTP_TTL_SECONDS),
    )


def mfa_change_get(session_id: str) -> dict | None:
    if not session_id:
        return None
    db = get_db()
    row = db.execute(
        "SELECT * FROM mfa_change_pending WHERE session_id = ?",
        (session_id,),
    ).fetchone()
    return dict(row) if row else None


def mfa_change_verify(session_id: str, code: str) -> tuple[bool, str]:
    """Returns (ok, error_message)."""
    db = get_db()
    pending = mfa_change_get(session_id)
    if not pending:
        return False, "no-pending"
    if int(time.time()) > int(pending["expires_at_ts"]):
        db.execute("DELETE FROM mfa_change_pending WHERE session_id = ?", (session_id,))
        return False, "expired"
    if not hmac.compare_digest(pending["code_hash"], _hash(code)):
        return False, "bad-code"
    db.execute("DELETE FROM mfa_change_pending WHERE session_id = ?", (session_id,))
    return True, ""


def mfa_change_delete(session_id: str) -> None:
    db = get_db()
    db.execute("DELETE FROM mfa_change_pending WHERE session_id = ?", (session_id,))


# ── Trusted IP pending self-service ─────────────────────────────────────────

def trusted_ip_create(
    session_id: str,
    *,
    username: str,
    ip_cidr: str,
    label: str,
    code: str,
) -> None:
    db = get_db()
    db.execute(
        """
        INSERT OR REPLACE INTO trusted_ip_pending (
            session_id, username, ip_cidr, label, code_hash,
            expires_at_ts, attempts, email_verified
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 0)
        """,
        (
            session_id,
            username,
            ip_cidr,
            label,
            _hash(code),
            int(time.time()) + OTP_TTL_SECONDS,
        ),
    )


def trusted_ip_get(session_id: str) -> dict | None:
    if not session_id:
        return None
    db = get_db()
    row = db.execute(
        "SELECT * FROM trusted_ip_pending WHERE session_id = ?",
        (session_id,),
    ).fetchone()
    if not row:
        return None
    out = dict(row)
    out["email_verified"] = bool(out["email_verified"])
    return out


def trusted_ip_verify_email(session_id: str, code: str) -> tuple[bool, str]:
    """Returns (ok, error_message)."""
    db = get_db()
    with _lock:
        pending = trusted_ip_get(session_id)
        if not pending:
            return False, "no-pending"
        if int(time.time()) > int(pending["expires_at_ts"]):
            db.execute("DELETE FROM trusted_ip_pending WHERE session_id = ?", (session_id,))
            return False, "expired"
        attempts = int(pending["attempts"]) + 1
        if attempts > 5:
            db.execute("DELETE FROM trusted_ip_pending WHERE session_id = ?", (session_id,))
            return False, "too-many"
        db.execute(
            "UPDATE trusted_ip_pending SET attempts = ? WHERE session_id = ?",
            (attempts, session_id),
        )
        if not hmac.compare_digest(pending["code_hash"], _hash(code)):
            return False, "bad-code"
        db.execute(
            "UPDATE trusted_ip_pending SET email_verified = 1 WHERE session_id = ?",
            (session_id,),
        )
        return True, ""


def trusted_ip_delete(session_id: str) -> None:
    db = get_db()
    db.execute("DELETE FROM trusted_ip_pending WHERE session_id = ?", (session_id,))


# ── Per-key rate limiter ────────────────────────────────────────────────────

def rate_limited(key: str, *, limit: int | None = None, window: int = _RATE_WINDOW) -> bool:
    if limit is None:
        limit = RATE_LIMIT_PER_MINUTE
    db = get_db()
    now = int(time.time())
    with _lock:
        db.execute(
            "DELETE FROM rate_attempts WHERE bucket = ? AND attempted_at_ts < ?",
            (key, now - window),
        )
        count = db.execute(
            "SELECT COUNT(*) AS cnt FROM rate_attempts WHERE bucket = ?",
            (key,),
        ).fetchone()["cnt"]
        if count >= limit:
            return True
        db.execute(
            "INSERT INTO rate_attempts (bucket, attempted_at_ts) VALUES (?, ?)",
            (key, now),
        )
        return False


# ── Auth-failure lockout ────────────────────────────────────────────────────

def _normalize_username(username: str) -> str:
    return (username or "").strip().lower()


def lock_scope(lock_id: str, username: str) -> str:
    return f"{lock_id}{_LOCK_SCOPE_SEPARATOR}{_normalize_username(username)}"


def auth_blocked_seconds(lock_id: str, username: str) -> int:
    """Returns -1 if admin-locked, >0 with remaining seconds, 0 if not blocked."""
    db = get_db()
    scope = lock_scope(lock_id, username)
    row = db.execute(
        "SELECT * FROM auth_blocked WHERE scope = ?", (scope,)
    ).fetchone()
    if not row:
        return 0
    if row["admin_locked"]:
        return -1
    remaining = int(row["blocked_until_ts"]) - int(time.time())
    if remaining <= 0:
        db.execute("DELETE FROM auth_blocked WHERE scope = ?", (scope,))
        db.execute("DELETE FROM auth_failures WHERE scope = ?", (scope,))
        return 0
    return remaining


def record_auth_failure(lock_id: str, username: str) -> int:
    db = get_db()
    scope = lock_scope(lock_id, username)
    now = int(time.time())
    window = AUTH_FAILURE_WINDOW_MINUTES * 60

    with _lock:
        row = db.execute(
            "SELECT * FROM auth_failures WHERE scope = ?", (scope,)
        ).fetchone()
        if row and now - int(row["first_fail_ts"]) <= window:
            count = int(row["fail_count"]) + 1
            db.execute(
                "UPDATE auth_failures SET fail_count = ?, last_fail_ts = ? WHERE scope = ?",
                (count, now, scope),
            )
        else:
            count = 1
            db.execute(
                "INSERT OR REPLACE INTO auth_failures (scope, fail_count, first_fail_ts, last_fail_ts) "
                "VALUES (?, ?, ?, ?)",
                (scope, count, now, now),
            )

        if count >= AUTH_FAILURE_MAX_ATTEMPTS:
            if AUTH_LOCK_REQUIRES_ADMIN_UNLOCK:
                db.execute(
                    "INSERT OR REPLACE INTO auth_blocked (scope, blocked_until_ts, admin_locked, updated_at_ts) "
                    "VALUES (?, 0, 1, ?)",
                    (scope, now),
                )
            else:
                db.execute(
                    "INSERT OR REPLACE INTO auth_blocked (scope, blocked_until_ts, admin_locked, updated_at_ts) "
                    "VALUES (?, ?, 0, ?)",
                    (scope, now + AUTH_FAILURE_BLOCK_MINUTES * 60, now),
                )
        return count


def clear_auth_failures(lock_id: str, username: str = "") -> None:
    db = get_db()
    if username:
        scope = lock_scope(lock_id, username)
        db.execute("DELETE FROM auth_failures WHERE scope = ?", (scope,))
        db.execute("DELETE FROM auth_blocked WHERE scope = ?", (scope,))
    else:
        prefix = f"{lock_id}{_LOCK_SCOPE_SEPARATOR}%"
        db.execute("DELETE FROM auth_failures WHERE scope LIKE ?", (prefix,))
        db.execute("DELETE FROM auth_blocked WHERE scope LIKE ?", (prefix,))


def list_blocked() -> list[dict]:
    db = get_db()
    now = int(time.time())
    rows = db.execute(
        "SELECT * FROM auth_blocked WHERE admin_locked = 1 OR blocked_until_ts > ?",
        (now,),
    ).fetchall()
    out = []
    for row in rows:
        scope = row["scope"]
        if _LOCK_SCOPE_SEPARATOR in scope:
            lock_id, username = scope.split(_LOCK_SCOPE_SEPARATOR, 1)
        else:
            lock_id, username = scope, ""
        if row["admin_locked"]:
            out.append({
                "lock_id": lock_id,
                "username": username,
                "lock_scope": scope,
                "mode": "admin_unlock",
                "remaining_seconds": None,
            })
        else:
            remaining = int(row["blocked_until_ts"]) - now
            if remaining > 0:
                out.append({
                    "lock_id": lock_id,
                    "username": username,
                    "lock_scope": scope,
                    "mode": "timed",
                    "remaining_seconds": remaining,
                })
    return out
