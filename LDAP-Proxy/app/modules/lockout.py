import time
from datetime import UTC, datetime
from pathlib import Path
import sqlite3

from app.config import config
from app.db.database import get_db

_CLIENT_LOCK_SCOPE_SEPARATOR = "::"


def _today_utc() -> str:
    return datetime.now(UTC).date().isoformat()


def _load_row(username: str) -> dict | None:
    db = get_db()
    row = db.execute(
        "SELECT * FROM user_lockouts WHERE username = ?",
        (username,),
    ).fetchone()
    return dict(row) if row else None


def _upsert(username: str, data: dict) -> None:
    db = get_db()
    db.execute(
        """
        INSERT INTO user_lockouts (
            username,
            fail_count,
            window_start_ts,
            last_fail_ts,
            blocked_until_ts,
            locks_today,
            last_lock_date,
            admin_locked,
            updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
        ON CONFLICT(username) DO UPDATE SET
            fail_count = excluded.fail_count,
            window_start_ts = excluded.window_start_ts,
            last_fail_ts = excluded.last_fail_ts,
            blocked_until_ts = excluded.blocked_until_ts,
            locks_today = excluded.locks_today,
            last_lock_date = excluded.last_lock_date,
            admin_locked = excluded.admin_locked,
            updated_at = datetime('now')
        """,
        (
            username,
            data.get("fail_count", 0),
            data.get("window_start_ts", 0),
            data.get("last_fail_ts", 0),
            data.get("blocked_until_ts", 0),
            data.get("locks_today", 0),
            data.get("last_lock_date", ""),
            1 if data.get("admin_locked", False) else 0,
        ),
    )
    db.commit()


def _normalize_daily_counters(row: dict) -> dict:
    today = _today_utc()
    if row.get("last_lock_date") != today:
        row["locks_today"] = 0
        row["last_lock_date"] = today
    return row


def check(username: str) -> dict:
    row = _load_row(username)
    if not row:
        return {"allowed": True}

    now = int(time.time())
    row = _normalize_daily_counters(row)

    if row.get("admin_locked"):
        _upsert(username, row)
        return {
            "allowed": False,
            "admin_locked": True,
            "reason": "Account locked. Contact admin to unlock.",
        }

    blocked_until = int(row.get("blocked_until_ts") or 0)
    if blocked_until and blocked_until > now:
        remaining = blocked_until - now
        _upsert(username, row)
        return {
            "allowed": False,
            "reason": f"Account locked. Try again in {remaining}s",
            "blocked_until_ts": blocked_until,
        }

    if blocked_until and blocked_until <= now:
        row["blocked_until_ts"] = 0
        row["fail_count"] = 0
        row["window_start_ts"] = 0
        _upsert(username, row)

    return {"allowed": True}


def record_failure(username: str) -> dict:
    now = int(time.time())
    row = _load_row(username) or {
        "fail_count": 0,
        "window_start_ts": 0,
        "last_fail_ts": 0,
        "blocked_until_ts": 0,
        "locks_today": 0,
        "last_lock_date": _today_utc(),
        "admin_locked": 0,
    }

    row = _normalize_daily_counters(row)

    if row.get("admin_locked"):
        _upsert(username, row)
        return {
            "locked": True,
            "admin_locked": True,
            "reason": "Account locked. Contact admin to unlock.",
        }

    window_seconds = config.AUTH_FAILURE_WINDOW_MINUTES * 60
    window_start = int(row.get("window_start_ts") or 0)
    if not window_start or now - window_start > window_seconds:
        row["window_start_ts"] = now
        row["fail_count"] = 0

    row["fail_count"] = int(row.get("fail_count") or 0) + 1
    row["last_fail_ts"] = now

    locked = False
    reason = ""
    if row["fail_count"] >= config.AUTH_FAILURE_MAX_ATTEMPTS:
        if row.get("locks_today", 0) >= config.AUTH_FAILURE_MAX_LOCKS_PER_DAY:
            row["admin_locked"] = 1
            row["blocked_until_ts"] = 0
            locked = True
            reason = "Account locked. Contact admin to unlock."
        else:
            row["blocked_until_ts"] = now + (config.AUTH_FAILURE_BLOCK_MINUTES * 60)
            row["locks_today"] = int(row.get("locks_today") or 0) + 1
            row["last_lock_date"] = _today_utc()
            locked = True
            reason = f"Account locked for {config.AUTH_FAILURE_BLOCK_MINUTES} minutes"

        row["fail_count"] = 0
        row["window_start_ts"] = 0

    _upsert(username, row)
    return {
        "locked": locked,
        "admin_locked": bool(row.get("admin_locked")),
        "reason": reason,
    }


def record_success(username: str) -> None:
    row = _load_row(username)
    if not row:
        return
    if row.get("admin_locked"):
        return
    row["fail_count"] = 0
    row["window_start_ts"] = 0
    row["last_fail_ts"] = 0
    row["blocked_until_ts"] = 0
    _upsert(username, row)


def unlock(username: str) -> None:
    row = _load_row(username) or {
        "fail_count": 0,
        "window_start_ts": 0,
        "last_fail_ts": 0,
        "blocked_until_ts": 0,
        "locks_today": 0,
        "last_lock_date": _today_utc(),
        "admin_locked": 0,
    }
    row["admin_locked"] = 0
    row["blocked_until_ts"] = 0
    row["fail_count"] = 0
    row["window_start_ts"] = 0
    row["last_fail_ts"] = 0
    _upsert(username, row)
    _unlock_client_lockouts(username)


def _client_db_paths() -> list[str]:
    raw_paths = [
        (config.CLIENT_WEB_DB_PATH or "").strip(),
        (getattr(config, "CLIENT_WEB_DB_FALLBACK_PATH", "") or "").strip(),
    ]
    seen = set()
    paths = []
    for raw in raw_paths:
        if not raw:
            continue
        resolved = str(Path(raw))
        if resolved in seen or not Path(resolved).exists():
            continue
        seen.add(resolved)
        paths.append(resolved)
    return paths


def _normalize_client_username(username: str) -> str:
    return (username or "").strip().lower()


def _list_client_locked() -> list[dict]:
    db_paths = _client_db_paths()
    if not db_paths:
        return []

    now = int(time.time())
    merged: dict[str, dict] = {}
    for db_path in db_paths:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT * FROM auth_blocked WHERE admin_locked = 1 OR blocked_until_ts > ?",
                (now,),
            ).fetchall()
        finally:
            conn.close()

        for row in rows:
            scope = row["scope"]
            if _CLIENT_LOCK_SCOPE_SEPARATOR in scope:
                _, username = scope.split(_CLIENT_LOCK_SCOPE_SEPARATOR, 1)
            else:
                username = scope
            username = _normalize_client_username(username)
            if not username:
                continue

            existing = merged.get(username)
            if row["admin_locked"]:
                item = {
                    "username": username,
                    "blocked_until_ts": 0,
                    "admin_locked": 1,
                    "locks_today": None,
                    "last_lock_date": "",
                    "updated_at": str(row["updated_at_ts"]),
                    "remaining_seconds": None,
                    "lock_sources": ["client"],
                }
            else:
                remaining = int(row["blocked_until_ts"]) - now
                if remaining <= 0:
                    continue
                item = {
                    "username": username,
                    "blocked_until_ts": int(row["blocked_until_ts"]),
                    "admin_locked": 0,
                    "locks_today": None,
                    "last_lock_date": "",
                    "updated_at": str(row["updated_at_ts"]),
                    "remaining_seconds": remaining,
                    "lock_sources": ["client"],
                }

            if not existing:
                merged[username] = item
                continue

            existing["admin_locked"] = 1 if existing.get("admin_locked") or item.get("admin_locked") else 0
            if existing["admin_locked"]:
                existing["remaining_seconds"] = None
                existing["blocked_until_ts"] = max(int(existing.get("blocked_until_ts") or 0), int(item.get("blocked_until_ts") or 0))
            else:
                existing["remaining_seconds"] = max(int(existing.get("remaining_seconds") or 0), int(item.get("remaining_seconds") or 0))
                existing["blocked_until_ts"] = max(int(existing.get("blocked_until_ts") or 0), int(item.get("blocked_until_ts") or 0))
            existing["updated_at"] = max(str(existing.get("updated_at") or "0"), str(item.get("updated_at") or "0"))
            sources = set(existing.get("lock_sources") or [])
            sources.update(item.get("lock_sources") or [])
            existing["lock_sources"] = sorted(sources)

    return sorted(merged.values(), key=lambda item: item.get("updated_at", ""), reverse=True)


def _unlock_client_lockouts(username: str) -> int:
    normalized = _normalize_client_username(username)
    if not normalized:
        return 0

    total = 0
    for db_path in _client_db_paths():
        conn = sqlite3.connect(db_path)
        try:
            cur = conn.execute(
                "DELETE FROM auth_blocked WHERE scope = ? OR scope LIKE ?",
                (normalized, f"%{_CLIENT_LOCK_SCOPE_SEPARATOR}{normalized}"),
            )
            conn.execute(
                "DELETE FROM auth_failures WHERE scope = ? OR scope LIKE ?",
                (normalized, f"%{_CLIENT_LOCK_SCOPE_SEPARATOR}{normalized}"),
            )
            conn.commit()
            total += cur.rowcount
        finally:
            conn.close()
    return total


def revoke_client_web_sessions(username: str) -> int:
    """Best-effort logout from the LDAP-CLIENT portal by deleting web sessions.

    The proxy can optionally be configured with CLIENT_WEB_DB_PATH pointing to
    the client portal SQLite DB. This keeps "disable/lock" semantics consistent:
    if a user is disabled/locked, they should be logged out of the portal too.
    """
    normalized = _normalize_client_username(username)
    if not normalized:
        return 0

    total = 0
    for db_path in _client_db_paths():
        conn = sqlite3.connect(db_path)
        try:
            cur = conn.execute(
                "DELETE FROM web_sessions WHERE lower(username) = ?",
                (normalized,),
            )
            conn.commit()
            total += cur.rowcount
        except sqlite3.OperationalError:
            # Older client DB schema (or a non-client DB) — ignore.
            try:
                conn.rollback()
            except Exception:
                pass
        finally:
            conn.close()
    return total


def list_locked() -> list[dict]:
    db = get_db()
    now = int(time.time())
    rows = db.execute(
        """
        SELECT username, blocked_until_ts, admin_locked, locks_today, last_lock_date, updated_at
        FROM user_lockouts
        WHERE admin_locked = 1 OR blocked_until_ts > ?
        ORDER BY updated_at DESC
        """,
        (now,),
    ).fetchall()
    results = []
    for row in rows:
        item = dict(row)
        if item.get("blocked_until_ts"):
            remaining = int(item["blocked_until_ts"] - now)
            item["remaining_seconds"] = remaining if remaining > 0 else 0
        else:
            item["remaining_seconds"] = None
        item["lock_sources"] = ["proxy"]
        results.append(item)

    merged: dict[str, dict] = {item["username"]: item for item in results}
    for item in _list_client_locked():
        username = item["username"]
        existing = merged.get(username)
        if not existing:
            merged[username] = item
            continue

        existing["admin_locked"] = 1 if existing.get("admin_locked") or item.get("admin_locked") else 0
        if existing["admin_locked"]:
            existing["remaining_seconds"] = None
        else:
            existing["remaining_seconds"] = max(
                int(existing.get("remaining_seconds") or 0),
                int(item.get("remaining_seconds") or 0),
            )
        existing["blocked_until_ts"] = max(
            int(existing.get("blocked_until_ts") or 0),
            int(item.get("blocked_until_ts") or 0),
        )
        if not existing.get("locks_today") and item.get("locks_today") is not None:
            existing["locks_today"] = item.get("locks_today")
        if not existing.get("last_lock_date") and item.get("last_lock_date"):
            existing["last_lock_date"] = item.get("last_lock_date")
        existing["updated_at"] = max(str(existing.get("updated_at") or ""), str(item.get("updated_at") or ""))
        sources = set(existing.get("lock_sources") or [])
        sources.update(item.get("lock_sources") or [])
        existing["lock_sources"] = sorted(sources)

    return sorted(merged.values(), key=lambda item: item.get("updated_at", ""), reverse=True)
