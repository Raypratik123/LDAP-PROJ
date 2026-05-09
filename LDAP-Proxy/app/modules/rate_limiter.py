"""Persistent per-IP rate limiter (backed by SQLite).

Survives process restarts and works across multiple worker processes that share
the same database file. Trusted IPs are exempt.

Two scopes are tracked independently:
- ``proxy``  — LDAP bind requests
- ``admin``  — Admin REST API requests
"""

from __future__ import annotations

import logging
import threading
import time

from app.config import config
from app.db.database import get_db

logger = logging.getLogger(__name__)

# SQLite serializes writes itself, but a Python-level lock keeps the
# read-modify-write of the rate limiter atomic across asyncio tasks.
_lock = threading.Lock()


def _is_trusted_ip(ip: str) -> bool:
    try:
        from app.modules import trusted_ip
        return trusted_ip.is_trusted(ip)
    except Exception:
        return False


def _purge_old_attempts(scope: str, now: int) -> None:
    db = get_db()
    db.execute(
        "DELETE FROM rate_attempts WHERE scope = ? AND attempted_at_ts < ?",
        (scope, now - 3600),
    )


def _is_blocked(scope: str, ip: str, now: int) -> tuple[bool, int]:
    db = get_db()
    row = db.execute(
        "SELECT unblock_at_ts FROM rate_blocked WHERE scope = ? AND ip = ?",
        (scope, ip),
    ).fetchone()
    if not row:
        return False, 0
    unblock = int(row["unblock_at_ts"])
    if unblock > now:
        return True, unblock - now
    db.execute(
        "DELETE FROM rate_blocked WHERE scope = ? AND ip = ?",
        (scope, ip),
    )
    db.execute(
        "DELETE FROM rate_attempts WHERE scope = ? AND ip = ?",
        (scope, ip),
    )
    db.commit()
    return False, 0


def record_attempt(
    ip: str,
    *,
    scope: str = "proxy",
    per_minute: int | None = None,
    per_hour: int | None = None,
    cooldown_seconds: int | None = None,
    exempt_trusted: bool = True,
) -> dict:
    """Record an attempt and return the rate-limit decision."""
    if exempt_trusted and _is_trusted_ip(ip):
        return {
            "allowed": True,
            "reason": "Trusted IP — exempt from rate limiting",
            "minute_count": 0,
            "hour_count": 0,
        }

    if per_minute is None:
        per_minute = config.RATE_LIMIT_PER_MINUTE
    if per_hour is None:
        per_hour = config.RATE_LIMIT_PER_HOUR
    if cooldown_seconds is None:
        cooldown_seconds = config.RATE_LIMIT_COOLDOWN_MINUTES * 60

    now = int(time.time())

    with _lock:
        blocked, remaining = _is_blocked(scope, ip, now)
        if blocked:
            return {
                "allowed": False,
                "reason": f"Rate limited. Try again in {remaining}s",
                "minute_count": 0,
                "hour_count": 0,
            }

        db = get_db()
        _purge_old_attempts(scope, now)
        db.execute(
            "INSERT INTO rate_attempts (scope, ip, attempted_at_ts) VALUES (?, ?, ?)",
            (scope, ip, now),
        )
        db.commit()

        minute_count = db.execute(
            "SELECT COUNT(*) AS cnt FROM rate_attempts WHERE scope = ? AND ip = ? AND attempted_at_ts > ?",
            (scope, ip, now - 60),
        ).fetchone()["cnt"]
        hour_count = db.execute(
            "SELECT COUNT(*) AS cnt FROM rate_attempts WHERE scope = ? AND ip = ? AND attempted_at_ts > ?",
            (scope, ip, now - 3600),
        ).fetchone()["cnt"]

        if minute_count > per_minute or hour_count > per_hour:
            db.execute(
                "INSERT OR REPLACE INTO rate_blocked (scope, ip, unblock_at_ts, reason) VALUES (?, ?, ?, ?)",
                (
                    scope,
                    ip,
                    now + cooldown_seconds,
                    f"{minute_count}/min {hour_count}/hour",
                ),
            )
            db.commit()
            logger.warning(
                "[RateLimit:%s] Blocked %s for %ds (minute=%d hour=%d)",
                scope, ip, cooldown_seconds, minute_count, hour_count,
            )
            return {
                "allowed": False,
                "reason": f"Too many attempts ({minute_count}/min, {hour_count}/hour). Blocked for {cooldown_seconds // 60} min",
                "minute_count": minute_count,
                "hour_count": hour_count,
            }

        return {
            "allowed": True,
            "reason": "OK",
            "minute_count": minute_count,
            "hour_count": hour_count,
        }


def is_blocked(ip: str, *, scope: str = "proxy") -> bool:
    blocked, _ = _is_blocked(scope, ip, int(time.time()))
    return blocked


def get_blocked_ips(scope: str | None = None) -> list[dict]:
    db = get_db()
    now = int(time.time())
    if scope:
        rows = db.execute(
            "SELECT scope, ip, unblock_at_ts, reason FROM rate_blocked WHERE scope = ? AND unblock_at_ts > ?",
            (scope, now),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT scope, ip, unblock_at_ts, reason FROM rate_blocked WHERE unblock_at_ts > ?",
            (now,),
        ).fetchall()
    return [
        {
            "scope": r["scope"],
            "ip": r["ip"],
            "unblock_at": r["unblock_at_ts"],
            "remaining_seconds": int(r["unblock_at_ts"]) - now,
            "reason": r["reason"],
        }
        for r in rows
    ]


def unblock_ip(ip: str, *, scope: str = "proxy") -> bool:
    db = get_db()
    cur = db.execute(
        "DELETE FROM rate_blocked WHERE scope = ? AND ip = ?",
        (scope, ip),
    )
    db.execute(
        "DELETE FROM rate_attempts WHERE scope = ? AND ip = ?",
        (scope, ip),
    )
    db.commit()
    return cur.rowcount > 0


def purge_stale() -> int:
    """Periodic cleanup of attempt history older than 1 hour and expired blocks."""
    db = get_db()
    now = int(time.time())
    a = db.execute(
        "DELETE FROM rate_attempts WHERE attempted_at_ts < ?", (now - 3600,)
    ).rowcount
    b = db.execute(
        "DELETE FROM rate_blocked WHERE unblock_at_ts < ?", (now,)
    ).rowcount
    db.commit()
    return (a or 0) + (b or 0)
