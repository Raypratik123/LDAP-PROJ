"""
Centralized event logging system (authentik-inspired).

Logs all system events: logins, MFA verifications, admin actions,
policy changes, rate limit triggers, etc.
"""

import json
import logging
from datetime import UTC, datetime, timedelta

from app.db.database import get_db
from app.modules.ldap_backend import get_user_attributes

logger = logging.getLogger(__name__)


def canonical_username(username: str) -> str:
    """Return the LDAP uid for uid/cn/mail inputs when the directory knows it."""
    name = (username or "").strip()
    if not name:
        return ""

    attrs = get_user_attributes(name)
    return attrs.get("uid") or name


def log_event(
    event_type: str,
    action: str,
    username: str = "",
    source_ip: str = "",
    context: dict | None = None,
    severity: str = "info",
) -> None:
    """Log a system event.

    Args:
        event_type: Category — 'login', 'mfa', 'admin', 'policy', 'rate_limit', 'system'
        action: Specific action — 'bind_allow', 'bind_deny', 'mfa_verify', 'ip_added', etc.
        username: User involved (empty for system events)
        source_ip: Source IP of the request
        context: Additional JSON-serializable data
        severity: 'info', 'warning', 'error', 'critical'
    """
    db = get_db()
    username = canonical_username(username)
    context_str = json.dumps(context or {})
    db.execute(
        """INSERT INTO events (event_type, username, source_ip, action, context, severity)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (event_type, username, source_ip, action, context_str, severity),
    )
    db.commit()
    logger.info("[Event] %s/%s user=%s ip=%s", event_type, action, username, source_ip)


def get_events(
    event_type: str | None = None,
    severity: str | None = None,
    limit: int = 200,
) -> list[dict]:
    """Retrieve events with optional filtering."""
    db = get_db()
    query = "SELECT * FROM events"
    params: list = []
    conditions = []

    if event_type:
        conditions.append("event_type = ?")
        params.append(event_type)
    if severity:
        conditions.append("severity = ?")
        params.append(severity)

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    return [dict(row) for row in db.execute(query, params).fetchall()]


def get_event_stats() -> dict:
    """Get event type counts for the dashboard."""
    db = get_db()
    rows = db.execute(
        "SELECT event_type, COUNT(*) as count FROM events GROUP BY event_type"
    ).fetchall()
    return {row["event_type"]: row["count"] for row in rows}


def get_timeline_stats(days: int = 7) -> list[dict]:
    """Get daily auth event counts for the last N days, grouped by result.

    Returns list of dicts: [{"date": "2026-04-01", "allowed": 5, "denied": 2, "mfa_required": 3}, ...]
    """
    db = get_db()
    cutoff = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%d")

    rows = db.execute(
        """
        SELECT
            DATE(created_at) as date,
            SUM(CASE WHEN action = 'bind_allow' THEN 1 ELSE 0 END) as allowed,
            SUM(CASE WHEN action IN ('bind_deny', 'bind_invalid_credentials') THEN 1 ELSE 0 END) as denied,
            SUM(CASE WHEN action = 'bind_mfa_required' THEN 1 ELSE 0 END) as mfa_required
        FROM events
        WHERE event_type = 'login' AND DATE(created_at) >= ?
        GROUP BY DATE(created_at)
        ORDER BY date ASC
        """,
        (cutoff,),
    ).fetchall()

    # Fill in missing days with zeros
    result = []
    current = datetime.now(UTC) - timedelta(days=days - 1)
    day_data = {row["date"]: dict(row) for row in rows}

    for i in range(days):
        d = (current + timedelta(days=i)).strftime("%Y-%m-%d")
        if d in day_data:
            result.append(day_data[d])
        else:
            result.append({"date": d, "allowed": 0, "denied": 0, "mfa_required": 0})

    return result


def get_top_users(limit: int = 10) -> list[dict]:
    """Get top users by login event count.

    Returns list of dicts: [{"username": "alice", "total": 42, "allowed": 30, "denied": 12}, ...]
    """
    db = get_db()
    rows = db.execute(
        """
        SELECT
            username,
            COUNT(*) as total,
            SUM(CASE WHEN action = 'bind_allow' THEN 1 ELSE 0 END) as allowed,
            SUM(CASE WHEN action IN ('bind_deny', 'bind_invalid_credentials') THEN 1 ELSE 0 END) as denied
        FROM events
        WHERE event_type = 'login' AND username != ''
        GROUP BY username
        ORDER BY total DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()

    users: dict[str, dict] = {}
    for row in rows:
        key = canonical_username(row["username"])
        if not key:
            continue
        item = users.setdefault(
            key,
            {"username": key, "total": 0, "allowed": 0, "denied": 0},
        )
        item["total"] += row["total"] or 0
        item["allowed"] += row["allowed"] or 0
        item["denied"] += row["denied"] or 0

    return sorted(users.values(), key=lambda item: item["total"], reverse=True)[:limit]


def get_risk_distribution() -> list[dict]:
    """Get risk score distribution in buckets for histogram chart.

    Returns list of dicts: [{"bucket": "0-20", "count": 15}, ...]
    """
    db = get_db()
    rows = db.execute(
        """
        SELECT
            CASE
                WHEN score BETWEEN 0 AND 20 THEN '0-20'
                WHEN score BETWEEN 21 AND 40 THEN '21-40'
                WHEN score BETWEEN 41 AND 60 THEN '41-60'
                WHEN score BETWEEN 61 AND 80 THEN '61-80'
                WHEN score BETWEEN 81 AND 100 THEN '81-100'
            END as bucket,
            COUNT(*) as count
        FROM risk_logs
        GROUP BY bucket
        ORDER BY bucket ASC
        """
    ).fetchall()
    # Ensure all buckets exist
    buckets = ["0-20", "21-40", "41-60", "61-80", "81-100"]
    bucket_data = {row["bucket"]: row["count"] for row in rows if row["bucket"]}
    return [{"bucket": b, "count": bucket_data.get(b, 0)} for b in buckets]


def get_auth_results_summary() -> dict:
    """Get aggregate auth result counts for doughnut chart."""
    db = get_db()
    rows = db.execute(
        """
        SELECT
            CASE
                WHEN action = 'bind_allow' THEN 'Allowed'
                WHEN action IN ('bind_deny', 'bind_invalid_credentials') THEN 'Denied'
                WHEN action = 'bind_mfa_required' THEN 'MFA Required'
                WHEN action = 'bind_blocked' THEN 'Rate Limited'
                ELSE 'Other'
            END as result,
            COUNT(*) as count
        FROM events
        WHERE event_type IN ('login', 'mfa', 'rate_limit')
        GROUP BY result
        ORDER BY count DESC
        """
    ).fetchall()
    return {row["result"]: row["count"] for row in rows}
