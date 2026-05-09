import json
from datetime import UTC, datetime, timedelta

from app.config import config
from app.db.database import get_db
from app.modules import device_tracker, events, mfa, risk_engine, session, trusted_ip


def log_auth(username: str, source_ip: str, action: str, result: str, details: dict = None):
    username = events.canonical_username(username)
    db = get_db()
    details_str = json.dumps(details or {})
    db.execute(
        "INSERT INTO auth_logs (username, source_ip, action, result, details) VALUES (?, ?, ?, ?, ?)",
        (username, source_ip, action, result, details_str)
    )
    db.commit()

def evaluate(username: str, source_ip: str, totp_token: str = None, browser_fingerprint: str = ""):
    # Use IP as fingerprint fallback for raw LDAP clients that send no browser headers
    fingerprint = browser_fingerprint or f"ip:{source_ip}"

    ip_trusted = trusted_ip.is_trusted(source_ip, username)

    # If there's already a valid MFA-verified session, skip everything
    existing_session = session.find_valid(username, source_ip, fingerprint)
    if existing_session and existing_session['mfa_verified']:
        return {"decision": "ALLOW", "reason": "Valid MFA session", "score": 0, "sessionId": existing_session['id']}

    # Evaluate risk score (browser fingerprint affects the score)
    risk = risk_engine.evaluate(username, source_ip, browser_fingerprint=fingerprint)

    if risk['decision'] == 'BLOCK':
        log_auth(username, source_ip, 'BIND', 'DENY', {"reason": "Risk too high", "score": risk['score']})
        return {"decision": "DENY", "reason": f"Blocked — risk score {risk['score']} is too high", "score": risk['score']}

    # Trusted IP always bypasses MFA — no further checks needed
    if ip_trusted:
        new_session = session.create(username, source_ip, True, session_key=fingerprint)
        log_auth(username, source_ip, 'BIND', 'ALLOW', {"reason": "Trusted IP", "score": risk['score']})
        return {
            "decision": "ALLOW",
            "reason": "Trusted IP — MFA not required",
            "score": risk['score'],
            "sessionId": new_session['id'],
        }

    # MFA is disabled globally — let everyone through
    if not config.MFA_ENABLED:
        new_session = session.create(username, source_ip, True, session_key=fingerprint)
        log_auth(username, source_ip, 'BIND', 'ALLOW', {"reason": "MFA disabled globally", "score": risk['score']})
        return {
            "decision": "ALLOW",
            "reason": "MFA disabled",
            "score": risk['score'],
            "sessionId": new_session['id'],
        }

    # Check if user has set up MFA yet
    enrollment = mfa.is_enrolled(username)
    if not enrollment['enrolled']:
        log_auth(username, source_ip, 'BIND', 'MFA_REQUIRED', {"reason": "MFA not enrolled", "score": risk['score']})
        return {
            "decision": "MFA_ENROLLMENT_REQUIRED",
            "reason": "You need to set up MFA first. Log in via the web portal to enroll.",
            "score": risk['score'],
        }

    # User sent their TOTP code inline (appended to password) — verify it now
    if totp_token:
        token_valid = mfa.verify_token_only(username, totp_token)
        if token_valid:
            new_session = session.create(username, source_ip, True, session_key=fingerprint)
            device_tracker.mark_trusted(username, fingerprint)
            log_auth(username, source_ip, 'BIND', 'ALLOW', {"reason": "Inline TOTP verified", "score": risk['score']})
            return {
                "decision": "ALLOW",
                "reason": "MFA verified via inline TOTP",
                "score": risk['score'],
                "sessionId": new_session['id'],
                "mfa_inline": True,
            }
        else:
            log_auth(username, source_ip, 'BIND', 'DENY', {"reason": "Invalid inline TOTP"})
            return {
                "decision": "DENY",
                "reason": "Invalid MFA code",
                "score": risk['score'],
                "failure_type": "mfa",
            }

    # No token provided — tell the client to complete MFA via the web portal
    pending_session = session.create(username, source_ip, False, session_key=fingerprint)
    log_auth(username, source_ip, 'BIND', 'MFA_REQUIRED', {"reason": "MFA needed", "score": risk['score'], "sessionId": pending_session['id']})
    return {
        "decision": "MFA_REQUIRED",
        "reason": f"MFA required (risk score {risk['score']}) — verify via POST /api/mfa/verify then retry",
        "score": risk['score'],
        "sessionId": pending_session['id'],
    }

def get_auth_logs(limit: int = 100):
    db = get_db()
    return [dict(row) for row in db.execute("SELECT * FROM auth_logs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()]


def _non_admin_where_clause() -> str:
    return "COALESCE(action, '') NOT LIKE 'ADMIN_%'"


def get_recent_auth_summary(limit: int = 50) -> dict:
    rows = _get_recent_non_admin_auth_logs(limit)
    return {
        "total": len(rows),
        "allowed": sum(1 for entry in rows if entry["result"] == "ALLOW"),
        "denied": sum(1 for entry in rows if entry["result"] == "DENY"),
        "mfaRequired": sum(
            1
            for entry in rows
            if entry["result"] in {"MFA_REQUIRED", "MFA_ENROLLMENT_REQUIRED"}
        ),
    }


def _get_recent_non_admin_auth_logs(limit: int) -> list[dict]:
    db = get_db()
    rows = db.execute(
        f"""
        SELECT *
        FROM auth_logs
        WHERE {_non_admin_where_clause()}
        ORDER BY created_at DESC, id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def get_timeline_stats(days: int = 7) -> list[dict]:
    db = get_db()
    cutoff = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%d")
    rows = db.execute(
        f"""
        SELECT
            DATE(created_at) as date,
            SUM(CASE WHEN result = 'ALLOW' THEN 1 ELSE 0 END) as allowed,
            SUM(CASE WHEN result = 'DENY' THEN 1 ELSE 0 END) as denied,
            SUM(CASE WHEN result IN ('MFA_REQUIRED', 'MFA_ENROLLMENT_REQUIRED') THEN 1 ELSE 0 END) as mfa_required
        FROM auth_logs
        WHERE {_non_admin_where_clause()} AND DATE(created_at) >= ?
        GROUP BY DATE(created_at)
        ORDER BY date ASC
        """,
        (cutoff,),
    ).fetchall()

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


def get_auth_results_summary() -> dict:
    db = get_db()
    rows = db.execute(
        f"""
        SELECT
            CASE
                WHEN result = 'ALLOW' THEN 'Allowed'
                WHEN result = 'DENY' THEN 'Denied'
                WHEN result IN ('MFA_REQUIRED', 'MFA_ENROLLMENT_REQUIRED') THEN 'MFA Required'
                ELSE 'Other'
            END as result_group,
            COUNT(*) as count
        FROM auth_logs
        WHERE {_non_admin_where_clause()}
        GROUP BY result_group
        ORDER BY count DESC
        """
    ).fetchall()
    return {row["result_group"]: row["count"] for row in rows}


def get_top_users(limit: int = 10) -> list[dict]:
    db = get_db()
    rows = db.execute(
        f"""
        SELECT
            username,
            COUNT(*) as total,
            SUM(CASE WHEN result = 'ALLOW' THEN 1 ELSE 0 END) as allowed,
            SUM(CASE WHEN result = 'DENY' THEN 1 ELSE 0 END) as denied
        FROM auth_logs
        WHERE {_non_admin_where_clause()} AND username != ''
        GROUP BY username
        ORDER BY total DESC, username ASC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]
