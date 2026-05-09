import json
import logging
from datetime import UTC, datetime, timedelta

from app.config import config
from app.db.database import get_db
from app.modules import device_tracker, trusted_ip

logger = logging.getLogger(__name__)

def compute_score(username: str, browser_fingerprint: str, source_ip: str, *, user_agent: str = "", accept_language: str = ""):
    db = get_db()
    factors = {}
    score = 0

    # Trusted IP gets a clean score
    if trusted_ip.is_trusted(source_ip, username):
        factors['ip'] = {"value": 0, "reason": "Trusted IP"}
    else:
        score += 30
        factors['ip'] = {"value": 30, "reason": "Unknown IP"}

    # Trusted known browser gets a lower score than a brand new one.
    if device_tracker.is_trusted(username, browser_fingerprint):
        factors['browser'] = {"value": 0, "reason": "Known trusted browser"}
    else:
        observed = device_tracker.is_observed(username, browser_fingerprint)
        if observed:
            score += 10
            factors['browser'] = {"value": 10, "reason": "Known browser not currently trusted"}
        else:
            score += 25
            factors['browser'] = {"value": 25, "reason": "New browser, never observed before"}

    # Record this browser visit
    device_tracker.record_browser(
        username,
        browser_fingerprint,
        source_ip,
        user_agent=user_agent,
        accept_language=accept_language,
    )

    # Off-hours logins are slightly riskier
    hour = datetime.now(UTC).hour
    if hour < 6 or hour >= 22:
        score += 15
        factors['time'] = {"value": 15, "reason": f"Login at odd hours ({hour}:00 UTC)"}
    else:
        factors['time'] = {"value": 0, "reason": f"Normal hours: {hour}:00 UTC"}

    # Too many failed attempts from this IP recently
    one_hour_ago = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    recent_fails = db.execute('''
        SELECT COUNT(*) as cnt FROM auth_logs
        WHERE source_ip = ? AND result = 'DENY'
        AND created_at > ?
    ''', (source_ip, one_hour_ago)).fetchone()

    fail_penalty = min((recent_fails['cnt'] if recent_fails else 0) * 10, 30)
    if fail_penalty > 0:
        score += fail_penalty
        factors['failures'] = {"value": fail_penalty, "reason": f"{recent_fails['cnt']} recent failed logins"}
    else:
        factors['failures'] = {"value": 0, "reason": "No recent failures"}

    # Same user logging in from many different IPs in 10 minutes is suspicious
    ten_min_ago = (datetime.now(UTC) - timedelta(minutes=10)).isoformat()
    distinct_ips = db.execute('''
        SELECT COUNT(DISTINCT source_ip) as cnt FROM auth_logs
        WHERE username = ? AND created_at > ?
    ''', (username, ten_min_ago)).fetchone()

    ip_count = distinct_ips['cnt'] if distinct_ips else 0
    if ip_count > 2:
        velocity_penalty = min((ip_count - 2) * 15, 30)
        score += velocity_penalty
        factors['velocity'] = {
            "value": velocity_penalty,
            "reason": f"Suspicious: {ip_count} different IPs in 10 minutes"
        }
    else:
        factors['velocity'] = {"value": 0, "reason": f"{ip_count} IP(s) in last 10 minutes"}

    score = min(score, 100)
    return score, factors

def evaluate(username: str, source_ip: str, browser_fingerprint: str = "", *, user_agent: str = "", accept_language: str = ""):
    db = get_db()
    policy = db.execute("SELECT * FROM risk_policies WHERE id = 1").fetchone()
    threshold_low = policy['threshold_low'] if policy else config.RISK_THRESHOLD_LOW
    threshold_high = policy['threshold_high'] if policy else config.RISK_THRESHOLD_HIGH

    # Fall back to IP-based fingerprint for raw LDAP clients that have no browser headers
    fingerprint = browser_fingerprint or f"ip:{source_ip}"

    score, factors = compute_score(
        username,
        fingerprint,
        source_ip,
        user_agent=user_agent,
        accept_language=accept_language,
    )

    if score < threshold_low:
        decision = 'ALLOW'
    elif score <= threshold_high:
        decision = 'MFA_REQUIRED'
    else:
        decision = 'BLOCK'

    db.execute('''
        INSERT INTO risk_logs (username, source_ip, score, factors, decision)
        VALUES (?, ?, ?, ?, ?)
    ''', (username, source_ip, score, json.dumps(factors), decision))
    db.commit()

    logger.info("%s@%s -> score=%d -> %s", username, source_ip, score, decision)
    return {"score": score, "factors": factors, "decision": decision}

def get_policies():
    row = get_db().execute("SELECT * FROM risk_policies WHERE id = 1").fetchone()
    return dict(row) if row else {}

def update_policies(threshold_low: int, threshold_high: int):
    db = get_db()
    db.execute('''
        UPDATE risk_policies SET threshold_low = ?, threshold_high = ?, updated_at = datetime('now') WHERE id = 1
    ''', (threshold_low, threshold_high))
    db.commit()

def get_logs(limit: int = 100):
    return [dict(row) for row in get_db().execute("SELECT * FROM risk_logs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()]
