import uuid
from datetime import UTC, datetime, timedelta
import sqlite3
from pathlib import Path

from app.config import config
from app.db.database import get_db


def _is_ip_fallback_key(session_key: str) -> bool:
    key = (session_key or "").strip()
    return not key or key.startswith("ip:")


def create(username: str, source_ip: str, mfa_verified: bool = False, session_key: str = ""):
    db = get_db()

    # Reuse an existing valid session when we can confidently identify the same
    # client. For raw LDAP flows that only have an IP fallback, we keep a
    # single active session per username+IP to avoid duplicate localhost rows.
    existing = find_valid(username, source_ip, session_key)
    if existing:
        if mfa_verified and not existing['mfa_verified']:
            mark_mfa_verified(existing['id'])
            existing['mfa_verified'] = 1
        return {"id": existing['id'], "username": username, "sourceIp": source_ip, "expiresAt": existing['expires_at']}

    session_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    expires = now + timedelta(hours=config.SESSION_TTL_HOURS)

    db.execute('''
        INSERT INTO sessions (id, username, source_ip, session_key, created_at, expires_at, mfa_verified)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (session_id, username, source_ip, session_key or "", now.isoformat(), expires.isoformat(), 1 if mfa_verified else 0))
    db.commit()

    return {"id": session_id, "username": username, "sourceIp": source_ip, "expiresAt": expires.isoformat()}

def find_valid(username: str, source_ip: str, session_key: str = ""):
    db = get_db()
    if _is_ip_fallback_key(session_key):
        row = db.execute(
            '''
            SELECT * FROM sessions
            WHERE username = ? AND source_ip = ? AND expires_at > datetime('now')
              AND (session_key = '' OR session_key LIKE 'ip:%')
            ORDER BY created_at DESC
            LIMIT 1
            ''',
            (username, source_ip),
        ).fetchone()
    else:
        row = db.execute(
            '''
            SELECT * FROM sessions
            WHERE username = ? AND source_ip = ? AND session_key = ? AND expires_at > datetime('now')
            ORDER BY created_at DESC
            LIMIT 1
            ''',
            (username, source_ip, session_key),
        ).fetchone()
    return dict(row) if row else None

def mark_mfa_verified(session_id: str):
    db = get_db()
    db.execute("UPDATE sessions SET mfa_verified = 1 WHERE id = ?", (session_id,))
    db.commit()

def list_active():
    db = get_db()
    rows = [
        dict(row)
        for row in db.execute(
            "SELECT * FROM sessions WHERE expires_at > datetime('now') ORDER BY created_at DESC"
        ).fetchall()
    ]
    deduped = []
    seen_user_ip = set()
    for row in rows:
        key = (row["username"], row["source_ip"])
        if key in seen_user_ip:
            continue
        seen_user_ip.add(key)
        deduped.append(row)
    return deduped

def revoke(session_id: str):
    db = get_db()
    db.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
    db.commit()


def revoke_username(username: str) -> int:
    db = get_db()
    cur = db.execute("DELETE FROM sessions WHERE username = ?", (username,))
    db.commit()
    return cur.rowcount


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


def revoke_client_web_sessions(username: str) -> int:
    total = 0
    for db_path in _client_db_paths():
        conn = sqlite3.connect(db_path)
        try:
            cur = conn.execute("DELETE FROM web_sessions WHERE username = ?", (username,))
            conn.execute("DELETE FROM mfa_change_pending WHERE username = ?", (username,))
            conn.execute("DELETE FROM trusted_ip_pending WHERE username = ?", (username,))
            conn.commit()
            total += cur.rowcount
        finally:
            conn.close()
    return total


def revoke_all_user_sessions(username: str) -> dict:
    return {
        "proxy_sessions_revoked": revoke_username(username),
        "client_sessions_revoked": revoke_client_web_sessions(username),
    }

def purge_expired():
    db = get_db()
    cur = db.execute("DELETE FROM sessions WHERE expires_at <= datetime('now')")
    db.commit()
    return cur.rowcount
