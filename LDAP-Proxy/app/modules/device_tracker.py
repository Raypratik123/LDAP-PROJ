import hashlib
import re
import sqlite3
from datetime import UTC, datetime, timedelta

from app.config import config
from app.db.database import get_db


def generate_fingerprint(user_agent: str, accept_language: str = "", browser_token: str = "") -> str:
    raw = f"{user_agent}|{accept_language}|{browser_token}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def hash_browser_token(browser_token: str) -> str:
    return hashlib.sha256((browser_token or "").encode()).hexdigest() if browser_token else ""


def describe_device(user_agent: str, source_ip: str = "", browser_fingerprint: str = "") -> str:
    if browser_fingerprint.startswith("ip:"):
        return f"LDAP Client ({source_ip or 'unknown ip'})"

    ua = (user_agent or "").strip()
    if not ua:
        return "Known Browser"

    browser = "Browser"
    browser_rules = (
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Chrome/", "Chrome"),
        ("Firefox/", "Firefox"),
        ("Safari/", "Safari"),
    )
    for marker, label in browser_rules:
        if marker in ua:
            browser = label
            break

    platform = "Unknown OS"
    platform_rules = (
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("Android", "Android"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Linux", "Linux"),
    )
    for marker, label in platform_rules:
        if marker in ua:
            platform = label
            break

    return f"{browser} on {platform}"


def _uses_legacy_source_ip_unique(db) -> bool:
    try:
        indexes = db.execute("PRAGMA index_list(known_devices)").fetchall()
        for idx in indexes:
            idx_name = idx[1]
            is_unique = idx[2]
            if not is_unique:
                continue
            cols = db.execute(f"PRAGMA index_info('{idx_name}')").fetchall()
            col_names = [c[2] for c in cols]
            if col_names == ["username", "source_ip"]:
                return True
    except Exception:
        pass
    return False


def _source_ip_from_fingerprint(browser_fingerprint: str) -> str:
    if browser_fingerprint.startswith("ip:"):
        return browser_fingerprint[3:]
    return ""


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _trust_expiry_iso(days: int | None = None) -> str:
    trust_days = days if days is not None else config.BROWSER_TRUST_DAYS
    return (_now_utc() + timedelta(days=trust_days)).isoformat()


def _is_trust_expired(row) -> bool:
    trusted_until = (row["trusted_until"] or "").strip() if "trusted_until" in row.keys() else ""
    if not trusted_until:
        return False
    try:
        expires = datetime.fromisoformat(trusted_until)
    except ValueError:
        return False
    return expires <= _now_utc()


def _expire_if_needed(db, row) -> bool:
    if not row or not row["trusted"] or not _is_trust_expired(row):
        return False
    db.execute(
        """
        UPDATE known_devices
        SET trusted = 0,
            trusted_at = NULL,
            trusted_until = NULL,
            trust_token_hash = ''
        WHERE id = ?
        """,
        (row["id"],),
    )
    db.commit()
    return True


def _fetch_device(db, username: str, browser_fingerprint: str, source_ip: str = ""):
    legacy_unique = _uses_legacy_source_ip_unique(db)
    existing = db.execute(
        "SELECT * FROM known_devices WHERE username = ? AND browser_fingerprint = ?",
        (username, browser_fingerprint),
    ).fetchone()
    if not existing and legacy_unique and source_ip:
        existing = db.execute(
            "SELECT * FROM known_devices WHERE username = ? AND source_ip = ?",
            (username, source_ip),
        ).fetchone()
    if existing and _expire_if_needed(db, existing):
        existing = db.execute("SELECT * FROM known_devices WHERE id = ?", (existing["id"],)).fetchone()
    return existing


def record_browser(
    username: str,
    browser_fingerprint: str,
    source_ip: str = "",
    *,
    user_agent: str = "",
    accept_language: str = "",
) -> dict:
    db = get_db()
    legacy_unique = _uses_legacy_source_ip_unique(db)

    if legacy_unique and not source_ip:
        source_ip = _source_ip_from_fingerprint(browser_fingerprint)

    device_label = describe_device(user_agent, source_ip, browser_fingerprint)
    existing = _fetch_device(db, username, browser_fingerprint, source_ip)

    if existing:
        db.execute(
            """
            UPDATE known_devices
            SET last_seen = datetime('now'),
                source_ip = ?,
                browser_fingerprint = ?,
                user_agent = ?,
                accept_language = ?,
                device_label = ?
            WHERE id = ?
            """,
            (source_ip, browser_fingerprint, user_agent, accept_language, device_label, existing["id"]),
        )
        db.commit()
        row = db.execute("SELECT * FROM known_devices WHERE id = ?", (existing["id"],)).fetchone()
        return dict(row)

    try:
        db.execute(
            """
            INSERT INTO known_devices (
                username, browser_fingerprint, source_ip, user_agent,
                accept_language, device_label, trusted
            ) VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (username, browser_fingerprint, source_ip, user_agent, accept_language, device_label),
        )
    except sqlite3.IntegrityError:
        if legacy_unique and source_ip:
            db.execute(
                """
                UPDATE known_devices
                SET browser_fingerprint = ?, last_seen = datetime('now'),
                    user_agent = ?, accept_language = ?, device_label = ?
                WHERE username = ? AND source_ip = ?
                """,
                (browser_fingerprint, user_agent, accept_language, device_label, username, source_ip),
            )
        else:
            raise
    db.commit()

    row = db.execute(
        "SELECT * FROM known_devices WHERE username = ? AND browser_fingerprint = ?",
        (username, browser_fingerprint),
    ).fetchone()
    return dict(row)


def is_trusted(username: str, browser_fingerprint: str) -> bool:
    db = get_db()
    row = db.execute(
        "SELECT * FROM known_devices WHERE username = ? AND browser_fingerprint = ?",
        (username, browser_fingerprint),
    ).fetchone()
    if not row:
        return False
    if _expire_if_needed(db, row):
        return False
    return bool(row["trusted"])


def is_observed(username: str, browser_fingerprint: str) -> bool:
    db = get_db()
    row = db.execute(
        "SELECT id FROM known_devices WHERE username = ? AND browser_fingerprint = ?",
        (username, browser_fingerprint),
    ).fetchone()
    return bool(row)


def mark_trusted(
    username: str,
    browser_fingerprint: str,
    source_ip: str = "",
    *,
    user_agent: str = "",
    accept_language: str = "",
    browser_token: str = "",
    trust_days: int | None = None,
) -> None:
    db = get_db()
    source_ip = source_ip or _source_ip_from_fingerprint(browser_fingerprint)
    device_label = describe_device(user_agent, source_ip, browser_fingerprint)
    trusted_until = _trust_expiry_iso(trust_days)
    token_hash = hash_browser_token(browser_token)

    if _uses_legacy_source_ip_unique(db):
        db.execute(
            """
            INSERT INTO known_devices (
                username, source_ip, browser_fingerprint, trusted, user_agent,
                accept_language, device_label, trust_token_hash, trusted_at, trusted_until
            ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, datetime('now'), ?)
            ON CONFLICT(username, source_ip)
            DO UPDATE SET trusted = 1,
                          last_seen = datetime('now'),
                          browser_fingerprint = excluded.browser_fingerprint,
                          user_agent = excluded.user_agent,
                          accept_language = excluded.accept_language,
                          device_label = excluded.device_label,
                          trust_token_hash = excluded.trust_token_hash,
                          trusted_at = datetime('now'),
                          trusted_until = excluded.trusted_until
            """,
            (username, source_ip, browser_fingerprint, user_agent, accept_language, device_label, token_hash, trusted_until),
        )
    else:
        db.execute(
            """
            INSERT INTO known_devices (
                username, browser_fingerprint, source_ip, trusted, user_agent,
                accept_language, device_label, trust_token_hash, trusted_at, trusted_until
            ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, datetime('now'), ?)
            ON CONFLICT(username, browser_fingerprint)
            DO UPDATE SET trusted = 1,
                          source_ip = excluded.source_ip,
                          last_seen = datetime('now'),
                          user_agent = excluded.user_agent,
                          accept_language = excluded.accept_language,
                          device_label = excluded.device_label,
                          trust_token_hash = excluded.trust_token_hash,
                          trusted_at = datetime('now'),
                          trusted_until = excluded.trusted_until
            """,
            (username, browser_fingerprint, source_ip, user_agent, accept_language, device_label, token_hash, trusted_until),
        )
    db.commit()


def revoke_trust(device_id: int) -> None:
    db = get_db()
    db.execute(
        """
        UPDATE known_devices
        SET trusted = 0,
            trusted_at = NULL,
            trusted_until = NULL,
            trust_token_hash = ''
        WHERE id = ?
        """,
        (device_id,),
    )
    db.commit()


def revoke_all_trust(username: str) -> int:
    db = get_db()
    cur = db.execute(
        """
        UPDATE known_devices
        SET trusted = 0,
            trusted_at = NULL,
            trusted_until = NULL,
            trust_token_hash = ''
        WHERE username = ?
        """,
        (username,),
    )
    db.commit()
    return cur.rowcount


def get_devices(username: str | None = None, limit: int = 100) -> list[dict]:
    db = get_db()
    if username:
        rows = db.execute(
            "SELECT * FROM known_devices WHERE username = ? ORDER BY last_seen DESC LIMIT ?",
            (username, limit),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM known_devices ORDER BY last_seen DESC LIMIT ?",
            (limit,),
        ).fetchall()

    result = []
    for row in rows:
        _expire_if_needed(db, row)
        refreshed = db.execute("SELECT * FROM known_devices WHERE id = ?", (row["id"],)).fetchone()
        if not refreshed:
            continue
        item = dict(refreshed)
        trusted_until = item.get("trusted_until") or ""
        item["status"] = "Trusted" if item.get("trusted") else ("Known" if item.get("first_seen") else "Unknown")
        if trusted_until and not item.get("trusted"):
            item["status"] = "Expired"
        item["browser_fingerprint_short"] = (item.get("browser_fingerprint") or "")[:10]
        result.append(item)
    return result


def remove_device(device_id: int) -> None:
    db = get_db()
    db.execute("DELETE FROM known_devices WHERE id = ?", (device_id,))
    db.commit()
