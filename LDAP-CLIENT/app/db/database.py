"""LDAP-CLIENT persistent SQLite store.

Holds all state that previously lived in process-local Python dicts and was
lost on every restart:

- ``web_sessions``        — authenticated portal sessions (with user_attrs JSON)
- ``otp_codes``           — single-use email OTP codes for password login
- ``mfa_change_pending``  — pending MFA change tickets
- ``trusted_ip_pending``  — pending trusted-IP self-service tickets
- ``rate_attempts``       — per-key rate-limit attempt history
- ``auth_failures``       — per-(lock_id, username) failed login counters
- ``auth_blocked``        — current lockout state for a (lock_id, username)
"""

from __future__ import annotations

import logging
import os
import sqlite3

from app.config import CLIENT_DB_PATH

logger = logging.getLogger(__name__)

_db: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS web_sessions (
    id              TEXT    PRIMARY KEY,
    username        TEXT    NOT NULL,
    display_name    TEXT    DEFAULT '',
    user_dn         TEXT    DEFAULT '',
    user_attrs_json TEXT    DEFAULT '{}',
    authenticated   INTEGER DEFAULT 0,
    login_method    TEXT    DEFAULT 'password',
    browser_fingerprint TEXT DEFAULT '',
    mfa_enroll_required INTEGER DEFAULT 0,
    created_at_ts   INTEGER NOT NULL,
    expires_at_ts   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_web_sessions_expires ON web_sessions(expires_at_ts);

CREATE TABLE IF NOT EXISTS otp_codes (
    username        TEXT    PRIMARY KEY,
    code_hash       TEXT    NOT NULL,
    expires_at_ts   INTEGER NOT NULL,
    used            INTEGER DEFAULT 0,
    created_at_ts   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mfa_change_pending (
    session_id      TEXT    PRIMARY KEY,
    username        TEXT    NOT NULL,
    code_hash       TEXT    NOT NULL,
    expires_at_ts   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS trusted_ip_pending (
    session_id      TEXT    PRIMARY KEY,
    username        TEXT    NOT NULL,
    ip_cidr         TEXT    NOT NULL,
    label           TEXT    DEFAULT '',
    code_hash       TEXT    NOT NULL,
    expires_at_ts   INTEGER NOT NULL,
    attempts        INTEGER DEFAULT 0,
    email_verified  INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rate_attempts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket          TEXT    NOT NULL,
    attempted_at_ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_attempts_bucket_ts ON rate_attempts(bucket, attempted_at_ts);

CREATE TABLE IF NOT EXISTS auth_failures (
    scope           TEXT    PRIMARY KEY,
    fail_count      INTEGER DEFAULT 0,
    first_fail_ts   INTEGER NOT NULL,
    last_fail_ts    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_blocked (
    scope           TEXT    PRIMARY KEY,
    blocked_until_ts INTEGER NOT NULL,
    admin_locked    INTEGER DEFAULT 0,
    updated_at_ts   INTEGER NOT NULL
);
"""


def init_db() -> sqlite3.Connection:
    global _db
    if _db is not None:
        try:
            _db.close()
        except Exception:
            pass
        _db = None

    db_path = os.path.abspath(CLIENT_DB_PATH)
    db_dir = os.path.dirname(db_path)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

    _db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
    _db.row_factory = sqlite3.Row
    _db.executescript(SCHEMA)
    _db.execute("PRAGMA journal_mode=WAL")
    _db.execute("PRAGMA foreign_keys=ON")
    _db.execute("PRAGMA synchronous=NORMAL")
    _db.commit()

    logger.info("Client SQLite database initialized at %s", db_path)
    return _db


def get_db() -> sqlite3.Connection:
    global _db
    if _db is None:
        return init_db()
    return _db
