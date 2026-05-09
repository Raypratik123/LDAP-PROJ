import logging
import os
import sqlite3

from app.config import config

logger = logging.getLogger(__name__)

_db: sqlite3.Connection | None = None

SCHEMA = """
-- Trusted IP whitelist
CREATE TABLE IF NOT EXISTS trusted_ips (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL DEFAULT '*',
    ip_cidr     TEXT    NOT NULL,
    label       TEXT    DEFAULT '',
    expires_at  TEXT    DEFAULT NULL,
    created_at  TEXT    DEFAULT (datetime('now')),
    UNIQUE(username, ip_cidr)
);

-- MFA enrollments (TOTP)
CREATE TABLE IF NOT EXISTS mfa_enrollments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL UNIQUE,
    secret      TEXT    NOT NULL,
    verified    INTEGER DEFAULT 0,
    created_at  TEXT    DEFAULT (datetime('now'))
);

-- User contact methods for MFA identity proofing
CREATE TABLE IF NOT EXISTS user_contacts (
    username    TEXT    PRIMARY KEY,
    email       TEXT    NOT NULL,
    phone       TEXT    NOT NULL,
    updated_at  TEXT    DEFAULT (datetime('now'))
);

-- OTP challenge state for phone+email verification
CREATE TABLE IF NOT EXISTS mfa_contact_challenges (
    id              TEXT    PRIMARY KEY,
    username        TEXT    NOT NULL,
    source_ip       TEXT    NOT NULL,
    email_code_hash TEXT    NOT NULL,
    phone_code_hash TEXT    NOT NULL,
    attempts        INTEGER DEFAULT 0,
    max_attempts    INTEGER NOT NULL,
    expires_at      TEXT    NOT NULL,
    used            INTEGER DEFAULT 0,
    created_at      TEXT    DEFAULT (datetime('now'))
);

-- One-time ticket for self-service MFA enrollment
CREATE TABLE IF NOT EXISTS mfa_enrollment_tickets (
    token_hash      TEXT    PRIMARY KEY,
    username        TEXT    NOT NULL,
    source_ip       TEXT    NOT NULL,
    expires_at      TEXT    NOT NULL,
    used            INTEGER DEFAULT 0,
    created_at      TEXT    DEFAULT (datetime('now'))
);

-- Active sessions
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT    PRIMARY KEY,
    username    TEXT    NOT NULL,
    source_ip   TEXT    NOT NULL,
    session_key TEXT    NOT NULL DEFAULT '',
    created_at  TEXT    DEFAULT (datetime('now')),
    expires_at  TEXT    NOT NULL,
    mfa_verified INTEGER DEFAULT 0
);

-- Risk scoring log
CREATE TABLE IF NOT EXISTS risk_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL,
    source_ip   TEXT    NOT NULL,
    score       INTEGER NOT NULL,
    factors     TEXT    DEFAULT '{}',
    decision    TEXT    NOT NULL,
    created_at  TEXT    DEFAULT (datetime('now'))
);

-- Auth audit log
CREATE TABLE IF NOT EXISTS auth_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL,
    source_ip   TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    result      TEXT    NOT NULL,
    details     TEXT    DEFAULT '',
    created_at  TEXT    DEFAULT (datetime('now'))
);

-- Account lockouts (per username)
CREATE TABLE IF NOT EXISTS user_lockouts (
    username            TEXT    PRIMARY KEY,
    fail_count          INTEGER DEFAULT 0,
    window_start_ts     INTEGER DEFAULT 0,
    last_fail_ts        INTEGER DEFAULT 0,
    blocked_until_ts    INTEGER DEFAULT 0,
    locks_today         INTEGER DEFAULT 0,
    last_lock_date      TEXT    DEFAULT '',
    admin_locked        INTEGER DEFAULT 0,
    updated_at          TEXT    DEFAULT (datetime('now'))
);

-- Risk policy config
CREATE TABLE IF NOT EXISTS risk_policies (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    threshold_low   INTEGER DEFAULT 30,
    threshold_high  INTEGER DEFAULT 60,
    updated_at  TEXT    DEFAULT (datetime('now'))
);

-- Known browsers — keyed on a fingerprint (SHA256 of User-Agent + Accept-Language).
-- For raw LDAP clients that have no browser headers we store "ip:<address>" as the fingerprint.
CREATE TABLE IF NOT EXISTS known_devices (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    username            TEXT    NOT NULL,
    browser_fingerprint TEXT    NOT NULL DEFAULT '',
    source_ip           TEXT    DEFAULT '',
    user_agent          TEXT    DEFAULT '',
    accept_language     TEXT    DEFAULT '',
    device_label        TEXT    DEFAULT '',
    trust_token_hash    TEXT    DEFAULT '',
    trusted_at          TEXT    DEFAULT NULL,
    trusted_until       TEXT    DEFAULT NULL,
    first_seen          TEXT    DEFAULT (datetime('now')),
    last_seen           TEXT    DEFAULT (datetime('now')),
    trusted             INTEGER DEFAULT 0,
    UNIQUE(username, browser_fingerprint)
);

-- User emails — used to send the MFA-change verification code.
CREATE TABLE IF NOT EXISTS user_emails (
    username    TEXT    PRIMARY KEY,
    email       TEXT    NOT NULL,
    updated_at  TEXT    DEFAULT (datetime('now'))
);

-- System events log (authentik-inspired)
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type  TEXT    NOT NULL,
    username    TEXT    DEFAULT '',
    source_ip   TEXT    DEFAULT '',
    action      TEXT    NOT NULL,
    context     TEXT    DEFAULT '{}',
    severity    TEXT    DEFAULT 'info',
    created_at  TEXT    DEFAULT (datetime('now'))
);

-- Used TOTP tokens (replay protection — same code can't be used twice)
CREATE TABLE IF NOT EXISTS used_totp_tokens (
    username    TEXT    NOT NULL,
    token_hash  TEXT    NOT NULL,
    used_at_ts  INTEGER NOT NULL,
    PRIMARY KEY (username, token_hash)
);
CREATE INDEX IF NOT EXISTS idx_used_totp_used_at ON used_totp_tokens(used_at_ts);

-- Persistent per-IP rate limiting (replaces in-memory dicts that were lost on restart)
CREATE TABLE IF NOT EXISTS rate_attempts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scope       TEXT    NOT NULL DEFAULT 'proxy',
    ip          TEXT    NOT NULL,
    attempted_at_ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_attempts_scope_ip_ts ON rate_attempts(scope, ip, attempted_at_ts);

CREATE TABLE IF NOT EXISTS rate_blocked (
    scope       TEXT    NOT NULL DEFAULT 'proxy',
    ip          TEXT    NOT NULL,
    unblock_at_ts INTEGER NOT NULL,
    reason      TEXT    DEFAULT '',
    PRIMARY KEY (scope, ip)
);

-- Seed default risk policy
INSERT OR IGNORE INTO risk_policies (id, threshold_low, threshold_high) VALUES (1, 30, 60);
"""

# Migrations for existing databases
MIGRATIONS = [
    # Add expires_at to trusted_ips
    "ALTER TABLE trusted_ips ADD COLUMN expires_at TEXT DEFAULT NULL;",
    # Add browser_fingerprint column to known_devices (replaces source_ip as the key)
    "ALTER TABLE known_devices ADD COLUMN browser_fingerprint TEXT NOT NULL DEFAULT '';",
    # source_ip is now just for reference, not the unique key
    "ALTER TABLE known_devices ADD COLUMN source_ip_ref TEXT DEFAULT '';",
    # user_lockouts table for account-level lockout
    """CREATE TABLE IF NOT EXISTS user_lockouts (
        username            TEXT PRIMARY KEY,
        fail_count          INTEGER DEFAULT 0,
        window_start_ts     INTEGER DEFAULT 0,
        last_fail_ts        INTEGER DEFAULT 0,
        blocked_until_ts    INTEGER DEFAULT 0,
        locks_today         INTEGER DEFAULT 0,
        last_lock_date      TEXT DEFAULT '',
        admin_locked        INTEGER DEFAULT 0,
        updated_at          TEXT DEFAULT (datetime('now'))
    );""",
    # user_emails table for MFA change email codes
    """CREATE TABLE IF NOT EXISTS user_emails (
        username    TEXT PRIMARY KEY,
        email       TEXT NOT NULL,
        updated_at  TEXT DEFAULT (datetime('now'))
    );""",
    "ALTER TABLE sessions ADD COLUMN session_key TEXT NOT NULL DEFAULT '';",
    "ALTER TABLE known_devices ADD COLUMN user_agent TEXT DEFAULT '';",
    "ALTER TABLE known_devices ADD COLUMN accept_language TEXT DEFAULT '';",
    "ALTER TABLE known_devices ADD COLUMN device_label TEXT DEFAULT '';",
    "ALTER TABLE known_devices ADD COLUMN trust_token_hash TEXT DEFAULT '';",
    "ALTER TABLE known_devices ADD COLUMN trusted_at TEXT DEFAULT NULL;",
    "ALTER TABLE known_devices ADD COLUMN trusted_until TEXT DEFAULT NULL;",
]


def _run_migrations(db: sqlite3.Connection) -> None:
    """Run schema migrations, silently skipping already-applied ones."""
    # Rebuild trusted_ips if it is still in the legacy global format.
    try:
        row = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='trusted_ips'"
        ).fetchone()
        table_sql = (row[0] or "") if row else ""
        if table_sql and "username" not in table_sql.lower():
            db.execute("ALTER TABLE trusted_ips RENAME TO trusted_ips_legacy")
            db.execute(
                """
                CREATE TABLE trusted_ips (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    username    TEXT    NOT NULL DEFAULT '*',
                    ip_cidr     TEXT    NOT NULL,
                    label       TEXT    DEFAULT '',
                    expires_at  TEXT    DEFAULT NULL,
                    created_at  TEXT    DEFAULT (datetime('now')),
                    UNIQUE(username, ip_cidr)
                )
                """
            )
            db.execute(
                """
                INSERT INTO trusted_ips (username, ip_cidr, label, expires_at, created_at)
                SELECT '*', ip_cidr, label, expires_at, created_at FROM trusted_ips_legacy
                """
            )
            db.execute("DROP TABLE trusted_ips_legacy")
            db.commit()
            logger.info("[DB] Migrated trusted_ips to user-specific schema")
    except Exception as e:
        logger.warning("[DB] trusted_ips migration warning: %s", e)

    for migration in MIGRATIONS:
        try:
            db.execute(migration)
            db.commit()
            logger.info("[DB] Applied migration: %s", migration.strip()[:60])
        except sqlite3.OperationalError as e:
            # "duplicate column" or similar → migration already applied
            if "duplicate column" in str(e).lower():
                pass
            else:
                logger.debug("[DB] Migration skipped: %s", e)


def init_db() -> sqlite3.Connection:
    global _db

    # Close any existing connection to avoid leaking it on re-init
    if _db is not None:
        try:
            _db.close()
        except Exception:
            pass
        _db = None

    db_path = os.path.abspath(config.DB_PATH)
    db_dir = os.path.dirname(db_path)

    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

    _db = sqlite3.connect(db_path, check_same_thread=False)
    _db.row_factory = sqlite3.Row

    # Run schema first (executescript issues an implicit COMMIT and resets
    # isolation_level, so PRAGMAs that need to persist must be set after it)
    _db.executescript(SCHEMA)

    # Run migrations for existing databases
    _run_migrations(_db)

    # Set PRAGMAs AFTER executescript so they are not silently reset
    _db.execute("PRAGMA journal_mode=WAL")
    _db.execute("PRAGMA foreign_keys=ON")
    _db.commit()

    logger.info("SQLite database initialized at %s", db_path)
    return _db


def get_db() -> sqlite3.Connection:
    global _db
    if _db is None:
        return init_db()
    return _db
