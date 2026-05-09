"""initial schema

Revision ID: 0001_initial
Revises:
Create Date: 2026-04-25
"""
from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0001_initial"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# All DDL is plain SQL so it works against both SQLite and PostgreSQL.
# When migrating to Postgres, replace ``INTEGER PRIMARY KEY AUTOINCREMENT``
# with ``SERIAL PRIMARY KEY`` (or ``BIGSERIAL``) in a follow-up revision and
# adjust ``datetime('now')`` to ``CURRENT_TIMESTAMP``.

UPGRADE_STATEMENTS: list[str] = [
    """
    CREATE TABLE IF NOT EXISTS trusted_ips (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        username    TEXT    NOT NULL DEFAULT '*',
        ip_cidr     TEXT    NOT NULL,
        label       TEXT    DEFAULT '',
        expires_at  TEXT    DEFAULT NULL,
        created_at  TEXT    DEFAULT (datetime('now')),
        UNIQUE(username, ip_cidr)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mfa_enrollments (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        username    TEXT    NOT NULL UNIQUE,
        secret      TEXT    NOT NULL,
        verified    INTEGER DEFAULT 0,
        created_at  TEXT    DEFAULT (datetime('now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_contacts (
        username    TEXT    PRIMARY KEY,
        email       TEXT    NOT NULL,
        phone       TEXT    NOT NULL,
        updated_at  TEXT    DEFAULT (datetime('now'))
    )
    """,
    """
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
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mfa_enrollment_tickets (
        token_hash      TEXT    PRIMARY KEY,
        username        TEXT    NOT NULL,
        source_ip       TEXT    NOT NULL,
        expires_at      TEXT    NOT NULL,
        used            INTEGER DEFAULT 0,
        created_at      TEXT    DEFAULT (datetime('now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        id          TEXT    PRIMARY KEY,
        username    TEXT    NOT NULL,
        source_ip   TEXT    NOT NULL,
        created_at  TEXT    DEFAULT (datetime('now')),
        expires_at  TEXT    NOT NULL,
        mfa_verified INTEGER DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS risk_logs (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        username    TEXT    NOT NULL,
        source_ip   TEXT    NOT NULL,
        score       INTEGER NOT NULL,
        factors     TEXT    DEFAULT '{}',
        decision    TEXT    NOT NULL,
        created_at  TEXT    DEFAULT (datetime('now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_logs (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        username    TEXT    NOT NULL,
        source_ip   TEXT    NOT NULL,
        action      TEXT    NOT NULL,
        result      TEXT    NOT NULL,
        details     TEXT    DEFAULT '',
        created_at  TEXT    DEFAULT (datetime('now'))
    )
    """,
    """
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
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS risk_policies (
        id              INTEGER PRIMARY KEY CHECK (id = 1),
        threshold_low   INTEGER DEFAULT 30,
        threshold_high  INTEGER DEFAULT 60,
        updated_at      TEXT    DEFAULT (datetime('now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS known_devices (
        id                  INTEGER PRIMARY KEY AUTOINCREMENT,
        username            TEXT    NOT NULL,
        browser_fingerprint TEXT    NOT NULL DEFAULT '',
        source_ip           TEXT    DEFAULT '',
        first_seen          TEXT    DEFAULT (datetime('now')),
        last_seen           TEXT    DEFAULT (datetime('now')),
        trusted             INTEGER DEFAULT 0,
        UNIQUE(username, browser_fingerprint)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_emails (
        username    TEXT    PRIMARY KEY,
        email       TEXT    NOT NULL,
        updated_at  TEXT    DEFAULT (datetime('now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS events (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type  TEXT    NOT NULL,
        username    TEXT    DEFAULT '',
        source_ip   TEXT    DEFAULT '',
        action      TEXT    NOT NULL,
        context     TEXT    DEFAULT '{}',
        severity    TEXT    DEFAULT 'info',
        created_at  TEXT    DEFAULT (datetime('now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS used_totp_tokens (
        username    TEXT    NOT NULL,
        token_hash  TEXT    NOT NULL,
        used_at_ts  INTEGER NOT NULL,
        PRIMARY KEY (username, token_hash)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_used_totp_used_at ON used_totp_tokens(used_at_ts)",
    """
    CREATE TABLE IF NOT EXISTS rate_attempts (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        scope           TEXT    NOT NULL DEFAULT 'proxy',
        ip              TEXT    NOT NULL,
        attempted_at_ts INTEGER NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_rate_attempts_scope_ip_ts ON rate_attempts(scope, ip, attempted_at_ts)",
    """
    CREATE TABLE IF NOT EXISTS rate_blocked (
        scope           TEXT    NOT NULL DEFAULT 'proxy',
        ip              TEXT    NOT NULL,
        unblock_at_ts   INTEGER NOT NULL,
        reason          TEXT    DEFAULT '',
        PRIMARY KEY (scope, ip)
    )
    """,
    "INSERT OR IGNORE INTO risk_policies (id, threshold_low, threshold_high) VALUES (1, 30, 60)",
]

DOWNGRADE_STATEMENTS: list[str] = [
    "DROP TABLE IF EXISTS rate_blocked",
    "DROP INDEX IF EXISTS idx_rate_attempts_scope_ip_ts",
    "DROP TABLE IF EXISTS rate_attempts",
    "DROP INDEX IF EXISTS idx_used_totp_used_at",
    "DROP TABLE IF EXISTS used_totp_tokens",
    "DROP TABLE IF EXISTS events",
    "DROP TABLE IF EXISTS user_emails",
    "DROP TABLE IF EXISTS known_devices",
    "DROP TABLE IF EXISTS risk_policies",
    "DROP TABLE IF EXISTS user_lockouts",
    "DROP TABLE IF EXISTS auth_logs",
    "DROP TABLE IF EXISTS risk_logs",
    "DROP TABLE IF EXISTS sessions",
    "DROP TABLE IF EXISTS mfa_enrollment_tickets",
    "DROP TABLE IF EXISTS mfa_contact_challenges",
    "DROP TABLE IF EXISTS user_contacts",
    "DROP TABLE IF EXISTS mfa_enrollments",
    "DROP TABLE IF EXISTS trusted_ips",
]


def upgrade() -> None:
    for stmt in UPGRADE_STATEMENTS:
        op.execute(stmt)


def downgrade() -> None:
    for stmt in DOWNGRADE_STATEMENTS:
        op.execute(stmt)
