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


UPGRADE_STATEMENTS: list[str] = [
    """
    CREATE TABLE IF NOT EXISTS web_sessions (
        id                  TEXT    PRIMARY KEY,
        username            TEXT    NOT NULL,
        display_name        TEXT    DEFAULT '',
        user_dn             TEXT    DEFAULT '',
        user_attrs_json     TEXT    DEFAULT '{}',
        authenticated       INTEGER DEFAULT 0,
        login_method        TEXT    DEFAULT 'password',
        browser_fingerprint TEXT    DEFAULT '',
        mfa_enroll_required INTEGER DEFAULT 0,
        created_at_ts       INTEGER NOT NULL,
        expires_at_ts       INTEGER NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_web_sessions_expires ON web_sessions(expires_at_ts)",
    """
    CREATE TABLE IF NOT EXISTS otp_codes (
        username        TEXT    PRIMARY KEY,
        code_hash       TEXT    NOT NULL,
        expires_at_ts   INTEGER NOT NULL,
        used            INTEGER DEFAULT 0,
        created_at_ts   INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mfa_change_pending (
        session_id      TEXT    PRIMARY KEY,
        username        TEXT    NOT NULL,
        code_hash       TEXT    NOT NULL,
        expires_at_ts   INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS trusted_ip_pending (
        session_id      TEXT    PRIMARY KEY,
        username        TEXT    NOT NULL,
        ip_cidr         TEXT    NOT NULL,
        label           TEXT    DEFAULT '',
        code_hash       TEXT    NOT NULL,
        expires_at_ts   INTEGER NOT NULL,
        attempts        INTEGER DEFAULT 0,
        email_verified  INTEGER DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rate_attempts (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        bucket          TEXT    NOT NULL,
        attempted_at_ts INTEGER NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_rate_attempts_bucket_ts ON rate_attempts(bucket, attempted_at_ts)",
    """
    CREATE TABLE IF NOT EXISTS auth_failures (
        scope           TEXT    PRIMARY KEY,
        fail_count      INTEGER DEFAULT 0,
        first_fail_ts   INTEGER NOT NULL,
        last_fail_ts    INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_blocked (
        scope               TEXT    PRIMARY KEY,
        blocked_until_ts    INTEGER NOT NULL,
        admin_locked        INTEGER DEFAULT 0,
        updated_at_ts       INTEGER NOT NULL
    )
    """,
]

DOWNGRADE_STATEMENTS: list[str] = [
    "DROP TABLE IF EXISTS auth_blocked",
    "DROP TABLE IF EXISTS auth_failures",
    "DROP INDEX IF EXISTS idx_rate_attempts_bucket_ts",
    "DROP TABLE IF EXISTS rate_attempts",
    "DROP TABLE IF EXISTS trusted_ip_pending",
    "DROP TABLE IF EXISTS mfa_change_pending",
    "DROP TABLE IF EXISTS otp_codes",
    "DROP INDEX IF EXISTS idx_web_sessions_expires",
    "DROP TABLE IF EXISTS web_sessions",
]


def upgrade() -> None:
    for stmt in UPGRADE_STATEMENTS:
        op.execute(stmt)


def downgrade() -> None:
    for stmt in DOWNGRADE_STATEMENTS:
        op.execute(stmt)
