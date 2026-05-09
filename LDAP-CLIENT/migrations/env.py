"""Alembic environment for the LDAP-CLIENT database.

Resolves the database URL in this order:

1. ``DATABASE_URL``                 — explicit (preferred for Postgres swaps)
2. ``CLIENT_DB_PATH`` / ``DB_PATH`` — preserves the existing SQLite layout
3. The ``app.config`` value         — last-resort fallback inside the app
"""
from __future__ import annotations

import os
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = None


def _resolve_url() -> str:
    explicit = os.getenv("DATABASE_URL")
    if explicit:
        return explicit

    db_path = os.getenv("CLIENT_DB_PATH") or os.getenv("DB_PATH")
    if not db_path:
        try:
            from app.config import CLIENT_DB_PATH  # type: ignore
            db_path = CLIENT_DB_PATH
        except Exception:
            db_path = "./data/client.db"

    return f"sqlite:///{os.path.abspath(db_path)}"


def run_migrations_offline() -> None:
    context.configure(
        url=_resolve_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    cfg = config.get_section(config.config_ini_section, {})
    cfg["sqlalchemy.url"] = _resolve_url()
    connectable = engine_from_config(cfg, prefix="sqlalchemy.", poolclass=pool.NullPool)

    with connectable.connect() as connection:
        is_sqlite = connection.dialect.name == "sqlite"
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=is_sqlite,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
