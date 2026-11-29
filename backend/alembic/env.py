"""Alembic environment script for CloudSentinel database migrations."""

from __future__ import annotations

from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine, engine_from_config, pool, text

from app.core.config import get_settings
from app.db import models  # noqa: F401 - register all ORM tables
from app.db.base import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _sync_url() -> str:
    cfg = get_settings()
    url = cfg.database_sync_url
    if url.startswith("sqlite"):
        return url
    if cfg.database_url.startswith("sqlite+aiosqlite:///"):
        return "sqlite:///" + cfg.database_url.removeprefix("sqlite+aiosqlite:///")
    try:
        eng = create_engine(url, pool_pre_ping=True, connect_args={"connect_timeout": 3})
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        eng.dispose()
        return url
    except Exception:
        if not cfg.db_fallback_to_sqlite:
            raise
        sqlite_path = Path(cfg.sqlite_database_path).expanduser().resolve()
        sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        return cfg.sqlite_database_sync_url


def run_migrations_offline() -> None:
    url = _sync_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        render_as_batch=url.startswith("sqlite"),
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    url = _sync_url()
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = url
    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            render_as_batch=(connection.dialect.name == "sqlite"),
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
