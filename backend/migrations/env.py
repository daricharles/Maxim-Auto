"""Alembic migration environment supporting async SQLite and future PostgreSQL."""

from __future__ import annotations

import asyncio
import sqlite3
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine, pool
from sqlalchemy.engine import Connection
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import async_engine_from_config

from app.core.config import get_settings
from app.core.database_guard import (
    acquire_database_lock,
    backup_database,
    current_revision,
    read_only_connection,
    require_no_foreign_holders,
)
from app.db.base import Base
from app.db.models import (  # noqa: F401 — ensure model metadata loads
    AppPreferencesModel,
    AssessmentExecutionModel,
    AssessmentModel,
    AuditEventModel,
    AuthorizationRecordModel,
    ControlSessionModel,
    ControlStateModel,
    EngagementModel,
    ExecutionCleanupTaskModel,
    PolicySnapshotModel,
    RequestLedgerModel,
    ScopeExclusionModel,
    TargetModel,
    UnverifiedWorkModel,
)
from app.db.session import _ensure_sqlite_parent_dir

config = context.config

if config.config_file_name is not None and not config.attributes.get("skip_logging_config"):
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_database_url() -> str:
    override_url = config.attributes.get("database_url")
    if isinstance(override_url, str) and override_url.strip():
        return override_url
    return get_settings().database_url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (SQL script generation)."""
    url = _resolve_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=url.startswith("sqlite"),
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    """Configure and execute migrations using an active synchronous connection."""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        render_as_batch=connection.dialect.name == "sqlite",
    )

    with context.begin_transaction():
        context.run_migrations()


def _completes_read_only(path: Path) -> bool:
    """Run the requested command on a connection that cannot write.

    `alembic current` and a no-op upgrade finish here and leave the files as found. False
    means the command has something to write. Only public APIs: nothing depends on how
    Alembic plans its steps.
    """

    def connect() -> sqlite3.Connection:
        if path.exists():
            return read_only_connection(path)
        empty = sqlite3.connect(":memory:")  # so `current` does not create the file
        empty.execute("PRAGMA query_only=ON")
        return empty

    engine = create_engine("sqlite://", creator=connect, poolclass=pool.NullPool)
    try:
        with engine.connect() as connection:
            do_run_migrations(connection)
    except OperationalError as exc:
        code = getattr(exc.orig, "sqlite_errorcode", 0)
        if code & 0xFF != sqlite3.SQLITE_READONLY:
            raise
        return False
    finally:
        engine.dispose()
    return True


def _back_up(path: Path) -> None:
    """Every change to a database that holds anything is preceded by a verified copy."""
    revision, has_tables = current_revision(path)
    if has_tables:
        backup_database(path, label=f"pre-migration-{revision or 'unversioned'}")


async def _migrate(url: str) -> None:
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = url

    connectable = async_engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


async def run_async_migrations() -> None:
    """Own the database, back it up if it will change, then migrate (ADR-016).

    The lock is reentrant within one process, so `app.serve` (which already holds it)
    and a manual `alembic` invocation (which must take it) share this path.
    """
    url = _resolve_database_url()
    _ensure_sqlite_parent_dir(url)
    path = acquire_database_lock(url)
    if path is not None:
        require_no_foreign_holders(path)
        if _completes_read_only(path):
            return
        _back_up(path)
    await _migrate(url)


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    existing_connection = config.attributes.get("connection")
    if existing_connection is not None:
        do_run_migrations(existing_connection)
        return
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
