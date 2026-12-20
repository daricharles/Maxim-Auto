"""Async SQLAlchemy engine and session lifecycle management.

Configures SQLite connections with WAL mode, foreign-key enforcement,
busy timeout, and NORMAL synchronous mode without ever dropping or
resetting existing database files.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import Settings
from app.core.database_guard import acquire_database_lock
from app.core.exceptions import ValidationAppError

logger = logging.getLogger(__name__)


def _ensure_sqlite_parent_dir(database_url: str) -> None:
    """Create the parent directory for a file-backed SQLite database if needed.

    Never deletes, truncates, or modifies an existing database file.
    """
    url = make_url(database_url)
    if not url.drivername.startswith("sqlite"):
        return
    db_path = url.database
    if not db_path or db_path == ":memory:" or db_path.startswith("file:"):
        return
    Path(db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)


def _configure_sqlite_pragmas(engine: AsyncEngine, busy_timeout_ms: int) -> None:
    """Attach a per-connection PRAGMA initializer for SQLite engines."""

    @event.listens_for(engine.sync_engine, "connect")
    def _on_connect(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
            cursor.execute("PRAGMA synchronous=NORMAL;")
        finally:
            cursor.close()


class DatabaseManager:
    """Manages the SQLAlchemy async engine and session factory."""

    def __init__(
        self,
        database_url: str,
        *,
        sqlite_busy_timeout_ms: int = 5000,
        echo: bool = False,
    ) -> None:
        self._database_url = database_url
        self._sqlite_busy_timeout_ms = sqlite_busy_timeout_ms

        # Every connection switches the file to WAL, so own it first. Reentrant
        # within this process, and held until the process exits (ADR-016).
        acquire_database_lock(database_url)
        url = make_url(database_url)
        connect_args: dict[str, Any] = {}
        if url.drivername.startswith("sqlite"):
            connect_args["timeout"] = sqlite_busy_timeout_ms / 1000.0

        self._engine: AsyncEngine = create_async_engine(
            database_url,
            echo=echo,
            future=True,
            pool_pre_ping=True,
            connect_args=connect_args,
        )

        if url.drivername.startswith("sqlite"):
            _configure_sqlite_pragmas(self._engine, sqlite_busy_timeout_ms)

        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> DatabaseManager:
        """Create a DatabaseManager from validated application settings."""
        return cls(
            settings.database_url,
            sqlite_busy_timeout_ms=settings.sqlite_busy_timeout_ms,
        )

    @property
    def engine(self) -> AsyncEngine:
        return self._engine

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        return self._session_factory

    @property
    def database_url(self) -> str:
        return self._database_url

    def ensure_storage_directory(self) -> None:
        """Ensure parent directory exists for a file-backed SQLite database."""
        _ensure_sqlite_parent_dir(self._database_url)

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Yield a managed AsyncSession with rollback on unhandled error."""
        self.ensure_storage_directory()
        async with self._session_factory() as db_session:
            try:
                yield db_session
            except Exception:
                await db_session.rollback()
                raise

    async def check_connection(self) -> bool:
        """Execute a lightweight connectivity check against the database."""
        self.ensure_storage_directory()
        async with self._engine.connect() as conn:
            result = await conn.execute(text("SELECT 1"))
            return result.scalar() == 1

    async def get_sqlite_pragmas(self) -> dict[str, Any]:
        """Return active SQLite PRAGMA settings for verification/diagnostics."""
        self.ensure_storage_directory()
        async with self._engine.connect() as conn:
            journal_mode = (await conn.execute(text("PRAGMA journal_mode;"))).scalar()
            foreign_keys = (await conn.execute(text("PRAGMA foreign_keys;"))).scalar()
            busy_timeout = (await conn.execute(text("PRAGMA busy_timeout;"))).scalar()
            synchronous = (await conn.execute(text("PRAGMA synchronous;"))).scalar()
            return {
                "journal_mode": str(journal_mode).lower() if journal_mode is not None else None,
                "foreign_keys": int(foreign_keys) if foreign_keys is not None else None,
                "busy_timeout": int(busy_timeout) if busy_timeout is not None else None,
                "synchronous": int(synchronous) if synchronous is not None else None,
            }

    async def dispose(self) -> None:
        """Close pooled database connections cleanly on shutdown."""
        logger.info("Disposing database engine")
        await self._engine.dispose()


def _extract_sqlalchemy_session(component: Any) -> AsyncSession | None:
    """Return the underlying SQLAlchemy `AsyncSession` if `component` wraps one."""
    if component is None:
        return None
    if isinstance(component, AsyncSession):
        return component
    direct_session = getattr(component, "_session", None)
    if isinstance(direct_session, AsyncSession):
        return direct_session
    repo = getattr(component, "_repository", None)
    if repo is not None:
        repo_session = getattr(repo, "_session", None)
        if isinstance(repo_session, AsyncSession):
            return repo_session
    return None


def assert_shared_sqlalchemy_session(
    *repositories_and_services: Any,
    owner: str = "Service",
) -> None:
    """Verify all supplied SQLAlchemy-backed repositories/services share one `AsyncSession`.

    Non-SQLAlchemy test doubles (components without an `AsyncSession`) are skipped so unit
    testability is preserved. Any two SQLAlchemy-backed components bound to distinct
    `AsyncSession` instances fail closed immediately during service construction.
    """
    seen_session: AsyncSession | None = None
    for component in repositories_and_services:
        session = _extract_sqlalchemy_session(component)
        if session is None:
            continue
        if seen_session is None:
            seen_session = session
        elif session is not seen_session:
            raise ValidationAppError(
                f"{owner} requires all SQLAlchemy-backed repositories and services "
                "to share the same AsyncSession."
            )
