"""Shared pytest fixtures using isolated temporary SQLite databases."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from httpx import ASGITransport, AsyncClient
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, clear_settings_cache
from app.db.session import DatabaseManager
from app.main import create_app

BACKEND_ROOT = Path(__file__).resolve().parent.parent


def _build_alembic_config(database_url: str) -> Config:
    alembic_cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_ROOT / "migrations"))
    alembic_cfg.attributes["database_url"] = database_url
    alembic_cfg.attributes["skip_logging_config"] = True
    return alembic_cfg


async def run_alembic_upgrade(database_url: str, revision: str = "head") -> None:
    """Apply Alembic migrations to an isolated database URL inside an async loop."""
    alembic_cfg = _build_alembic_config(database_url)
    manager = DatabaseManager(database_url)
    manager.ensure_storage_directory()
    try:

        def _do_upgrade(connection: Connection) -> None:
            alembic_cfg.attributes["connection"] = connection
            command.upgrade(alembic_cfg, revision)

        async with manager.engine.begin() as conn:
            await conn.run_sync(_do_upgrade)
    finally:
        await manager.dispose()


async def run_alembic_downgrade(database_url: str, revision: str = "base") -> None:
    """Downgrade Alembic migrations on an isolated database URL inside an async loop."""
    alembic_cfg = _build_alembic_config(database_url)
    manager = DatabaseManager(database_url)
    manager.ensure_storage_directory()
    try:

        def _do_downgrade(connection: Connection) -> None:
            alembic_cfg.attributes["connection"] = connection
            command.downgrade(alembic_cfg, revision)

        async with manager.engine.begin() as conn:
            await conn.run_sync(_do_downgrade)
    finally:
        await manager.dispose()


@pytest.fixture(autouse=True)
def _reset_settings_cache() -> None:
    clear_settings_cache()


@pytest.fixture
def temp_db_path(tmp_path: Path) -> Path:
    """Provide an isolated temporary SQLite file path per test."""
    return tmp_path / "test_cybersentinel.db"


@pytest.fixture
def temp_db_url(temp_db_path: Path) -> str:
    """Provide an async SQLite URL backed by a temporary file."""
    return f"sqlite+aiosqlite:///{temp_db_path}"


@pytest.fixture
def test_settings(temp_db_url: str, tmp_path: Path) -> Settings:
    """Construct validated Settings pointing exclusively to temporary test paths."""
    return Settings(
        _env_file=None,
        env="testing",
        log_level="INFO",
        database_url=temp_db_url,
        work_dir=tmp_path / "work",
        api_token=None,
    )


@pytest_asyncio.fixture
async def migrated_db_manager(temp_db_url: str) -> AsyncIterator[DatabaseManager]:
    """Provide a migrated DatabaseManager backed by an isolated temporary SQLite file."""
    await run_alembic_upgrade(temp_db_url)
    manager = DatabaseManager(temp_db_url, sqlite_busy_timeout_ms=5000)
    try:
        yield manager
    finally:
        await manager.dispose()


@pytest_asyncio.fixture
async def db_session(migrated_db_manager: DatabaseManager) -> AsyncIterator[AsyncSession]:
    """Yield an isolated AsyncSession against the migrated temporary database."""
    async with migrated_db_manager.session() as session:
        yield session


@pytest_asyncio.fixture
async def api_client(
    test_settings: Settings,
    migrated_db_manager: DatabaseManager,
) -> AsyncIterator[AsyncClient]:
    """Provide an HTTPX AsyncClient wired to a fresh FastAPI app and temp DB."""
    application = create_app(settings=test_settings, db_manager=migrated_db_manager)
    async with application.router.lifespan_context(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            yield client
