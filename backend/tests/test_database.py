"""Database engine, SQLite PRAGMA, session, migration, and data-preservation tests."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.config import Settings
from app.db.session import DatabaseManager
from app.main import create_app
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.services.audit_service import AuditService
from tests.conftest import TEST_API_TOKEN, run_alembic_downgrade, run_alembic_upgrade


@pytest.mark.asyncio
async def test_sqlite_wal_mode_foreign_keys_and_busy_timeout(
    migrated_db_manager: DatabaseManager,
) -> None:
    assert await migrated_db_manager.check_connection() is True

    pragmas = await migrated_db_manager.get_sqlite_pragmas()
    assert pragmas["journal_mode"] == "wal"
    assert pragmas["foreign_keys"] == 1
    assert pragmas["busy_timeout"] == 5000


@pytest.mark.asyncio
async def test_sqlite_foreign_key_enforcement_blocks_orphan_rows(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.engine.begin() as conn:
        await conn.execute(text("CREATE TABLE fk_parent (id INTEGER PRIMARY KEY)"))
        await conn.execute(
            text(
                "CREATE TABLE fk_child ("
                "id INTEGER PRIMARY KEY, "
                "parent_id INTEGER NOT NULL REFERENCES fk_parent(id)"
                ")"
            )
        )

    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(text("INSERT INTO fk_child (id, parent_id) VALUES (1, 99999)"))
            await session.commit()


@pytest.mark.asyncio
async def test_session_rolls_back_on_unhandled_error(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.engine.begin() as conn:
        await conn.execute(text("CREATE TABLE tx_probe (id INTEGER PRIMARY KEY, label TEXT)"))

    with pytest.raises(RuntimeError, match="abort tx"):
        async with migrated_db_manager.session() as session:
            await session.execute(text("INSERT INTO tx_probe (id, label) VALUES (1, 'pending')"))
            raise RuntimeError("abort tx")

    async with migrated_db_manager.session() as session:
        count = (await session.execute(text("SELECT COUNT(*) FROM tx_probe"))).scalar_one()
        assert count == 0


@pytest.mark.asyncio
async def test_alembic_upgrade_and_downgrade_cycle(temp_db_url: str) -> None:
    await run_alembic_upgrade(temp_db_url, "head")

    manager = DatabaseManager(temp_db_url)
    try:
        async with manager.engine.connect() as conn:
            tables = set(
                (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).scalars()
            )
            assert "audit_events" in tables
            assert "alembic_version" in tables
    finally:
        await manager.dispose()

    await run_alembic_downgrade(temp_db_url, "base")

    manager_after_down = DatabaseManager(temp_db_url)
    try:
        async with manager_after_down.engine.connect() as conn:
            tables_after = set(
                (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).scalars()
            )
            assert "audit_events" not in tables_after
    finally:
        await manager_after_down.dispose()

    # Re-upgrade cleanly
    await run_alembic_upgrade(temp_db_url, "head")


@pytest.mark.asyncio
async def test_startup_does_not_destroy_existing_database_contents(
    temp_db_path: Path,
    temp_db_url: str,
) -> None:
    await run_alembic_upgrade(temp_db_url, "head")

    # Seed an audit event before application startup
    manager1 = DatabaseManager(temp_db_url)
    try:
        async with manager1.session() as session:
            service = AuditService(SQLAlchemyAuditRepository(session))
            seeded = await service.record_event(
                event_type="system.seed",
                actor="tester",
                source="test_database",
                metadata={"marker": "must-survive-restart"},
            )
    finally:
        await manager1.dispose()

    assert await asyncio.to_thread(temp_db_path.exists)

    # Start and stop a fresh FastAPI application pointing at the same database
    settings = Settings(
        _env_file=None,
        env="testing",
        database_url=temp_db_url,
        api_token=TEST_API_TOKEN,
    )
    app = create_app(settings=settings)
    async with app.router.lifespan_context(app):
        async with app.state.db_manager.session() as session:
            service = AuditService(SQLAlchemyAuditRepository(session))
            persisted = await service.get_event(seeded.id)
            assert persisted is not None
            assert persisted.metadata["marker"] == "must-survive-restart"
