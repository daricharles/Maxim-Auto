"""Tests for durable SQLite-backed application preferences (Phase 2C.4)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import ValidationAppError
from app.db.session import DatabaseManager
from app.domain.audit import AuditEventRecord, AuditOutcome
from app.domain.preferences import ThemePreference
from app.main import create_app
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.preferences_repository import SQLAlchemyPreferencesRepository
from app.services.audit_service import AuditService
from app.services.preferences_service import PreferencesService
from tests.conftest import AUTH_HEADERS, TEST_API_TOKEN, run_alembic_downgrade, run_alembic_upgrade


@pytest.mark.asyncio
async def test_preferences_repository_defaults_and_upserts(db_session: AsyncSession) -> None:
    repo = SQLAlchemyPreferencesRepository(db_session)

    assert await repo.get_preferences() is None

    first_ts = datetime(2026, 12, 17, 20, 15, 0, tzinfo=UTC)
    created = await repo.upsert_theme(ThemePreference.DARK, first_ts)
    assert created.theme is ThemePreference.DARK
    assert created.updated_at == first_ts

    second_ts = datetime(2026, 12, 17, 20, 16, 0, tzinfo=UTC)
    updated = await repo.upsert_theme(ThemePreference.LIGHT, second_ts)
    assert updated.theme is ThemePreference.LIGHT
    assert updated.updated_at == second_ts

    loaded = await repo.get_preferences()
    assert loaded is not None
    assert loaded.theme is ThemePreference.LIGHT
    assert loaded.updated_at == second_ts


@pytest.mark.asyncio
async def test_preferences_database_check_constraints_enforce_valid_theme_and_singleton(
    migrated_db_manager: DatabaseManager,
) -> None:
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text(
                    "INSERT INTO app_preferences (id, theme, updated_at) "
                    "VALUES (1, 'neon_purple', '2026-12-17T20:00:00+00:00')"
                )
            )
            await session.commit()

    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text(
                    "INSERT INTO app_preferences (id, theme, updated_at) "
                    "VALUES (2, 'dark', '2026-12-17T20:00:00+00:00')"
                )
            )
            await session.commit()


@pytest.mark.asyncio
async def test_preferences_service_validation_and_audit_trail(db_session: AsyncSession) -> None:
    pref_repo = SQLAlchemyPreferencesRepository(db_session)
    audit_service = AuditService(SQLAlchemyAuditRepository(db_session))
    service = PreferencesService(pref_repo, audit_service=audit_service)

    default_prefs = await service.get_preferences()
    assert default_prefs.theme is ThemePreference.SYSTEM
    assert default_prefs.updated_at is None

    saved = await service.update_theme(ThemePreference.DARK)
    assert saved.theme is ThemePreference.DARK
    assert saved.updated_at is not None
    assert saved.updated_at.tzinfo == UTC

    events, total = await audit_service.list_events(event_type="preferences.theme_updated")
    assert total == 1
    assert events[0].metadata["theme"] == "dark"
    assert events[0].metadata["previous_theme"] == "system"

    with pytest.raises(ValidationAppError):
        await service.update_theme("solarized")


@pytest.mark.asyncio
async def test_preferences_api_default_and_all_valid_themes(api_client: AsyncClient) -> None:
    initial = await api_client.get("/api/v1/settings/preferences")
    assert initial.status_code == 200
    assert initial.json() == {"theme": "system", "updated_at": None}

    for theme_value in ("light", "dark", "system"):
        put_resp = await api_client.put(
            "/api/v1/settings/preferences",
            json={"theme": theme_value},
        )
        assert put_resp.status_code == 200
        body = put_resp.json()
        assert body["theme"] == theme_value
        assert isinstance(body["updated_at"], str)

        get_resp = await api_client.get("/api/v1/settings/preferences")
        assert get_resp.status_code == 200
        assert get_resp.json()["theme"] == theme_value
        assert get_resp.json()["updated_at"] == body["updated_at"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"theme": "midnight"},
        {"theme": ""},
        {"theme": "DARK"},
        {"theme": None},
        {"theme": 123},
        {},
        {"theme": "dark", "unexpected_key": "injected"},
    ],
)
async def test_preferences_api_rejects_invalid_values_and_extra_fields(
    api_client: AsyncClient,
    payload: dict[str, object],
) -> None:
    resp = await api_client.put("/api/v1/settings/preferences", json=payload)
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_preferences_persist_across_application_restarts(
    temp_db_url: str,
    tmp_path: Path,
) -> None:
    await run_alembic_upgrade(temp_db_url, "head")

    settings1 = Settings(
        _env_file=None,
        env="testing",
        database_url=temp_db_url,
        work_dir=tmp_path / "work",
        api_token=TEST_API_TOKEN,
    )
    app1 = create_app(settings=settings1)
    async with app1.router.lifespan_context(app1):
        transport1 = ASGITransport(app=app1)
        async with AsyncClient(
            transport=transport1, base_url="http://127.0.0.1:8000", headers=AUTH_HEADERS
        ) as client1:
            put_resp = await client1.put(
                "/api/v1/settings/preferences",
                json={"theme": "dark"},
            )
            assert put_resp.status_code == 200
            saved_timestamp = put_resp.json()["updated_at"]

    # Launch a completely new FastAPI app instance against the same SQLite file
    settings2 = Settings(
        _env_file=None,
        env="testing",
        database_url=temp_db_url,
        work_dir=tmp_path / "work",
        api_token=TEST_API_TOKEN,
    )
    app2 = create_app(settings=settings2)
    async with app2.router.lifespan_context(app2):
        transport2 = ASGITransport(app=app2)
        async with AsyncClient(
            transport=transport2, base_url="http://127.0.0.1:8000", headers=AUTH_HEADERS
        ) as client2:
            get_resp = await client2.get("/api/v1/settings/preferences")
            assert get_resp.status_code == 200
            assert get_resp.json() == {"theme": "dark", "updated_at": saved_timestamp}


@pytest.mark.asyncio
async def test_preferences_api_enforces_bearer_token_authentication(
    temp_db_url: str,
    migrated_db_manager: DatabaseManager,
    tmp_path: Path,
) -> None:
    token = "preferences-test-token-256bit-value"
    settings = Settings(
        _env_file=None,
        env="testing",
        database_url=temp_db_url,
        work_dir=tmp_path / "work",
        api_token=SecretStr(token),
    )
    app = create_app(settings=settings, db_manager=migrated_db_manager)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            assert (await client.get("/api/v1/settings/preferences")).status_code == 401
            assert (
                await client.put("/api/v1/settings/preferences", json={"theme": "dark"})
            ).status_code == 401
            assert (
                await client.get(
                    "/api/v1/settings/preferences",
                    headers={"Authorization": "Bearer wrong-token"},
                )
            ).status_code == 401

            headers = {"Authorization": f"Bearer {token}"}
            get_ok = await client.get("/api/v1/settings/preferences", headers=headers)
            assert get_ok.status_code == 200
            assert get_ok.json()["theme"] == "system"

            put_ok = await client.put(
                "/api/v1/settings/preferences",
                json={"theme": "dark"},
                headers=headers,
            )
            assert put_ok.status_code == 200
            assert put_ok.json()["theme"] == "dark"


@pytest.mark.asyncio
async def test_alembic_preferences_migration_upgrade_and_downgrade(temp_db_url: str) -> None:
    await run_alembic_upgrade(temp_db_url, "head")

    manager = DatabaseManager(temp_db_url)
    try:
        async with manager.engine.connect() as conn:
            tables = set(
                (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).scalars()
            )
            assert "app_preferences" in tables
            assert "audit_events" in tables
    finally:
        await manager.dispose()

    await run_alembic_downgrade(temp_db_url, "20261217_0001")

    manager_mid = DatabaseManager(temp_db_url)
    try:
        async with manager_mid.engine.connect() as conn:
            tables = set(
                (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).scalars()
            )
            assert "app_preferences" not in tables
            assert "audit_events" in tables
    finally:
        await manager_mid.dispose()

    await run_alembic_upgrade(temp_db_url, "head")


@pytest.mark.asyncio
async def test_get_unset_preferences_does_not_mutate_database(
    api_client: AsyncClient,
    migrated_db_manager: DatabaseManager,
) -> None:
    resp = await api_client.get("/api/v1/settings/preferences")
    assert resp.status_code == 200
    assert resp.json() == {"theme": "system", "updated_at": None}

    async with migrated_db_manager.session() as session:
        count = (await session.execute(text("SELECT COUNT(*) FROM app_preferences"))).scalar_one()
        assert count == 0


@pytest.mark.asyncio
async def test_concurrent_first_writes_leave_singleton_preferences_row_consistent(
    migrated_db_manager: DatabaseManager,
) -> None:
    async def _write(theme: ThemePreference) -> ThemePreference:
        async with migrated_db_manager.session() as session:
            repo = SQLAlchemyPreferencesRepository(session)
            saved = await repo.upsert_theme(theme, datetime.now(UTC))
            return saved.theme

    results = await asyncio.gather(
        _write(ThemePreference.DARK),
        _write(ThemePreference.LIGHT),
        _write(ThemePreference.SYSTEM),
    )
    assert set(results).issubset(
        {ThemePreference.DARK, ThemePreference.LIGHT, ThemePreference.SYSTEM}
    )

    async with migrated_db_manager.session() as session:
        rows = (await session.execute(text("SELECT id, theme FROM app_preferences"))).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == 1
        assert rows[0][1] in ("system", "light", "dark")


@pytest.mark.asyncio
async def test_alembic_upgrade_preserves_existing_phase_2c1_audit_records(
    temp_db_url: str,
) -> None:
    # Start on Phase 1 / 2C.1 revision before app_preferences existed
    await run_alembic_upgrade(temp_db_url, "20261217_0001")

    manager_v1 = DatabaseManager(temp_db_url)
    try:
        async with manager_v1.session() as session:
            audit = AuditService(SQLAlchemyAuditRepository(session))
            seeded = await audit.record_event(
                event_type="lifecycle.startup",
                actor="tauri",
                source="desktop",
                metadata={"phase": "2c1"},
            )
    finally:
        await manager_v1.dispose()

    # Upgrade existing DB to Phase 2C.4 head
    await run_alembic_upgrade(temp_db_url, "head")

    manager_v2 = DatabaseManager(temp_db_url)
    try:
        async with manager_v2.session() as session:
            audit = AuditService(SQLAlchemyAuditRepository(session))
            preserved = await audit.get_event(seeded.id)
            assert preserved is not None
            assert preserved.event_type == "lifecycle.startup"
            assert preserved.metadata == {"phase": "2c1"}

            pref_repo = SQLAlchemyPreferencesRepository(session)
            assert await pref_repo.get_preferences() is None
            saved = await pref_repo.upsert_theme(ThemePreference.DARK, datetime.now(UTC))
            assert saved.theme is ThemePreference.DARK
    finally:
        await manager_v2.dispose()


class _FailingPreferenceAuditService(AuditService):
    """AuditService test double that simulates a persistence failure."""

    async def record_event(
        self,
        *,
        event_type: str,
        actor: str = "system",
        source: str = "backend",
        outcome: AuditOutcome = AuditOutcome.SUCCESS,
        resource_type: str | None = None,
        resource_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        occurred_at: datetime | None = None,
        commit: bool = True,
    ) -> AuditEventRecord:
        raise RuntimeError(f"Simulated audit failure for {event_type}")


@pytest.mark.asyncio
async def test_preferences_audit_failure_rolls_back_insert_and_update(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Audit failure must roll back both first-time theme inserts and subsequent updates."""
    # 1. Failing audit on first-time insert leaves app_preferences empty.
    async with migrated_db_manager.session() as failing_insert_session:
        pref_repo = SQLAlchemyPreferencesRepository(failing_insert_session)
        failing_audit = _FailingPreferenceAuditService(
            SQLAlchemyAuditRepository(failing_insert_session)
        )
        service = PreferencesService(pref_repo, audit_service=failing_audit)

        with pytest.raises(RuntimeError, match=r"preferences\.theme_updated"):
            await service.update_theme(ThemePreference.DARK)

        # Even committing the session explicitly afterward must persist nothing.
        await failing_insert_session.commit()

    async with migrated_db_manager.session() as verify_session:
        assert await SQLAlchemyPreferencesRepository(verify_session).get_preferences() is None
        _, audit_total = await AuditService(SQLAlchemyAuditRepository(verify_session)).list_events()
        assert audit_total == 0

    # 2. Persist a valid initial preference cleanly.
    async with migrated_db_manager.session() as seed_session:
        pref_repo = SQLAlchemyPreferencesRepository(seed_session)
        audit_svc = AuditService(SQLAlchemyAuditRepository(seed_session))
        service = PreferencesService(pref_repo, audit_service=audit_svc)
        saved = await service.update_theme(ThemePreference.LIGHT)
        assert saved.theme is ThemePreference.LIGHT

    # 3. Failing audit on subsequent update rolls back to the previously committed theme.
    async with migrated_db_manager.session() as failing_update_session:
        pref_repo = SQLAlchemyPreferencesRepository(failing_update_session)
        failing_audit = _FailingPreferenceAuditService(
            SQLAlchemyAuditRepository(failing_update_session)
        )
        service = PreferencesService(pref_repo, audit_service=failing_audit)

        with pytest.raises(RuntimeError, match=r"preferences\.theme_updated"):
            await service.update_theme(ThemePreference.DARK)

        await failing_update_session.commit()

    async with migrated_db_manager.session() as verify_session:
        stored = await SQLAlchemyPreferencesRepository(verify_session).get_preferences()
        assert stored is not None
        assert stored.theme is ThemePreference.LIGHT
        events, audit_total = await AuditService(
            SQLAlchemyAuditRepository(verify_session)
        ).list_events(event_type="preferences.theme_updated")
        assert audit_total == 1
        assert events[0].metadata["theme"] == "light"


@pytest.mark.asyncio
async def test_preferences_mutation_failure_persists_no_orphan_audit_event(
    migrated_db_manager: DatabaseManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When preference persistence fails, no audit event is committed independently."""
    async with migrated_db_manager.session() as session:
        pref_repo = SQLAlchemyPreferencesRepository(session)
        audit_svc = AuditService(SQLAlchemyAuditRepository(session))
        service = PreferencesService(pref_repo, audit_service=audit_svc)

        async def _fail_upsert(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("Simulated preference write failure")

        monkeypatch.setattr(pref_repo, "upsert_theme", _fail_upsert)

        with pytest.raises(RuntimeError, match="Simulated preference write failure"):
            await service.update_theme(ThemePreference.DARK)

    async with migrated_db_manager.session() as verify_session:
        assert await SQLAlchemyPreferencesRepository(verify_session).get_preferences() is None
        _, audit_total = await AuditService(SQLAlchemyAuditRepository(verify_session)).list_events()
        assert audit_total == 0


@pytest.mark.asyncio
async def test_preferences_service_concurrent_first_writes_commit_atomically(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Concurrent first-time theme updates through PreferencesService stay consistent."""

    async def _update(theme: ThemePreference) -> ThemePreference:
        async with migrated_db_manager.session() as session:
            pref_repo = SQLAlchemyPreferencesRepository(session)
            audit_svc = AuditService(SQLAlchemyAuditRepository(session))
            service = PreferencesService(pref_repo, audit_service=audit_svc)
            saved = await service.update_theme(theme)
            return saved.theme

    results = await asyncio.gather(
        _update(ThemePreference.DARK),
        _update(ThemePreference.LIGHT),
        _update(ThemePreference.SYSTEM),
    )
    assert set(results).issubset(
        {ThemePreference.DARK, ThemePreference.LIGHT, ThemePreference.SYSTEM}
    )

    async with migrated_db_manager.session() as verify_session:
        rows = (
            await verify_session.execute(text("SELECT id, theme FROM app_preferences"))
        ).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == 1
        assert rows[0][1] in ("system", "light", "dark")

        _, audit_total = await AuditService(SQLAlchemyAuditRepository(verify_session)).list_events(
            event_type="preferences.theme_updated"
        )
        assert audit_total >= 1
