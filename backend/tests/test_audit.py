"""Append-only audit-event service, persistence, UTC, and API immutability tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import ValidationAppError
from app.core.logging import REDACTED_VALUE
from app.db.session import DatabaseManager
from app.domain.audit import AuditOutcome
from app.main import create_app
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.services.audit_service import AuditService


@pytest.mark.asyncio
async def test_audit_event_recording_and_metadata_persistence(db_session: AsyncSession) -> None:
    service = AuditService(SQLAlchemyAuditRepository(db_session))

    created = await service.record_event(
        event_type="engagement.created",
        actor="local_analyst",
        source="backend.api",
        outcome=AuditOutcome.SUCCESS,
        resource_type="engagement",
        resource_id="eng-001",
        metadata={"scope_count": 3, "dry_run": False},
    )

    assert created.id
    assert created.schema_version == 1
    assert created.event_type == "engagement.created"
    assert created.actor == "local_analyst"
    assert created.source == "backend.api"
    assert created.outcome == AuditOutcome.SUCCESS
    assert created.resource_type == "engagement"
    assert created.resource_id == "eng-001"
    assert created.metadata == {"scope_count": 3, "dry_run": False}
    assert created.occurred_at.tzinfo == UTC

    fetched = await service.get_event(created.id)
    assert fetched is not None
    assert fetched == created
    assert fetched.occurred_at.tzinfo == UTC


@pytest.mark.asyncio
async def test_audit_timestamps_are_normalized_to_utc(db_session: AsyncSession) -> None:
    service = AuditService(SQLAlchemyAuditRepository(db_session))

    plus_two = timezone(timedelta(hours=2))
    explicit_time = datetime(2026, 12, 17, 14, 30, 0, tzinfo=plus_two)
    event_with_offset = await service.record_event(
        event_type="policy.updated",
        actor="analyst",
        source="policy_engine",
        occurred_at=explicit_time,
    )
    assert event_with_offset.occurred_at.tzinfo == UTC
    assert event_with_offset.occurred_at.hour == 12
    assert event_with_offset.occurred_at.minute == 30

    naive_time = datetime(2026, 12, 17, 9, 15, 0)
    event_with_naive = await service.record_event(
        event_type="policy.evaluated",
        actor="system",
        source="policy_engine",
        occurred_at=naive_time,
    )
    assert event_with_naive.occurred_at.tzinfo == UTC
    assert event_with_naive.occurred_at.hour == 9


@pytest.mark.asyncio
async def test_audit_metadata_redacts_secrets_before_persistence(db_session: AsyncSession) -> None:
    service = AuditService(SQLAlchemyAuditRepository(db_session))

    record = await service.record_event(
        event_type="llm.config_changed",
        actor="local_analyst",
        source="llm_manager",
        metadata={
            "provider": "gemini",
            "api_key": "AIzaSyFakeKey12345678901234567890",
            "nested": {
                "authorization": "Bearer top-secret-token",
                "note": "using sk-secretkeyvalue123456",
            },
        },
    )

    persisted = await service.get_event(record.id)
    assert persisted is not None
    assert persisted.metadata["provider"] == "gemini"
    assert persisted.metadata["api_key"] == REDACTED_VALUE
    assert persisted.metadata["nested"]["authorization"] == REDACTED_VALUE
    assert "sk-secretkeyvalue123456" not in persisted.metadata["nested"]["note"]


@pytest.mark.asyncio
async def test_audit_service_rejects_empty_required_fields(db_session: AsyncSession) -> None:
    service = AuditService(SQLAlchemyAuditRepository(db_session))

    with pytest.raises(ValidationAppError):
        await service.record_event(event_type="   ", actor="system", source="backend")

    with pytest.raises(ValidationAppError):
        await service.record_event(event_type="system.check", actor="", source="backend")


def test_audit_service_and_repository_expose_no_update_or_delete_operations() -> None:
    forbidden_methods = (
        "update",
        "update_event",
        "modify",
        "modify_event",
        "delete",
        "delete_event",
        "remove",
        "remove_event",
        "clear",
        "truncate",
    )
    for method_name in forbidden_methods:
        assert not hasattr(AuditService, method_name)
        assert not hasattr(SQLAlchemyAuditRepository, method_name)


@pytest.mark.asyncio
async def test_audit_api_is_strictly_read_only(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    service = AuditService(SQLAlchemyAuditRepository(db_session))
    event = await service.record_event(
        event_type="system.startup",
        actor="system",
        source="backend.lifespan",
        metadata={"phase": 1},
    )

    list_resp = await api_client.get("/api/v1/audit/events")
    assert list_resp.status_code == 200
    list_body = list_resp.json()
    assert list_body["total"] == 1
    assert list_body["items"][0]["id"] == event.id
    assert list_body["items"][0]["metadata"] == {"phase": 1}

    get_resp = await api_client.get(f"/api/v1/audit/events/{event.id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["event_type"] == "system.startup"

    # Mutating HTTP methods must not be allowed on audit endpoints
    assert (await api_client.post("/api/v1/audit/events", json={})).status_code == 405
    assert (await api_client.put(f"/api/v1/audit/events/{event.id}", json={})).status_code == 405
    assert (await api_client.patch(f"/api/v1/audit/events/{event.id}", json={})).status_code == 405
    assert (await api_client.delete(f"/api/v1/audit/events/{event.id}")).status_code == 405


@pytest.mark.asyncio
async def test_audit_api_returns_empty_list_when_no_events_exist(
    api_client: AsyncClient,
) -> None:
    resp = await api_client.get("/api/v1/audit/events")
    assert resp.status_code == 200
    assert resp.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}


@pytest.mark.asyncio
async def test_audit_api_pagination_newest_first_ordering_and_event_type_filter(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    service = AuditService(SQLAlchemyAuditRepository(db_session))
    t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=UTC)
    ev1 = await service.record_event(
        event_type="system.startup",
        actor="system",
        source="backend",
        outcome=AuditOutcome.INFO,
        occurred_at=t0,
    )
    ev2 = await service.record_event(
        event_type="preferences.theme_updated",
        actor="local_user",
        source="desktop_api",
        outcome=AuditOutcome.SUCCESS,
        resource_type="app_preferences",
        resource_id="default",
        metadata={"theme": "dark", "api_key": "super-secret-value"},
        occurred_at=t0 + timedelta(seconds=10),
    )
    ev3 = await service.record_event(
        event_type="preferences.theme_updated",
        actor="local_user",
        source="desktop_api",
        outcome=AuditOutcome.SUCCESS,
        resource_type="app_preferences",
        resource_id="default",
        metadata={"theme": "light"},
        occurred_at=t0 + timedelta(seconds=20),
    )

    # Newest-first pagination: page 1 (limit=2, offset=0) -> [ev3, ev2]
    page1 = await api_client.get("/api/v1/audit/events", params={"limit": 2, "offset": 0})
    assert page1.status_code == 200
    body1 = page1.json()
    assert body1["total"] == 3
    assert body1["limit"] == 2
    assert body1["offset"] == 0
    assert [item["id"] for item in body1["items"]] == [ev3.id, ev2.id]
    # Sensitive metadata remains redacted in API response
    assert body1["items"][1]["metadata"]["api_key"] == REDACTED_VALUE
    assert "super-secret-value" not in str(body1)

    # Page 2 (limit=2, offset=2) -> [ev1]
    page2 = await api_client.get("/api/v1/audit/events", params={"limit": 2, "offset": 2})
    assert page2.status_code == 200
    body2 = page2.json()
    assert body2["total"] == 3
    assert [item["id"] for item in body2["items"]] == [ev1.id]

    # Exact event_type filter
    filtered = await api_client.get(
        "/api/v1/audit/events",
        params={"event_type": "preferences.theme_updated"},
    )
    assert filtered.status_code == 200
    filtered_body = filtered.json()
    assert filtered_body["total"] == 2
    assert [item["id"] for item in filtered_body["items"]] == [ev3.id, ev2.id]

    # Verify read operations did not alter persisted audit records
    after_ev2 = await service.get_event(ev2.id)
    assert after_ev2 == ev2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": 201},
        {"offset": -1},
        {"event_type": "a" * 129},
    ],
)
async def test_audit_api_rejects_invalid_pagination_and_filter_params(
    api_client: AsyncClient,
    params: dict[str, int | str],
) -> None:
    resp = await api_client.get("/api/v1/audit/events", params=params)
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_audit_api_enforces_bearer_token_authentication(
    temp_db_url: str,
    migrated_db_manager: DatabaseManager,
    tmp_path: Path,
) -> None:
    token = "audit-test-token-256bit-value-0123456789"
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
            assert (await client.get("/api/v1/audit/events")).status_code == 401
            assert (
                await client.get(
                    "/api/v1/audit/events",
                    headers={"Authorization": "Bearer wrong-token"},
                )
            ).status_code == 401

            ok = await client.get(
                "/api/v1/audit/events",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert ok.status_code == 200
            assert ok.json()["items"] == []
