"""API, ownership, constraint, audit, and migration tests for Phase 3A.1."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import ConflictError
from app.db.session import DatabaseManager
from app.domain.audit import AuditEventRecord, AuditOutcome
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.preferences import ThemePreference
from app.main import create_app
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.preferences_repository import SQLAlchemyPreferencesRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.services.engagement_service import EngagementService
from app.services.target_service import TargetService
from tests.conftest import run_alembic_downgrade, run_alembic_upgrade

# ---------------------------------------------------------------------------
# Engagements
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_engagement_crud_pagination_filter_and_audit(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    create1 = await api_client.post(
        "/api/v1/engagements",
        json={"name": "  Q4 Web Assessment  ", "description": "  Authorized staging review  "},
    )
    assert create1.status_code == 201
    eng1 = create1.json()
    assert eng1["name"] == "Q4 Web Assessment"
    assert eng1["description"] == "Authorized staging review"
    assert eng1["status"] == "draft"
    assert eng1["id"]

    create2 = await api_client.post(
        "/api/v1/engagements",
        json={"name": "API Review", "status": "active"},
    )
    assert create2.status_code == 201
    eng2 = create2.json()
    assert eng2["status"] == "active"

    # Get by ID
    fetched = await api_client.get(f"/api/v1/engagements/{eng1['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == eng1["id"]

    # Pagination & status filter
    all_list = await api_client.get("/api/v1/engagements", params={"limit": 1, "offset": 0})
    assert all_list.status_code == 200
    assert all_list.json()["total"] == 2
    assert len(all_list.json()["items"]) == 1

    active_list = await api_client.get("/api/v1/engagements", params={"status": "active"})
    assert active_list.status_code == 200
    assert active_list.json()["total"] == 1
    assert active_list.json()["items"][0]["id"] == eng2["id"]

    # Update metadata & status
    patch = await api_client.patch(
        f"/api/v1/engagements/{eng1['id']}",
        json={"name": "Q4 Web Assessment Revised", "status": "completed"},
    )
    assert patch.status_code == 200
    updated = patch.json()
    assert updated["name"] == "Q4 Web Assessment Revised"
    assert updated["status"] == "completed"
    assert updated["description"] == "Authorized staging review"

    # Audit events created atomically
    audit = AuditService(SQLAlchemyAuditRepository(db_session))
    created_events, created_total = await audit.list_events(event_type="engagement.created")
    assert created_total == 2
    assert {e.resource_id for e in created_events} == {eng1["id"], eng2["id"]}

    updated_events, updated_total = await audit.list_events(event_type="engagement.updated")
    assert updated_total == 1
    assert updated_events[0].resource_id == eng1["id"]
    assert updated_events[0].metadata["previous_status"] == "draft"
    assert updated_events[0].metadata["status"] == "completed"


@pytest.mark.asyncio
async def test_engagement_validation_and_unknown_id_handling(api_client: AsyncClient) -> None:
    assert (await api_client.post("/api/v1/engagements", json={"name": "   "})).status_code == 422
    assert (
        await api_client.post("/api/v1/engagements", json={"name": "X", "status": "running"})
    ).status_code == 422
    assert (
        await api_client.post("/api/v1/engagements", json={"name": "X", "extra": True})
    ).status_code == 422

    # Unknown UUID -> 404; malformed UUID -> 422
    assert (await api_client.get(f"/api/v1/engagements/{uuid4()}")).status_code == 404
    assert (await api_client.get("/api/v1/engagements/not-a-uuid")).status_code == 422

    created = (await api_client.post("/api/v1/engagements", json={"name": "Valid"})).json()
    assert (
        await api_client.patch(f"/api/v1/engagements/{created['id']}", json={})
    ).status_code == 422
    assert (
        await api_client.patch(f"/api/v1/engagements/{uuid4()}", json={"name": "Missing"})
    ).status_code == 404


# ---------------------------------------------------------------------------
# Targets (ownership, canonicalization, uniqueness, updates)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_targets_canonicalization_uniqueness_ownership_and_updates(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    eng_a = (await api_client.post("/api/v1/engagements", json={"name": "Engagement A"})).json()
    eng_b = (await api_client.post("/api/v1/engagements", json={"name": "Engagement B"})).json()

    # Create URL target with uppercase host & default port -> stored canonicalized
    t_url = await api_client.post(
        f"/api/v1/engagements/{eng_a['id']}/targets",
        json={
            "name": "Staging Portal",
            "target_type": "url",
            "value": "HTTPS://Staging.Example.COM:443",
            "description": "Primary web app",
        },
    )
    assert t_url.status_code == 201
    target_a = t_url.json()
    assert target_a["engagement_id"] == eng_a["id"]
    assert target_a["value"] == "https://staging.example.com/"

    # Semantically identical canonical target in SAME engagement -> 409 Conflict
    dup = await api_client.post(
        f"/api/v1/engagements/{eng_a['id']}/targets",
        json={
            "name": "Duplicate Staging Portal",
            "target_type": "url",
            "value": "https://staging.example.com/",
        },
    )
    assert dup.status_code == 409

    # Same canonical target in a DIFFERENT engagement -> allowed
    other_eng_target = await api_client.post(
        f"/api/v1/engagements/{eng_b['id']}/targets",
        json={
            "name": "Staging Portal (B)",
            "target_type": "url",
            "value": "https://staging.example.com/",
        },
    )
    assert other_eng_target.status_code == 201

    # Cross-engagement isolation: cannot GET or PATCH Engagement A's target via Engagement B
    assert (
        await api_client.get(f"/api/v1/engagements/{eng_b['id']}/targets/{target_a['id']}")
    ).status_code == 404
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{eng_b['id']}/targets/{target_a['id']}",
            json={"name": "Cross-Tenant Tamper"},
        )
    ).status_code == 404

    # Listing Engagement A returns only Engagement A's targets
    list_a = await api_client.get(f"/api/v1/engagements/{eng_a['id']}/targets")
    assert list_a.status_code == 200
    assert list_a.json()["total"] == 1
    assert list_a.json()["items"][0]["id"] == target_a["id"]

    # Get own target succeeds
    get_a = await api_client.get(f"/api/v1/engagements/{eng_a['id']}/targets/{target_a['id']}")
    assert get_a.status_code == 200
    assert get_a.json()["value"] == "https://staging.example.com/"

    # Update target metadata succeeds; attempting to mutate value/target_type fails (extra="forbid")
    bad_patch = await api_client.patch(
        f"/api/v1/engagements/{eng_a['id']}/targets/{target_a['id']}",
        json={"value": "https://other.example.com/"},
    )
    assert bad_patch.status_code == 422

    ok_patch = await api_client.patch(
        f"/api/v1/engagements/{eng_a['id']}/targets/{target_a['id']}",
        json={"name": "Staging Portal Renamed", "description": None},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["name"] == "Staging Portal Renamed"
    assert ok_patch.json()["description"] is None
    assert ok_patch.json()["value"] == "https://staging.example.com/"

    # Invalid target types / values rejected
    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/targets",
            json={"name": "Bad Type", "target_type": "local_path", "value": "/etc/passwd"},
        )
    ).status_code == 422
    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/targets",
            json={"name": "Bad CIDR", "target_type": "cidr", "value": "0.0.0.0/0"},
        )
    ).status_code == 422
    assert (
        await api_client.post(
            f"/api/v1/engagements/{uuid4()}/targets",
            json={"name": "Missing Eng", "target_type": "ip", "value": "192.0.2.1"},
        )
    ).status_code == 404

    # Audit events recorded
    audit = AuditService(SQLAlchemyAuditRepository(db_session))
    _, created_count = await audit.list_events(event_type="target.created")
    _, updated_count = await audit.list_events(event_type="target.updated")
    assert created_count == 2
    assert updated_count == 1


# ---------------------------------------------------------------------------
# Authorization Records
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_authorization_records_history_updates_validation_and_audit_redaction(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    eng_a = (await api_client.post("/api/v1/engagements", json={"name": "Auth Eng A"})).json()
    eng_b = (await api_client.post("/api/v1/engagements", json={"name": "Auth Eng B"})).json()

    start = datetime(2026, 12, 18, 9, 0, 0, tzinfo=UTC)
    end = start + timedelta(days=7)

    auth1_resp = await api_client.post(
        f"/api/v1/engagements/{eng_a['id']}/authorizations",
        json={
            "authorization_reference": "SOW-2026-001",
            "authorized_by": "CISO Office",
            "valid_from": start.isoformat(),
            "valid_until": end.isoformat(),
            "notes": "Contains confidential note with sk-secretkeyvalue999999",
        },
    )
    assert auth1_resp.status_code == 201
    auth1 = auth1_resp.json()
    assert auth1["authorization_reference"] == "SOW-2026-001"
    assert auth1["authorized_by"] == "CISO Office"

    # Second authorization record under the same engagement (history preserved)
    auth2_resp = await api_client.post(
        f"/api/v1/engagements/{eng_a['id']}/authorizations",
        json={
            "authorization_reference": "SOW-2026-001-AMEND-1",
            "authorized_by": "VP Security",
            "valid_from": start.isoformat(),
            "valid_until": (end + timedelta(days=3)).isoformat(),
        },
    )
    assert auth2_resp.status_code == 201
    auth2 = auth2_resp.json()

    listed = await api_client.get(f"/api/v1/engagements/{eng_a['id']}/authorizations")
    assert listed.status_code == 200
    assert listed.json()["total"] == 2
    assert {item["id"] for item in listed.json()["items"]} == {auth1["id"], auth2["id"]}

    # Invalid date ranges rejected on create (valid_until <= valid_from)
    bad_range = await api_client.post(
        f"/api/v1/engagements/{eng_a['id']}/authorizations",
        json={
            "valid_from": end.isoformat(),
            "valid_until": start.isoformat(),
        },
    )
    assert bad_range.status_code == 422

    # Partial update violating existing valid_from rejected
    bad_patch_range = await api_client.patch(
        f"/api/v1/engagements/{eng_a['id']}/authorizations/{auth1['id']}",
        json={"valid_until": (start - timedelta(hours=1)).isoformat()},
    )
    assert bad_patch_range.status_code == 422

    # Valid partial update
    ok_patch = await api_client.patch(
        f"/api/v1/engagements/{eng_a['id']}/authorizations/{auth1['id']}",
        json={"authorized_by": "Chief Security Officer"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["authorized_by"] == "Chief Security Officer"
    assert ok_patch.json()["authorization_reference"] == "SOW-2026-001"

    # Cross-engagement update & unknown IDs rejected with 404
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{eng_b['id']}/authorizations/{auth1['id']}",
            json={"authorized_by": "Wrong Engagement"},
        )
    ).status_code == 404
    assert (
        await api_client.post(
            f"/api/v1/engagements/{uuid4()}/authorizations",
            json={"authorized_by": "No Engagement"},
        )
    ).status_code == 404

    # Audit events exist and NEVER leak notes/secrets into audit metadata
    audit = AuditService(SQLAlchemyAuditRepository(db_session))
    auth_created, created_total = await audit.list_events(event_type="authorization.created")
    auth_updated, updated_total = await audit.list_events(event_type="authorization.updated")
    assert created_total == 2
    assert updated_total == 1
    for ev in (*auth_created, *auth_updated):
        assert "sk-secretkeyvalue999999" not in str(ev.metadata)
        assert "confidential note" not in str(ev.metadata)


# ---------------------------------------------------------------------------
# Security: Bearer token auth across ALL 11 endpoints + DB constraints + migration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_all_engagement_target_authorization_endpoints_require_bearer_auth(
    temp_db_url: str,
    migrated_db_manager: DatabaseManager,
    tmp_path: Path,
) -> None:
    token = "engagements-auth-test-token-256bit"
    settings = Settings(
        _env_file=None,
        env="testing",
        database_url=temp_db_url,
        work_dir=tmp_path / "work",
        api_token=SecretStr(token),
    )
    app = create_app(settings=settings, db_manager=migrated_db_manager)
    fake_id = str(uuid4())
    headers = {"Authorization": f"Bearer {token}"}

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            unauth_calls = [
                client.post("/api/v1/engagements", json={"name": "Test"}),
                client.get("/api/v1/engagements"),
                client.get(f"/api/v1/engagements/{fake_id}"),
                client.patch(f"/api/v1/engagements/{fake_id}", json={"name": "X"}),
                client.post(
                    f"/api/v1/engagements/{fake_id}/targets",
                    json={"name": "T", "target_type": "ip", "value": "192.0.2.1"},
                ),
                client.get(f"/api/v1/engagements/{fake_id}/targets"),
                client.get(f"/api/v1/engagements/{fake_id}/targets/{fake_id}"),
                client.patch(
                    f"/api/v1/engagements/{fake_id}/targets/{fake_id}",
                    json={"name": "T2"},
                ),
                client.post(
                    f"/api/v1/engagements/{fake_id}/authorizations",
                    json={"authorized_by": "Owner"},
                ),
                client.get(f"/api/v1/engagements/{fake_id}/authorizations"),
                client.patch(
                    f"/api/v1/engagements/{fake_id}/authorizations/{fake_id}",
                    json={"authorized_by": "Owner2"},
                ),
            ]
            for coro in unauth_calls:
                resp = await coro
                assert resp.status_code == 401

            # Authenticated smoke check succeeds
            ok = await client.post(
                "/api/v1/engagements",
                json={"name": "Authenticated Engagement"},
                headers=headers,
            )
            assert ok.status_code == 201


@pytest.mark.asyncio
async def test_database_constraints_block_orphan_targets_and_parent_cascade_delete(
    migrated_db_manager: DatabaseManager,
) -> None:
    # Orphan target with nonexistent engagement_id fails FK constraint
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text(
                    "INSERT INTO targets "
                    "(id, engagement_id, name, target_type, value, created_at, updated_at) "
                    "VALUES (:id, :eng, 'Orphan', 'ip', '192.0.2.1', :ts, :ts)"
                ),
                {
                    "id": str(uuid4()),
                    "eng": str(uuid4()),
                    "ts": "2026-12-17T21:00:00+00:00",
                },
            )
            await session.commit()

    # ON DELETE RESTRICT prevents accidental deletion of engagement with targets
    eng_id = str(uuid4())
    async with migrated_db_manager.session() as session:
        await session.execute(
            text(
                "INSERT INTO engagements (id, name, status, created_at, updated_at) "
                "VALUES (:id, 'Protected', 'draft', :ts, :ts)"
            ),
            {"id": eng_id, "ts": "2026-12-17T21:00:00+00:00"},
        )
        await session.execute(
            text(
                "INSERT INTO targets "
                "(id, engagement_id, name, target_type, value, created_at, updated_at) "
                "VALUES (:tid, :eng, 'Asset', 'ip', '192.0.2.10', :ts, :ts)"
            ),
            {"tid": str(uuid4()), "eng": eng_id, "ts": "2026-12-17T21:00:00+00:00"},
        )
        await session.commit()

    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text("DELETE FROM engagements WHERE id = :id"),
                {"id": eng_id},
            )
            await session.commit()


@pytest.mark.asyncio
async def test_alembic_migration_0003_preserves_existing_data_and_supports_downgrade_cycle(
    temp_db_url: str,
) -> None:
    # Seed database at previous head (20261217_0002) with audit + preferences data
    await run_alembic_upgrade(temp_db_url, "20261217_0002")

    manager_v2 = DatabaseManager(temp_db_url)
    try:
        async with manager_v2.session() as session:
            audit = AuditService(SQLAlchemyAuditRepository(session))
            seeded_event = await audit.record_event(
                event_type="system.pre_3a1",
                actor="system",
                source="test",
                metadata={"preserved": True},
            )
            prefs = SQLAlchemyPreferencesRepository(session)
            await prefs.upsert_theme(ThemePreference.DARK, datetime.now(UTC))
    finally:
        await manager_v2.dispose()

    # Upgrade to 20261217_0003 (head)
    await run_alembic_upgrade(temp_db_url, "head")

    manager_v3 = DatabaseManager(temp_db_url)
    try:
        async with manager_v3.engine.connect() as conn:
            tables = set(
                (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).scalars()
            )
            assert {
                "audit_events",
                "app_preferences",
                "engagements",
                "targets",
                "authorization_records",
            }.issubset(tables)

        async with manager_v3.session() as session:
            audit = AuditService(SQLAlchemyAuditRepository(session))
            assert await audit.get_event(seeded_event.id) is not None
            prefs = SQLAlchemyPreferencesRepository(session)
            stored_pref = await prefs.get_preferences()
            assert stored_pref is not None
            assert stored_pref.theme is ThemePreference.DARK
    finally:
        await manager_v3.dispose()

    # Downgrade back to 20261217_0002 and re-upgrade cleanly
    await run_alembic_downgrade(temp_db_url, "20261217_0002")
    manager_down = DatabaseManager(temp_db_url)
    try:
        async with manager_down.engine.connect() as conn:
            tables_down = set(
                (
                    await conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))
                ).scalars()
            )
            assert "engagements" not in tables_down
            assert "targets" not in tables_down
            assert "authorization_records" not in tables_down
            assert "audit_events" in tables_down
            assert "app_preferences" in tables_down
    finally:
        await manager_down.dispose()

    await run_alembic_upgrade(temp_db_url, "head")


# ---------------------------------------------------------------------------
# Audit transaction integrity: failure-injection rollback tests
# ---------------------------------------------------------------------------


class _FailingAuditService(AuditService):
    """AuditService test double that simulates a persistence failure on record_event."""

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
async def test_audit_failure_rolls_back_domain_mutations_across_all_services(
    migrated_db_manager: DatabaseManager,
) -> None:
    """When AuditService fails mid-transaction, flushed domain writes roll back completely."""
    # Seed baseline engagement, target, and authorization via normal transactional services.
    async with migrated_db_manager.session() as seed_session:
        eng_repo = SQLAlchemyEngagementRepository(seed_session)
        tgt_repo = SQLAlchemyTargetRepository(seed_session)
        auth_repo = SQLAlchemyAuthorizationRepository(seed_session)
        audit_svc = AuditService(SQLAlchemyAuditRepository(seed_session))

        eng_svc = EngagementService(eng_repo, audit_service=audit_svc)
        tgt_svc = TargetService(tgt_repo, eng_repo, audit_service=audit_svc)
        auth_svc = AuthorizationService(auth_repo, eng_repo, audit_service=audit_svc)

        base_eng = await eng_svc.create_engagement(name="Baseline Engagement")
        base_target = await tgt_svc.create_target(
            engagement_id=base_eng.id,
            name="Baseline Target",
            target_type=TargetType.HOSTNAME,
            value="baseline.example.com",
        )
        base_auth = await auth_svc.create_authorization(
            engagement_id=base_eng.id,
            authorization_reference="SOW-BASE",
            authorized_by="Security Lead",
        )

    async with migrated_db_manager.session() as check_session:
        _, baseline_audit_total = await AuditService(
            SQLAlchemyAuditRepository(check_session)
        ).list_events()
        assert baseline_audit_total == 3

    # Inject failing audit service into all three services on a shared session and catch errors
    # (verifying explicit service-level rollback, not merely outer context-manager exit).
    async with migrated_db_manager.session() as failing_session:
        eng_repo = SQLAlchemyEngagementRepository(failing_session)
        tgt_repo = SQLAlchemyTargetRepository(failing_session)
        auth_repo = SQLAlchemyAuthorizationRepository(failing_session)
        failing_audit = _FailingAuditService(SQLAlchemyAuditRepository(failing_session))

        eng_svc = EngagementService(eng_repo, audit_service=failing_audit)
        tgt_svc = TargetService(tgt_repo, eng_repo, audit_service=failing_audit)
        auth_svc = AuthorizationService(auth_repo, eng_repo, audit_service=failing_audit)

        with pytest.raises(RuntimeError, match=r"engagement\.created"):
            await eng_svc.create_engagement(name="Must Roll Back")

        with pytest.raises(RuntimeError, match=r"engagement\.updated"):
            await eng_svc.update_engagement(
                base_eng.id,
                name="Should Not Persist",
                name_provided=True,
                status=EngagementStatus.ACTIVE,
                status_provided=True,
            )

        with pytest.raises(RuntimeError, match=r"target\.created"):
            await tgt_svc.create_target(
                engagement_id=base_eng.id,
                name="Rolled Back Target",
                target_type=TargetType.IP,
                value="192.0.2.99",
            )

        with pytest.raises(RuntimeError, match=r"target\.updated"):
            await tgt_svc.update_target(
                base_eng.id,
                base_target.id,
                name="Renamed Target Must Roll Back",
                name_provided=True,
            )

        with pytest.raises(RuntimeError, match=r"authorization\.created"):
            await auth_svc.create_authorization(
                engagement_id=base_eng.id,
                authorization_reference="SOW-ROLLBACK",
            )

        with pytest.raises(RuntimeError, match=r"authorization\.updated"):
            await auth_svc.update_authorization(
                base_eng.id,
                base_auth.id,
                authorized_by="Must Roll Back",
                authorized_by_provided=True,
            )

        # Even committing the session explicitly afterward must persist zero rolled-back writes.
        await failing_session.commit()

    # Verify in a completely fresh session that NO failed mutation or audit event persisted.
    async with migrated_db_manager.session() as verify_session:
        eng_repo_v = SQLAlchemyEngagementRepository(verify_session)
        tgt_repo_v = SQLAlchemyTargetRepository(verify_session)
        auth_repo_v = SQLAlchemyAuthorizationRepository(verify_session)
        audit_v = AuditService(SQLAlchemyAuditRepository(verify_session))

        engs, eng_total = await eng_repo_v.list_engagements()
        assert eng_total == 1
        assert engs[0].name == "Baseline Engagement"
        assert engs[0].status is EngagementStatus.DRAFT

        targets, target_total = await tgt_repo_v.list_by_engagement(base_eng.id)
        assert target_total == 1
        assert targets[0].name == "Baseline Target"

        auths, auth_total = await auth_repo_v.list_by_engagement(base_eng.id)
        assert auth_total == 1
        assert auths[0].authorized_by == "Security Lead"

        _, final_audit_total = await audit_v.list_events()
        assert final_audit_total == baseline_audit_total


@pytest.mark.asyncio
async def test_domain_mutation_failure_persists_no_orphan_audit_events(
    migrated_db_manager: DatabaseManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When a domain write fails, no audit event is committed independently."""
    async with migrated_db_manager.session() as session:
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        auth_repo = SQLAlchemyAuthorizationRepository(session)
        audit_svc = AuditService(SQLAlchemyAuditRepository(session))

        eng_svc = EngagementService(eng_repo, audit_service=audit_svc)
        tgt_svc = TargetService(tgt_repo, eng_repo, audit_service=audit_svc)
        auth_svc = AuthorizationService(auth_repo, eng_repo, audit_service=audit_svc)

        eng = await eng_svc.create_engagement(name="Domain Failure Test")
        await tgt_svc.create_target(
            engagement_id=eng.id,
            name="Primary Host",
            target_type=TargetType.HOSTNAME,
            value="dup.example.com",
        )

        # 1. Real DB constraint failure (duplicate canonical target -> ConflictError)
        with pytest.raises(ConflictError):
            await tgt_svc.create_target(
                engagement_id=eng.id,
                name="Duplicate Host",
                target_type=TargetType.HOSTNAME,
                value="DUP.EXAMPLE.COM.",
            )

        # 2. Injected repository write failures across Engagement, Target, and Authorization
        async def _fail_write(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("Simulated database write failure")

        monkeypatch.setattr(eng_repo, "create", _fail_write)
        with pytest.raises(RuntimeError, match="Simulated database write failure"):
            await eng_svc.create_engagement(name="Failed Engagement")

        monkeypatch.setattr(tgt_repo, "create", _fail_write)
        with pytest.raises(RuntimeError, match="Simulated database write failure"):
            await tgt_svc.create_target(
                engagement_id=eng.id,
                name="Failed Target",
                target_type=TargetType.IP,
                value="192.0.2.50",
            )

        monkeypatch.setattr(auth_repo, "create", _fail_write)
        with pytest.raises(RuntimeError, match="Simulated database write failure"):
            await auth_svc.create_authorization(
                engagement_id=eng.id,
                authorization_reference="SOW-FAIL",
            )

    # Verify in a fresh session that only the 2 successful mutations produced audit events.
    async with migrated_db_manager.session() as verify_session:
        audit_v = AuditService(SQLAlchemyAuditRepository(verify_session))
        events, total = await audit_v.list_events()
        assert total == 2
        assert {e.event_type for e in events} == {"engagement.created", "target.created"}


@pytest.mark.asyncio
async def test_audit_service_default_commit_true_persists_independently(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Default commit=True remains backwards-compatible for existing direct audit callers."""
    async with migrated_db_manager.session() as writer_session:
        audit_svc = AuditService(SQLAlchemyAuditRepository(writer_session))
        created = await audit_svc.record_event(
            event_type="system.compat_check",
            actor="system",
            source="test",
            metadata={"mode": "default_commit_true"},
        )

    # Readable immediately from an independent session without any external commit call.
    async with migrated_db_manager.session() as reader_session:
        audit_reader = AuditService(SQLAlchemyAuditRepository(reader_session))
        fetched = await audit_reader.get_event(created.id)
        assert fetched is not None
        assert fetched.event_type == "system.compat_check"
        assert fetched.metadata == {"mode": "default_commit_true"}
