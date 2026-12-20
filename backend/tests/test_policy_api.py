"""Database, migration, API, audit, and rollback tests for Phase 3B.1."""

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
from app.domain.engagements import EngagementStatus, RedirectPolicy, TargetType
from app.main import create_app
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.services.engagement_policy.service import EngagementPolicyService
from app.services.engagement_service import EngagementService
from app.services.scope_exclusion_service import ScopeExclusionService
from tests.conftest import run_alembic_downgrade, run_alembic_upgrade


class _FailingAuditService(AuditService):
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
async def test_engagement_policy_settings_defaults_updates_validation_and_audit(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    eng = (await api_client.post("/api/v1/engagements", json={"name": "Policy Eng"})).json()

    # Safe defaults: allow_private_targets=False, redirect_policy="deny"
    defaults = await api_client.get(f"/api/v1/engagements/{eng['id']}/policy-settings")
    assert defaults.status_code == 200
    assert defaults.json()["allow_private_targets"] is False
    assert defaults.json()["redirect_policy"] == "deny"

    # Invalid redirect policy and empty PATCH rejected
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{eng['id']}/policy-settings",
            json={"redirect_policy": "allow_all"},
        )
    ).status_code == 422
    assert (
        await api_client.patch(f"/api/v1/engagements/{eng['id']}/policy-settings", json={})
    ).status_code == 422
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{eng['id']}/policy-settings",
            json={"allow_private_targets": True, "extra": 1},
        )
    ).status_code == 422

    # Valid updates generate dedicated audit events
    updated = await api_client.patch(
        f"/api/v1/engagements/{eng['id']}/policy-settings",
        json={"allow_private_targets": True, "redirect_policy": "allow_in_scope"},
    )
    assert updated.status_code == 200
    assert updated.json()["allow_private_targets"] is True
    assert updated.json()["redirect_policy"] == "allow_in_scope"

    audit = AuditService(SQLAlchemyAuditRepository(db_session))
    priv_events, priv_total = await audit.list_events(
        event_type="policy.engagement_private_targets_updated"
    )
    redir_events, redir_total = await audit.list_events(
        event_type="policy.engagement_redirect_policy_updated"
    )
    assert priv_total == 1
    assert priv_events[0].metadata["previous_allow_private_targets"] is False
    assert priv_events[0].metadata["allow_private_targets"] is True
    assert redir_total == 1
    assert redir_events[0].metadata["previous_redirect_policy"] == "deny"
    assert redir_events[0].metadata["redirect_policy"] == "allow_in_scope"


@pytest.mark.asyncio
async def test_authorization_revocation_immutability_and_policy_evaluation_flow(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    eng = (
        await api_client.post(
            "/api/v1/engagements",
            json={"name": "Active Eng", "status": "active"},
        )
    ).json()
    target = (
        await api_client.post(
            f"/api/v1/engagements/{eng['id']}/targets",
            json={"name": "Host", "target_type": "hostname", "value": "app.example.com"},
        )
    ).json()

    now = datetime.now(UTC)
    auth = (
        await api_client.post(
            f"/api/v1/engagements/{eng['id']}/authorizations",
            json={
                "authorization_reference": "SOW-3B1-001",
                "authorized_by": "CISO",
                "valid_from": (now - timedelta(hours=1)).isoformat(),
                "valid_until": (now + timedelta(hours=4)).isoformat(),
                "notes": "Sensitive secret note must not appear in audit",
            },
        )
    ).json()

    # Before revocation: prerequisites pass -> INDETERMINATE (never ALLOW in Phase 3B.1)
    eval_before = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/policy/evaluate",
        json={"target_id": target["id"]},
    )
    assert eval_before.status_code == 200
    body_before = eval_before.json()
    assert body_before["outcome"] == "indeterminate"
    assert body_before["allows_execution"] is False
    assert body_before["matched_authorization_ids"] == [auth["id"]]

    # Ordinary PATCH rejects `revoked_at` field (`extra="forbid"`)
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{eng['id']}/authorizations/{auth['id']}",
            json={"revoked_at": now.isoformat()},
        )
    ).status_code == 422

    # Ordinary PATCH on an active (non-revoked) authorization continues to work
    patched_active = await api_client.patch(
        f"/api/v1/engagements/{eng['id']}/authorizations/{auth['id']}",
        json={"authorized_by": "CISO Updated"},
    )
    assert patched_active.status_code == 200
    assert patched_active.json()["authorized_by"] == "CISO Updated"

    # Explicit revocation succeeds and is audited
    revoked = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/authorizations/{auth['id']}/revoke"
    )
    assert revoked.status_code == 200
    assert revoked.json()["revoked_at"] is not None

    # Double revocation rejected (409)
    assert (
        await api_client.post(f"/api/v1/engagements/{eng['id']}/authorizations/{auth['id']}/revoke")
    ).status_code == 409

    # Revoked authorization cannot be silently reactivated or edited via PATCH (409)
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{eng['id']}/authorizations/{auth['id']}",
            json={"authorized_by": "Attacker"},
        )
    ).status_code == 409

    # Evaluation immediately denies with AUTHORIZATION_REVOKED and logs policy.authorization_denied
    eval_after = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/policy/evaluate",
        json={"target_id": target["id"]},
    )
    assert eval_after.status_code == 200
    body_after = eval_after.json()
    assert body_after["outcome"] == "deny"
    assert body_after["allows_execution"] is False
    assert body_after["reason_codes"] == ["AUTHORIZATION_REVOKED"]

    audit = AuditService(SQLAlchemyAuditRepository(db_session))
    revoked_events, rev_total = await audit.list_events(event_type="policy.authorization_revoked")
    denied_events, denied_total = await audit.list_events(event_type="policy.authorization_denied")
    assert rev_total == 1
    assert denied_total == 1
    assert "Sensitive secret note" not in str(revoked_events[0].metadata)
    assert "Sensitive secret note" not in str(denied_events[0].metadata)


@pytest.mark.asyncio
async def test_scope_exclusions_crud_canonicalization_ownership_and_audit(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    eng_a = (await api_client.post("/api/v1/engagements", json={"name": "Excl Eng A"})).json()
    eng_b = (await api_client.post("/api/v1/engagements", json={"name": "Excl Eng B"})).json()

    # Valid exclusions across all 4 supported types
    e_host = await api_client.post(
        f"/api/v1/engagements/{eng_a['id']}/exclusions",
        json={
            "exclusion_type": "hostname",
            "value": "Admin.Straße.DE.",
            "include_subdomains": True,
            "description": "Exclude admin tree",
        },
    )
    assert e_host.status_code == 201
    host_rec = e_host.json()
    assert host_rec["canonical_value"] == "admin.xn--strae-oqa.de"
    assert host_rec["include_subdomains"] is True

    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/exclusions",
            json={"exclusion_type": "ip", "value": "2001:0db8::0001"},
        )
    ).status_code == 201
    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/exclusions",
            json={"exclusion_type": "cidr", "value": "198.51.100.0/24"},
        )
    ).status_code == 201
    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/exclusions",
            json={"exclusion_type": "url", "value": "HTTPS://Example.COM:443/logout"},
        )
    ).status_code == 201

    # Duplicate canonical exclusion -> 409 Conflict
    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/exclusions",
            json={
                "exclusion_type": "hostname",
                "value": "admin.xn--strae-oqa.de",
                "include_subdomains": True,
            },
        )
    ).status_code == 409

    # Invalid canonicalization, unsupported type, and include_subdomains on non-hostname -> 422
    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/exclusions",
            json={"exclusion_type": "hostname", "value": "*.example.com"},
        )
    ).status_code == 422
    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/exclusions",
            json={"exclusion_type": "port", "value": "443"},
        )
    ).status_code == 422
    assert (
        await api_client.post(
            f"/api/v1/engagements/{eng_a['id']}/exclusions",
            json={"exclusion_type": "ip", "value": "192.0.2.1", "include_subdomains": True},
        )
    ).status_code == 422
    # Unsafe URL path exclusions cannot be persisted via API (M-1 / M-2)
    for bad_url in (
        "https://example.com/app//secret",
        "https://example.com/app/%2e%2e/secret",
        "https://example.com/app/%2561dmin",
    ):
        assert (
            await api_client.post(
                f"/api/v1/engagements/{eng_a['id']}/exclusions",
                json={"exclusion_type": "url", "value": bad_url},
            )
        ).status_code == 422

    # List & get within owning engagement; cross-engagement access rejected (404)
    listed = await api_client.get(f"/api/v1/engagements/{eng_a['id']}/exclusions")
    assert listed.status_code == 200
    assert listed.json()["total"] == 4

    assert (
        await api_client.get(f"/api/v1/engagements/{eng_a['id']}/exclusions/{host_rec['id']}")
    ).status_code == 200
    assert (
        await api_client.get(f"/api/v1/engagements/{eng_b['id']}/exclusions/{host_rec['id']}")
    ).status_code == 404
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{eng_b['id']}/exclusions/{host_rec['id']}",
            json={"description": "Cross-engagement tamper"},
        )
    ).status_code == 404

    # Update description succeeds; attempting to mutate canonical_value/engagement_id rejected (422)
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{eng_a['id']}/exclusions/{host_rec['id']}",
            json={"canonical_value": "other.example.com"},
        )
    ).status_code == 422
    patched = await api_client.patch(
        f"/api/v1/engagements/{eng_a['id']}/exclusions/{host_rec['id']}",
        json={"description": "Updated exclusion reason"},
    )
    assert patched.status_code == 200
    assert patched.json()["description"] == "Updated exclusion reason"

    # Audit events recorded
    audit = AuditService(SQLAlchemyAuditRepository(db_session))
    _, created_total = await audit.list_events(event_type="policy.exclusion_created")
    _, updated_total = await audit.list_events(event_type="policy.exclusion_updated")
    assert created_total == 4
    assert updated_total == 1


@pytest.mark.asyncio
async def test_all_phase_3b1_policy_endpoints_require_bearer_auth(
    temp_db_url: str,
    migrated_db_manager: DatabaseManager,
    tmp_path: Path,
) -> None:
    token = "policy-3b1-auth-token-256bit-0123456789"
    settings = Settings(
        _env_file=None,
        env="testing",
        database_url=temp_db_url,
        work_dir=tmp_path / "work",
        api_token=SecretStr(token),
    )
    app = create_app(settings=settings, db_manager=migrated_db_manager)
    fake_id = str(uuid4())

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            calls = [
                client.get(f"/api/v1/engagements/{fake_id}/policy-settings"),
                client.patch(
                    f"/api/v1/engagements/{fake_id}/policy-settings",
                    json={"allow_private_targets": True},
                ),
                client.post(f"/api/v1/engagements/{fake_id}/authorizations/{fake_id}/revoke"),
                client.post(
                    f"/api/v1/engagements/{fake_id}/exclusions",
                    json={"exclusion_type": "ip", "value": "192.0.2.1"},
                ),
                client.get(f"/api/v1/engagements/{fake_id}/exclusions"),
                client.get(f"/api/v1/engagements/{fake_id}/exclusions/{fake_id}"),
                client.patch(
                    f"/api/v1/engagements/{fake_id}/exclusions/{fake_id}",
                    json={"description": "x"},
                ),
                client.post(f"/api/v1/engagements/{fake_id}/policy/evaluate", json={}),
            ]
            for coro in calls:
                resp = await coro
                assert resp.status_code == 401


@pytest.mark.asyncio
async def test_policy_mutations_roll_back_atomically_when_audit_fails(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.session() as seed_session:
        eng_repo = SQLAlchemyEngagementRepository(seed_session)
        auth_repo = SQLAlchemyAuthorizationRepository(seed_session)
        audit = AuditService(SQLAlchemyAuditRepository(seed_session))
        eng = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Rollback Eng",
            status=EngagementStatus.ACTIVE,
        )
        auth = await AuthorizationService(
            auth_repo, eng_repo, audit_service=audit
        ).create_authorization(
            engagement_id=eng.id,
            authorization_reference="SOW-RB",
            authorized_by="Owner",
            valid_from=datetime.now(UTC) - timedelta(hours=1),
            valid_until=datetime.now(UTC) + timedelta(hours=2),
        )

        excl = await ScopeExclusionService(
            SQLAlchemyScopeExclusionRepository(seed_session),
            eng_repo,
            audit_service=audit,
        ).create_exclusion(
            engagement_id=eng.id,
            exclusion_type=TargetType.HOSTNAME,
            value="existing-excluded.example.com",
            description="Original description",
        )

    async with migrated_db_manager.session() as fail_session:
        eng_repo = SQLAlchemyEngagementRepository(fail_session)
        auth_repo = SQLAlchemyAuthorizationRepository(fail_session)
        excl_repo = SQLAlchemyScopeExclusionRepository(fail_session)
        failing_audit = _FailingAuditService(SQLAlchemyAuditRepository(fail_session))

        with pytest.raises(RuntimeError, match=r"policy\.engagement_private_targets_updated"):
            await EngagementService(eng_repo, audit_service=failing_audit).update_policy_settings(
                eng.id,
                allow_private_targets=True,
                allow_private_targets_provided=True,
            )

        with pytest.raises(RuntimeError, match=r"policy\.authorization_revoked"):
            await AuthorizationService(
                auth_repo, eng_repo, audit_service=failing_audit
            ).revoke_authorization(eng.id, auth.id)

        with pytest.raises(RuntimeError, match=r"policy\.exclusion_created"):
            await ScopeExclusionService(
                excl_repo, eng_repo, audit_service=failing_audit
            ).create_exclusion(
                engagement_id=eng.id,
                exclusion_type=TargetType.HOSTNAME,
                value="blocked.example.com",
            )

        with pytest.raises(RuntimeError, match=r"policy\.exclusion_updated"):
            await ScopeExclusionService(
                excl_repo, eng_repo, audit_service=failing_audit
            ).update_exclusion(
                eng.id,
                excl.id,
                description="Mutated description that must roll back",
                description_provided=True,
            )

        await fail_session.commit()

    # Verify zero mutations persisted in fresh session
    async with migrated_db_manager.session() as verify_session:
        reloaded_eng = await SQLAlchemyEngagementRepository(verify_session).get_by_id(eng.id)
        assert reloaded_eng is not None
        assert reloaded_eng.allow_private_targets is False
        assert reloaded_eng.redirect_policy is RedirectPolicy.DENY

        reloaded_auth = await SQLAlchemyAuthorizationRepository(
            verify_session
        ).get_by_id_for_engagement(eng.id, auth.id)
        assert reloaded_auth is not None
        assert reloaded_auth.revoked_at is None

        excls, excl_total = await SQLAlchemyScopeExclusionRepository(
            verify_session
        ).list_by_engagement(eng.id)
        assert excl_total == 1
        assert len(excls) == 1
        assert excls[0].id == excl.id
        assert excls[0].description == "Original description"


@pytest.mark.asyncio
async def test_sqlite_database_constraints_and_alembic_migration_0004_upgrade_downgrade(
    temp_db_url: str,
) -> None:
    # Seed database at previous head (20261217_0003) with engagement + incomplete authorization
    await run_alembic_upgrade(temp_db_url, "20261217_0003")

    eng_id = str(uuid4())
    auth_id = str(uuid4())
    ts = "2026-12-17T21:00:00+00:00"

    mgr_v3 = DatabaseManager(temp_db_url)
    try:
        async with mgr_v3.session() as session:
            await session.execute(
                text(
                    "INSERT INTO engagements (id, name, status, created_at, updated_at) "
                    "VALUES (:id, 'Pre-3B1 Eng', 'active', :ts, :ts)"
                ),
                {"id": eng_id, "ts": ts},
            )
            await session.execute(
                text(
                    "INSERT INTO authorization_records "
                    "(id, engagement_id, authorization_reference, created_at, updated_at) "
                    "VALUES (:aid, :eid, 'INCOMPLETE-PRE-3B1', :ts, :ts)"
                ),
                {"aid": auth_id, "eid": eng_id, "ts": ts},
            )
            await session.commit()
    finally:
        await mgr_v3.dispose()

    # Upgrade to 20261217_0004 (head)
    await run_alembic_upgrade(temp_db_url, "head")

    mgr_v4 = DatabaseManager(temp_db_url)
    try:
        async with mgr_v4.session() as session:
            eng = await SQLAlchemyEngagementRepository(session).get_by_id(eng_id)
            assert eng is not None
            assert eng.allow_private_targets is False
            assert eng.redirect_policy is RedirectPolicy.DENY

            auth = await SQLAlchemyAuthorizationRepository(session).get_by_id_for_engagement(
                eng_id, auth_id
            )
            assert auth is not None
            assert auth.authorization_reference == "INCOMPLETE-PRE-3B1"
            assert auth.revoked_at is None

        # DB trigger rejects contradictory authorization dates (valid_until <= valid_from)
        with pytest.raises(IntegrityError):
            async with mgr_v4.session() as session:
                await session.execute(
                    text(
                        "INSERT INTO authorization_records "
                        "(id, engagement_id, valid_from, valid_until, created_at, updated_at) "
                        "VALUES (:aid, :eid, :vf, :vu, :ts, :ts)"
                    ),
                    {
                        "aid": str(uuid4()),
                        "eid": eng_id,
                        "vf": "2026-12-20T12:00:00+00:00",
                        "vu": "2026-12-19T12:00:00+00:00",
                        "ts": ts,
                    },
                )
                await session.commit()

        # DB trigger rejects invalid redirect_policy
        with pytest.raises(IntegrityError):
            async with mgr_v4.session() as session:
                await session.execute(
                    text("UPDATE engagements SET redirect_policy = 'allow_any' WHERE id = :id"),
                    {"id": eng_id},
                )
                await session.commit()

        # DB CHECK rejects include_subdomains=1 for non-hostname exclusion
        with pytest.raises(IntegrityError):
            async with mgr_v4.session() as session:
                await session.execute(
                    text(
                        "INSERT INTO scope_exclusions "
                        "(id, engagement_id, exclusion_type, submitted_value, canonical_value, "
                        "include_subdomains, created_at, updated_at) "
                        "VALUES (:id, :eid, 'ip', '192.0.2.1', '192.0.2.1', 1, :ts, :ts)"
                    ),
                    {"id": str(uuid4()), "eid": eng_id, "ts": ts},
                )
                await session.commit()

        # DB FK rejects orphan exclusion
        with pytest.raises(IntegrityError):
            async with mgr_v4.session() as session:
                await session.execute(
                    text(
                        "INSERT INTO scope_exclusions "
                        "(id, engagement_id, exclusion_type, submitted_value, canonical_value, "
                        "include_subdomains, created_at, updated_at) "
                        "VALUES (:id, :eid, 'ip', '192.0.2.1', '192.0.2.1', 0, :ts, :ts)"
                    ),
                    {"id": str(uuid4()), "eid": str(uuid4()), "ts": ts},
                )
                await session.commit()
    finally:
        await mgr_v4.dispose()

    # Clean downgrade to 20261217_0003 and re-upgrade to head
    await run_alembic_downgrade(temp_db_url, "20261217_0003")
    await run_alembic_upgrade(temp_db_url, "head")


@pytest.mark.asyncio
async def test_sqlite_timezone_aware_authorization_dates_revocation_immutability_and_fk_restrict(
    migrated_db_manager: DatabaseManager,
) -> None:
    eng_id = str(uuid4())
    ts = "2026-12-17T21:00:00+00:00"
    valid_auth_id = str(uuid4())
    partial_auth_id = str(uuid4())
    incomplete_auth_id = str(uuid4())

    async with migrated_db_manager.session() as session:
        await session.execute(
            text(
                "INSERT INTO engagements (id, name, status, created_at, updated_at) "
                "VALUES (:id, 'Trigger Test Eng', 'active', :ts, :ts)"
            ),
            {"id": eng_id, "ts": ts},
        )
        # Valid UTC interval succeeds
        await session.execute(
            text(
                "INSERT INTO authorization_records "
                "(id, engagement_id, authorization_reference, authorized_by, "
                "valid_from, valid_until, created_at, updated_at) "
                "VALUES (:aid, :eid, 'REF-1', 'CISO', :vf, :vu, :ts, :ts)"
            ),
            {
                "aid": valid_auth_id,
                "eid": eng_id,
                "vf": "2026-12-20T12:00:00+00:00",
                "vu": "2026-12-20T13:00:00+00:00",
                "ts": ts,
            },
        )
        # Legacy incomplete record (both NULL) succeeds
        await session.execute(
            text(
                "INSERT INTO authorization_records "
                "(id, engagement_id, authorization_reference, created_at, updated_at) "
                "VALUES (:aid, :eid, 'LEGACY-NULLS', :ts, :ts)"
            ),
            {"aid": incomplete_auth_id, "eid": eng_id, "ts": ts},
        )
        # Partially populated record (one valid timestamp, one NULL) succeeds
        await session.execute(
            text(
                "INSERT INTO authorization_records "
                "(id, engagement_id, valid_from, created_at, updated_at) "
                "VALUES (:aid, :eid, :vf, :ts, :ts)"
            ),
            {
                "aid": partial_auth_id,
                "eid": eng_id,
                "vf": "2026-12-20T12:00:00Z",
                "ts": ts,
            },
        )
        # Add a scope exclusion to verify ON DELETE RESTRICT on engagements
        await session.execute(
            text(
                "INSERT INTO scope_exclusions "
                "(id, engagement_id, exclusion_type, submitted_value, canonical_value, "
                "include_subdomains, created_at, updated_at) "
                "VALUES (:id, :eid, 'hostname', 'excl.example.com', "
                "'excl.example.com', 0, :ts, :ts)"
            ),
            {"id": str(uuid4()), "eid": eng_id, "ts": ts},
        )
        await session.commit()

    # M-1 INSERT trigger: contradictory interval across mixed timezone offsets
    # (14:00+03:00 == 11:00 UTC < 12:00+00:00)
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text(
                    "INSERT INTO authorization_records "
                    "(id, engagement_id, valid_from, valid_until, created_at, updated_at) "
                    "VALUES (:aid, :eid, :vf, :vu, :ts, :ts)"
                ),
                {
                    "aid": str(uuid4()),
                    "eid": eng_id,
                    "vf": "2026-12-20T12:00:00+00:00",
                    "vu": "2026-12-20T14:00:00+03:00",
                    "ts": ts,
                },
            )
            await session.commit()

    # M-1 INSERT trigger: equivalent instants with different suffixes ('+00:00' vs 'Z')
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text(
                    "INSERT INTO authorization_records "
                    "(id, engagement_id, valid_from, valid_until, created_at, updated_at) "
                    "VALUES (:aid, :eid, :vf, :vu, :ts, :ts)"
                ),
                {
                    "aid": str(uuid4()),
                    "eid": eng_id,
                    "vf": "2026-12-20T12:00:00+00:00",
                    "vu": "2026-12-20T12:00:00Z",
                    "ts": ts,
                },
            )
            await session.commit()

    # M-1 INSERT trigger: unparseable timestamp rejected
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text(
                    "INSERT INTO authorization_records "
                    "(id, engagement_id, valid_from, valid_until, created_at, updated_at) "
                    "VALUES (:aid, :eid, :vf, :vu, :ts, :ts)"
                ),
                {
                    "aid": str(uuid4()),
                    "eid": eng_id,
                    "vf": "not-a-timestamp",
                    "vu": "2026-12-20T13:00:00Z",
                    "ts": ts,
                },
            )
            await session.commit()

    # M-1 UPDATE trigger: contradictory interval (mixed offsets & UTC) rejected
    bad_until_values = (
        "2026-12-20T11:00:00+00:00",
        "2026-12-20T14:00:00+03:00",
        "2026-12-20T12:00:00Z",
    )
    for bad_vu in bad_until_values:
        with pytest.raises(IntegrityError):
            async with migrated_db_manager.session() as session:
                await session.execute(
                    text("UPDATE authorization_records SET valid_until = :vu WHERE id = :aid"),
                    {"vu": bad_vu, "aid": valid_auth_id},
                )
                await session.commit()

    # M-1 UPDATE trigger: unparseable timestamp rejected
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text("UPDATE authorization_records SET valid_until = :vu WHERE id = :aid"),
                {"vu": "not-a-timestamp", "aid": valid_auth_id},
            )
            await session.commit()

    # L-1: Initial revocation via repository succeeds
    revoked_ts = datetime.now(UTC)
    async with migrated_db_manager.session() as session:
        auth_repo = SQLAlchemyAuthorizationRepository(session)
        revoked = await auth_repo.revoke_for_engagement(
            eng_id,
            valid_auth_id,
            revoked_at=revoked_ts,
        )
        assert revoked is not None
        assert revoked.revoked_at is not None

    # L-1: Repository-level update_for_engagement and second revoke reject revoked record
    async with migrated_db_manager.session() as session:
        auth_repo = SQLAlchemyAuthorizationRepository(session)
        with pytest.raises(ConflictError, match="immutable"):
            await auth_repo.update_for_engagement(
                eng_id,
                valid_auth_id,
                authorized_by="Repository Bypass Attempt",
                authorized_by_provided=True,
                updated_at=datetime.now(UTC),
            )
        with pytest.raises(ConflictError, match="already revoked"):
            await auth_repo.revoke_for_engagement(
                eng_id,
                valid_auth_id,
                revoked_at=datetime.now(UTC),
            )

    # L-1: Direct SQL cannot clear revoked_at or modify any column of an already-revoked row
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text("UPDATE authorization_records SET revoked_at = NULL WHERE id = :aid"),
                {"aid": valid_auth_id},
            )
            await session.commit()

    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text("UPDATE authorization_records SET authorized_by = 'Tamper' WHERE id = :aid"),
                {"aid": valid_auth_id},
            )
            await session.commit()

    # Audit gap: Direct SQL DELETE FROM engagements with scope_exclusions fails (ON DELETE RESTRICT)
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text("DELETE FROM engagements WHERE id = :eid"),
                {"eid": eng_id},
            )
            await session.commit()


@pytest.mark.asyncio
async def test_policy_evaluate_api_denies_cross_engagement_target_without_oracle(
    api_client: AsyncClient,
) -> None:
    eng_a = (
        await api_client.post(
            "/api/v1/engagements",
            json={"name": "Eval Eng A", "status": "active"},
        )
    ).json()
    eng_b = (
        await api_client.post(
            "/api/v1/engagements",
            json={"name": "Eval Eng B", "status": "active"},
        )
    ).json()

    now = datetime.now(UTC)
    await api_client.post(
        f"/api/v1/engagements/{eng_a['id']}/authorizations",
        json={
            "authorization_reference": "SOW-ENG-A",
            "authorized_by": "CISO",
            "valid_from": (now - timedelta(hours=1)).isoformat(),
            "valid_until": (now + timedelta(hours=4)).isoformat(),
        },
    )
    target_b = (
        await api_client.post(
            f"/api/v1/engagements/{eng_b['id']}/targets",
            json={"name": "Host B", "target_type": "hostname", "value": "b.example.com"},
        )
    ).json()

    resp = await api_client.post(
        f"/api/v1/engagements/{eng_a['id']}/policy/evaluate",
        json={"target_id": target_b["id"]},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["outcome"] == "deny"
    assert body["allows_execution"] is False
    assert body["reason_codes"] == ["TARGET_NOT_FOUND"]


@pytest.mark.asyncio
async def test_policy_evaluation_audit_failure_rolls_back_and_api_exposes_3b2_fields(
    api_client: AsyncClient,
    migrated_db_manager: DatabaseManager,
) -> None:
    eng = (
        await api_client.post(
            "/api/v1/engagements",
            json={"name": "3B2 API Eng", "status": "active"},
        )
    ).json()
    now = datetime.now(UTC)
    await api_client.post(
        f"/api/v1/engagements/{eng['id']}/authorizations",
        json={
            "authorization_reference": "SOW-3B2",
            "authorized_by": "CISO",
            "valid_from": (now - timedelta(hours=1)).isoformat(),
            "valid_until": (now + timedelta(hours=4)).isoformat(),
        },
    )
    pub_target = (
        await api_client.post(
            f"/api/v1/engagements/{eng['id']}/targets",
            json={"name": "Public IP", "target_type": "ip", "value": "93.184.216.34"},
        )
    ).json()
    priv_target = (
        await api_client.post(
            f"/api/v1/engagements/{eng['id']}/targets",
            json={"name": "Private IP", "target_type": "ip", "value": "10.0.0.10"},
        )
    ).json()

    # Public IP -> INDETERMINATE with 3B.2 classification fields and allows_execution=False
    r_pub = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/policy/evaluate",
        json={"target_id": pub_target["id"]},
    )
    assert r_pub.status_code == 200
    b_pub = r_pub.json()
    assert b_pub["outcome"] == "indeterminate"
    assert b_pub["allows_execution"] is False
    assert b_pub["scope_status"] == "included"
    assert b_pub["address_tier"] == "tier_3_public_global"
    assert b_pub["address_category"] == "public_global"
    assert b_pub["dns_verified"] is False
    assert b_pub["matcher_version"] == "1.0.0"
    assert b_pub["classifier_version"] == "1.0.0"

    # Private IP without opt-in -> DENY (DESTINATION_PRIVATE_OPT_IN_REQUIRED)
    r_priv = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/policy/evaluate",
        json={"target_id": priv_target["id"]},
    )
    assert r_priv.status_code == 200
    b_priv = r_priv.json()
    assert b_priv["outcome"] == "deny"
    assert b_priv["allows_execution"] is False
    assert b_priv["address_tier"] == "tier_2_private_opt_in"
    assert b_priv["reason_codes"] == ["DESTINATION_PRIVATE_OPT_IN_REQUIRED"]

    # Audit failure during policy evaluation rolls back cleanly without persisting partial events
    async with migrated_db_manager.session() as count_session:
        _, count_before = await AuditService(SQLAlchemyAuditRepository(count_session)).list_events(
            event_type="policy.evaluated"
        )

    async with migrated_db_manager.session() as fail_session:
        policy_service = EngagementPolicyService(
            SQLAlchemyEngagementRepository(fail_session),
            SQLAlchemyTargetRepository(fail_session),
            SQLAlchemyAuthorizationRepository(fail_session),
            SQLAlchemyScopeExclusionRepository(fail_session),
            audit_service=_FailingAuditService(SQLAlchemyAuditRepository(fail_session)),
        )
        with pytest.raises(RuntimeError, match=r"policy\.evaluated"):
            await policy_service.evaluate_engagement_policy(
                engagement_id=eng["id"],
                target_id=pub_target["id"],
            )
        await fail_session.commit()

    async with migrated_db_manager.session() as verify_session:
        _, count_after = await AuditService(SQLAlchemyAuditRepository(verify_session)).list_events(
            event_type="policy.evaluated"
        )
        assert count_after == count_before


@pytest.mark.asyncio
async def test_shared_url_validation_alignment_across_targets_exclusions_and_evaluation(
    api_client: AsyncClient,
) -> None:
    eng = (
        await api_client.post(
            "/api/v1/engagements",
            json={"name": "URL Alignment Eng", "status": "active"},
        )
    ).json()
    now = datetime.now(UTC)
    await api_client.post(
        f"/api/v1/engagements/{eng['id']}/authorizations",
        json={
            "authorization_reference": "SOW-URL-ALIGN",
            "authorized_by": "CISO",
            "valid_from": (now - timedelta(hours=1)).isoformat(),
            "valid_until": (now + timedelta(hours=4)).isoformat(),
        },
    )

    unsafe_urls = (
        "https://app.example.com/app//users",
        "https://app.example.com/app/./users",
        "https://app.example.com/app/../admin",
        "https://app.example.com/app/%2e%2e/admin",
        "https://app.example.com/app/%2fadmin",
        "https://app.example.com/app/%5cadmin",
        "https://app.example.com/app/%00admin",
        "https://app.example.com/app/%25",
        "https://app.example.com/app/%252e%252e/admin",
        "https://app.example.com/app/%25252e%25252e/admin",
        "https://app.example.com/app/%ZZ",
    )
    for bad_url in unsafe_urls:
        r_target = await api_client.post(
            f"/api/v1/engagements/{eng['id']}/targets",
            json={"name": "Bad URL", "target_type": "url", "value": bad_url},
        )
        assert r_target.status_code == 422, f"Target registration should reject {bad_url}"

        r_excl = await api_client.post(
            f"/api/v1/engagements/{eng['id']}/exclusions",
            json={"exclusion_type": "url", "value": bad_url},
        )
        assert r_excl.status_code == 422, f"Exclusion creation should reject {bad_url}"

    # Valid normalized URLs (UTF-8 percent-encoding, unreserved decoding, IPv6, trailing '?')
    r_utf8 = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/targets",
        json={
            "name": "UTF8 Target",
            "target_type": "url",
            "value": "https://app.example.com/caf%c3%a9/%61pp/?",
        },
    )
    assert r_utf8.status_code == 201
    assert r_utf8.json()["value"] == "https://app.example.com/caf%C3%A9/app/?"

    r_v6 = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/targets",
        json={
            "name": "IPv6 URL",
            "target_type": "url",
            "value": "https://[2606:2800:220:1:248:1893:25c8:1946]:443/portal/",
        },
    )
    assert r_v6.status_code == 201
    assert r_v6.json()["value"] == "https://[2606:2800:220:1:248:1893:25c8:1946]/portal/"

    # Exclusion with unreserved percent-encoding normalizes identically to target and denies
    r_excl_norm = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/exclusions",
        json={
            "exclusion_type": "url",
            "value": "https://app.example.com/caf%C3%A9/app/",
        },
    )
    assert r_excl_norm.status_code == 201
    assert r_excl_norm.json()["canonical_value"] == "https://app.example.com/caf%C3%A9/app/"

    eval_resp = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/policy/evaluate",
        json={"target_id": r_utf8.json()["id"]},
    )
    assert eval_resp.status_code == 200
    assert eval_resp.json()["outcome"] == "deny"
    assert eval_resp.json()["allows_execution"] is False
    assert eval_resp.json()["reason_codes"] == ["EXCLUSION_MATCHED"]

    # Literal-Unicode URL target normalizes to match a percent-encoded UTF-8 exclusion and denies
    r_literal_unicode = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/targets",
        json={
            "name": "Literal Unicode URL",
            "target_type": "url",
            "value": "https://app.example.com/café/app/users",
        },
    )
    assert r_literal_unicode.status_code == 201
    assert r_literal_unicode.json()["value"] == "https://app.example.com/caf%C3%A9/app/users"

    eval_unicode = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/policy/evaluate",
        json={"target_id": r_literal_unicode.json()["id"]},
    )
    assert eval_unicode.status_code == 200
    assert eval_unicode.json()["outcome"] == "deny"
    assert eval_unicode.json()["allows_execution"] is False
    assert eval_unicode.json()["reason_codes"] == ["EXCLUSION_MATCHED"]
