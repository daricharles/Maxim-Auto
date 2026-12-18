"""Persistence, immutability, rollback, and migration tests for Phase 3B.4 snapshots."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.db.session import DatabaseManager
from app.domain.audit import AuditEventRecord, AuditOutcome
from app.domain.dns_policy import (
    DNSFamilyQueryStatus,
    DNSRecordType,
    RawAddressAnswer,
    evaluate_dns_resolution,
)
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.policy import PolicyDecision, PolicyOutcome, PolicyReasonCode
from app.domain.policy_snapshot import SnapshotVerificationStatus
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.services.engagement_policy.dns_resolver import DnspythonResolver
from app.services.engagement_policy.dns_validator import DNSValidator
from app.services.engagement_policy.evaluator import EngagementPolicyEvaluator
from app.services.engagement_policy.snapshot_service import PolicySnapshotService
from app.services.engagement_service import EngagementService
from app.services.target_service import TargetService
from tests.conftest import run_alembic_downgrade, run_alembic_upgrade

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)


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
async def test_snapshot_persistence_immutability_triggers_cross_engagement_and_no_dns(
    migrated_db_manager: DatabaseManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Poison DNS resolver to prove snapshot creation performs zero DNS/network queries
    async def _poison_dns(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Snapshot creation must NEVER invoke DNS resolution")

    monkeypatch.setattr(DnspythonResolver, "resolve", _poison_dns)

    async with migrated_db_manager.session() as session:
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        auth_repo = SQLAlchemyAuthorizationRepository(session)
        excl_repo = SQLAlchemyScopeExclusionRepository(session)
        snap_repo = SQLAlchemyPolicySnapshotRepository(session)
        audit = AuditService(SQLAlchemyAuditRepository(session))

        eng_a = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Snap Eng A", status=EngagementStatus.ACTIVE
        )
        eng_b = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Snap Eng B", status=EngagementStatus.ACTIVE
        )
        t_a = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng_a.id,
            name="Host A",
            target_type=TargetType.HOSTNAME,
            value="app.example.com",
        )
        t_b = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng_b.id,
            name="Host B",
            target_type=TargetType.HOSTNAME,
            value="b.example.com",
        )
        auth_a = await AuthorizationService(
            auth_repo, eng_repo, audit_service=audit
        ).create_authorization(
            engagement_id=eng_a.id,
            authorization_reference="SOW-SNAP-1",
            authorized_by="CISO",
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=4),
        )

        decision = EngagementPolicyEvaluator().evaluate(
            engagement_id=eng_a.id,
            engagement=eng_a,
            authorizations=[auth_a],
            target=t_a,
            targets=[t_a],
            exclusions=[],
            now=NOW,
        )
        assert decision.allows_execution is False

        svc = PolicySnapshotService(
            snap_repo,
            eng_repo,
            tgt_repo,
            auth_repo,
            excl_repo,
            audit_service=audit,
            now_fn=lambda: NOW,
        )

        # Create snapshot & verify round-trip integrity
        fixed_snap_id = str(uuid4())
        stored = await svc.create_snapshot(
            engagement_id=eng_a.id,
            target_id=t_a.id,
            decision=decision,
            snapshot_id=fixed_snap_id,
        )
        assert stored.id == fixed_snap_id
        assert stored.allows_execution is False
        assert len(stored.sha256_digest) == 64

        loaded, verification = await svc.get_and_verify_snapshot(eng_a.id, stored.id)
        assert loaded.id == stored.id
        assert verification.status is SnapshotVerificationStatus.VALID
        assert verification.allows_execution is False
        assert verification.computed_sha256 == stored.sha256_digest

        # Audit event recorded with sha256_digest
        snap_events, snap_total = await audit.list_events(event_type="policy.snapshot_created")
        assert snap_total == 1
        assert snap_events[0].metadata["snapshot_id"] == stored.id
        assert snap_events[0].metadata["sha256_digest"] == stored.sha256_digest

        # Duplicate snapshot ID rejected (409 ConflictError) — never silently overwritten
        with pytest.raises(ConflictError):
            await svc.create_snapshot(
                engagement_id=eng_a.id,
                target_id=t_a.id,
                decision=decision,
                snapshot_id=fixed_snap_id,
            )

        # Cross-engagement target and cross-engagement snapshot access rejected
        with pytest.raises(NotFoundError):
            await svc.create_snapshot(
                engagement_id=eng_a.id,
                target_id=t_b.id,
                decision=decision,
            )
        with pytest.raises(NotFoundError):
            await svc.get_and_verify_snapshot(eng_b.id, stored.id)

        # Reject any forged ALLOW decision
        forged_allow = PolicyDecision(
            decision_id="forged",
            outcome=PolicyOutcome.ALLOW,
            engagement_id=eng_a.id,
            target_id=t_a.id,
            assessment_id=None,
            checkpoint=decision.checkpoint,
            evaluated_at=NOW,
            policy_version=decision.policy_version,
            reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
            explanation="Forged allow",
            matched_authorization_ids=(auth_a.id,),
            retryable=False,
        )
        with pytest.raises(ValidationAppError, match="execution-allowing"):
            await svc.create_snapshot(
                engagement_id=eng_a.id,
                target_id=t_a.id,
                decision=forged_allow,
            )

    # SQLite DB-level immutability triggers reject direct UPDATE and DELETE
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text("UPDATE policy_snapshots SET allows_execution = 1 WHERE id = :id"),
                {"id": fixed_snap_id},
            )
            await session.commit()

    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text("DELETE FROM policy_snapshots WHERE id = :id"),
                {"id": fixed_snap_id},
            )
            await session.commit()


@pytest.mark.asyncio
async def test_snapshot_audit_failure_rolls_back_atomically_and_shared_session_guard(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.session() as seed_session:
        eng_repo = SQLAlchemyEngagementRepository(seed_session)
        tgt_repo = SQLAlchemyTargetRepository(seed_session)
        auth_repo = SQLAlchemyAuthorizationRepository(seed_session)
        audit = AuditService(SQLAlchemyAuditRepository(seed_session))

        eng = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Rollback Snap Eng", status=EngagementStatus.ACTIVE
        )
        tgt = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="Host",
            target_type=TargetType.IP,
            value="93.184.216.34",
        )
        auth = await AuthorizationService(
            auth_repo, eng_repo, audit_service=audit
        ).create_authorization(
            engagement_id=eng.id,
            authorization_reference="SOW-RB-SNAP",
            authorized_by="CISO",
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=4),
        )
        decision = EngagementPolicyEvaluator().evaluate(
            engagement_id=eng.id,
            engagement=eng,
            authorizations=[auth],
            target=tgt,
            targets=[tgt],
            exclusions=[],
            now=NOW,
        )

    # Audit failure rolls back snapshot persistence completely
    async with migrated_db_manager.session() as fail_session:
        failing_svc = PolicySnapshotService(
            SQLAlchemyPolicySnapshotRepository(fail_session),
            SQLAlchemyEngagementRepository(fail_session),
            SQLAlchemyTargetRepository(fail_session),
            SQLAlchemyAuthorizationRepository(fail_session),
            SQLAlchemyScopeExclusionRepository(fail_session),
            audit_service=_FailingAuditService(SQLAlchemyAuditRepository(fail_session)),
            now_fn=lambda: NOW,
        )
        with pytest.raises(RuntimeError, match=r"policy\.snapshot_created"):
            await failing_svc.create_snapshot(
                engagement_id=eng.id,
                target_id=tgt.id,
                decision=decision,
            )
        await fail_session.commit()

    async with migrated_db_manager.session() as verify_session:
        snaps, total = await SQLAlchemyPolicySnapshotRepository(verify_session).list_by_engagement(
            eng.id
        )
        assert total == 0
        assert snaps == []

    # Shared-session guard rejects mismatched SQLAlchemy sessions
    async with migrated_db_manager.session() as s1, migrated_db_manager.session() as s2:
        with pytest.raises(ValidationAppError, match="share the same AsyncSession"):
            PolicySnapshotService(
                SQLAlchemyPolicySnapshotRepository(s1),
                SQLAlchemyEngagementRepository(s1),
                SQLAlchemyTargetRepository(s1),
                SQLAlchemyAuthorizationRepository(s1),
                SQLAlchemyScopeExclusionRepository(s1),
                audit_service=AuditService(SQLAlchemyAuditRepository(s2)),
            )


@pytest.mark.asyncio
async def test_alembic_migration_0005_upgrade_downgrade_and_reupgrade(
    temp_db_url: str,
) -> None:
    await run_alembic_upgrade(temp_db_url, "20261217_0004")
    await run_alembic_upgrade(temp_db_url, "head")
    await run_alembic_downgrade(temp_db_url, "20261217_0004")
    await run_alembic_upgrade(temp_db_url, "head")


@pytest.mark.asyncio
async def test_m2_authoritative_evaluation_rejects_contradictory_and_expired_inputs(
    migrated_db_manager: DatabaseManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M-2: Snapshot service evaluates authoritatively and rejects forged/stale inputs."""

    async def _poison_dns(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Snapshot creation must NEVER invoke live DNS resolution")

    monkeypatch.setattr(DnspythonResolver, "resolve", _poison_dns)

    mono_now = 10_000.0

    async with migrated_db_manager.session() as session:
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        auth_repo = SQLAlchemyAuthorizationRepository(session)
        excl_repo = SQLAlchemyScopeExclusionRepository(session)
        snap_repo = SQLAlchemyPolicySnapshotRepository(session)
        audit = AuditService(SQLAlchemyAuditRepository(session))

        eng = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Auth Eval Eng", status=EngagementStatus.ACTIVE
        )
        tgt = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="App Host",
            target_type=TargetType.HOSTNAME,
            value="app.example.com",
        )
        auth_svc = AuthorizationService(auth_repo, eng_repo, audit_service=audit)
        auth = await auth_svc.create_authorization(
            engagement_id=eng.id,
            authorization_reference="SOW-M2-001",
            authorized_by="CISO",
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=4),
        )

        svc = PolicySnapshotService(
            snap_repo,
            eng_repo,
            tgt_repo,
            auth_repo,
            excl_repo,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: mono_now,
        )

        # 1. Creating snapshot WITHOUT caller-supplied decision computes authoritative decision
        auto_snap = await svc.create_snapshot(engagement_id=eng.id, target_id=tgt.id)
        assert auto_snap.decision_outcome is PolicyOutcome.INDETERMINATE
        assert auto_snap.allows_execution is False

        # 2. Fabricated matched_authorization_ids rejected fail-closed
        base_decision = EngagementPolicyEvaluator().evaluate(
            engagement_id=eng.id,
            engagement=eng,
            authorizations=[auth],
            target=tgt,
            targets=[tgt],
            exclusions=[],
            now=NOW,
        )
        fabricated_auth = PolicyDecision(
            decision_id="fab-auth",
            outcome=base_decision.outcome,
            engagement_id=eng.id,
            target_id=tgt.id,
            assessment_id=None,
            checkpoint=base_decision.checkpoint,
            evaluated_at=NOW,
            policy_version=base_decision.policy_version,
            reason_codes=base_decision.reason_codes,
            explanation="Fabricated auth",
            matched_authorization_ids=(str(uuid4()),),
            retryable=False,
        )
        with pytest.raises(ValidationAppError, match="authoritative evaluation"):
            await svc.create_snapshot(
                engagement_id=eng.id,
                target_id=tgt.id,
                decision=fabricated_auth,
            )

        # 3. Revoke authorization -> stale INDETERMINATE decision rejected; authoritative DENY saved
        await auth_svc.revoke_authorization(eng.id, auth.id)
        with pytest.raises(ValidationAppError, match="authoritative evaluation"):
            await svc.create_snapshot(
                engagement_id=eng.id,
                target_id=tgt.id,
                decision=base_decision,
            )

        revoked_snap = await svc.create_snapshot(engagement_id=eng.id, target_id=tgt.id)
        assert revoked_snap.decision_outcome is PolicyOutcome.DENY
        assert revoked_snap.allows_execution is False

        # 4. Expired DNSValidationResult rejected fail-closed
        dns_res = evaluate_dns_resolution(
            engagement_id=eng.id,
            target_id=tgt.id,
            authorized_hostname="app.example.com",
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "app.example.com")],
            resolved_at=NOW,
            monotonic_resolved_at=mono_now - 100.0,  # expired 70s ago
            resolver_version="dnspython-1.0.0",
        )
        with pytest.raises(ValidationAppError, match="expired"):
            await svc.create_snapshot(
                engagement_id=eng.id,
                target_id=tgt.id,
                dns_validation=dns_res,
            )

        # 5. Wrong-engagement DNSValidationResult rejected fail-closed
        wrong_eng_dns = evaluate_dns_resolution(
            engagement_id=str(uuid4()),
            target_id=tgt.id,
            authorized_hostname="app.example.com",
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "app.example.com")],
            resolved_at=NOW,
            monotonic_resolved_at=mono_now,
            resolver_version="dnspython-1.0.0",
        )
        with pytest.raises(ValidationAppError, match="binding"):
            await svc.create_snapshot(
                engagement_id=eng.id,
                target_id=tgt.id,
                dns_validation=wrong_eng_dns,
            )


@pytest.mark.asyncio
async def test_l1_sqlite_trigger_rejects_cross_engagement_snapshot_target_insert(
    migrated_db_manager: DatabaseManager,
) -> None:
    """L-1: Direct SQLite INSERT with target_id from another engagement fails closed."""
    async with migrated_db_manager.session() as session:
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        audit = AuditService(SQLAlchemyAuditRepository(session))

        eng_a = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Trigger Eng A", status=EngagementStatus.ACTIVE
        )
        eng_b = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Trigger Eng B", status=EngagementStatus.ACTIVE
        )
        tgt_a = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng_a.id,
            name="Target A",
            target_type=TargetType.HOSTNAME,
            value="a.example.com",
        )
        tgt_b = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng_b.id,
            name="Target B",
            target_type=TargetType.HOSTNAME,
            value="b.example.com",
        )

    # Valid same-engagement direct SQL insert succeeds
    async with migrated_db_manager.session() as session:
        await session.execute(
            text(
                """
                INSERT INTO policy_snapshots (
                    id, engagement_id, target_id, checkpoint, schema_version,
                    policy_engine_version, scope_matcher_version, address_classifier_version,
                    decision_outcome, allows_execution, canonical_json, sha256_digest, captured_at
                ) VALUES (
                    :id, :eng_id, :tgt_id, 'assessment_create', '1.0',
                    '3b.2', '1.0.0', '1.0.0',
                    'deny', 0, '{}', :digest, :captured_at
                )
                """
            ),
            {
                "id": str(uuid4()),
                "eng_id": eng_a.id,
                "tgt_id": tgt_a.id,
                "digest": "a" * 64,
                "captured_at": NOW.isoformat(),
            },
        )
        await session.commit()

    # Cross-engagement (eng_a + tgt_b) direct SQL insert is rejected by SQLite trigger
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as session:
            await session.execute(
                text(
                    """
                    INSERT INTO policy_snapshots (
                        id, engagement_id, target_id, checkpoint, schema_version,
                        policy_engine_version, scope_matcher_version, address_classifier_version,
                        decision_outcome, allows_execution, canonical_json, sha256_digest,
                        captured_at
                    ) VALUES (
                        :id, :eng_id, :tgt_id, 'assessment_create', '1.0',
                        '3b.2', '1.0.0', '1.0.0',
                        'deny', 0, '{}', :digest, :captured_at
                    )
                    """
                ),
                {
                    "id": str(uuid4()),
                    "eng_id": eng_a.id,
                    "tgt_id": tgt_b.id,
                    "digest": "b" * 64,
                    "captured_at": NOW.isoformat(),
                },
            )
            await session.commit()


@pytest.mark.asyncio
async def test_3b51_shared_session_enforcement_for_snapshot_service_and_dns_validator(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Phase 3B.5.1 (D): Every SQLAlchemy dependency must share the same AsyncSession."""
    async with migrated_db_manager.session() as s1, migrated_db_manager.session() as s2:
        # 1. All dependencies on s1 -> construction succeeds
        PolicySnapshotService(
            SQLAlchemyPolicySnapshotRepository(s1),
            SQLAlchemyEngagementRepository(s1),
            SQLAlchemyTargetRepository(s1),
            SQLAlchemyAuthorizationRepository(s1),
            SQLAlchemyScopeExclusionRepository(s1),
            audit_service=AuditService(SQLAlchemyAuditRepository(s1)),
        )
        DNSValidator(
            SQLAlchemyEngagementRepository(s1),
            SQLAlchemyTargetRepository(s1),
            SQLAlchemyScopeExclusionRepository(s1),
            dns_client=DnspythonResolver(),
            audit_service=AuditService(SQLAlchemyAuditRepository(s1)),
        )

        # 2. Mismatched session on ANY of PolicySnapshotService's 6 dependencies fails closed
        for mismatch_idx in range(6):
            sessions = [s1] * 6
            sessions[mismatch_idx] = s2
            with pytest.raises(ValidationAppError, match="share the same AsyncSession"):
                PolicySnapshotService(
                    SQLAlchemyPolicySnapshotRepository(sessions[0]),
                    SQLAlchemyEngagementRepository(sessions[1]),
                    SQLAlchemyTargetRepository(sessions[2]),
                    SQLAlchemyAuthorizationRepository(sessions[3]),
                    SQLAlchemyScopeExclusionRepository(sessions[4]),
                    audit_service=AuditService(SQLAlchemyAuditRepository(sessions[5])),
                )

        # 3. Mismatched session on ANY of DNSValidator's 4 dependencies fails closed
        for mismatch_idx in range(4):
            sessions = [s1] * 4
            sessions[mismatch_idx] = s2
            with pytest.raises(ValidationAppError, match="share the same AsyncSession"):
                DNSValidator(
                    SQLAlchemyEngagementRepository(sessions[0]),
                    SQLAlchemyTargetRepository(sessions[1]),
                    SQLAlchemyScopeExclusionRepository(sessions[2]),
                    dns_client=DnspythonResolver(),
                    audit_service=AuditService(SQLAlchemyAuditRepository(sessions[3])),
                )


@pytest.mark.asyncio
async def test_3b51_resolver_version_binding_and_enclosing_transaction_rollback(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Phase 3B.5.1 (E, F): expected_resolver_version binding and commit=False rollback."""
    mono_now = 15_000.0
    async with migrated_db_manager.session() as seed_session:
        eng_repo = SQLAlchemyEngagementRepository(seed_session)
        tgt_repo = SQLAlchemyTargetRepository(seed_session)
        auth_repo = SQLAlchemyAuthorizationRepository(seed_session)
        audit = AuditService(SQLAlchemyAuditRepository(seed_session))

        eng = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="3B51 Eng", status=EngagementStatus.ACTIVE
        )
        tgt = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="App Host",
            target_type=TargetType.HOSTNAME,
            value="app.example.com",
        )
        await AuthorizationService(auth_repo, eng_repo, audit_service=audit).create_authorization(
            engagement_id=eng.id,
            authorization_reference="SOW-3B51-001",
            authorized_by="CISO",
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=4),
        )

    dns_res = evaluate_dns_resolution(
        engagement_id=eng.id,
        target_id=tgt.id,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 45, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=mono_now,
        resolver_version="dnspython-2.9.2",
    )

    # E1. Mismatched expected_resolver_version fails closed without persisting
    async with migrated_db_manager.session() as session:
        svc = PolicySnapshotService(
            SQLAlchemyPolicySnapshotRepository(session),
            SQLAlchemyEngagementRepository(session),
            SQLAlchemyTargetRepository(session),
            SQLAlchemyAuthorizationRepository(session),
            SQLAlchemyScopeExclusionRepository(session),
            audit_service=AuditService(SQLAlchemyAuditRepository(session)),
            now_fn=lambda: NOW,
            monotonic_fn=lambda: mono_now,
        )
        with pytest.raises(ValidationAppError, match="binding"):
            await svc.create_snapshot(
                engagement_id=eng.id,
                target_id=tgt.id,
                dns_validation=dns_res,
                expected_resolver_version="dnspython-other",
            )

        # E2. Matching expected_resolver_version succeeds and records exact resolver_version
        stored = await svc.create_snapshot(
            engagement_id=eng.id,
            target_id=tgt.id,
            dns_validation=dns_res,
            expected_resolver_version="dnspython-2.9.2",
        )
        assert stored.resolver_version == "dnspython-2.9.2"
        assert stored.allows_execution is False

    # F. commit=False never commits implicitly; enclosing transaction rollback reverts both
    #    snapshot and policy.snapshot_created audit event
    rolled_back_snap_id = str(uuid4())
    async with migrated_db_manager.session() as tx_session:
        svc_tx = PolicySnapshotService(
            SQLAlchemyPolicySnapshotRepository(tx_session),
            SQLAlchemyEngagementRepository(tx_session),
            SQLAlchemyTargetRepository(tx_session),
            SQLAlchemyAuthorizationRepository(tx_session),
            SQLAlchemyScopeExclusionRepository(tx_session),
            audit_service=AuditService(SQLAlchemyAuditRepository(tx_session)),
            now_fn=lambda: NOW,
            monotonic_fn=lambda: mono_now,
        )
        await svc_tx.create_snapshot(
            engagement_id=eng.id,
            target_id=tgt.id,
            dns_validation=dns_res,
            expected_resolver_version="dnspython-2.9.2",
            snapshot_id=rolled_back_snap_id,
            commit=False,
        )
        # Simulate enclosing orchestrator failure before commit
        await tx_session.rollback()

    async with migrated_db_manager.session() as check_session:
        snap_repo_check = SQLAlchemyPolicySnapshotRepository(check_session)
        audit_check = AuditService(SQLAlchemyAuditRepository(check_session))
        assert await snap_repo_check.get_by_id_for_engagement(eng.id, rolled_back_snap_id) is None
        events, total = await audit_check.list_events(event_type="policy.snapshot_created")
        assert total == 1  # Only E2's committed snapshot audit exists, never the rolled-back one
        assert all(ev.resource_id != rolled_back_snap_id for ev in events)


@pytest.mark.asyncio
async def test_3b51_l1_repository_commit_false_preserves_enclosing_transaction_ownership(
    migrated_db_manager: DatabaseManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Phase 3B.5.1 L-1: commit=False never rolls back enclosing transaction on IntegrityError."""
    async with migrated_db_manager.session() as seed_session:
        eng_repo = SQLAlchemyEngagementRepository(seed_session)
        tgt_repo = SQLAlchemyTargetRepository(seed_session)
        auth_repo = SQLAlchemyAuthorizationRepository(seed_session)
        audit = AuditService(SQLAlchemyAuditRepository(seed_session))

        eng = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="L1 Tx Eng", status=EngagementStatus.ACTIVE
        )
        tgt = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="L1 Target",
            target_type=TargetType.IP,
            value="93.184.216.34",
        )
        await AuthorizationService(auth_repo, eng_repo, audit_service=audit).create_authorization(
            engagement_id=eng.id,
            authorization_reference="SOW-L1-001",
            authorized_by="CISO",
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=4),
        )

    existing_id = str(uuid4())
    # 1. commit=True: creates snapshot, and duplicate ID rolls back + raises ConflictError
    async with migrated_db_manager.session() as standalone_session:
        svc_standalone = PolicySnapshotService(
            SQLAlchemyPolicySnapshotRepository(standalone_session),
            SQLAlchemyEngagementRepository(standalone_session),
            SQLAlchemyTargetRepository(standalone_session),
            SQLAlchemyAuthorizationRepository(standalone_session),
            SQLAlchemyScopeExclusionRepository(standalone_session),
            audit_service=AuditService(SQLAlchemyAuditRepository(standalone_session)),
            now_fn=lambda: NOW,
        )
        first = await svc_standalone.create_snapshot(
            engagement_id=eng.id,
            target_id=tgt.id,
            snapshot_id=existing_id,
            commit=True,
        )
        assert first.id == existing_id
        assert first.allows_execution is False

        with pytest.raises(ConflictError):
            await svc_standalone.create_snapshot(
                engagement_id=eng.id,
                target_id=tgt.id,
                snapshot_id=existing_id,
                commit=True,
            )

    # 2. commit=False + IntegrityError does NOT call session.rollback() inside repository;
    #    enclosing SAVEPOINT recovers cleanly while preserving outer transaction work.
    outer_snap_id = str(uuid4())
    async with migrated_db_manager.session() as tx_session:
        rollback_calls = 0
        orig_rollback = tx_session.rollback

        async def _counted_rollback() -> None:
            nonlocal rollback_calls
            rollback_calls += 1
            await orig_rollback()

        monkeypatch.setattr(tx_session, "rollback", _counted_rollback)

        svc_tx = PolicySnapshotService(
            SQLAlchemyPolicySnapshotRepository(tx_session),
            SQLAlchemyEngagementRepository(tx_session),
            SQLAlchemyTargetRepository(tx_session),
            SQLAlchemyAuthorizationRepository(tx_session),
            SQLAlchemyScopeExclusionRepository(tx_session),
            audit_service=AuditService(SQLAlchemyAuditRepository(tx_session)),
            now_fn=lambda: NOW,
        )

        # Write a valid snapshot in the outer transaction (commit=False -> not committed yet)
        await svc_tx.create_snapshot(
            engagement_id=eng.id,
            target_id=tgt.id,
            snapshot_id=outer_snap_id,
            commit=False,
        )

        # Not visible to an independent session before caller commits
        async with migrated_db_manager.session() as observer_session:
            obs_repo = SQLAlchemyPolicySnapshotRepository(observer_session)
            assert await obs_repo.get_by_id_for_engagement(eng.id, outer_snap_id) is None

        # Attempt duplicate snapshot ID inside a SAVEPOINT: raises ConflictError without
        # invoking session.rollback() on the outer transaction.
        with pytest.raises(ConflictError):
            async with tx_session.begin_nested():
                await svc_tx.create_snapshot(
                    engagement_id=eng.id,
                    target_id=tgt.id,
                    snapshot_id=existing_id,
                    commit=False,
                )
        assert rollback_calls == 0

        # Enclosing caller commits outer transaction -> outer_snap_id + its audit persist
        await tx_session.commit()

    async with migrated_db_manager.session() as verify_session:
        verify_repo = SQLAlchemyPolicySnapshotRepository(verify_session)
        verify_audit = AuditService(SQLAlchemyAuditRepository(verify_session))
        persisted = await verify_repo.get_by_id_for_engagement(eng.id, outer_snap_id)
        assert persisted is not None
        assert persisted.allows_execution is False
        events, total = await verify_audit.list_events(event_type="policy.snapshot_created")
        assert total == 2
        assert {ev.resource_id for ev in events} == {existing_id, outer_snap_id}

    # 3. commit=False + IntegrityError without savepoint -> caller explicitly rolls back
    aborted_snap_id = str(uuid4())
    async with migrated_db_manager.session() as abort_session:
        svc_abort = PolicySnapshotService(
            SQLAlchemyPolicySnapshotRepository(abort_session),
            SQLAlchemyEngagementRepository(abort_session),
            SQLAlchemyTargetRepository(abort_session),
            SQLAlchemyAuthorizationRepository(abort_session),
            SQLAlchemyScopeExclusionRepository(abort_session),
            audit_service=AuditService(SQLAlchemyAuditRepository(abort_session)),
            now_fn=lambda: NOW,
        )
        await svc_abort.create_snapshot(
            engagement_id=eng.id,
            target_id=tgt.id,
            snapshot_id=aborted_snap_id,
            commit=False,
        )
        with pytest.raises(ConflictError):
            await svc_abort.create_snapshot(
                engagement_id=eng.id,
                target_id=tgt.id,
                snapshot_id=existing_id,
                commit=False,
            )
        await abort_session.rollback()

    async with migrated_db_manager.session() as final_session:
        final_repo = SQLAlchemyPolicySnapshotRepository(final_session)
        final_audit = AuditService(SQLAlchemyAuditRepository(final_session))
        assert await final_repo.get_by_id_for_engagement(eng.id, aborted_snap_id) is None
        events, total = await final_audit.list_events(event_type="policy.snapshot_created")
        assert total == 2
        assert all(ev.resource_id != aborted_snap_id for ev in events)
