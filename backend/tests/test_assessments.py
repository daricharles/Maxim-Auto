"""Comprehensive tests for Phase 3C.1 Assessment Domain, Persistence, Triggers & Service."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.core.exceptions import ConflictError, ValidationAppError
from app.db.session import DatabaseManager
from app.domain.assessments import (
    AssessmentRecord,
    AssessmentStatus,
    map_checkpoint_a_outcome_to_status,
    validate_assessment_transition,
)
from app.domain.audit import AuditEventRecord, AuditOutcome
from app.domain.dns_policy import DNSFamilyQueryStatus, DNSRecordType, RawAddressAnswer
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.policy import PolicyOutcome, PolicyReasonCode
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.assessment_service import AssessmentService
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.engagement_policy.dns_resolver import DNS_RESOLVER_VERSION, RawDNSResolution
from app.services.engagement_service import EngagementService
from app.services.target_service import TargetService
from tests.conftest import run_alembic_downgrade, run_alembic_upgrade

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)


class _MockDNS:
    def __init__(
        self,
        *,
        ip: str = "93.184.216.34",
        resolved_mono: float = 10_000.0,
        raise_exc: Exception | None = None,
    ) -> None:
        self._ip = ip
        self._resolved_mono = resolved_mono
        self._raise_exc = raise_exc
        self.calls: list[str] = []

    @property
    def resolver_version(self) -> str:
        return DNS_RESOLVER_VERSION

    async def resolve(self, hostname: str) -> RawDNSResolution:
        self.calls.append(hostname)
        if self._raise_exc is not None:
            raise self._raise_exc
        return RawDNSResolution(
            requested_hostname=hostname,
            cname_hops=(),
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            answers=(RawAddressAnswer(DNSRecordType.A, self._ip, 45, hostname),),
            resolver_version=DNS_RESOLVER_VERSION,
            uses_explicit_nameservers=False,
            resolved_at=NOW,
            monotonic_resolved_at=self._resolved_mono,
        )


class _SelectiveFailingAuditService(AuditService):
    def __init__(self, repo: SQLAlchemyAuditRepository, fail_event_type: str) -> None:
        super().__init__(repo)
        self._fail_event_type = fail_event_type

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
        if event_type == self._fail_event_type:
            raise RuntimeError(f"Simulated audit failure for {event_type}")
        return await super().record_event(
            event_type=event_type,
            actor=actor,
            source=source,
            outcome=outcome,
            resource_type=resource_type,
            resource_id=resource_id,
            metadata=metadata,
            occurred_at=occurred_at,
            commit=commit,
        )


def _build_assessment_service(
    session: Any,
    dns_client: _MockDNS | None = None,
    *,
    audit_service: AuditService | None = None,
    now_fn: Any = lambda: NOW,
    monotonic_fn: Any = lambda: 10_000.0,
) -> AssessmentService:
    audit = audit_service or AuditService(SQLAlchemyAuditRepository(session))
    eng_repo = SQLAlchemyEngagementRepository(session)
    tgt_repo = SQLAlchemyTargetRepository(session)
    cp_svc = PolicyCheckpointService(
        engagement_repository=eng_repo,
        target_repository=tgt_repo,
        authorization_repository=SQLAlchemyAuthorizationRepository(session),
        exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
        snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
        dns_client=dns_client or _MockDNS(),
        audit_service=audit,
        now_fn=now_fn,
        monotonic_fn=monotonic_fn,
    )
    return AssessmentService(
        assessment_repository=SQLAlchemyAssessmentRepository(session),
        engagement_repository=eng_repo,
        target_repository=tgt_repo,
        checkpoint_service=cp_svc,
        audit_service=audit,
        now_fn=now_fn,
    )


async def _seed_engagement(
    db: DatabaseManager,
    *,
    target_type: TargetType = TargetType.HOSTNAME,
    target_value: str = "app.example.com",
    status: EngagementStatus = EngagementStatus.ACTIVE,
) -> tuple[str, str]:
    async with db.session() as s:
        eng_repo = SQLAlchemyEngagementRepository(s)
        tgt_repo = SQLAlchemyTargetRepository(s)
        auth_repo = SQLAlchemyAuthorizationRepository(s)
        audit = AuditService(SQLAlchemyAuditRepository(s))
        eng = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name=f"AssessEng-{uuid4().hex[:6]}",
            status=status,
        )
        tgt = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="Target",
            target_type=target_type,
            value=target_value,
        )
        await AuthorizationService(auth_repo, eng_repo, audit_service=audit).create_authorization(
            engagement_id=eng.id,
            authorization_reference="SOW-3C1-001",
            authorized_by="CISO",
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=4),
        )
        return eng.id, tgt.id


def test_assessment_domain_invariants_and_state_machine() -> None:
    """Domain validation enforces allows_execution=False, UUIDs, and terminal immutability."""
    assert map_checkpoint_a_outcome_to_status(PolicyOutcome.ALLOW) is (
        AssessmentStatus.POLICY_VERIFIED
    )
    assert map_checkpoint_a_outcome_to_status(PolicyOutcome.DENY) is (
        AssessmentStatus.POLICY_DENIED
    )
    assert map_checkpoint_a_outcome_to_status(PolicyOutcome.INDETERMINATE) is (
        AssessmentStatus.POLICY_INDETERMINATE
    )

    # Permitted operator transition: POLICY_VERIFIED -> CANCELLED
    validate_assessment_transition(AssessmentStatus.POLICY_VERIFIED, AssessmentStatus.CANCELLED)
    # Permitted system reconciliation: POLICY_VERIFIED -> POLICY_INDETERMINATE with flag only
    validate_assessment_transition(
        AssessmentStatus.POLICY_VERIFIED,
        AssessmentStatus.POLICY_INDETERMINATE,
        allow_expiry_reconciliation=True,
    )

    # Prohibited transitions
    with pytest.raises(ConflictError):
        validate_assessment_transition(
            AssessmentStatus.POLICY_VERIFIED,
            AssessmentStatus.POLICY_INDETERMINATE,
        )
    for terminal in (
        AssessmentStatus.POLICY_DENIED,
        AssessmentStatus.POLICY_INDETERMINATE,
        AssessmentStatus.CANCELLED,
    ):
        for target_st in AssessmentStatus:
            with pytest.raises(ConflictError):
                validate_assessment_transition(terminal, target_st)

    # allows_execution=True rejected
    with pytest.raises(ValidationAppError, match="allows_execution"):
        AssessmentRecord(
            id=str(uuid4()),
            engagement_id=str(uuid4()),
            target_id=str(uuid4()),
            name="Bad Exec",
            description=None,
            status=AssessmentStatus.POLICY_VERIFIED,
            checkpoint_a_outcome=PolicyOutcome.ALLOW,
            checkpoint_a_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
            checkpoint_a_snapshot_id=str(uuid4()),
            allows_execution=True,
            created_at=NOW,
            updated_at=NOW,
        )

    # POLICY_VERIFIED without snapshot rejected
    with pytest.raises(ValidationAppError, match="snapshot"):
        AssessmentRecord(
            id=str(uuid4()),
            engagement_id=str(uuid4()),
            target_id=str(uuid4()),
            name="Missing Snap",
            description=None,
            status=AssessmentStatus.POLICY_VERIFIED,
            checkpoint_a_outcome=PolicyOutcome.ALLOW,
            checkpoint_a_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
            checkpoint_a_snapshot_id=None,
            allows_execution=False,
            created_at=NOW,
            updated_at=NOW,
        )


@pytest.mark.asyncio
async def test_assessment_creation_allow_deny_indeterminate_and_audit_correlation(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Checkpoint A ALLOW/DENY/INDETERMINATE map cleanly with atomic snapshot & audit."""
    eng_ok, tgt_ok = await _seed_engagement(migrated_db_manager)
    eng_draft, tgt_draft = await _seed_engagement(
        migrated_db_manager,
        status=EngagementStatus.DRAFT,
    )

    # 1. ALLOW -> POLICY_VERIFIED
    async with migrated_db_manager.session() as s:
        svc = _build_assessment_service(s)
        rec = await svc.create_assessment(
            engagement_id=eng_ok,
            target_id=tgt_ok,
            name="Primary Check",
            description="Initial policy verification",
        )
        assert rec.status is AssessmentStatus.POLICY_VERIFIED
        assert rec.checkpoint_a_outcome is PolicyOutcome.ALLOW
        assert rec.checkpoint_a_snapshot_id is not None
        assert rec.allows_execution is False

        # Verify assessment.created and policy.checkpoint_a_evaluated correlate assessment_id
        audit = AuditService(SQLAlchemyAuditRepository(s))
        created_evs, created_total = await audit.list_events(event_type="assessment.created")
        assert created_total == 1
        assert created_evs[0].resource_id == rec.id
        assert created_evs[0].metadata["checkpoint_a_snapshot_id"] == rec.checkpoint_a_snapshot_id
        assert created_evs[0].metadata["allows_execution"] is False

        cp_evs, _ = await audit.list_events(event_type="policy.checkpoint_a_evaluated")
        assert cp_evs[0].metadata["assessment_id"] == rec.id

        # List with status filter & get_assessment
        listed, total = await svc.list_assessments(
            eng_ok,
            status=AssessmentStatus.POLICY_VERIFIED,
        )
        assert total == 1 and listed[0].id == rec.id
        fetched = await svc.get_assessment(eng_ok, rec.id)
        assert fetched.id == rec.id

    # 2. DENY -> POLICY_DENIED
    async with migrated_db_manager.session() as s:
        rec_deny = await _build_assessment_service(s).create_assessment(
            engagement_id=eng_draft,
            target_id=tgt_draft,
            name="Draft Eng Check",
        )
        assert rec_deny.status is AssessmentStatus.POLICY_DENIED
        assert rec_deny.checkpoint_a_outcome is PolicyOutcome.DENY
        assert rec_deny.allows_execution is False

    # 3. INDETERMINATE (DNS failure) -> POLICY_INDETERMINATE
    async with migrated_db_manager.session() as s:
        rec_indet = await _build_assessment_service(
            s,
            _MockDNS(raise_exc=RuntimeError("DNS timeout")),
        ).create_assessment(
            engagement_id=eng_ok,
            target_id=tgt_ok,
            name="DNS Timeout Check",
        )
        assert rec_indet.status is AssessmentStatus.POLICY_INDETERMINATE
        assert rec_indet.checkpoint_a_outcome is PolicyOutcome.INDETERMINATE
        assert rec_indet.allows_execution is False


@pytest.mark.asyncio
async def test_assessment_pre_commit_and_post_commit_dns_expiry_reconciliation(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Neither pre-commit nor post-commit DNS expiry can leave an assessment POLICY_VERIFIED."""
    eng, tgt = await _seed_engagement(migrated_db_manager)

    # 1. Pre-commit DNS expiry -> rolls back snapshot, persists POLICY_INDETERMINATE (no snapshot)
    pre_ticks = iter([10_010.0, 10_010.0, 10_100.0])
    async with migrated_db_manager.session() as s:
        rec_pre = await _build_assessment_service(
            s,
            _MockDNS(resolved_mono=10_000.0),
            monotonic_fn=lambda: next(pre_ticks, 10_100.0),
        ).create_assessment(
            engagement_id=eng,
            target_id=tgt,
            name="Pre-Commit Expired",
        )
        assert rec_pre.status is AssessmentStatus.POLICY_INDETERMINATE
        assert rec_pre.checkpoint_a_snapshot_id is None
        assert PolicyReasonCode.DNS_PIN_EXPIRED in rec_pre.checkpoint_a_reason_codes
        assert rec_pre.allows_execution is False

    # 2. Post-commit DNS expiry -> reconciles DB row from POLICY_VERIFIED -> POLICY_INDETERMINATE
    post_ticks = iter([10_010.0, 10_010.0, 10_010.0, 10_100.0])
    async with migrated_db_manager.session() as s:
        rec_post = await _build_assessment_service(
            s,
            _MockDNS(resolved_mono=10_000.0),
            monotonic_fn=lambda: next(post_ticks, 10_100.0),
        ).create_assessment(
            engagement_id=eng,
            target_id=tgt,
            name="Post-Commit Expired",
        )
        assert rec_post.status is AssessmentStatus.POLICY_INDETERMINATE
        assert rec_post.checkpoint_a_outcome is PolicyOutcome.INDETERMINATE
        assert rec_post.allows_execution is False

    async with migrated_db_manager.session() as verify_s:
        stored = await SQLAlchemyAssessmentRepository(verify_s).get_by_id_for_engagement(
            eng, rec_post.id
        )
        assert stored is not None
        assert stored.status is AssessmentStatus.POLICY_INDETERMINATE
        reconciled_evs, rec_total = await AuditService(
            SQLAlchemyAuditRepository(verify_s)
        ).list_events(event_type="assessment.reconciled_expired")
        assert rec_total == 1
        assert reconciled_evs[0].resource_id == rec_post.id

    # 3. Post-commit compensating audit FAILURE -> STILL reconciles out of POLICY_VERIFIED
    fail_ticks = iter([10_010.0, 10_010.0, 10_010.0, 10_100.0])
    async with migrated_db_manager.session() as s:
        failing_audit = _SelectiveFailingAuditService(
            SQLAlchemyAuditRepository(s),
            fail_event_type="policy.checkpoint_pin_expired_post_commit",
        )
        with pytest.raises(RuntimeError, match=r"policy\.checkpoint_pin_expired_post_commit"):
            await _build_assessment_service(
                s,
                _MockDNS(resolved_mono=10_000.0),
                audit_service=failing_audit,
                monotonic_fn=lambda: next(fail_ticks, 10_100.0),
            ).create_assessment(
                engagement_id=eng,
                target_id=tgt,
                name="Compensating Audit Failure",
            )

    # Confirm NO assessment row remains POLICY_VERIFIED in DB
    async with migrated_db_manager.session() as check_s:
        verified_rows, verified_total = await SQLAlchemyAssessmentRepository(
            check_s
        ).list_by_engagement(eng, status=AssessmentStatus.POLICY_VERIFIED)
        assert verified_total == 0 and verified_rows == []


@pytest.mark.asyncio
async def test_assessment_atomic_rollback_on_audit_failure_and_shared_session_guard(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Audit failure rolls back snapshot + assessment atomically; mismatched sessions fail init."""
    eng, tgt = await _seed_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
    )

    async with migrated_db_manager.session() as s:
        failing_audit = _SelectiveFailingAuditService(
            SQLAlchemyAuditRepository(s),
            fail_event_type="assessment.created",
        )
        with pytest.raises(RuntimeError, match=r"assessment\.created"):
            await _build_assessment_service(s, audit_service=failing_audit).create_assessment(
                engagement_id=eng,
                target_id=tgt,
                name="Rollback Check",
            )

    async with migrated_db_manager.session() as check_s:
        _, a_total = await SQLAlchemyAssessmentRepository(check_s).list_by_engagement(eng)
        _, snap_total = await SQLAlchemyPolicySnapshotRepository(check_s).list_by_engagement(eng)
        assert a_total == 0
        assert snap_total == 0

    # Shared-session enforcement rejects mismatched AssessmentRepository vs CheckpointService
    async with migrated_db_manager.session() as s1, migrated_db_manager.session() as s2:
        cp_s1 = PolicyCheckpointService(
            engagement_repository=SQLAlchemyEngagementRepository(s1),
            target_repository=SQLAlchemyTargetRepository(s1),
            authorization_repository=SQLAlchemyAuthorizationRepository(s1),
            exclusion_repository=SQLAlchemyScopeExclusionRepository(s1),
            snapshot_repository=SQLAlchemyPolicySnapshotRepository(s1),
            dns_client=_MockDNS(),
            audit_service=AuditService(SQLAlchemyAuditRepository(s1)),
        )
        with pytest.raises(ValidationAppError, match="share the same AsyncSession"):
            AssessmentService(
                assessment_repository=SQLAlchemyAssessmentRepository(s2),
                engagement_repository=SQLAlchemyEngagementRepository(s1),
                target_repository=SQLAlchemyTargetRepository(s1),
                checkpoint_service=cp_s1,
                audit_service=AuditService(SQLAlchemyAuditRepository(s1)),
            )


@pytest.mark.asyncio
async def test_assessment_cancellation_double_cancel_and_concurrency(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Cancellation works only for POLICY_VERIFIED, rejects terminal/double/concurrent cancels."""
    eng, tgt = await _seed_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
    )
    eng_draft, tgt_draft = await _seed_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
        status=EngagementStatus.DRAFT,
    )

    async with migrated_db_manager.session() as s:
        svc = _build_assessment_service(s)
        verified = await svc.create_assessment(
            engagement_id=eng,
            target_id=tgt,
            name="Cancelable",
        )
        denied = await svc.create_assessment(
            engagement_id=eng_draft,
            target_id=tgt_draft,
            name="Denied",
        )

        # Cannot cancel POLICY_DENIED
        with pytest.raises(ConflictError):
            await svc.cancel_assessment(eng_draft, denied.id)

        # Cancel POLICY_VERIFIED succeeds + records assessment.cancelled audit
        cancelled = await svc.cancel_assessment(
            eng,
            verified.id,
            reason="Operator rescheduled window",
        )
        assert cancelled.status is AssessmentStatus.CANCELLED
        assert cancelled.cancelled_at is not None
        assert cancelled.cancellation_reason == "Operator rescheduled window"

        evs, total = await AuditService(SQLAlchemyAuditRepository(s)).list_events(
            event_type="assessment.cancelled"
        )
        assert total == 1
        assert evs[0].resource_id == verified.id
        assert evs[0].metadata["previous_status"] == "policy_verified"
        assert evs[0].metadata["new_status"] == "cancelled"
        assert evs[0].metadata["has_cancellation_reason"] is True

        # Double cancellation rejected
        with pytest.raises(ConflictError):
            await svc.cancel_assessment(eng, verified.id)

    # Concurrent cancellation on two sessions: exactly one succeeds, one raises ConflictError
    async with migrated_db_manager.session() as s:
        verified2 = await _build_assessment_service(s).create_assessment(
            engagement_id=eng,
            target_id=tgt,
            name="Concurrent Cancel",
        )

    async def _try_cancel() -> str:
        async with migrated_db_manager.session() as s_conc:
            try:
                await _build_assessment_service(s_conc).cancel_assessment(eng, verified2.id)
                return "ok"
            except ConflictError:
                return "conflict"

    outcomes = await asyncio.gather(_try_cancel(), _try_cancel())
    assert sorted(outcomes) == ["conflict", "ok"]


@pytest.mark.asyncio
async def test_assessment_sqlite_triggers_and_alembic_0006_cycle(
    migrated_db_manager: DatabaseManager,
    temp_db_url: str,
) -> None:
    """SQLite triggers enforce cross-engagement, snapshot, allows_execution=0, and immutability."""
    eng_a, tgt_a = await _seed_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
    )
    eng_b, tgt_b = await _seed_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
    )

    async with migrated_db_manager.session() as s:
        rec_a = await _build_assessment_service(s).create_assessment(
            engagement_id=eng_a,
            target_id=tgt_a,
            name="Valid A",
        )
        snap_a_id = rec_a.checkpoint_a_snapshot_id
        assert snap_a_id is not None

        # Cancel rec_a so it is in terminal status
        await _build_assessment_service(s).cancel_assessment(eng_a, rec_a.id)

    # 1. Cross-engagement target rejected on INSERT
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text(
                    """
                    INSERT INTO assessments (
                        id, engagement_id, target_id, name, status, checkpoint_a_outcome,
                        checkpoint_a_reason_codes_json, allows_execution, created_at, updated_at
                    ) VALUES (
                        :id, :eng, :tgt, 'Bad', 'policy_denied', 'deny', '[]', 0, :ts, :ts
                    )
                    """
                ),
                {"id": str(uuid4()), "eng": eng_a, "tgt": tgt_b, "ts": NOW.isoformat()},
            )
            await s.commit()

    # 2. Cross-engagement snapshot rejected on INSERT
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text(
                    """
                    INSERT INTO assessments (
                        id, engagement_id, target_id, name, status, checkpoint_a_outcome,
                        checkpoint_a_reason_codes_json, checkpoint_a_snapshot_id,
                        allows_execution, created_at, updated_at
                    ) VALUES (
                        :id, :eng, :tgt, 'BadSnap', 'policy_verified', 'allow',
                        '[]', :snap, 0, :ts, :ts
                    )
                    """
                ),
                {
                    "id": str(uuid4()),
                    "eng": eng_b,
                    "tgt": tgt_b,
                    "snap": snap_a_id,
                    "ts": NOW.isoformat(),
                },
            )
            await s.commit()

    # 3. allows_execution=1 rejected on INSERT
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text(
                    """
                    INSERT INTO assessments (
                        id, engagement_id, target_id, name, status, checkpoint_a_outcome,
                        checkpoint_a_reason_codes_json, allows_execution, created_at, updated_at
                    ) VALUES (
                        :id, :eng, :tgt, 'BadExec', 'policy_denied', 'deny', '[]', 1, :ts, :ts
                    )
                    """
                ),
                {"id": str(uuid4()), "eng": eng_a, "tgt": tgt_a, "ts": NOW.isoformat()},
            )
            await s.commit()

    # 4. Terminal status mutation rejected on UPDATE
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text("UPDATE assessments SET status = 'policy_verified' WHERE id = :id"),
                {"id": rec_a.id},
            )
            await s.commit()

    # 5. Assessment deletion rejected on DELETE
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text("DELETE FROM assessments WHERE id = :id"),
                {"id": rec_a.id},
            )
            await s.commit()

    # 6. Alembic 0005 -> 0006 -> 0005 -> 0006 on isolated temporary SQLite database
    await run_alembic_upgrade(temp_db_url, "20261218_0005")
    await run_alembic_upgrade(temp_db_url, "head")
    await run_alembic_downgrade(temp_db_url, "20261218_0005")
    await run_alembic_upgrade(temp_db_url, "head")


@pytest.mark.asyncio
async def test_l1_post_commit_reconciliation_edge_cases_never_return_policy_verified(
    migrated_db_manager: DatabaseManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L-1: Concurrent cancel, missing row, and DB failure never return POLICY_VERIFIED."""
    eng, tgt = await _seed_engagement(migrated_db_manager)

    # 1. Reconciliation returns None because assessment was concurrently cancelled ->
    #    re-fetch returns CANCELLED (preserves terminal state, never returns POLICY_VERIFIED)
    ticks1 = iter([10_010.0, 10_010.0, 10_010.0, 10_100.0])
    async with migrated_db_manager.session() as s:
        svc = _build_assessment_service(
            s,
            _MockDNS(resolved_mono=10_000.0),
            monotonic_fn=lambda: next(ticks1, 10_100.0),
        )

        async def _concurrent_cancel_before_reconcile(
            *,
            engagement_id: str,
            assessment_id: str,
            reason_codes: tuple[PolicyReasonCode, ...],
            actor: str,
            source: str,
        ) -> None:
            # Simulate concurrent cancellation on another session right before reconciliation
            async with migrated_db_manager.session() as s_other:
                await _build_assessment_service(s_other).cancel_assessment(
                    engagement_id,
                    assessment_id,
                    reason="Concurrent operator cancel",
                )
            return None

        monkeypatch.setattr(
            svc,
            "_reconcile_if_committed_verified",
            _concurrent_cancel_before_reconcile,
        )
        res = await svc.create_assessment(
            engagement_id=eng,
            target_id=tgt,
            name="Concurrent Cancel During Reconcile",
        )
        assert res.status is AssessmentStatus.CANCELLED
        assert res.allows_execution is False

    # 2. Reconciliation returns None and re-fetch finds assessment missing -> ConflictError
    ticks2 = iter([10_010.0, 10_010.0, 10_010.0, 10_100.0])
    async with migrated_db_manager.session() as s:
        svc = _build_assessment_service(
            s,
            _MockDNS(resolved_mono=10_000.0),
            monotonic_fn=lambda: next(ticks2, 10_100.0),
        )

        async def _return_none(*_args: object, **_kwargs: object) -> None:
            return None

        monkeypatch.setattr(svc, "_reconcile_if_committed_verified", _return_none)
        monkeypatch.setattr(
            svc._assessment_repository,
            "get_by_id_for_engagement",
            _return_none,
        )
        with pytest.raises(ConflictError, match="could not be reconciled"):
            await svc.create_assessment(
                engagement_id=eng,
                target_id=tgt,
                name="Missing Row On Reconcile",
            )

    # 3. Reconciliation fails with DB error -> exception propagates (never returns POLICY_VERIFIED)
    ticks3 = iter([10_010.0, 10_010.0, 10_010.0, 10_100.0])
    async with migrated_db_manager.session() as s:
        svc = _build_assessment_service(
            s,
            _MockDNS(resolved_mono=10_000.0),
            monotonic_fn=lambda: next(ticks3, 10_100.0),
        )

        async def _db_boom(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError("Simulated DB failure during reconciliation")

        monkeypatch.setattr(svc, "_reconcile_if_committed_verified", _db_boom)
        with pytest.raises(RuntimeError, match="reconciliation"):
            await svc.create_assessment(
                engagement_id=eng,
                target_id=tgt,
                name="DB Boom On Reconcile",
            )


@pytest.mark.asyncio
async def test_i1_and_i2_cross_field_db_constraints_wrong_checkpoint_and_rollbacks(
    migrated_db_manager: DatabaseManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """I-1 & I-2: Cross-field DB invariants, pre_execution snapshot rejection, identity lock,
    snapshot failure rollback, and commit failure rollback.
    """
    eng_a, tgt_a = await _seed_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
    )
    eng_b, tgt_b = await _seed_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
    )

    # Create a valid POLICY_VERIFIED assessment (produces Checkpoint A snapshot)
    async with migrated_db_manager.session() as s:
        rec_verified = await _build_assessment_service(s).create_assessment(
            engagement_id=eng_a,
            target_id=tgt_a,
            name="Valid Verified",
        )
        snap_a_id = rec_verified.checkpoint_a_snapshot_id
        assert snap_a_id is not None

        # Also create a Checkpoint B (pre_execution) snapshot via PolicyCheckpointService
        cp_b_res = await PolicyCheckpointService(
            engagement_repository=SQLAlchemyEngagementRepository(s),
            target_repository=SQLAlchemyTargetRepository(s),
            authorization_repository=SQLAlchemyAuthorizationRepository(s),
            exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
            snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
            dns_client=_MockDNS(),
            audit_service=AuditService(SQLAlchemyAuditRepository(s)),
            now_fn=lambda: NOW,
        ).evaluate_checkpoint_b(
            engagement_id=eng_a,
            target_id=tgt_a,
            checkpoint_a_snapshot_id=snap_a_id,
        )
        snap_b_id = cp_b_res.snapshot_id
        assert snap_b_id is not None

    # 1. pre_execution snapshot rejected as checkpoint_a_snapshot_id on INSERT
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text(
                    """
                    INSERT INTO assessments (
                        id, engagement_id, target_id, name, status, checkpoint_a_outcome,
                        checkpoint_a_reason_codes_json, checkpoint_a_snapshot_id,
                        allows_execution, created_at, updated_at
                    ) VALUES (
                        :id, :eng, :tgt, 'WrongCP', 'policy_verified', 'allow',
                        '[]', :snap, 0, :ts, :ts
                    )
                    """
                ),
                {
                    "id": str(uuid4()),
                    "eng": eng_a,
                    "tgt": tgt_a,
                    "snap": snap_b_id,
                    "ts": NOW.isoformat(),
                },
            )
            await s.commit()

    # 2. Mutating engagement_id or target_id on a policy_verified row rejected on UPDATE
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text("UPDATE assessments SET engagement_id = :eng WHERE id = :id"),
                {"eng": eng_b, "id": rec_verified.id},
            )
            await s.commit()

    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text("UPDATE assessments SET target_id = :tgt WHERE id = :id"),
                {"tgt": tgt_b, "id": rec_verified.id},
            )
            await s.commit()

    # 3. Cross-field invariants rejected on direct SQL INSERT
    bad_inserts = [
        # policy_verified with outcome != allow
        ("policy_verified", "deny", snap_a_id, None, None),
        # policy_verified with NULL snapshot_id
        ("policy_verified", "allow", None, None, None),
        # policy_verified with non-null cancelled_at
        ("policy_verified", "allow", snap_a_id, NOW.isoformat(), None),
        # policy_verified with non-null cancellation_reason
        ("policy_verified", "allow", snap_a_id, None, "should not exist"),
        # policy_denied with outcome != deny
        ("policy_denied", "allow", None, None, None),
        # policy_indeterminate with outcome != indeterminate
        ("policy_indeterminate", "allow", None, None, None),
        # cancelled with NULL cancelled_at
        ("cancelled", "allow", snap_a_id, None, None),
        # cancelled with NULL checkpoint_a_snapshot_id (L-A)
        ("cancelled", "allow", None, NOW.isoformat(), None),
        # cancelled with invalid timestamp string
        ("cancelled", "allow", snap_a_id, "not-a-timestamp", None),
    ]
    for st, out, snap, cat, creason in bad_inserts:
        with pytest.raises(IntegrityError):
            async with migrated_db_manager.session() as s:
                await s.execute(
                    text(
                        """
                        INSERT INTO assessments (
                            id, engagement_id, target_id, name, status, checkpoint_a_outcome,
                            checkpoint_a_reason_codes_json, checkpoint_a_snapshot_id,
                            allows_execution, cancelled_at, cancellation_reason,
                            created_at, updated_at
                        ) VALUES (
                            :id, :eng, :tgt, 'BadCross', :st, :out,
                            '[]', :snap, 0, :cat, :creason, :ts, :ts
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "eng": eng_a,
                        "tgt": tgt_a,
                        "st": st,
                        "out": out,
                        "snap": snap,
                        "cat": cat,
                        "creason": creason,
                        "ts": NOW.isoformat(),
                    },
                )
                await s.commit()

    # 3b. Direct SQL INSERT of CANCELLED WITH valid Checkpoint A snapshot succeeds (L-A)
    valid_cancelled_id = str(uuid4())
    async with migrated_db_manager.session() as s:
        await s.execute(
            text(
                """
                INSERT INTO assessments (
                    id, engagement_id, target_id, name, status, checkpoint_a_outcome,
                    checkpoint_a_reason_codes_json, checkpoint_a_snapshot_id,
                    allows_execution, cancelled_at, cancellation_reason,
                    created_at, updated_at
                ) VALUES (
                    :id, :eng, :tgt, 'ValidCancelledDirect', 'cancelled', 'allow',
                    '["SCOPE_MATCHED_OFFLINE"]', :snap, 0, :ts, 'Direct test', :ts, :ts
                )
                """
            ),
            {
                "id": valid_cancelled_id,
                "eng": eng_a,
                "tgt": tgt_a,
                "snap": snap_a_id,
                "ts": NOW.isoformat(),
            },
        )
        await s.commit()
        loaded = await SQLAlchemyAssessmentRepository(s).get_by_id_for_engagement(
            eng_a,
            valid_cancelled_id,
        )
        assert loaded is not None
        assert loaded.status is AssessmentStatus.CANCELLED
        assert loaded.checkpoint_a_snapshot_id == snap_a_id

    # 4. Cross-field invariant rejected on UPDATE (cancelling with invalid cancelled_at)
    with pytest.raises(IntegrityError):
        async with migrated_db_manager.session() as s:
            await s.execute(
                text(
                    "UPDATE assessments SET status = 'cancelled', cancelled_at = 'bad-ts' "
                    "WHERE id = :id"
                ),
                {"id": rec_verified.id},
            )
            await s.commit()

    # 5. Snapshot persistence failure rolls back assessment creation (0 new rows)
    async with migrated_db_manager.session() as s:
        svc = _build_assessment_service(s)

        async def _snap_boom(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError("Simulated snapshot persistence failure")

        monkeypatch.setattr(
            svc._checkpoint_service._snapshot_service, "create_snapshot", _snap_boom
        )
        with pytest.raises(RuntimeError, match="snapshot persistence failure"):
            await svc.create_assessment(
                engagement_id=eng_b,
                target_id=tgt_b,
                name="Snap Fail Rollback",
            )

    async with migrated_db_manager.session() as check_s:
        _, a_total = await SQLAlchemyAssessmentRepository(check_s).list_by_engagement(eng_b)
        _, s_total = await SQLAlchemyPolicySnapshotRepository(check_s).list_by_engagement(eng_b)
        assert a_total == 0 and s_total == 0

    # 6. Commit failure rolls back snapshot, assessment, and audits cleanly
    async with migrated_db_manager.session() as s:
        svc = _build_assessment_service(s)

        async def _commit_boom() -> None:
            raise RuntimeError("Simulated DB commit failure")

        monkeypatch.setattr(svc._checkpoint_service._snapshot_repository, "commit", _commit_boom)
        with pytest.raises(RuntimeError, match="commit failure"):
            await svc.create_assessment(
                engagement_id=eng_b,
                target_id=tgt_b,
                name="Commit Fail Rollback",
            )

    async with migrated_db_manager.session() as check_s:
        _, a_total = await SQLAlchemyAssessmentRepository(check_s).list_by_engagement(eng_b)
        _, s_total = await SQLAlchemyPolicySnapshotRepository(check_s).list_by_engagement(eng_b)
        assert a_total == 0 and s_total == 0
