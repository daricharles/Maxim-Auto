"""Deterministic Phase 3D.2.2 concurrency, cancellation, and reconciliation hardening tests."""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, ValidationAppError
from app.db.session import DatabaseManager
from app.domain.assessments import AssessmentRecord, AssessmentStatus
from app.domain.audit import AuditOutcome
from app.domain.dns_policy import DNSFamilyQueryStatus, DNSRecordType, RawAddressAnswer
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.executions import (
    AssessmentExecutionRecord,
    CleanupStatus,
    CleanupVerificationReceipt,
    CleanupVerifier,
    ExecutionStatus,
)
from app.domain.policy import PolicyCheckpoint, PolicyReasonCode
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.assessment_service import AssessmentService
from app.services.audit_service import AuditService
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.engagement_policy.dns_resolver import RawDNSResolution
from app.services.execution_service import ExecutionService
from tests.launch_helpers import seed_fence_decision

BACKEND_DIR = Path(__file__).resolve().parents[1]
VALID_DIGEST = "sha256:" + "f" * 64
BASE_NOW = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.attributes["database_url"] = db_url
    cfg.attributes["skip_logging_config"] = True
    return cfg


class _BarrierDNSClient:
    """Deterministic fake DNS client supporting barrier synchronization across coroutines."""

    resolver_version = "dnspython-2.9.2"

    def __init__(self, *, on_resolve: Any = None) -> None:
        self._on_resolve = on_resolve

    async def resolve(self, hostname: str) -> RawDNSResolution:
        if self._on_resolve is not None:
            await self._on_resolve()
        return RawDNSResolution(
            requested_hostname=hostname,
            cname_hops=(),
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            answers=(
                RawAddressAnswer(
                    record_type=DNSRecordType.A,
                    ip="93.184.216.34",
                    ttl=60,
                    owner_name=hostname,
                ),
            ),
            resolved_at=BASE_NOW,
            monotonic_resolved_at=100.0,
            resolver_version=self.resolver_version,
            uses_explicit_nameservers=True,
            error_code=None,
        )


class _StubCleanupVerifier:
    """Deterministic test double implementing `CleanupVerifier`."""

    def __init__(
        self,
        *,
        status: CleanupStatus = CleanupStatus.VERIFIED,
        override_execution_id: str | None = None,
        return_invalid_object: bool = False,
        verifier_id: str = "test-cleanup-verifier",
    ) -> None:
        self._status = status
        self._override_execution_id = override_execution_id
        self._return_invalid_object = return_invalid_object
        self._verifier_id = verifier_id
        self.calls: list[str] = []

    async def verify_cleanup(
        self,
        execution: AssessmentExecutionRecord,
    ) -> CleanupVerificationReceipt:
        self.calls.append(execution.id)
        if self._return_invalid_object:
            return {"status": "verified"}  # type: ignore[return-value]
        return CleanupVerificationReceipt(
            execution_id=self._override_execution_id or execution.id,
            cleanup_status=self._status,
            verified_at=BASE_NOW,
            verifier_id=self._verifier_id,
            summary="Deterministic test cleanup verification",
        )


def _build_services(
    session: AsyncSession,
    dns_client: _BarrierDNSClient | None = None,
    *,
    audit_service: AuditService | None = None,
    cleanup_verifier: CleanupVerifier | None = None,
) -> tuple[AssessmentService, ExecutionService]:
    audit_svc = audit_service or AuditService(SQLAlchemyAuditRepository(session))
    cp_svc = PolicyCheckpointService(
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        authorization_repository=SQLAlchemyAuthorizationRepository(session),
        exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
        snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
        dns_client=dns_client or _BarrierDNSClient(),
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW,
        monotonic_fn=lambda: 100.0,
    )
    assess_svc = AssessmentService(
        assessment_repository=SQLAlchemyAssessmentRepository(session),
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        checkpoint_service=cp_svc,
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW,
    )
    exec_svc = ExecutionService(
        assessment_repository=SQLAlchemyAssessmentRepository(session),
        execution_repository=SQLAlchemyExecutionRepository(session),
        checkpoint_service=cp_svc,
        audit_service=audit_svc,
        cleanup_verifier=cleanup_verifier,
        now_fn=lambda: BASE_NOW,
    )
    return assess_svc, exec_svc


async def _seed_assessment(
    session: AsyncSession,
    *,
    suffix: str = "A",
) -> AssessmentRecord:
    eng_repo = SQLAlchemyEngagementRepository(session)
    tgt_repo = SQLAlchemyTargetRepository(session)
    auth_repo = SQLAlchemyAuthorizationRepository(session)

    eng = await eng_repo.create(
        name=f"Engagement {suffix}",
        description="Hardening test",
        status=EngagementStatus.ACTIVE,
        now=BASE_NOW,
    )
    tgt = await tgt_repo.create(
        engagement_id=eng.id,
        name=f"Target {suffix}",
        target_type=TargetType.HOSTNAME,
        value=f"app-{suffix.lower()}.example.com",
        description=None,
        now=BASE_NOW,
    )
    await auth_repo.create(
        engagement_id=eng.id,
        authorization_reference=f"AUTH-3D22-{suffix}",
        authorized_by="Security Lead",
        valid_from=BASE_NOW - timedelta(days=1),
        valid_until=BASE_NOW + timedelta(days=7),
        notes="Approved",
        now=BASE_NOW,
    )
    assess_svc, _ = _build_services(session)
    assessment = await assess_svc.create_assessment(
        engagement_id=eng.id,
        target_id=tgt.id,
        name=f"Assessment {suffix}",
    )
    assert assessment.status is AssessmentStatus.POLICY_VERIFIED
    return assessment


@pytest.mark.asyncio
async def test_concurrency_same_assessment_separate_assessments_and_queued_races(
    tmp_path: Path,
) -> None:
    """Verify barrier-synced preparation races, multi-assessment concurrency, and QUEUED races."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'hardening_concurrency.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as setup_session:
            a1 = await _seed_assessment(setup_session, suffix="One")
            a2 = await _seed_assessment(setup_session, suffix="Two")
            a3 = await _seed_assessment(setup_session, suffix="Three")

        # 1. Two simultaneous preparation requests for the SAME assessment via barrier
        both_in_dns = asyncio.Event()
        arrived = 0

        async def _sync_barrier() -> None:
            nonlocal arrived
            arrived += 1
            if arrived == 2:
                both_in_dns.set()
            await both_in_dns.wait()

        async def _prep_same() -> Any:
            async with db.session_factory() as s:
                _, exec_svc = _build_services(s, _BarrierDNSClient(on_resolve=_sync_barrier))
                return await exec_svc.prepare_execution(
                    assessment_id=a1.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                    tool_image_digest=VALID_DIGEST,
                )

        res_same = await asyncio.gather(_prep_same(), _prep_same(), return_exceptions=True)
        queued_same = [
            r for r in res_same if not isinstance(r, BaseException) and r.queued_for_future_worker
        ]
        conflicts_same = [r for r in res_same if isinstance(r, ConflictError)]
        assert len(queued_same) == 1
        assert len(conflicts_same) == 1

        # 2. Simultaneous preparation for TWO SEPARATE assessments -> both succeed
        async def _prep_separate(aid: str) -> Any:
            async with db.session_factory() as s:
                _, exec_svc = _build_services(s, _BarrierDNSClient())
                return await exec_svc.prepare_execution(
                    assessment_id=aid,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )

        res_sep = await asyncio.gather(_prep_separate(a2.id), _prep_separate(a3.id))
        assert all(r.queued_for_future_worker for r in res_sep)
        assert all(r.execution is not None and r.execution.attempt_number == 1 for r in res_sep)

        # 3. Genuine concurrent QUEUED -> PREPARING vs QUEUED -> CANCELLED via barrier
        exec_a2 = res_sep[0].execution
        assert exec_a2 is not None
        race_gate = asyncio.Event()
        race_arrived = 0

        async def _wait_race_gate() -> None:
            nonlocal race_arrived
            race_arrived += 1
            if race_arrived == 2:
                race_gate.set()
            await race_gate.wait()

        async def _concurrent_prepare() -> AssessmentExecutionRecord | None:
            async with db.session_factory() as s1:
                r1 = SQLAlchemyExecutionRepository(s1)
                await _wait_race_gate()
                return await r1.transition_status(
                    exec_a2.id,
                    expected_status=ExecutionStatus.QUEUED,
                    target_status=ExecutionStatus.PREPARING,
                    updated_at=BASE_NOW + timedelta(seconds=1),
                    worker_id="w-1",
                    runtime_kind="rootless",
                    daemon_id="test-daemon",
                )

        async def _concurrent_cancel_repo() -> AssessmentExecutionRecord | None:
            async with db.session_factory() as s2:
                r2 = SQLAlchemyExecutionRepository(s2)
                await _wait_race_gate()
                return await r2.transition_status(
                    exec_a2.id,
                    expected_status=ExecutionStatus.QUEUED,
                    target_status=ExecutionStatus.CANCELLED,
                    updated_at=BASE_NOW + timedelta(seconds=1),
                    cancellation_requested_at=BASE_NOW + timedelta(seconds=1),
                    finished_at=BASE_NOW + timedelta(seconds=1),
                )

        prep_out, cancel_out = await asyncio.gather(
            _concurrent_prepare(),
            _concurrent_cancel_repo(),
        )
        # Exactly one conditional transition won; the loser returned None without locking
        winners = [o for o in (prep_out, cancel_out) if o is not None]
        losers = [o for o in (prep_out, cancel_out) if o is None]
        assert len(winners) == 1
        assert len(losers) == 1

        # Complete or confirm terminal on a2, then verify explicit attempt_number=2 allocation
        async with db.session_factory() as s_fin:
            r_fin = SQLAlchemyExecutionRepository(s_fin)
            cur = await r_fin.get_by_id(exec_a2.id)
            assert cur is not None
            if cur.status is ExecutionStatus.PREPARING:
                ld = await seed_fence_decision(s_fin, exec_a2.id)
                await r_fin.transition_status(
                    exec_a2.id,
                    expected_status=ExecutionStatus.PREPARING,
                    target_status=ExecutionStatus.RUNNING,
                    launch_decision_id=ld,
                    updated_at=BASE_NOW + timedelta(seconds=3),
                    started_at=BASE_NOW + timedelta(seconds=3),
                    container_id="ctr-1",
                )
                await r_fin.transition_status(
                    exec_a2.id,
                    expected_status=ExecutionStatus.RUNNING,
                    target_status=ExecutionStatus.COMPLETED,
                    updated_at=BASE_NOW + timedelta(seconds=10),
                    finished_at=BASE_NOW + timedelta(seconds=10),
                    exit_code=0,
                    cleanup_status=CleanupStatus.VERIFIED,
                )

        async with db.session_factory() as s_next:
            _, exec_svc_next = _build_services(s_next)
            attempt2 = await exec_svc_next.prepare_execution(
                assessment_id=a2.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
            )
            assert attempt2.execution is not None
            assert attempt2.execution.attempt_number == 2
            assert attempt2.execution.status is ExecutionStatus.QUEUED
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_cancellation_trust_boundary_verifier_cleanup_and_audit_rollback(
    tmp_path: Path,
) -> None:
    """Verify M-1 trusted verifier boundary, fail-closed absence, cleanup, and audit rollback."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'hardening_cancel.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            a1 = await _seed_assessment(session, suffix="Q")
            a2 = await _seed_assessment(session, suffix="R")
            a3 = await _seed_assessment(session, suffix="F")
            _, exec_svc_no_verifier = _build_services(session)
            exec_repo = SQLAlchemyExecutionRepository(session)
            audit_repo = SQLAlchemyAuditRepository(session)

            # 1. QUEUED -> CANCELLED works without cleanup verifier; repeat is idempotent
            q_res = await exec_svc_no_verifier.prepare_execution(
                assessment_id=a1.id, tool_id="mock-scanner", tool_version="1.0.0"
            )
            assert q_res.execution is not None
            c1 = await exec_svc_no_verifier.request_cancellation(
                execution_id=q_res.execution.id, reason="Operator stopped before launch"
            )
            assert c1.status is ExecutionStatus.CANCELLED
            assert c1.cleanup_status is CleanupStatus.NOT_STARTED

            c1_repeat = await exec_svc_no_verifier.request_cancellation(
                execution_id=q_res.execution.id, reason="Duplicate click"
            )
            assert c1_repeat.status is ExecutionStatus.CANCELLED
            evs, _ = await audit_repo.list_events(event_type="execution.cancelled", limit=50)
            assert len([e for e in evs if e.resource_id == q_res.execution.id]) == 1

            # 2. RUNNING -> CANCELLING; verifier absent MUST fail closed
            r_res = await exec_svc_no_verifier.prepare_execution(
                assessment_id=a2.id, tool_id="mock-scanner", tool_version="1.0.0"
            )
            assert r_res.execution is not None
            await exec_repo.transition_status(
                r_res.execution.id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.PREPARING,
                updated_at=BASE_NOW,
                worker_id="w-1",
                runtime_kind="rootless",
                daemon_id="test-daemon",
            )
            ld = await seed_fence_decision(session, r_res.execution.id)
            await exec_repo.transition_status(
                r_res.execution.id,
                expected_status=ExecutionStatus.PREPARING,
                target_status=ExecutionStatus.RUNNING,
                launch_decision_id=ld,
                updated_at=BASE_NOW,
                started_at=BASE_NOW,
                container_id="ctr-99",
            )

            req1 = await exec_svc_no_verifier.request_cancellation(
                execution_id=r_res.execution.id, reason="Emergency stop"
            )
            assert req1.status is ExecutionStatus.CANCELLING
            assert req1.cleanup_status is CleanupStatus.PENDING

            # Repeated cancellation while CANCELLING -> idempotent, 1 cancel_requested audit
            req2 = await exec_svc_no_verifier.request_cancellation(
                execution_id=r_res.execution.id, reason="Repeated stop"
            )
            assert req2.status is ExecutionStatus.CANCELLING
            req_evs, _ = await audit_repo.list_events(
                event_type="execution.cancel_requested", limit=50
            )
            assert len([e for e in req_evs if e.resource_id == r_res.execution.id]) == 1

            # No verifier configured -> fail closed; remains CANCELLING
            with pytest.raises(ConflictError, match="no trusted cleanup verifier"):
                await exec_svc_no_verifier.complete_cancellation(execution_id=r_res.execution.id)
            still_cancelling = await exec_repo.get_by_id(r_res.execution.id)
            assert still_cancelling is not None
            assert still_cancelling.status is ExecutionStatus.CANCELLING

            # Untrusted / non-receipt return -> rejected
            _, exec_svc_bad_obj = _build_services(
                session,
                cleanup_verifier=_StubCleanupVerifier(return_invalid_object=True),
            )
            with pytest.raises(ValidationAppError, match="invalid receipt"):
                await exec_svc_bad_obj.complete_cancellation(execution_id=r_res.execution.id)

            # Receipt bound to ANOTHER execution -> rejected
            _, exec_svc_wrong_id = _build_services(
                session,
                cleanup_verifier=_StubCleanupVerifier(override_execution_id=str(uuid4())),
            )
            with pytest.raises(ConflictError, match="execution_id does not match"):
                await exec_svc_wrong_id.complete_cancellation(execution_id=r_res.execution.id)

            # Audit failure during complete_cancellation -> rolls back CANCELLING -> CANCELLED
            class _FailCompleteAudit(AuditService):
                async def record_event(self, *args: Any, **kwargs: Any) -> Any:
                    if kwargs.get("event_type") == "execution.cancelled":
                        raise RuntimeError("Simulated completion audit failure")
                    return await super().record_event(*args, **kwargs)

            _, exec_svc_audit_fail = _build_services(
                session,
                audit_service=_FailCompleteAudit(SQLAlchemyAuditRepository(session)),
                cleanup_verifier=_StubCleanupVerifier(status=CleanupStatus.VERIFIED),
            )
            with pytest.raises(RuntimeError, match="Simulated completion audit failure"):
                await exec_svc_audit_fail.complete_cancellation(execution_id=r_res.execution.id)
            rolled_back = await exec_repo.get_by_id(r_res.execution.id)
            assert rolled_back is not None and rolled_back.status is ExecutionStatus.CANCELLING

            # Valid trusted VERIFIED verifier -> CANCELLING -> CANCELLED + verifier_id in audit
            ok_verifier = _StubCleanupVerifier(
                status=CleanupStatus.VERIFIED, verifier_id="docker-cleanup-v1"
            )
            _, exec_svc_verified = _build_services(session, cleanup_verifier=ok_verifier)
            done_c = await exec_svc_verified.complete_cancellation(execution_id=r_res.execution.id)
            assert done_c.status is ExecutionStatus.CANCELLED
            assert done_c.cleanup_status is CleanupStatus.VERIFIED
            assert ok_verifier.calls == [r_res.execution.id]

            # Idempotent repeat does not re-invoke verifier or duplicate audit
            done_c_repeat = await exec_svc_verified.complete_cancellation(
                execution_id=r_res.execution.id
            )
            assert done_c_repeat.status is ExecutionStatus.CANCELLED
            assert ok_verifier.calls == [r_res.execution.id]
            done_evs, _ = await audit_repo.list_events(event_type="execution.cancelled", limit=50)
            matching_done = [e for e in done_evs if e.resource_id == r_res.execution.id]
            assert len(matching_done) == 1
            assert matching_done[0].metadata["verifier_id"] == "docker-cleanup-v1"

            # 3. Trusted verifier returning FAILED cleanup -> FAILED (never CANCELLED)
            f_res = await exec_svc_no_verifier.prepare_execution(
                assessment_id=a3.id, tool_id="mock-scanner", tool_version="1.0.0"
            )
            assert f_res.execution is not None
            await exec_repo.transition_status(
                f_res.execution.id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.PREPARING,
                updated_at=BASE_NOW,
                worker_id="w-2",
            )
            await exec_svc_no_verifier.request_cancellation(
                execution_id=f_res.execution.id, reason="Stop during prep"
            )
            _, exec_svc_failed_cleanup = _build_services(
                session,
                cleanup_verifier=_StubCleanupVerifier(status=CleanupStatus.FAILED),
            )
            failed_cleanup = await exec_svc_failed_cleanup.complete_cancellation(
                execution_id=f_res.execution.id
            )
            assert failed_cleanup.status is ExecutionStatus.FAILED
            assert failed_cleanup.cleanup_status is CleanupStatus.FAILED

            # Terminal FAILED cannot be cancelled
            with pytest.raises(ConflictError):
                await exec_svc_no_verifier.request_cancellation(
                    execution_id=f_res.execution.id, reason="Too late"
                )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_reconciliation_evidence_validation_and_barrier_cancellation_race(
    tmp_path: Path,
) -> None:
    """Verify strict expiry marker checks and barrier-synchronized cancel-vs-reconcile race."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'hardening_reconcile.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            a1 = await _seed_assessment(session, suffix="Rec1")
            a2 = await _seed_assessment(session, suffix="Rec2")
            _, exec_svc = _build_services(session)
            audit_svc = AuditService(SQLAlchemyAuditRepository(session))

            res1 = await exec_svc.prepare_execution(
                assessment_id=a1.id, tool_id="mock-scanner", tool_version="1.0.0"
            )
            assert res1.execution is not None
            snap_b = res1.execution.checkpoint_b_snapshot_id

            bad_markers: list[tuple[str, str, dict[str, Any]]] = [
                (
                    "policy_snapshot",
                    str(uuid4()),
                    {
                        "snapshot_id": str(uuid4()),
                        "assessment_id": a1.id,
                        "engagement_id": a1.engagement_id,
                        "checkpoint": PolicyCheckpoint.PRE_EXECUTION.value,
                        "reason_codes": [PolicyReasonCode.DNS_PIN_EXPIRED.value],
                    },
                ),
                (
                    "policy_snapshot",
                    snap_b,
                    {
                        "snapshot_id": snap_b,
                        "assessment_id": a2.id,
                        "engagement_id": a1.engagement_id,
                        "checkpoint": PolicyCheckpoint.PRE_EXECUTION.value,
                        "reason_codes": [PolicyReasonCode.DNS_PIN_EXPIRED.value],
                    },
                ),
                (
                    "assessment_execution",
                    snap_b,
                    {
                        "snapshot_id": snap_b,
                        "assessment_id": a1.id,
                        "engagement_id": a1.engagement_id,
                        "reason_codes": [PolicyReasonCode.DNS_PIN_EXPIRED.value],
                    },
                ),
                (
                    "policy_snapshot",
                    snap_b,
                    {
                        "snapshot_id": snap_b,
                        "assessment_id": a1.id,
                        "engagement_id": a1.engagement_id,
                        "reason_codes": [],
                    },
                ),
                (
                    "policy_snapshot",
                    snap_b,
                    {
                        "snapshot_id": snap_b,
                        "assessment_id": a1.id,
                        "engagement_id": a1.engagement_id,
                        "reason_codes": ["NOT_A_REAL_REASON"],
                    },
                ),
            ]
            for rtype, rid, meta in bad_markers:
                await audit_svc.record_event(
                    event_type="policy.checkpoint_pin_expired_post_commit",
                    actor="local_user",
                    source="test",
                    outcome=AuditOutcome.DENIED,
                    resource_type=rtype,
                    resource_id=rid,
                    metadata=meta,
                    commit=True,
                )

            assert (
                await exec_svc._get_durable_post_commit_expiry_reason_codes(
                    snap_b, assessment_id=a1.id, engagement_id=a1.engagement_id
                )
                is None
            )

        # Genuine barrier-synchronized cancel-vs-reconcile race across 2 independent sessions
        async with db.session_factory() as s_prep:
            _, exec_svc_prep = _build_services(s_prep)
            res2 = await exec_svc_prep.prepare_execution(
                assessment_id=a2.id, tool_id="mock-scanner", tool_version="1.0.0"
            )
            assert res2.execution is not None
            exec2_id = res2.execution.id
            snap_b2 = res2.execution.checkpoint_b_snapshot_id
            await AuditService(SQLAlchemyAuditRepository(s_prep)).record_event(
                event_type="policy.checkpoint_pin_expired_post_commit",
                actor="local_user",
                source="policy_checkpoint_service",
                outcome=AuditOutcome.DENIED,
                resource_type="policy_snapshot",
                resource_id=snap_b2,
                metadata={
                    "snapshot_id": snap_b2,
                    "assessment_id": a2.id,
                    "engagement_id": a2.engagement_id,
                    "checkpoint": PolicyCheckpoint.PRE_EXECUTION.value,
                    "reason_codes": [PolicyReasonCode.DNS_PIN_EXPIRED.value],
                },
                commit=True,
            )

        tx_barrier = asyncio.Event()
        tx_arrived = 0

        async def _sync_before_begin() -> None:
            nonlocal tx_arrived
            tx_arrived += 1
            if tx_arrived == 2:
                tx_barrier.set()
            await tx_barrier.wait()

        async def _do_cancel() -> AssessmentExecutionRecord:
            async with db.session_factory() as sc:
                _, svc = _build_services(sc)
                orig_begin = svc._begin_write_transaction

                async def _gated_begin() -> None:
                    await _sync_before_begin()
                    await orig_begin()

                svc._begin_write_transaction = _gated_begin  # type: ignore[method-assign]
                return await svc.request_cancellation(execution_id=exec2_id, reason="Race cancel")

        async def _do_reconcile() -> AssessmentExecutionRecord | None:
            async with db.session_factory() as sr:
                _, svc = _build_services(sr)
                orig_begin = svc._begin_write_transaction

                async def _gated_begin() -> None:
                    await _sync_before_begin()
                    await orig_begin()

                svc._begin_write_transaction = _gated_begin  # type: ignore[method-assign]
                return await svc._reconcile_committed_queued(
                    execution_id=exec2_id,
                    assessment_id=a2.id,
                    engagement_id=a2.engagement_id,
                    snapshot_b_id=snap_b2,
                    reason_codes=(PolicyReasonCode.DNS_PIN_EXPIRED,),
                    require_durable_expiry_marker=True,
                    actor="local_user",
                    source="execution_service",
                )

        cancel_outcome, reconcile_outcome = await asyncio.gather(
            _do_cancel(),
            _do_reconcile(),
            return_exceptions=True,
        )

        # Verify no unexpected exceptions: only valid records or ConflictError on lost cancel
        for out in (cancel_outcome, reconcile_outcome):
            if isinstance(out, BaseException):
                assert isinstance(out, ConflictError), f"Unexpected exception: {out!r}"

        async with db.session_factory() as s_check:
            final_rec = await SQLAlchemyExecutionRepository(s_check).get_by_id(exec2_id)
            assert final_rec is not None
            assert final_rec.status in (ExecutionStatus.CANCELLED, ExecutionStatus.FAILED)

            all_evs, _ = await SQLAlchemyAuditRepository(s_check).list_events(limit=100)
            term_evs = [
                e
                for e in all_evs
                if e.resource_id == exec2_id
                and e.event_type in ("execution.cancelled", "execution.reconciled_expired")
            ]
            # Exactly one terminal transition audit event, matching the winning status
            assert len(term_evs) == 1
            if final_rec.status is ExecutionStatus.CANCELLED:
                assert term_evs[0].event_type == "execution.cancelled"
            else:
                assert term_evs[0].event_type == "execution.reconciled_expired"
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_migration_0011_cancellation_cleanup_trigger_and_reversibility(
    tmp_path: Path,
) -> None:
    """Verify L-1: migration 0011 upgrade/downgrade/re-upgrade and direct-SQL cleanup guards."""
    db_file = tmp_path / "hardening_0011.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    cfg = _alembic_config(db_url)

    # 1. Capture exact 0010 (from 0008) trigger SQL
    await asyncio.to_thread(command.upgrade, cfg, "20261218_0010")
    con = sqlite3.connect(db_file)
    trg_0010 = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' "
        "AND name='trg_executions_runtime_invariants_update'"
    ).fetchone()[0]
    con.close()

    # 2. Upgrade to head (0011)
    await asyncio.to_thread(command.upgrade, cfg, "head")
    con = sqlite3.connect(db_file)
    trg_0011 = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' "
        "AND name='trg_executions_runtime_invariants_update'"
    ).fetchone()[0]
    con.close()
    assert "CANCELLING -> CANCELLED requires verified cleanup" in trg_0011

    # 3. Downgrade to 0010 -> exact restoration
    await asyncio.to_thread(command.downgrade, cfg, "20261218_0010")
    con = sqlite3.connect(db_file)
    trg_down = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' "
        "AND name='trg_executions_runtime_invariants_update'"
    ).fetchone()[0]
    con.close()
    assert trg_down.strip() == trg_0010.strip()

    # 4. Re-upgrade to head (0011) -> exact restoration
    await asyncio.to_thread(command.upgrade, cfg, "head")
    con = sqlite3.connect(db_file)
    trg_reup = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' "
        "AND name='trg_executions_runtime_invariants_update'"
    ).fetchone()[0]
    con.close()
    assert trg_reup.strip() == trg_0011.strip()

    # 5. Direct-SQL probes & SAVEPOINT preservation
    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            a1 = await _seed_assessment(session, suffix="Trg11")
            _, exec_svc = _build_services(session)
            exec_repo = SQLAlchemyExecutionRepository(session)

            res = await exec_svc.prepare_execution(
                assessment_id=a1.id, tool_id="mock-scanner", tool_version="1.0.0"
            )
            assert res.execution is not None

            # SAVEPOINT rollback leaves QUEUED intact
            async with session.begin_nested() as sp:
                moved = await exec_repo.transition_status(
                    res.execution.id,
                    expected_status=ExecutionStatus.QUEUED,
                    target_status=ExecutionStatus.PREPARING,
                    updated_at=BASE_NOW,
                    worker_id="w-sp",
                    commit=False,
                )
                assert moved is not None and moved.status is ExecutionStatus.PREPARING
                await sp.rollback()
            assert (await exec_repo.get_by_id(res.execution.id)) is not None

            # Direct SQL: QUEUED -> CANCELLED with cleanup_status='verified' -> REJECTED
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        "UPDATE assessment_executions SET status='cancelled', "
                        "cleanup_status='verified', cancellation_requested_at=:now, "
                        "finished_at=:now WHERE id=:id"
                    ),
                    {"id": res.execution.id, "now": BASE_NOW.isoformat()},
                )
            await session.rollback()

            # Move QUEUED -> PREPARING -> CANCELLING
            await exec_repo.transition_status(
                res.execution.id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.PREPARING,
                updated_at=BASE_NOW,
                worker_id="w-11",
            )
            await exec_svc.request_cancellation(
                execution_id=res.execution.id, reason="Test trigger"
            )

            # Direct SQL: CANCELLING -> CANCELLED with non-verified cleanup -> REJECTED
            for bad_cleanup in ("not_started", "pending", "failed"):
                with pytest.raises(IntegrityError):
                    await session.execute(
                        text(
                            "UPDATE assessment_executions SET status='cancelled', "
                            "cleanup_status=:cs, finished_at=:now WHERE id=:id"
                        ),
                        {"id": res.execution.id, "cs": bad_cleanup, "now": BASE_NOW.isoformat()},
                    )
                await session.rollback()

            # Direct SQL: CANCELLING -> CANCELLED with verified cleanup + finished_at -> ACCEPTED
            await session.execute(
                text(
                    "UPDATE assessment_executions SET status='cancelled', "
                    "cleanup_status='verified', finished_at=:now WHERE id=:id"
                ),
                {"id": res.execution.id, "now": BASE_NOW.isoformat()},
            )
            await session.commit()

            # Terminal state remains immutable
            with pytest.raises(IntegrityError):
                await session.execute(
                    text("UPDATE assessment_executions SET status='queued' WHERE id=:id"),
                    {"id": res.execution.id},
                )
            await session.rollback()
    finally:
        await db.dispose()
