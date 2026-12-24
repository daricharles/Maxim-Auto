"""Deterministic integration tests for Phase 3D.2.1 ExecutionService & Checkpoint B."""

from __future__ import annotations

import asyncio
import subprocess
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.db.session import DatabaseManager
from app.domain.assessments import AssessmentRecord, AssessmentStatus
from app.domain.audit import AuditOutcome
from app.domain.dns_policy import (
    DNSFamilyQueryStatus,
    DNSRecordType,
    DNSValidationStatus,
    RawAddressAnswer,
)
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.execution_preparation import ExecutionPreparationResult
from app.domain.executions import AssessmentExecutionRecord, CleanupStatus, ExecutionStatus
from app.domain.policy import PolicyCheckpoint, PolicyOutcome, PolicyReasonCode
from app.domain.policy_checkpoint import PolicyCheckpointResult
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

BACKEND_DIR = Path(__file__).resolve().parents[1]
VALID_DIGEST = "sha256:" + "e" * 64
BASE_NOW = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.attributes["database_url"] = db_url
    cfg.attributes["skip_logging_config"] = True
    return cfg


class _FakeDNSClient:
    """Deterministic async DNS client with optional clock, hooks, and failure modes."""

    resolver_version = "fake-dns-1.0"

    def __init__(
        self,
        *,
        ip: str = "93.184.216.34",
        ttl: int = 60,
        now_fn: Callable[[], datetime] = lambda: BASE_NOW,
        monotonic_fn: Callable[[], float] = lambda: 100.0,
        fail_status: DNSFamilyQueryStatus | None = None,
        on_resolve: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._ip = ip
        self._ttl = ttl
        self._now_fn = now_fn
        self._monotonic_fn = monotonic_fn
        self._fail_status = fail_status
        self._on_resolve = on_resolve
        self.calls: list[str] = []

    async def resolve(self, hostname: str) -> RawDNSResolution:
        self.calls.append(hostname)
        if self._on_resolve is not None:
            await self._on_resolve()
        resolved_at = self._now_fn().astimezone(UTC)
        mono = self._monotonic_fn()
        if self._fail_status is not None:
            return RawDNSResolution(
                requested_hostname=hostname,
                a_status=self._fail_status,
                aaaa_status=self._fail_status,
                cname_hops=(),
                answers=(),
                resolved_at=resolved_at,
                monotonic_resolved_at=mono,
                resolver_version=self.resolver_version,
                uses_explicit_nameservers=False,
                error_code="timeout",
            )
        return RawDNSResolution(
            requested_hostname=hostname,
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            cname_hops=(),
            answers=(
                RawAddressAnswer(
                    owner_name=hostname,
                    record_type=DNSRecordType.A,
                    ip=self._ip,
                    ttl=self._ttl,
                ),
            ),
            resolved_at=resolved_at,
            monotonic_resolved_at=mono,
            resolver_version=self.resolver_version,
            uses_explicit_nameservers=False,
        )


def _build_services(
    session: AsyncSession,
    dns_client: _FakeDNSClient,
    *,
    now_fn: Callable[[], datetime] = lambda: BASE_NOW,
    monotonic_fn: Callable[[], float] = lambda: 100.0,
    audit_service: AuditService | None = None,
) -> tuple[AssessmentService, ExecutionService, PolicyCheckpointService]:
    eng_repo = SQLAlchemyEngagementRepository(session)
    tgt_repo = SQLAlchemyTargetRepository(session)
    auth_repo = SQLAlchemyAuthorizationRepository(session)
    excl_repo = SQLAlchemyScopeExclusionRepository(session)
    snap_repo = SQLAlchemyPolicySnapshotRepository(session)
    assess_repo = SQLAlchemyAssessmentRepository(session)
    exec_repo = SQLAlchemyExecutionRepository(session)
    audit = audit_service or AuditService(SQLAlchemyAuditRepository(session))

    cp_svc = PolicyCheckpointService(
        engagement_repository=eng_repo,
        target_repository=tgt_repo,
        authorization_repository=auth_repo,
        exclusion_repository=excl_repo,
        snapshot_repository=snap_repo,
        dns_client=dns_client,
        audit_service=audit,
        now_fn=now_fn,
        monotonic_fn=monotonic_fn,
    )
    assess_svc = AssessmentService(
        assessment_repository=assess_repo,
        engagement_repository=eng_repo,
        target_repository=tgt_repo,
        checkpoint_service=cp_svc,
        audit_service=audit,
        now_fn=now_fn,
    )
    exec_svc = ExecutionService(
        assessment_repository=assess_repo,
        execution_repository=exec_repo,
        checkpoint_service=cp_svc,
        audit_service=audit,
        now_fn=now_fn,
    )
    return assess_svc, exec_svc, cp_svc


async def _seed_verified_assessment(
    session: AsyncSession,
    *,
    dns_client: _FakeDNSClient | None = None,
) -> tuple[AssessmentRecord, str, str]:
    eng_repo = SQLAlchemyEngagementRepository(session)
    tgt_repo = SQLAlchemyTargetRepository(session)
    auth_repo = SQLAlchemyAuthorizationRepository(session)

    eng = await eng_repo.create(
        name="Authorized Engagement",
        description="Scope test",
        status=EngagementStatus.ACTIVE,
        now=BASE_NOW,
    )
    tgt = await tgt_repo.create(
        engagement_id=eng.id,
        name="App Target",
        target_type=TargetType.HOSTNAME,
        value="app.example.com",
        description=None,
        now=BASE_NOW,
    )
    auth = await auth_repo.create(
        engagement_id=eng.id,
        authorization_reference="AUTH-3D2-001",
        authorized_by="Security Lead",
        valid_from=BASE_NOW - timedelta(days=1),
        valid_until=BASE_NOW + timedelta(days=7),
        notes="Approved window",
        now=BASE_NOW,
    )

    assess_svc, _, _ = _build_services(session, dns_client or _FakeDNSClient())
    assessment = await assess_svc.create_assessment(
        engagement_id=eng.id,
        target_id=tgt.id,
        name="Baseline Assessment",
    )
    assert assessment.status is AssessmentStatus.POLICY_VERIFIED
    return assessment, eng.id, auth.id


@pytest.mark.asyncio
async def test_allow_deny_indeterminate_outcomes_and_zero_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_exec(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Subprocess/Docker execution is strictly forbidden in Phase 3D.2.1")

    monkeypatch.setattr(subprocess, "Popen", _forbid_exec)
    monkeypatch.setattr(subprocess, "run", _forbid_exec)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _forbid_exec)

    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_svc_outcomes.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            assessment, eng_id, auth_id = await _seed_verified_assessment(session)
            audit_repo = SQLAlchemyAuditRepository(session)

            # 1. INDETERMINATE (DNS timeout/error) -> POLICY_BLOCKED (attempt 1)
            dns_timeout = _FakeDNSClient(fail_status=DNSFamilyQueryStatus.ERROR)
            _, exec_svc_indet, _ = _build_services(session, dns_timeout)
            res_indet = await exec_svc_indet.prepare_execution(
                assessment_id=assessment.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={"mode": "baseline"},
            )
            assert res_indet.checkpoint_result.outcome is PolicyOutcome.INDETERMINATE
            assert res_indet.execution is not None
            assert res_indet.execution.status is ExecutionStatus.POLICY_BLOCKED
            assert res_indet.execution.attempt_number == 1
            assert res_indet.execution.allows_execution is False
            assert res_indet.queued_for_future_worker is False
            assert res_indet.allows_runtime_launch is False

            # 2. ALLOW -> QUEUED (attempt 2 after terminal attempt 1)
            dns_ok = _FakeDNSClient()
            _, exec_svc_ok, _ = _build_services(session, dns_ok)
            res_ok = await exec_svc_ok.prepare_execution(
                assessment_id=assessment.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={"mode": "baseline"},
            )
            assert res_ok.checkpoint_result.outcome is PolicyOutcome.ALLOW
            assert res_ok.execution is not None
            assert res_ok.execution.status is ExecutionStatus.QUEUED
            assert res_ok.execution.attempt_number == 2
            assert res_ok.execution.allows_execution is False
            assert res_ok.queued_for_future_worker is True
            assert res_ok.allows_runtime_launch is False
            assert len(dns_ok.calls) == 1

            # Duplicate active execution rejected up front
            with pytest.raises(ConflictError):
                await exec_svc_ok.prepare_execution(
                    assessment_id=assessment.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )

            # Transition attempt 2 to FAILED so we can test DENY (revoked auth) on attempt 3
            exec_repo = SQLAlchemyExecutionRepository(session)
            await exec_repo.transition_status(
                res_ok.execution.id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.FAILED,
                updated_at=BASE_NOW + timedelta(seconds=5),
                finished_at=BASE_NOW + timedelta(seconds=5),
            )
            auth_repo = SQLAlchemyAuthorizationRepository(session)
            await auth_repo.revoke_for_engagement(
                eng_id,
                auth_id,
                revoked_at=BASE_NOW + timedelta(seconds=6),
            )

            res_deny = await exec_svc_ok.prepare_execution(
                assessment_id=assessment.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
            )
            assert res_deny.checkpoint_result.outcome is PolicyOutcome.DENY
            assert res_deny.execution is not None
            assert res_deny.execution.status is ExecutionStatus.POLICY_BLOCKED
            assert res_deny.execution.attempt_number == 3
            assert res_deny.queued_for_future_worker is False
            assert res_deny.allows_runtime_launch is False

            # Verify audit events recorded
            events, _ = await audit_repo.list_events(limit=50, offset=0)
            event_types = {e.event_type for e in events}
            assert "execution.queued" in event_types
            assert "execution.policy_blocked" in event_types
            assert "policy.checkpoint_b_evaluated" in event_types
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_fail_closed_missing_ineligible_tampered_snapshot_and_precommit_expiry(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_svc_fail_closed.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            assessment, _, _ = await _seed_verified_assessment(session)
            _, exec_svc, _ = _build_services(session, _FakeDNSClient())

            # Missing assessment -> NotFoundError
            with pytest.raises(NotFoundError):
                await exec_svc.prepare_execution(
                    assessment_id=str(uuid4()),
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )

            # Pre-commit DNS expiry -> rolls back, execution=None, no fabricated snapshot
            # 1: resolve(), 2: _finalize_checkpoint mono_now, 3: create_snapshot(),
            # 4: pre-commit check (expires before commit!)
            mono_ticks = iter([100.0, 100.0, 100.0, 200.0, 200.0])
            dns_exp = _FakeDNSClient(ttl=10, monotonic_fn=lambda: next(mono_ticks, 200.0))
            _, exec_svc_exp, _ = _build_services(
                session,
                dns_exp,
                monotonic_fn=lambda: next(mono_ticks, 200.0),
            )
            res_exp = await exec_svc_exp.prepare_execution(
                assessment_id=assessment.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
            )
            assert res_exp.checkpoint_result.outcome is PolicyOutcome.INDETERMINATE
            assert res_exp.checkpoint_result.snapshot_id is None
            assert res_exp.execution is None
            assert res_exp.queued_for_future_worker is False
            assert res_exp.allows_runtime_launch is False

            # Tamper Checkpoint A snapshot digest -> provenance denial, execution=None
            await session.execute(text("DROP TRIGGER IF EXISTS trg_policy_snapshots_no_update"))
            await session.execute(
                text("UPDATE policy_snapshots SET sha256_digest = :bad WHERE id = :id"),
                {"bad": "0" * 64, "id": assessment.checkpoint_a_snapshot_id},
            )
            await session.commit()

            res_tampered = await exec_svc.prepare_execution(
                assessment_id=assessment.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
            )
            assert res_tampered.checkpoint_result.outcome is PolicyOutcome.DENY
            assert res_tampered.checkpoint_result.snapshot_id is None
            assert res_tampered.execution is None
            assert res_tampered.queued_for_future_worker is False

            # Ineligible (cancelled) assessment -> ConflictError
            assess_repo = SQLAlchemyAssessmentRepository(session)
            await assess_repo.cancel_for_engagement(
                assessment.engagement_id,
                assessment.id,
                cancelled_at=BASE_NOW + timedelta(seconds=10),
                cancellation_reason="Done",
                updated_at=BASE_NOW + timedelta(seconds=10),
            )
            with pytest.raises(ConflictError):
                await exec_svc.prepare_execution(
                    assessment_id=assessment.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_atomicity_audit_failure_rolls_back_snapshot_and_execution(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_svc_atomic.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            assessment, _, _ = await _seed_verified_assessment(session)

            class _FailingExecAuditService(AuditService):
                async def record_event(self, *args: Any, **kwargs: Any) -> Any:
                    if kwargs.get("event_type") == "execution.queued":
                        raise RuntimeError("Simulated execution audit DB failure")
                    return await super().record_event(*args, **kwargs)

            failing_audit = _FailingExecAuditService(SQLAlchemyAuditRepository(session))
            _, exec_svc, _ = _build_services(
                session,
                _FakeDNSClient(),
                audit_service=failing_audit,
            )

            with pytest.raises(RuntimeError, match="Simulated execution audit DB failure"):
                await exec_svc.prepare_execution(
                    assessment_id=assessment.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )

            # Verify zero Checkpoint B snapshots and zero executions were committed
            snap_count = int(
                (
                    await session.execute(
                        text(
                            "SELECT COUNT(*) FROM policy_snapshots "
                            "WHERE checkpoint = 'pre_execution'"
                        )
                    )
                ).scalar_one()
            )
            exec_count = int(
                (
                    await session.execute(text("SELECT COUNT(*) FROM assessment_executions"))
                ).scalar_one()
            )
            assert snap_count == 0
            assert exec_count == 0
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_mid_dns_cancellation_and_policy_change_and_concurrent_requests(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_svc_races.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        # 1. Assessment cancelled during async DNS resolution -> ConflictError & full rollback
        async with db.session_factory() as session:
            assessment, eng_id, _ = await _seed_verified_assessment(session)

            async def _cancel_during_dns() -> None:
                async with db.session_factory() as other:
                    r = SQLAlchemyAssessmentRepository(other)
                    await r.cancel_for_engagement(
                        eng_id,
                        assessment.id,
                        cancelled_at=BASE_NOW + timedelta(seconds=2),
                        cancellation_reason="Cancelled mid-DNS",
                        updated_at=BASE_NOW + timedelta(seconds=2),
                    )

            dns_race = _FakeDNSClient(on_resolve=_cancel_during_dns)
            _, exec_svc, _ = _build_services(session, dns_race)
            with pytest.raises(ConflictError):
                await exec_svc.prepare_execution(
                    assessment_id=assessment.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )
            exec_repo = SQLAlchemyExecutionRepository(session)
            assert await exec_repo.get_latest_for_assessment(assessment.id) is None

        # 2. Exclusion added during async DNS resolution -> POLICY_BLOCKED
        async with db.session_factory() as session:
            assessment2, eng_id2, _ = await _seed_verified_assessment(session)

            async def _exclude_during_dns() -> None:
                async with db.session_factory() as other:
                    excl_repo = SQLAlchemyScopeExclusionRepository(other)
                    await excl_repo.create(
                        engagement_id=eng_id2,
                        exclusion_type=TargetType.HOSTNAME,
                        submitted_value="app.example.com",
                        canonical_value="app.example.com",
                        include_subdomains=False,
                        description="Emergency exclusion",
                        now=BASE_NOW + timedelta(seconds=3),
                    )

            dns_excl = _FakeDNSClient(on_resolve=_exclude_during_dns)
            _, exec_svc2, _ = _build_services(session, dns_excl)
            res_excl = await exec_svc2.prepare_execution(
                assessment_id=assessment2.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
            )
            assert res_excl.checkpoint_result.outcome is PolicyOutcome.DENY
            assert res_excl.execution is not None
            assert res_excl.execution.status is ExecutionStatus.POLICY_BLOCKED
            assert res_excl.queued_for_future_worker is False

        # 3. Concurrent preparation requests -> exactly 1 QUEUED, 1 ConflictError
        async with db.session_factory() as session:
            assessment3, _, _ = await _seed_verified_assessment(session)

        async def _call_prepare() -> Any:
            async with db.session_factory() as s:
                _, svc, _ = _build_services(s, _FakeDNSClient())
                return await svc.prepare_execution(
                    assessment_id=assessment3.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )

        outcomes = await asyncio.gather(_call_prepare(), _call_prepare(), return_exceptions=True)
        queued_results = [
            o for o in outcomes if not isinstance(o, BaseException) and o.queued_for_future_worker
        ]
        conflict_errors = [o for o in outcomes if isinstance(o, ConflictError)]
        assert len(queued_results) == 1
        assert len(conflict_errors) == 1
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_post_commit_dns_expiry_and_post_commit_exception_reconciliation(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_svc_post_commit.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        # 1. Normal post-commit DNS expiry -> QUEUED reconciled to FAILED + audit event
        async with db.session_factory() as session:
            assessment, _, _ = await _seed_verified_assessment(session)
            # Monotonic sequence:
            # 1: resolve() -> 100.0 (expires at 110.0)
            # 2: _finalize_checkpoint mono_now -> 101.0 (valid)
            # 3: create_snapshot() -> 101.5 (valid)
            # 4: pre-commit check -> 102.0 (valid -> commits QUEUED!)
            # 5: post-commit check -> 120.0 (EXPIRED!)
            ticks = iter([100.0, 101.0, 101.5, 102.0, 120.0])
            mono = lambda: next(ticks, 120.0)  # noqa: E731
            _, exec_svc, _ = _build_services(
                session,
                _FakeDNSClient(ttl=10, monotonic_fn=mono),
                monotonic_fn=mono,
            )

            res = await exec_svc.prepare_execution(
                assessment_id=assessment.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
            )
            assert res.checkpoint_result.outcome is PolicyOutcome.INDETERMINATE
            assert res.execution is not None
            assert res.execution.status is ExecutionStatus.FAILED
            assert res.queued_for_future_worker is False
            assert res.allows_runtime_launch is False

            events, _ = await SQLAlchemyAuditRepository(session).list_events(limit=50, offset=0)
            assert any(e.event_type == "execution.reconciled_expired" for e in events)

        # 2. Exception raised BEFORE durable expiry marker is committed (no expiry evidence) ->
        #    ExecutionService must NOT fabricate an expiry failure; leaves execution QUEUED
        #    and propagates the original error.
        async with db.session_factory() as session:
            assessment2, _, _ = await _seed_verified_assessment(session)
            ticks2 = iter([100.0, 101.0, 101.5, 102.0, 120.0])
            mono2 = lambda: next(ticks2, 120.0)  # noqa: E731

            class _FailBeforeMarkerCommit(AuditService):
                async def record_event(self, *args: Any, **kwargs: Any) -> Any:
                    if kwargs.get("event_type") == "policy.checkpoint_pin_expired_post_commit":
                        raise RuntimeError("Simulated post-commit audit write failure")
                    return await super().record_event(*args, **kwargs)

            _, exec_svc2, _ = _build_services(
                session,
                _FakeDNSClient(ttl=10, monotonic_fn=mono2),
                monotonic_fn=mono2,
                audit_service=_FailBeforeMarkerCommit(SQLAlchemyAuditRepository(session)),
            )
            with pytest.raises(RuntimeError, match="Simulated post-commit audit write failure"):
                await exec_svc2.prepare_execution(
                    assessment_id=assessment2.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )

            latest = await SQLAlchemyExecutionRepository(session).get_latest_for_assessment(
                assessment2.id
            )
            assert latest is not None
            assert latest.status is ExecutionStatus.QUEUED

        # 3. Exception raised AFTER durable expiry marker IS committed ->
        #    ExecutionService detects durable marker, reconciles QUEUED -> FAILED with
        #    authoritative marker reason codes, and propagates the original error.
        async with db.session_factory() as session:
            assessment3, _, _ = await _seed_verified_assessment(session)
            ticks3 = iter([100.0, 101.0, 101.5, 102.0, 120.0])
            mono3 = lambda: next(ticks3, 120.0)  # noqa: E731
            _, exec_svc3, cp_svc3 = _build_services(
                session,
                _FakeDNSClient(ttl=10, monotonic_fn=mono3),
                monotonic_fn=mono3,
            )
            orig_record_expiry = cp_svc3._record_post_commit_expiry_audit

            async def _record_then_raise(*args: Any, **kwargs: Any) -> None:
                await orig_record_expiry(*args, **kwargs)
                raise RuntimeError("Simulated error after durable expiry marker commit")

            cp_svc3._record_post_commit_expiry_audit = _record_then_raise  # type: ignore[method-assign]
            with pytest.raises(
                RuntimeError, match="Simulated error after durable expiry marker commit"
            ):
                await exec_svc3.prepare_execution(
                    assessment_id=assessment3.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )

            latest3 = await SQLAlchemyExecutionRepository(session).get_latest_for_assessment(
                assessment3.id
            )
            assert latest3 is not None
            assert latest3.status is ExecutionStatus.FAILED
            events3, _ = await SQLAlchemyAuditRepository(session).list_events(limit=50, offset=0)
            reconciled_evs = [
                e
                for e in events3
                if e.event_type == "execution.reconciled_expired" and e.resource_id == latest3.id
            ]
            assert len(reconciled_evs) == 1
            assert reconciled_evs[0].metadata["reason_codes"] == [
                PolicyReasonCode.DNS_PIN_EXPIRED.value
            ]
    finally:
        await db.dispose()


def test_execution_preparation_result_direct_construction_invariants() -> None:
    """Verify M-1: ExecutionPreparationResult enforces all checkpoint/execution invariants."""
    eid, tid, aid, sa, sb, other_id = (str(uuid4()) for _ in range(6))

    def _cp(
        *,
        checkpoint: PolicyCheckpoint = PolicyCheckpoint.PRE_EXECUTION,
        outcome: PolicyOutcome = PolicyOutcome.ALLOW,
        engagement_id: str = eid,
        target_id: str = tid,
        assessment_id: str | None = aid,
        snapshot_id: str | None = sb,
        reason_codes: tuple[PolicyReasonCode, ...] = (PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
        dns_status: DNSValidationStatus | None = DNSValidationStatus.VALID,
    ) -> PolicyCheckpointResult:
        return PolicyCheckpointResult(
            checkpoint=checkpoint,
            outcome=outcome,
            engagement_id=engagement_id,
            target_id=target_id,
            assessment_id=assessment_id,
            snapshot_id=snapshot_id,
            parent_snapshot_id=sa,
            reason_codes=reason_codes,
            explanation="test",
            evaluated_at=BASE_NOW,
            policy_engine_version="3b.2",
            scope_matcher_version="3b.2",
            address_classifier_version="3b.2",
            dns_policy_version="3b.3",
            resolver_version="dnspython-2.9.2",
            dns_status=dns_status,
            dns_verified=outcome is PolicyOutcome.ALLOW,
            allows_execution=False,
        )

    def _ex(
        *,
        status: ExecutionStatus = ExecutionStatus.QUEUED,
        cb_outcome: PolicyOutcome = PolicyOutcome.ALLOW,
        engagement_id: str = eid,
        target_id: str = tid,
        assessment_id: str = aid,
        snapshot_b_id: str = sb,
        finished_at: datetime | None = None,
        cancellation_requested_at: datetime | None = None,
    ) -> AssessmentExecutionRecord:
        return AssessmentExecutionRecord(
            id=str(uuid4()),
            assessment_id=assessment_id,
            engagement_id=engagement_id,
            target_id=target_id,
            attempt_number=1,
            checkpoint_a_snapshot_id=sa,
            checkpoint_b_snapshot_id=snapshot_b_id,
            checkpoint_b_outcome=cb_outcome,
            checkpoint_b_reason_codes=(
                (PolicyReasonCode.SCOPE_MATCHED_OFFLINE,)
                if cb_outcome is PolicyOutcome.ALLOW
                else (PolicyReasonCode.AUTHORIZATION_REVOKED,)
            ),
            allows_execution=False,
            tool_id="mock-scanner",
            tool_version="1.0.0",
            tool_image_digest=VALID_DIGEST,
            tool_config=MappingProxyType({}),
            status=status,
            cleanup_status=CleanupStatus.NOT_STARTED,
            timeout_seconds=300,
            cancellation_requested_at=cancellation_requested_at,
            finished_at=finished_at,
            created_at=BASE_NOW,
            updated_at=BASE_NOW,
        )

    # Valid normal QUEUED
    res_q = ExecutionPreparationResult(
        checkpoint_result=_cp(),
        execution=_ex(),
        queued_for_future_worker=True,
    )
    assert res_q.allows_runtime_launch is False
    assert res_q.queued_for_future_worker is True

    # Valid POLICY_BLOCKED (DENY)
    res_b = ExecutionPreparationResult(
        checkpoint_result=_cp(
            outcome=PolicyOutcome.DENY,
            reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
        ),
        execution=_ex(status=ExecutionStatus.POLICY_BLOCKED, cb_outcome=PolicyOutcome.DENY),
        queued_for_future_worker=False,
    )
    assert res_b.queued_for_future_worker is False

    # Valid execution=None (DENY / no snapshot)
    res_none = ExecutionPreparationResult(
        checkpoint_result=_cp(
            outcome=PolicyOutcome.DENY,
            snapshot_id=None,
            reason_codes=(PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID,),
            dns_status=None,
        ),
        execution=None,
        queued_for_future_worker=False,
    )
    assert res_none.execution is None

    # Valid post-commit expiry reconciliation (FAILED and concurrently CANCELLED)
    cp_expired = _cp(
        outcome=PolicyOutcome.INDETERMINATE,
        reason_codes=(PolicyReasonCode.DNS_PIN_EXPIRED,),
        dns_status=DNSValidationStatus.EXPIRED,
    )
    res_reconciled = ExecutionPreparationResult(
        checkpoint_result=cp_expired,
        execution=_ex(
            status=ExecutionStatus.FAILED,
            cb_outcome=PolicyOutcome.ALLOW,
            finished_at=BASE_NOW,
        ),
        queued_for_future_worker=False,
    )
    assert res_reconciled.queued_for_future_worker is False

    res_cancelled = ExecutionPreparationResult(
        checkpoint_result=cp_expired,
        execution=_ex(
            status=ExecutionStatus.CANCELLED,
            cb_outcome=PolicyOutcome.ALLOW,
            cancellation_requested_at=BASE_NOW,
            finished_at=BASE_NOW,
        ),
        queued_for_future_worker=False,
    )
    assert res_cancelled.queued_for_future_worker is False

    # Reject Checkpoint A result
    with pytest.raises(ValidationAppError, match="PRE_EXECUTION"):
        ExecutionPreparationResult(
            checkpoint_result=_cp(checkpoint=PolicyCheckpoint.ASSESSMENT_CREATE),
            execution=_ex(),
            queued_for_future_worker=True,
        )

    # Reject allows_runtime_launch=True
    with pytest.raises(ValidationAppError, match="allows_runtime_launch"):
        ExecutionPreparationResult(
            checkpoint_result=_cp(),
            execution=_ex(),
            queued_for_future_worker=True,
            allows_runtime_launch=True,
        )

    # Reject execution=None paired with ALLOW
    with pytest.raises(ValidationAppError, match="execution=None"):
        ExecutionPreparationResult(
            checkpoint_result=_cp(outcome=PolicyOutcome.ALLOW),
            execution=None,
            queued_for_future_worker=False,
        )

    # Reject POLICY_BLOCKED paired with ALLOW
    with pytest.raises(ValidationAppError, match="POLICY_BLOCKED"):
        ExecutionPreparationResult(
            checkpoint_result=_cp(outcome=PolicyOutcome.ALLOW),
            execution=_ex(status=ExecutionStatus.POLICY_BLOCKED, cb_outcome=PolicyOutcome.DENY),
            queued_for_future_worker=False,
        )

    # Reject mismatched engagement_id / target_id / assessment_id / snapshot_id / null snapshot_id
    for kwargs in (
        {"engagement_id": other_id},
        {"target_id": other_id},
        {"assessment_id": other_id},
        {"snapshot_b_id": other_id},
    ):
        with pytest.raises(ValidationAppError):
            ExecutionPreparationResult(
                checkpoint_result=_cp(),
                execution=_ex(**kwargs),  # type: ignore[arg-type]
                queued_for_future_worker=True,
            )

    with pytest.raises(ValidationAppError, match="non-null Checkpoint B snapshot_id"):
        ExecutionPreparationResult(
            checkpoint_result=_cp(
                outcome=PolicyOutcome.DENY,
                snapshot_id=None,
                reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
            ),
            execution=_ex(status=ExecutionStatus.POLICY_BLOCKED, cb_outcome=PolicyOutcome.DENY),
            queued_for_future_worker=False,
        )

    # Reject FAILED without post-commit expiry provenance
    with pytest.raises(ValidationAppError, match="post-commit DNS expiry"):
        ExecutionPreparationResult(
            checkpoint_result=_cp(
                outcome=PolicyOutcome.INDETERMINATE,
                reason_codes=(PolicyReasonCode.DNS_RESOLUTION_FAILED,),
                dns_status=DNSValidationStatus.FAILED_CLOSED,
            ),
            execution=_ex(
                status=ExecutionStatus.FAILED,
                cb_outcome=PolicyOutcome.ALLOW,
                finished_at=BASE_NOW,
            ),
            queued_for_future_worker=False,
        )

    # Reject queued_for_future_worker mismatch
    with pytest.raises(ValidationAppError, match="queued_for_future_worker"):
        ExecutionPreparationResult(
            checkpoint_result=_cp(),
            execution=_ex(),
            queued_for_future_worker=False,
        )


@pytest.mark.asyncio
async def test_non_dns_ip_and_cidr_checkpoint_b_allow_queueing(tmp_path: Path) -> None:
    """Verify non-DNS IP and CIDR targets queue cleanly under migration 0010 with zero DNS I/O."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_svc_non_dns.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            eng_repo = SQLAlchemyEngagementRepository(session)
            tgt_repo = SQLAlchemyTargetRepository(session)
            auth_repo = SQLAlchemyAuthorizationRepository(session)

            eng = await eng_repo.create(
                name="Non-DNS Engagement",
                description="Public IP & CIDR targets",
                status=EngagementStatus.ACTIVE,
                now=BASE_NOW,
            )
            await auth_repo.create(
                engagement_id=eng.id,
                authorization_reference="AUTH-NONDNS-001",
                authorized_by="Security Lead",
                valid_from=BASE_NOW - timedelta(days=1),
                valid_until=BASE_NOW + timedelta(days=7),
                notes="Approved",
                now=BASE_NOW,
            )

            for target_type, value in (
                (TargetType.IP, "93.184.216.34"),
                (TargetType.CIDR, "93.184.216.0/24"),
            ):
                tgt = await tgt_repo.create(
                    engagement_id=eng.id,
                    name=f"Target {target_type.value}",
                    target_type=target_type,
                    value=value,
                    description=None,
                    now=BASE_NOW,
                )
                dns_client = _FakeDNSClient()
                assess_svc, exec_svc, _ = _build_services(session, dns_client)
                assessment = await assess_svc.create_assessment(
                    engagement_id=eng.id,
                    target_id=tgt.id,
                    name=f"Assessment {target_type.value}",
                )
                assert assessment.status is AssessmentStatus.POLICY_VERIFIED

                res = await exec_svc.prepare_execution(
                    assessment_id=assessment.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                    tool_image_digest=VALID_DIGEST,
                )
                assert res.checkpoint_result.outcome is PolicyOutcome.ALLOW
                assert res.execution is not None
                assert res.execution.status is ExecutionStatus.QUEUED
                assert res.queued_for_future_worker is True
                assert res.allows_runtime_launch is False
                assert dns_client.calls == []
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_assessment_identity_drift_during_dns_fails_closed(tmp_path: Path) -> None:
    """Verify mid-DNS parent assessment provenance drift raises ConflictError and rolls back."""
    db_file = tmp_path / "exec_svc_drift.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            assessment, _, _ = await _seed_verified_assessment(session)
            drifted_snap_a = str(uuid4())

            async def _drift_assessment_during_dns() -> None:
                import sqlite3

                con = sqlite3.connect(db_file)
                try:
                    con.execute("PRAGMA foreign_keys = OFF")
                    for (trg_name,) in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='trigger' "
                        "AND tbl_name='assessments'"
                    ).fetchall():
                        con.execute(f"DROP TRIGGER IF EXISTS {trg_name}")
                    con.execute(
                        "UPDATE assessments SET checkpoint_a_snapshot_id = ? WHERE id = ?",
                        (drifted_snap_a, assessment.id),
                    )
                    con.commit()
                finally:
                    con.close()

            dns_drift = _FakeDNSClient(on_resolve=_drift_assessment_during_dns)
            _, exec_svc, _ = _build_services(session, dns_drift)

            with pytest.raises(ConflictError, match="identity or Checkpoint A provenance changed"):
                await exec_svc.prepare_execution(
                    assessment_id=assessment.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )

            exec_count = int(
                (
                    await session.execute(text("SELECT COUNT(*) FROM assessment_executions"))
                ).scalar_one()
            )
            snap_b_count = int(
                (
                    await session.execute(
                        text(
                            "SELECT COUNT(*) FROM policy_snapshots "
                            "WHERE checkpoint = 'pre_execution'"
                        )
                    )
                ).scalar_one()
            )
            assert exec_count == 0
            assert snap_b_count == 0
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_reconciliation_idempotency_audit_failure_and_crash_equivalent_state(
    tmp_path: Path,
) -> None:
    """Verify reconciliation idempotency, audit rollback/chaining, and crash-state marker."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_svc_reconcile.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        # 1. Crash-equivalent state: QUEUED row + durable post-commit expiry marker, then
        #    idempotent reconciliation called twice (only 1 execution.reconciled_expired audit).
        async with db.session_factory() as session:
            assessment, _, _ = await _seed_verified_assessment(session)
            _, exec_svc, _ = _build_services(session, _FakeDNSClient())
            queued_res = await exec_svc.prepare_execution(
                assessment_id=assessment.id,
                tool_id="mock-scanner",
                tool_version="1.0.0",
            )
            assert queued_res.execution is not None
            assert queued_res.execution.status is ExecutionStatus.QUEUED
            snap_b_id = queued_res.execution.checkpoint_b_snapshot_id

            # Without durable marker, require_durable_expiry_marker=True refuses to transition
            unchanged = await exec_svc._reconcile_committed_queued(
                execution_id=queued_res.execution.id,
                assessment_id=assessment.id,
                snapshot_b_id=snap_b_id,
                reason_codes=(PolicyReasonCode.DNS_PIN_EXPIRED,),
                require_durable_expiry_marker=True,
                actor="local_user",
                source="execution_service",
            )
            assert unchanged is not None
            assert unchanged.status is ExecutionStatus.QUEUED

            # Persist durable post-commit expiry marker (crash-window-2 state)
            audit_svc = AuditService(SQLAlchemyAuditRepository(session))
            await audit_svc.record_event(
                event_type="policy.checkpoint_pin_expired_post_commit",
                actor="local_user",
                source="policy_checkpoint_service",
                outcome=AuditOutcome.DENIED,
                resource_type="policy_snapshot",
                resource_id=snap_b_id,
                metadata={
                    "snapshot_id": snap_b_id,
                    "reason_codes": [PolicyReasonCode.DNS_PIN_EXPIRED.value],
                },
                commit=True,
            )

            # Discoverable via durable marker
            found_reasons = await exec_svc._get_durable_post_commit_expiry_reason_codes(snap_b_id)
            assert found_reasons == (PolicyReasonCode.DNS_PIN_EXPIRED,)

            # First reconciliation transitions QUEUED -> FAILED
            rec1 = await exec_svc._reconcile_committed_queued(
                execution_id=queued_res.execution.id,
                assessment_id=assessment.id,
                snapshot_b_id=snap_b_id,
                reason_codes=found_reasons,
                require_durable_expiry_marker=True,
                actor="local_user",
                source="execution_service",
            )
            assert rec1 is not None and rec1.status is ExecutionStatus.FAILED

            # Second reconciliation is idempotent and does not duplicate audit event
            rec2 = await exec_svc._reconcile_committed_queued(
                execution_id=queued_res.execution.id,
                assessment_id=assessment.id,
                snapshot_b_id=snap_b_id,
                reason_codes=found_reasons,
                require_durable_expiry_marker=True,
                actor="local_user",
                source="execution_service",
            )
            assert rec2 is not None and rec2.status is ExecutionStatus.FAILED

            evs, _ = await SQLAlchemyAuditRepository(session).list_events(limit=50, offset=0)
            rec_evs = [e for e in evs if e.event_type == "execution.reconciled_expired"]
            assert len(rec_evs) == 1

        # 2. Reconciliation audit failure rolls back QUEUED -> FAILED and chains original exception
        async with db.session_factory() as session:
            assessment2, _, _ = await _seed_verified_assessment(session)
            ticks = iter([100.0, 101.0, 101.5, 102.0, 120.0])
            mono = lambda: next(ticks, 120.0)  # noqa: E731

            class _FailReconcileAudit(AuditService):
                async def record_event(self, *args: Any, **kwargs: Any) -> Any:
                    if kwargs.get("event_type") == "execution.reconciled_expired":
                        raise RuntimeError("Simulated reconciliation audit failure")
                    return await super().record_event(*args, **kwargs)

            _, exec_svc2, cp_svc2 = _build_services(
                session,
                _FakeDNSClient(ttl=10, monotonic_fn=mono),
                monotonic_fn=mono,
                audit_service=_FailReconcileAudit(SQLAlchemyAuditRepository(session)),
            )
            orig_record_expiry = cp_svc2._record_post_commit_expiry_audit

            async def _record_then_raise(*args: Any, **kwargs: Any) -> None:
                await orig_record_expiry(*args, **kwargs)
                raise ValueError("Original post-commit failure")

            cp_svc2._record_post_commit_expiry_audit = _record_then_raise  # type: ignore[method-assign]

            with pytest.raises(
                RuntimeError, match="Simulated reconciliation audit failure"
            ) as exc_info:
                await exec_svc2.prepare_execution(
                    assessment_id=assessment2.id,
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                )
            assert isinstance(exc_info.value.__cause__, ValueError)
            assert "Original post-commit failure" in str(exc_info.value.__cause__)

            # Status transition was rolled back atomically with the failed audit
            latest2 = await SQLAlchemyExecutionRepository(session).get_latest_for_assessment(
                assessment2.id
            )
            assert latest2 is not None
            assert latest2.status is ExecutionStatus.QUEUED
    finally:
        await db.dispose()
