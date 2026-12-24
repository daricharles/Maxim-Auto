"""Regression tests for Run Lifecycle Integrity (findings N-A through N-F)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest
from alembic import command
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.api.deps import get_dns_client, get_runtime_factory
from app.core.config import Settings
from app.core.exceptions import ConflictError
from app.db.session import DatabaseManager
from app.domain.execution_preparation import ExecutionPreparationResult
from app.domain.executions import ExecutionStatus
from app.domain.policy import (
    POLICY_ENGINE_VERSION,
    PolicyCheckpoint,
    PolicyOutcome,
    PolicyReasonCode,
)
from app.domain.policy_checkpoint import PolicyCheckpointResult
from app.domain.runs import RunExecutionMode, RunPreparationState, RunStatus, ToolSlotPlan
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.main import create_app
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.run_repository import SQLAlchemyAssessmentRunRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.assessment_service import AssessmentService
from app.services.audit_service import AuditService
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_service import ExecutionService
from app.services.execution_worker import LocalExecutionWorker
from app.services.prelaunch_authorization import PrelaunchAuthorizationGate
from app.services.run_service import AssessmentRunService
from tests.conftest import StubRuntimeFactory
from tests.launch_helpers import seed_fence_decision
from tests.test_scanning_engine import (
    BASE_NOW,
    _alembic_config,
    _FakeContainerRuntime,
    _FakeDNSClient,
    _seed_and_queue,
)

TOKEN = "run-lifecycle-test-token-0123456789abcdef"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}


def _two_slots() -> list[ToolSlotPlan]:
    return [
        ToolSlotPlan(
            slot_index=0,
            tool_id=MOCK_SCANNER_ID,
            tool_version=MOCK_SCANNER_VERSION,
            tool_config={"scenario": "baseline", "finding_count": 1},
        ),
        ToolSlotPlan(
            slot_index=1,
            tool_id=MOCK_SCANNER_ID,
            tool_version=MOCK_SCANNER_VERSION,
            tool_config={"scenario": "empty", "finding_count": 0},
        ),
    ]


async def _make_env(tmp_path: Path, db_name: str) -> tuple[DatabaseManager, _FakeDNSClient, object]:
    db_url = f"sqlite+aiosqlite:///{tmp_path / db_name}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")
    db = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token=SecretStr(TOKEN),
    )
    app = create_app(settings=settings, db_manager=db, enable_execution_worker=False)
    app.dependency_overrides[get_dns_client] = lambda: dns
    app.dependency_overrides[get_runtime_factory] = StubRuntimeFactory
    return db, dns, app


def _build_run_service(session, dns: _FakeDNSClient, *, offset_seconds: int = 10):  # type: ignore[no-untyped-def]
    now = BASE_NOW + timedelta(seconds=offset_seconds)
    audit_svc = AuditService(SQLAlchemyAuditRepository(session))
    cp_svc = PolicyCheckpointService(
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        authorization_repository=SQLAlchemyAuthorizationRepository(session),
        exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
        snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
        dns_client=dns,
        audit_service=audit_svc,
        now_fn=lambda: now,
        monotonic_fn=lambda: 100.0 + offset_seconds,
    )
    assess_repo = SQLAlchemyAssessmentRepository(session)
    exec_repo = SQLAlchemyExecutionRepository(session)
    exec_svc = ExecutionService(
        assessment_repository=assess_repo,
        execution_repository=exec_repo,
        checkpoint_service=cp_svc,
        audit_service=audit_svc,
        now_fn=lambda: now,
    )
    return AssessmentRunService(
        run_repository=SQLAlchemyAssessmentRunRepository(session),
        assessment_repository=assess_repo,
        execution_repository=exec_repo,
        execution_service=exec_svc,
        audit_service=audit_svc,
        now_fn=lambda: now,
    )


def _build_assessment_service(session, dns: _FakeDNSClient, *, offset_seconds: int = 5):  # type: ignore[no-untyped-def]
    now = BASE_NOW + timedelta(seconds=offset_seconds)
    audit_svc = AuditService(SQLAlchemyAuditRepository(session))
    cp_svc = PolicyCheckpointService(
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        authorization_repository=SQLAlchemyAuthorizationRepository(session),
        exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
        snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
        dns_client=dns,
        audit_service=audit_svc,
        now_fn=lambda: now,
        monotonic_fn=lambda: 100.0 + offset_seconds,
    )
    return AssessmentService(
        assessment_repository=SQLAlchemyAssessmentRepository(session),
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        checkpoint_service=cp_svc,
        audit_service=audit_svc,
        execution_repository=SQLAlchemyExecutionRepository(session),
        run_repository=SQLAlchemyAssessmentRunRepository(session),
        now_fn=lambda: now,
    )


async def _seed_clean_assessment(db: DatabaseManager, dns: _FakeDNSClient) -> tuple[str, str, str]:
    """Return `(assessment_id, engagement_id, target_id)` with no active executions."""
    async with db.session_factory() as s:
        assessment, _, _, first_exec_id = await _seed_and_queue(s, dns)
        await s.execute(
            text(
                "UPDATE assessment_executions "
                "SET status = 'failed', cleanup_status = 'verified', "
                "finished_at = :ts, updated_at = :ts WHERE id = :id"
            ),
            {"ts": BASE_NOW.isoformat(), "id": first_exec_id},
        )
        await s.commit()
        return assessment.id, assessment.engagement_id, assessment.target_id


# ---------------------------------------------------------------------------
# N-A: Prevent orphaned child execution & preserve running child lifecycle
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_na_slot1_failure_cancels_slot0_and_worker_skips_stopped_run_child(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "na_orphan.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            orig_prepare = run_svc._execution_service.prepare_execution
            count = 0

            async def _fail_second(*args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal count
                count += 1
                if count == 2:
                    raise RuntimeError("second slot failed")
                return await orig_prepare(*args, **kwargs)

            with patch.object(
                run_svc._execution_service, "prepare_execution", side_effect=_fail_second
            ):
                with pytest.raises(RuntimeError, match="second slot failed"):
                    await run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())

        async with db.session_factory() as s:
            run_id, status_v, prep_v, cancelled_cnt = (
                await s.execute(
                    text(
                        "SELECT id, status, preparation_state, cancelled_children "
                        "FROM assessment_runs WHERE assessment_id = :aid"
                    ),
                    {"aid": aid},
                )
            ).one()
            assert (status_v, prep_v, cancelled_cnt) == ("failed", "failed", 1)
            children = (
                await s.execute(
                    text("SELECT id, status FROM assessment_executions WHERE run_id = :rid"),
                    {"rid": run_id},
                )
            ).all()
            assert len(children) == 1
            child_id, child_status = children[0]
            assert child_status == "cancelled"

        # Also confirm trigger blocks direct INSERT of a queued child on a stopped run.
        async with db.session_factory() as s:
            with pytest.raises(IntegrityError, match="cancelled, failed, or non-preparing run"):
                await s.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds,
                            run_id, tool_slot_index, created_at, updated_at,
                            execution_class, network_mode
                        )
                        SELECT :new_id, assessment_id, engagement_id, target_id, 99,
                               checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                               checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                               0, tool_id, tool_version, tool_config_json,
                               'queued', 'not_started', 60,
                               :rid, 1, :ts, :ts,
                               execution_class, network_mode
                        FROM assessment_executions WHERE id = :cid
                        """
                    ),
                    {
                        "new_id": str(uuid4()),
                        "rid": run_id,
                        "cid": child_id,
                        "ts": BASE_NOW.isoformat(),
                    },
                )
            await s.rollback()

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="na-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=20),
            monotonic_fn=lambda: 120.0,
        )
        assert await worker.claim_next_queued() is None
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_na_running_child_keeps_parent_non_terminal_and_preserves_cleanup(
    tmp_path: Path,
) -> None:
    db, dns, app = await _make_env(tmp_path, "na_running_cleanup.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            orig_prepare = run_svc._execution_service.prepare_execution
            slot0_id: str | None = None
            calls = 0

            async def _run_slot0_then_fail_slot1(*args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal calls, slot0_id
                calls += 1
                if calls == 1:
                    res = await orig_prepare(*args, **kwargs)
                    assert res.execution is not None
                    slot0_id = res.execution.id
                    # Simulate slot 0 actively running with a pending cleanup obligation.
                    async with db.session_factory() as other:
                        await other.execute(
                            text(
                                "UPDATE assessment_executions "
                                "SET status = 'preparing', worker_id = 'w1', "
                                "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                                "updated_at = :ts "
                                "WHERE id = :id"
                            ),
                            {"ts": BASE_NOW.isoformat(), "id": slot0_id},
                        )
                        ld = await seed_fence_decision(other, slot0_id)
                        await other.execute(
                            text(
                                "UPDATE assessment_executions "
                                "SET status = 'running', container_id = 'cs-0', "
                                "launch_decision_id = :ld, "
                                "started_at = :ts, updated_at = :ts WHERE id = :id"
                            ),
                            {"ts": BASE_NOW.isoformat(), "id": slot0_id, "ld": ld},
                        )
                        await other.execute(
                            text(
                                "INSERT INTO execution_cleanup_tasks "
                                "(execution_id, runtime_kind, state, attempts, "
                                "created_at, updated_at) "
                                "VALUES (:id, 'rootless', 'pending', 0, :ts, :ts)"
                            ),
                            {"id": slot0_id, "ts": BASE_NOW.isoformat()},
                        )
                        await other.commit()
                    return res
                raise RuntimeError("slot 1 prep boom")

            with patch.object(
                run_svc._execution_service,
                "prepare_execution",
                side_effect=_run_slot0_then_fail_slot1,
            ):
                with pytest.raises(RuntimeError, match="slot 1 prep boom"):
                    await run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())

        assert slot0_id is not None
        # Parent MUST stay RUNNING (not terminal FAILED) while slot 0 is still running.
        async with db.session_factory() as s:
            run_id, status_v, prep_v, finished_at = (
                await s.execute(
                    text(
                        "SELECT id, status, preparation_state, finished_at "
                        "FROM assessment_runs WHERE assessment_id = :aid"
                    ),
                    {"aid": aid},
                )
            ).one()
            assert status_v == "running"
            assert prep_v == "failed"
            assert finished_at is None

            # Cleanup obligation remains intact and pending.
            cleanup_state = (
                await s.execute(
                    text("SELECT state FROM execution_cleanup_tasks WHERE execution_id = :id"),
                    {"id": slot0_id},
                )
            ).scalar_one()
            assert cleanup_state == "pending"

        # Assessment delete stays blocked while slot 0 runs.
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{aid}", headers=HEADERS)
            ).status_code == 409

        # Finish slot 0 as completed, leaving cleanup pending -> run becomes FAILED (not COMPLETED)
        # and delete stays blocked until cleanup is verified.
        async with db.session_factory() as s:
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'completed', exit_code = 0, cleanup_status = 'pending', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": slot0_id},
            )
            await s.commit()
            reconciled = await _build_run_service(s, dns).reconcile_run(run_id)
            assert reconciled.status is RunStatus.FAILED
            assert reconciled.preparation_state is RunPreparationState.FAILED
            assert reconciled.finished_at is not None

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp = await c.delete(f"/api/v1/assessments/{aid}", headers=HEADERS)
            assert resp.status_code == 409
            assert "pending" in resp.json()["error"]["message"]

        # Verify cleanup task -> deletion now succeeds.
        async with db.session_factory() as s:
            await s.execute(
                text(
                    "UPDATE execution_cleanup_tasks SET state = 'verified' WHERE execution_id = :id"
                ),
                {"id": slot0_id},
            )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{aid}", headers=HEADERS)
            ).status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_na_worker_claim_refuses_preparing_and_cancelled_runs(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "na_worker_gate.db")
    try:
        aid, eid, tid = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_id = str(uuid4())
            await SQLAlchemyAssessmentRunRepository(s).create(
                run_id=run_id,
                assessment_id=aid,
                engagement_id=eid,
                target_id=tid,
                execution_mode=RunExecutionMode.SEQUENTIAL,
                max_concurrency=1,
                selected_tools=[slot.to_plan_dict() for slot in _two_slots()],
                status=RunStatus.QUEUED,
                preparation_state=RunPreparationState.PREPARING,
                now=BASE_NOW,
                commit=True,
            )
            prep = await _build_run_service(s, dns)._execution_service.prepare_execution(
                assessment_id=aid,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                run_id=run_id,
                tool_slot_index=0,
            )
            assert prep.execution is not None
            child_id = prep.execution.id

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="na-gate-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=20),
            monotonic_fn=lambda: 120.0,
        )
        # While parent run is still PREPARING, worker MUST NOT claim child 0.
        assert await worker.claim_next_queued() is None

        # Prelaunch gate also fails closed once run is cancelling/cancelled.
        async with db.session_factory() as s:
            await _build_run_service(s, dns).cancel_run(run_id=run_id, reason="stop")
            gate_exec = await s.execute(
                text("SELECT status FROM assessment_executions WHERE id = :id"),
                {"id": child_id},
            )
            assert gate_exec.scalar_one() == "cancelled"

        assert await worker.claim_next_queued() is None
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_na_cancel_run_with_running_child_stays_cancelling_until_verified(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "na_cancel_running.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            detail = await run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())
            run_id = detail.run.id
            child0_id = detail.children[0].id
            child1_id = detail.children[1].id
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'preparing', worker_id = 'w1', "
                    "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                    "updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": child0_id},
            )
            ld = await seed_fence_decision(s, child0_id)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'running', container_id = 'cs-0', "
                    "launch_decision_id = :ld, "
                    "started_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": child0_id, "ld": ld},
            )
            await s.commit()

            cancelled_mid = await run_svc.cancel_run(run_id=run_id, reason="operator stop")
            assert cancelled_mid.run.status is RunStatus.CANCELLING
            assert cancelled_mid.run.finished_at is None
            by_id = {c.id: c.status for c in cancelled_mid.children}
            assert by_id[child0_id] is ExecutionStatus.CANCELLING
            assert by_id[child1_id] is ExecutionStatus.CANCELLED

            # Once child 0 finishes verified cancellation, parent becomes terminal CANCELLED.
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'cancelled', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": child0_id},
            )
            await s.commit()
            final_run = await run_svc.reconcile_run(run_id)
            assert final_run.status is RunStatus.CANCELLED
            assert final_run.finished_at is not None
    finally:
        await db.dispose()


# ---------------------------------------------------------------------------
# N-B: Close cancellation/preparation race (non-final & final slots)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("race_slot", [0, 1])
async def test_nb_cancel_races_with_slot_preparation_mid_dns(
    tmp_path: Path,
    race_slot: int,
) -> None:
    db, dns, _ = await _make_env(tmp_path, f"nb_mid_dns_{race_slot}.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        orig_resolve = dns.resolve
        hit_count = 0

        async def _cancel_during_slot_dns(hostname: str):  # type: ignore[no-untyped-def]
            nonlocal hit_count
            hit_count += 1
            if hit_count == race_slot + 1:
                async with db.session_factory() as other:
                    run_id = (
                        await other.execute(
                            text("SELECT id FROM assessment_runs WHERE assessment_id = :aid"),
                            {"aid": aid},
                        )
                    ).scalar_one()
                    await _build_run_service(other, dns, offset_seconds=12).cancel_run(
                        run_id=run_id, reason="race cancel"
                    )
            return await orig_resolve(hostname)

        async with db.session_factory() as s:
            with patch.object(dns, "resolve", side_effect=_cancel_during_slot_dns):
                with pytest.raises(
                    ConflictError, match=r"cancelling|cancelled|no longer preparing"
                ):
                    await _build_run_service(s, dns).create_run(
                        assessment_id=aid, tool_slots=_two_slots()
                    )

        async with db.session_factory() as s:
            run_status, prep_state = (
                await s.execute(
                    text(
                        "SELECT status, preparation_state FROM assessment_runs "
                        "WHERE assessment_id = :aid"
                    ),
                    {"aid": aid},
                )
            ).one()
            assert run_status == "cancelled"
            assert prep_state == "cancelled"
            queued_count = (
                await s.execute(
                    text(
                        "SELECT COUNT(*) FROM assessment_executions "
                        "WHERE assessment_id = :aid AND status = 'queued'"
                    ),
                    {"aid": aid},
                )
            ).scalar_one()
            assert queued_count == 0

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="nb-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=20),
            monotonic_fn=lambda: 120.0,
        )
        assert await worker.claim_next_queued() is None
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_nb_cancel_races_after_final_slot_commit_before_readiness(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "nb_before_ready.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            orig_finalize = run_svc._finalize_ready_run

            async def _cancel_before_ready(*args, **kwargs):  # type: ignore[no-untyped-def]
                async with db.session_factory() as other:
                    await _build_run_service(other, dns, offset_seconds=15).cancel_run(
                        run_id=kwargs["run_id"], reason="late cancel"
                    )
                return await orig_finalize(*args, **kwargs)

            with patch.object(run_svc, "_finalize_ready_run", side_effect=_cancel_before_ready):
                detail = await run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())

            assert detail.run.status is RunStatus.CANCELLED
            assert detail.run.preparation_state is RunPreparationState.CANCELLED
            assert all(c.status is ExecutionStatus.CANCELLED for c in detail.children)

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="nb-ready-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=20),
            monotonic_fn=lambda: 120.0,
        )
        assert await worker.claim_next_queued() is None
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_nb_prelaunch_gate_fails_closed_for_cancelled_run(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "nb_prelaunch.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            detail = await _build_run_service(s, dns).create_run(
                assessment_id=aid, tool_slots=_two_slots()[:1]
            )
            child_id = detail.children[0].id
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'preparing', worker_id = 'w1', "
                    "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                    "updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": child_id},
            )
            await s.execute(
                text(
                    "UPDATE assessment_runs "
                    "SET cancellation_requested_at = :ts, status = 'cancelling' WHERE id = :rid"
                ),
                {"ts": BASE_NOW.isoformat(), "rid": detail.run.id},
            )
            await s.commit()

            gate = PrelaunchAuthorizationGate(
                execution_repository=SQLAlchemyExecutionRepository(s),
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                checkpoint_service=PolicyCheckpointService(
                    engagement_repository=SQLAlchemyEngagementRepository(s),
                    target_repository=SQLAlchemyTargetRepository(s),
                    authorization_repository=SQLAlchemyAuthorizationRepository(s),
                    exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                    snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                    dns_client=dns,
                ),
                now_fn=lambda: BASE_NOW + timedelta(seconds=10),
            )
            res = await gate.verify_before_launch(child_id)
            assert res.authorized is False
            assert "cancelling or cancelled" in res.explanation
    finally:
        await db.dispose()


# ---------------------------------------------------------------------------
# N-C: Finalization resilience, logging, repeated cancellation, readiness failure
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_nc_finalization_db_failure_logged_and_propagated(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "nc_finalize_err.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            with (
                patch.object(
                    run_svc._execution_service,
                    "prepare_execution",
                    side_effect=RuntimeError("original slot error"),
                ),
                patch.object(
                    run_svc._run_repo,
                    "update_aggregate",
                    side_effect=RuntimeError("db finalize failed"),
                ),
                patch("app.services.run_service.logger.exception") as log_exc,
            ):
                with pytest.raises(RuntimeError, match="original slot error") as exc_info:
                    await run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())
            assert exc_info.value.__cause__ is not None
            assert "db finalize failed" in str(exc_info.value.__cause__)
            assert log_exc.call_count >= 1
            assert any("Failed to finalize" in str(c.args[0]) for c in log_exc.call_args_list)

        # Run MUST remain in preparing (did not falsely claim finalized).
        async with db.session_factory() as s:
            prep_state = (
                await s.execute(
                    text(
                        "SELECT preparation_state FROM assessment_runs WHERE assessment_id = :aid"
                    ),
                    {"aid": aid},
                )
            ).scalar_one()
            assert prep_state == "preparing"
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_nc_repeated_cancellation_does_not_abandon_finalization(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "nc_repeat_cancel.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        started_finalize = asyncio.Event()
        allow_finalize = asyncio.Event()

        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            orig_prepare = run_svc._execution_service.prepare_execution
            orig_finalize = run_svc._finalize_aborted_preparation
            calls = 0

            async def _cancel_slot1(*args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise asyncio.CancelledError("first cancel")
                return await orig_prepare(*args, **kwargs)

            async def _pause_finalize(*args, **kwargs):  # type: ignore[no-untyped-def]
                started_finalize.set()
                await allow_finalize.wait()
                return await orig_finalize(*args, **kwargs)

            with (
                patch.object(
                    run_svc._execution_service, "prepare_execution", side_effect=_cancel_slot1
                ),
                patch.object(run_svc, "_finalize_aborted_preparation", side_effect=_pause_finalize),
            ):
                task = asyncio.create_task(
                    run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())
                )
                await asyncio.wait_for(started_finalize.wait(), timeout=2.0)
                # Deliver repeated cancellations while finalization is paused.
                task.cancel()
                await asyncio.sleep(0)
                task.cancel()
                await asyncio.sleep(0)
                assert not task.done()
                allow_finalize.set()
                with pytest.raises(asyncio.CancelledError):
                    await task

        async with db.session_factory() as s:
            run_id, status_v, prep_v = (
                await s.execute(
                    text(
                        "SELECT id, status, preparation_state FROM assessment_runs "
                        "WHERE assessment_id = :aid"
                    ),
                    {"aid": aid},
                )
            ).one()
            assert (status_v, prep_v) == ("cancelled", "cancelled")
            statuses = (
                (
                    await s.execute(
                        text("SELECT status FROM assessment_executions WHERE run_id = :rid"),
                        {"rid": run_id},
                    )
                )
                .scalars()
                .all()
            )
            assert statuses == ["cancelled"]
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_nc_readiness_transition_failure_rolls_back_and_recovers(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "nc_ready_fail.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            with patch.object(
                run_svc, "_finalize_ready_run", side_effect=RuntimeError("ready commit failed")
            ):
                with pytest.raises(RuntimeError, match="ready commit failed"):
                    await run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())

        # Transient readiness failure immediately finalizes FAILED and cancels queued children.
        async with db.session_factory() as s:
            run_id, status_v, prep_v = (
                await s.execute(
                    text(
                        "SELECT id, status, preparation_state FROM assessment_runs "
                        "WHERE assessment_id = :aid"
                    ),
                    {"aid": aid},
                )
            ).one()
            assert (status_v, prep_v) == ("failed", "failed")
            child_statuses = (
                (
                    await s.execute(
                        text("SELECT status FROM assessment_executions WHERE run_id = :rid"),
                        {"rid": run_id},
                    )
                )
                .scalars()
                .all()
            )
            assert child_statuses == ["cancelled", "cancelled"]
    finally:
        await db.dispose()


# ---------------------------------------------------------------------------
# N-D: Safe isolated startup recovery & live preparation state re-check
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_nd_startup_recovery_cancels_queued_children_and_isolates_failures(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "nd_recovery.db")
    try:
        aid1, eid1, tid1 = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            assess2 = await _build_assessment_service(s, dns).create_assessment(
                engagement_id=eid1, target_id=tid1, name="Second Crashed Run"
            )
            aid2 = assess2.id
            run_repo = SQLAlchemyAssessmentRunRepository(s)
            run1_id, run2_id = str(uuid4()), str(uuid4())
            await run_repo.create(
                run_id=run1_id,
                assessment_id=aid1,
                engagement_id=eid1,
                target_id=tid1,
                execution_mode=RunExecutionMode.SEQUENTIAL,
                max_concurrency=1,
                selected_tools=[slot.to_plan_dict() for slot in _two_slots()],
                status=RunStatus.QUEUED,
                preparation_state=RunPreparationState.PREPARING,
                now=BASE_NOW,
                commit=True,
            )
            await run_repo.create(
                run_id=run2_id,
                assessment_id=aid2,
                engagement_id=eid1,
                target_id=tid1,
                execution_mode=RunExecutionMode.SEQUENTIAL,
                max_concurrency=1,
                selected_tools=[slot.to_plan_dict() for slot in _two_slots()],
                status=RunStatus.QUEUED,
                preparation_state=RunPreparationState.PREPARING,
                now=BASE_NOW,
                commit=True,
            )
            prep2 = await _build_run_service(s, dns)._execution_service.prepare_execution(
                assessment_id=aid2,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                run_id=run2_id,
                tool_slot_index=0,
            )
            assert prep2.execution is not None

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="nd-recovery-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=30),
            monotonic_fn=lambda: 130.0,
        )
        orig_recover = worker._recover_single_interrupted_run

        async def _fail_first(run_id: str) -> bool:
            if run_id == run1_id:
                raise RuntimeError("injected recovery failure")
            return await orig_recover(run_id)

        with (
            patch.object(worker, "_recover_single_interrupted_run", side_effect=_fail_first),
            patch("app.services.execution_worker.logger.exception") as log_exc,
        ):
            recovered = await worker.reconcile_interrupted_on_startup()
        assert recovered == 1
        assert log_exc.call_count == 1
        assert run1_id in log_exc.call_args.args

        async with db.session_factory() as s:
            r1 = (
                await s.execute(
                    text("SELECT preparation_state FROM assessment_runs WHERE id = :id"),
                    {"id": run1_id},
                )
            ).scalar_one()
            r2_status, r2_prep = (
                await s.execute(
                    text("SELECT status, preparation_state FROM assessment_runs WHERE id = :id"),
                    {"id": run2_id},
                )
            ).one()
            child2_status = (
                await s.execute(
                    text("SELECT status FROM assessment_executions WHERE run_id = :id"),
                    {"id": run2_id},
                )
            ).scalar_one()
            assert r1 == "preparing"
            assert (r2_status, r2_prep) == ("failed", "failed")
            assert child2_status == "cancelled"
        assert await worker.claim_next_queued() is None
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_nd_create_run_aborts_if_preparation_state_changed_externally(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "nd_external_change.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            orig_prepare = run_svc._execution_service.prepare_execution
            calls = 0

            async def _flip_state_after_slot0(*args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal calls
                calls += 1
                res = await orig_prepare(*args, **kwargs)
                if calls == 1:
                    async with db.session_factory() as other:
                        await other.execute(
                            text(
                                "UPDATE assessment_runs "
                                "SET status = 'failed', preparation_state = 'failed' "
                                "WHERE id = :rid"
                            ),
                            {"rid": kwargs["run_id"]},
                        )
                        await other.commit()
                return res

            with patch.object(
                run_svc._execution_service,
                "prepare_execution",
                side_effect=_flip_state_after_slot0,
            ):
                with pytest.raises(ConflictError, match="changed concurrently"):
                    await run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())
            assert calls == 1
    finally:
        await db.dispose()


# ---------------------------------------------------------------------------
# N-E / N-F: Terminal-state immutability & slot completeness before ready
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ne_terminal_run_status_and_prep_state_cannot_regress(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "ne_terminal.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            detail = await _build_run_service(s, dns).create_run(
                assessment_id=aid, tool_slots=_two_slots()[:1]
            )
            run_id = detail.run.id
            await _build_run_service(s, dns).cancel_run(run_id=run_id, reason="stop")

            # Conditional update rejects terminal -> running regression.
            updated = await SQLAlchemyAssessmentRunRepository(s).update_aggregate(
                run_id=run_id,
                status=RunStatus.RUNNING,
                completed_children=0,
                failed_children=0,
                cancelled_children=1,
                blocked_children=0,
                now=BASE_NOW + timedelta(seconds=20),
                expected_statuses=(RunStatus.QUEUED, RunStatus.RUNNING),
            )
            assert updated is None

            # Raw SQLite trigger blocks terminal status regression & preparation_state reversal.
            with pytest.raises(IntegrityError, match="cannot change or regress"):
                await s.execute(
                    text("UPDATE assessment_runs SET status = 'running' WHERE id = :id"),
                    {"id": run_id},
                )
            await s.rollback()

            with pytest.raises(IntegrityError, match="immutable"):
                await s.execute(
                    text(
                        "UPDATE assessment_runs SET preparation_state = 'preparing' WHERE id = :id"
                    ),
                    {"id": run_id},
                )
            await s.rollback()

            # Identical reconcile_run() returns without error or status change.
            reconciled = await _build_run_service(s, dns).reconcile_run(run_id)
            assert reconciled.status is RunStatus.CANCELLED
            assert reconciled.preparation_state is RunPreparationState.READY
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_nf_missing_slot_result_prevents_readiness_and_cancels_siblings(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "nf_missing_slot.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            orig_prepare = run_svc._execution_service.prepare_execution
            calls = 0

            async def _drop_slot1(*args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal calls
                calls += 1
                if calls == 2:
                    return ExecutionPreparationResult(
                        checkpoint_result=PolicyCheckpointResult(
                            checkpoint=PolicyCheckpoint.PRE_EXECUTION,
                            outcome=PolicyOutcome.INDETERMINATE,
                            engagement_id=str(uuid4()),
                            target_id=str(uuid4()),
                            assessment_id=aid,
                            snapshot_id=None,
                            parent_snapshot_id=None,
                            reason_codes=(PolicyReasonCode.DNS_PIN_EXPIRED,),
                            explanation="DNS pin expired before commit.",
                            evaluated_at=BASE_NOW + timedelta(seconds=10),
                            policy_engine_version=POLICY_ENGINE_VERSION,
                            scope_matcher_version=None,
                            address_classifier_version=None,
                            dns_policy_version=None,
                            resolver_version=None,
                            dns_status=None,
                            dns_verified=False,
                            allows_execution=False,
                        ),
                        execution=None,
                        queued_for_future_worker=False,
                        allows_runtime_launch=False,
                    )
                return await orig_prepare(*args, **kwargs)

            with patch.object(
                run_svc._execution_service, "prepare_execution", side_effect=_drop_slot1
            ):
                with pytest.raises(ConflictError, match="without creating a valid execution"):
                    await run_svc.create_run(assessment_id=aid, tool_slots=_two_slots())

        async with db.session_factory() as s:
            run_id, status_v, prep_v = (
                await s.execute(
                    text(
                        "SELECT id, status, preparation_state FROM assessment_runs "
                        "WHERE assessment_id = :aid"
                    ),
                    {"aid": aid},
                )
            ).one()
            assert (status_v, prep_v) == ("failed", "failed")
            statuses = (
                (
                    await s.execute(
                        text("SELECT status FROM assessment_executions WHERE run_id = :rid"),
                        {"rid": run_id},
                    )
                )
                .scalars()
                .all()
            )
            assert statuses == ["cancelled"]
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_nf_finalize_ready_run_rejects_incomplete_slot_set(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "nf_incomplete_ready.db")
    try:
        aid, eid, tid = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            run_id = str(uuid4())
            await SQLAlchemyAssessmentRunRepository(s).create(
                run_id=run_id,
                assessment_id=aid,
                engagement_id=eid,
                target_id=tid,
                execution_mode=RunExecutionMode.SEQUENTIAL,
                max_concurrency=1,
                selected_tools=[slot.to_plan_dict() for slot in _two_slots()],
                status=RunStatus.QUEUED,
                preparation_state=RunPreparationState.PREPARING,
                now=BASE_NOW,
                commit=True,
            )
            run_svc = _build_run_service(s, dns)
            await run_svc._execution_service.prepare_execution(
                assessment_id=aid,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                run_id=run_id,
                tool_slot_index=0,
            )
            with pytest.raises(ConflictError, match="incomplete or mismatched tool slots"):
                await run_svc._finalize_ready_run(
                    run_id=run_id,
                    expected_indices={0, 1},
                    actor="local_user",
                    source="test",
                )
            prep_state = (
                await s.execute(
                    text("SELECT preparation_state FROM assessment_runs WHERE id = :id"),
                    {"id": run_id},
                )
            ).scalar_one()
            assert prep_state == "preparing"
    finally:
        await db.dispose()
