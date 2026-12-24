"""Comprehensive tests for assessment soft deletion (migration 0019, service, API, triggers)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from alembic import command
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.api.deps import get_dns_client, get_runtime_factory
from app.core.config import Settings
from app.core.exceptions import ConflictError, ServiceUnavailableError
from app.db.session import DatabaseManager
from app.domain.executions import ExecutionStatus
from app.domain.runs import RunExecutionMode, RunPreparationState, RunStatus, ToolSlotPlan
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.main import create_app
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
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
from app.services.results_service import ResultsService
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

TOKEN = "soft-delete-test-token-0123456789abcdef"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}


async def _make_env(
    tmp_path: Path,
    *,
    db_name: str = "soft_delete.db",
) -> tuple[DatabaseManager, _FakeDNSClient, object, str]:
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
    return db, dns, app, db_url


@pytest.mark.asyncio
async def test_migration_0019_roundtrip_and_sqlite_triggers(tmp_path: Path) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'mig_0019.db'}"
    cfg = _alembic_config(db_url)
    await asyncio.to_thread(command.upgrade, cfg, "head")
    db = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    try:
        async with db.session_factory() as s:
            assessment, snap_b_id, _, exec_id = await _seed_and_queue(s, dns)
            # Soft delete while execution is queued must abort at trigger level.
            with pytest.raises(IntegrityError, match="active"):
                await s.execute(
                    text("UPDATE assessments SET deleted_at = :ts WHERE id = :id"),
                    {"ts": BASE_NOW.isoformat(), "id": assessment.id},
                )
            await s.rollback()

            # Physical DELETE must still abort.
            with pytest.raises(IntegrityError, match="deleted"):
                await s.execute(
                    text("DELETE FROM assessments WHERE id = :id"),
                    {"id": assessment.id},
                )
            await s.rollback()

            # Move execution to failed with pending cleanup -> trigger blocks delete.
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'pending', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.commit()

            with pytest.raises(IntegrityError, match="cleanup is unresolved"):
                await s.execute(
                    text(
                        "UPDATE assessments SET deleted_at = :ts, updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": assessment.id},
                )
            await s.rollback()

            # Cleanup task states pending, failed, ownership_unknown all block soft delete.
            for task_state in ("pending", "failed", "ownership_unknown"):
                await s.execute(
                    text(
                        """
                        INSERT INTO execution_cleanup_tasks (
                            execution_id, runtime_kind, state, attempts, created_at, updated_at
                        ) VALUES (:eid, 'rootless', :state, 1, :ts, :ts)
                        ON CONFLICT(execution_id) DO UPDATE SET state = excluded.state
                        """
                    ),
                    {"eid": exec_id, "state": task_state, "ts": BASE_NOW.isoformat()},
                )
                await s.commit()
                with pytest.raises(IntegrityError, match="cleanup is unresolved"):
                    await s.execute(
                        text(
                            "UPDATE assessments SET deleted_at = :ts, updated_at = :ts "
                            "WHERE id = :id"
                        ),
                        {"ts": BASE_NOW.isoformat(), "id": assessment.id},
                    )
                await s.rollback()

            # Verify cleanup task -> trigger permits delete unless an active run exists.
            await s.execute(
                text(
                    "UPDATE execution_cleanup_tasks SET state = 'verified' "
                    "WHERE execution_id = :eid"
                ),
                {"eid": exec_id},
            )
            active_run_id = str(uuid4())
            await s.execute(
                text(
                    """
                    INSERT INTO assessment_runs (execution_class,
                        id, assessment_id, engagement_id, target_id,
                        execution_mode, max_concurrency, status,
                        selected_tools_json, total_children,
                        created_at, updated_at
                    ) VALUES ('simulation',
                        :id, :aid, :eid, :tid,
                        'sequential', 1, 'queued',
                        '[]', 2, :ts, :ts
                    )
                    """
                ),
                {
                    "id": active_run_id,
                    "aid": assessment.id,
                    "eid": assessment.engagement_id,
                    "tid": assessment.target_id,
                    "ts": BASE_NOW.isoformat(),
                },
            )
            await s.commit()

            with pytest.raises(IntegrityError, match="multi-tool run is active"):
                await s.execute(
                    text(
                        "UPDATE assessments SET deleted_at = :ts, updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": assessment.id},
                )
            await s.rollback()

            # Mark run terminal so soft deletion is allowed by trigger.
            await s.execute(
                text("UPDATE assessment_runs SET status = 'completed' WHERE id = :id"),
                {"id": active_run_id},
            )
            await s.commit()

            # Soft-deleting while altering another field (name) must abort.
            with pytest.raises(IntegrityError, match="only set deleted_at"):
                await s.execute(
                    text(
                        "UPDATE assessments SET deleted_at = :ts, name = 'Tampered' WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": assessment.id},
                )
            await s.rollback()

            # Valid soft delete succeeds even though immutable execution.cleanup_status='pending'.
            await s.execute(
                text("UPDATE assessments SET deleted_at = :ts, updated_at = :ts WHERE id = :id"),
                {"ts": BASE_NOW.isoformat(), "id": assessment.id},
            )
            await s.commit()

            # Un-deleting or mutating a soft-deleted assessment must abort.
            with pytest.raises(IntegrityError, match="immutable"):
                await s.execute(
                    text("UPDATE assessments SET deleted_at = NULL WHERE id = :id"),
                    {"id": assessment.id},
                )
            await s.rollback()

            # Inserting a new assessment run for a soft-deleted assessment must abort.
            with pytest.raises(IntegrityError, match="deleted assessment"):
                await s.execute(
                    text(
                        """
                        INSERT INTO assessment_runs (execution_class,
                            id, assessment_id, engagement_id, target_id,
                            execution_mode, max_concurrency, status,
                            selected_tools_json, total_children,
                            created_at, updated_at
                        ) VALUES ('simulation',
                            :id, :aid, :eid, :tid,
                            'sequential', 1, 'queued',
                            '[]', 1, :ts, :ts
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": assessment.id,
                        "eid": assessment.engagement_id,
                        "tid": assessment.target_id,
                        "ts": BASE_NOW.isoformat(),
                    },
                )
            await s.rollback()

            # Inserting a new execution for a soft-deleted assessment must abort.
            with pytest.raises(IntegrityError, match="deleted assessment"):
                await s.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :eid, :tid, 2,
                            :snap_a, :snap_b,
                            'allow', '["SCOPE_MATCHED_OFFLINE"]',
                            0, 'mock-scanner', '1.0.0', '{}',
                            'queued', 'not_started', 60, :ts, :ts
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": assessment.id,
                        "eid": assessment.engagement_id,
                        "tid": assessment.target_id,
                        "snap_a": assessment.checkpoint_a_snapshot_id,
                        "snap_b": snap_b_id,
                        "ts": BASE_NOW.isoformat(),
                    },
                )
            await s.rollback()

            # Inserting a new assessment already deleted must abort.
            with pytest.raises(IntegrityError, match="already deleted"):
                await s.execute(
                    text(
                        """
                        INSERT INTO assessments (
                            id, engagement_id, target_id, name, status,
                            checkpoint_a_outcome, checkpoint_a_reason_codes_json,
                            checkpoint_a_snapshot_id, allows_execution,
                            deleted_at, created_at, updated_at
                        ) VALUES (
                            :id, :eid, :tid, 'Pre-deleted', 'policy_denied',
                            'deny', '["EXCLUSION_MATCHED"]',
                            NULL, 0,
                            :ts, :ts, :ts
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "eid": assessment.engagement_id,
                        "tid": assessment.target_id,
                        "ts": BASE_NOW.isoformat(),
                    },
                )
            await s.rollback()

        # Verify downgrade -> re-upgrade round-trip succeeds cleanly.
        await asyncio.to_thread(command.downgrade, cfg, "20261220_0018")
        await asyncio.to_thread(command.upgrade, cfg, "head")
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_soft_delete_api_auth_idempotency_and_listing_exclusion(tmp_path: Path) -> None:
    db, dns, app, _ = await _make_env(tmp_path)
    try:
        async with db.session_factory() as s:
            assessment_a, _, _, _ = await _seed_and_queue(s, dns)
            # Fail the execution so assessment_a can be deleted.
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE assessment_id = :aid"
                ),
                {"ts": BASE_NOW.isoformat(), "aid": assessment_a.id},
            )
            # Also seed a second assessment under the same engagement to confirm counts decrement.
            aid_b = str(uuid4())
            await s.execute(
                text(
                    """
                    INSERT INTO assessments (
                        id, engagement_id, target_id, name, status,
                        checkpoint_a_outcome, checkpoint_a_reason_codes_json,
                        checkpoint_a_snapshot_id, allows_execution,
                        created_at, updated_at
                    ) VALUES (
                        :id, :eid, :tid, 'Kept Assessment', 'policy_denied',
                        'deny', '["EXCLUSION_MATCHED"]',
                        NULL, 0, :ts, :ts
                    )
                    """
                ),
                {
                    "id": aid_b,
                    "eid": assessment_a.engagement_id,
                    "tid": assessment_a.target_id,
                    "ts": BASE_NOW.isoformat(),
                },
            )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            # Missing auth -> 401
            assert (await c.delete(f"/api/v1/assessments/{assessment_a.id}")).status_code == 401
            # Invalid UUID -> 422
            bad_uuid = await c.delete("/api/v1/assessments/not-a-uuid", headers=HEADERS)
            assert bad_uuid.status_code == 422
            # Unknown ID -> 404
            missing = await c.delete(f"/api/v1/assessments/{uuid4()}", headers=HEADERS)
            assert missing.status_code == 404

            before = (
                await c.get(
                    f"/api/v1/engagements/{assessment_a.engagement_id}/assessments",
                    headers=HEADERS,
                )
            ).json()
            assert before["total"] == 2

            # First delete succeeds -> 204
            del_resp = await c.delete(f"/api/v1/assessments/{assessment_a.id}", headers=HEADERS)
            assert del_resp.status_code == 204

            # Repeated delete -> 409 Conflict
            repeat = await c.delete(f"/api/v1/assessments/{assessment_a.id}", headers=HEADERS)
            assert repeat.status_code == 409

            # Excluded from list & counts and returns 404 on GET/cancel/prepare/runs
            after = (
                await c.get(
                    f"/api/v1/engagements/{assessment_a.engagement_id}/assessments",
                    headers=HEADERS,
                )
            ).json()
            assert after["total"] == 1
            assert [i["id"] for i in after["items"]] == [aid_b]
            assert (
                await c.get(f"/api/v1/assessments/{assessment_a.id}", headers=HEADERS)
            ).status_code == 404
            assert (
                await c.post(
                    f"/api/v1/assessments/{assessment_a.id}/cancel",
                    headers=HEADERS,
                    json={"reason": "too late"},
                )
            ).status_code == 404
            assert (
                await c.post(
                    f"/api/v1/assessments/{assessment_a.id}/executions",
                    headers=HEADERS,
                    json={"tool_id": MOCK_SCANNER_ID, "tool_version": MOCK_SCANNER_VERSION},
                )
            ).status_code == 404
            assert (
                await c.post(
                    f"/api/v1/assessments/{assessment_a.id}/runs",
                    headers=HEADERS,
                    json={
                        "tool_slots": [
                            {"tool_id": MOCK_SCANNER_ID, "tool_version": MOCK_SCANNER_VERSION}
                        ]
                    },
                )
            ).status_code == 404

            # Verify audit event recorded with local_user actor and soft mode
            audits = (
                await c.get(
                    "/api/v1/audit/events?event_type=assessment.deleted",
                    headers=HEADERS,
                )
            ).json()
            assert audits["total"] == 1
            ev = audits["items"][0]
            assert ev["actor"] == "local_user"
            assert ev["resource_id"] == assessment_a.id
            assert ev["metadata"]["deletion_mode"] == "soft"
            assert ev["metadata"]["assessment_id"] == assessment_a.id
            assert ev["metadata"]["deleted_at"]
    finally:
        await db.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "active_status",
    ["queued", "preparing", "running", "cancelling"],
)
async def test_soft_delete_blocked_for_active_executions_without_cancelling(
    tmp_path: Path,
    active_status: str,
) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name=f"active_{active_status}.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            if active_status in ("preparing", "running", "cancelling"):
                await s.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'preparing', worker_id = 'w1', "
                        "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                        "updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": exec_id},
                )
            if active_status in ("running", "cancelling"):
                ld = await seed_fence_decision(s, exec_id)
                await s.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'running', container_id = 'cs-exec-1', "
                        "launch_decision_id = :ld, "
                        "started_at = :ts, updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": exec_id, "ld": ld},
                )
            if active_status == "cancelling":
                await s.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'cancelling', cancellation_requested_at = :ts, "
                        "cancellation_reason = 'stop', updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": exec_id},
                )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp.status_code == 409
            assert active_status in resp.json()["error"]["message"]

        # Verify execution was NOT cancelled and assessment was NOT deleted.
        async with db.session_factory() as s:
            row = (
                await s.execute(
                    text("SELECT status FROM assessment_executions WHERE id = :id"),
                    {"id": exec_id},
                )
            ).one()
            assert row[0] == active_status
            a_row = (
                await s.execute(
                    text("SELECT deleted_at FROM assessments WHERE id = :id"),
                    {"id": assessment.id},
                )
            ).one()
            assert a_row[0] is None
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_soft_delete_preserves_evidence_findings_audit_and_hides_normal_views(
    tmp_path: Path,
) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name="preserve.db")
    evidence_store = LocalEvidenceStore(tmp_path / "evidence")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            # Also seed and queue a sibling non-deleted assessment as a positive control.
            cp_svc = PolicyCheckpointService(
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                authorization_repository=SQLAlchemyAuthorizationRepository(s),
                exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                dns_client=dns,
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
                now_fn=lambda: BASE_NOW,
                monotonic_fn=lambda: 100.0,
            )
            assess_svc = AssessmentService(
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                checkpoint_service=cp_svc,
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
                now_fn=lambda: BASE_NOW,
            )
            kept_assessment = await assess_svc.create_assessment(
                engagement_id=assessment.engagement_id,
                target_id=assessment.target_id,
                name="Sibling Kept Assessment",
            )
            exec_svc = ExecutionService(
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                execution_repository=SQLAlchemyExecutionRepository(s),
                checkpoint_service=cp_svc,
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
                now_fn=lambda: BASE_NOW,
            )
            kept_prep = await exec_svc.prepare_execution(
                assessment_id=kept_assessment.id,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                tool_config={"scenario": "baseline", "finding_count": 1},
            )
            assert kept_prep.execution is not None
            kept_exec_id = kept_prep.execution.id

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(stderr=b"mock note"),
            evidence_store=evidence_store,
            dns_client=dns,
            worker_id="soft-del-worker",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        claimed_1 = await worker.claim_next_queued()
        assert claimed_1 is not None
        final_1 = await worker.execute_claimed(claimed_1.id)
        assert final_1.status is ExecutionStatus.COMPLETED
        claimed_2 = await worker.claim_next_queued()
        assert claimed_2 is not None
        final_2 = await worker.execute_claimed(claimed_2.id)
        assert final_2.status is ExecutionStatus.COMPLETED

        # Capture persisted evidence metadata for both executions before deletion.
        async with db.session_factory() as s:
            ev_repo = SQLAlchemyEvidenceRepository(s)
            ev_items, _ = await ev_repo.list_by_execution(exec_id, limit=50)
            kept_ev_items, _ = await ev_repo.list_by_execution(kept_exec_id, limit=50)
            assert ev_items and kept_ev_items
            sample_ev = ev_items[0]
            kept_ev = kept_ev_items[0]

        missing_id = str(uuid4())
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            # Positive control BEFORE deletion: all four execution endpoints + findings work.
            assert (
                await c.get(f"/api/v1/executions/{exec_id}", headers=HEADERS)
            ).status_code == 200
            assert (
                await c.get(f"/api/v1/executions/{exec_id}/evidence", headers=HEADERS)
            ).status_code == 200
            assert (
                await c.get(f"/api/v1/executions/{exec_id}/logs", headers=HEADERS)
            ).status_code == 200
            pre_verify = await c.get(
                f"/api/v1/executions/{exec_id}/evidence/{sample_ev.id}/verify",
                headers=HEADERS,
            )
            assert pre_verify.status_code == 200 and pre_verify.json()["verified"] is True
            # Cross-execution evidence ownership remains enforced.
            cross = await c.get(
                f"/api/v1/executions/{exec_id}/evidence/{kept_ev.id}/verify",
                headers=HEADERS,
            )
            assert cross.status_code == 404

            del_resp = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert del_resp.status_code == 204

            # H1: ALL assessment-ID and execution-ID read endpoints return 404 after soft delete.
            for hidden_path in (
                f"/api/v1/assessments/{assessment.id}",
                f"/api/v1/assessments/{assessment.id}/executions",
                f"/api/v1/assessments/{assessment.id}/findings",
                f"/api/v1/assessments/{assessment.id}/report",
                f"/api/v1/assessments/{assessment.id}/runs",
                f"/api/v1/executions/{exec_id}",
                f"/api/v1/executions/{exec_id}/findings",
                f"/api/v1/executions/{exec_id}/evidence",
                f"/api/v1/executions/{exec_id}/logs",
                f"/api/v1/executions/{exec_id}/evidence/{sample_ev.id}/verify",
                # Unknown execution IDs continue returning 404.
                f"/api/v1/executions/{missing_id}",
                f"/api/v1/executions/{missing_id}/evidence",
                f"/api/v1/executions/{missing_id}/logs",
                f"/api/v1/executions/{missing_id}/evidence/{sample_ev.id}/verify",
            ):
                assert (await c.get(hidden_path, headers=HEADERS)).status_code == 404, hidden_path

            # Positive control AFTER deletion: non-deleted sibling assessment endpoints still work.
            assert (
                await c.get(f"/api/v1/executions/{kept_exec_id}", headers=HEADERS)
            ).status_code == 200
            assert (
                await c.get(f"/api/v1/executions/{kept_exec_id}/findings", headers=HEADERS)
            ).status_code == 200
            assert (
                await c.get(f"/api/v1/executions/{kept_exec_id}/evidence", headers=HEADERS)
            ).status_code == 200
            assert (
                await c.get(f"/api/v1/executions/{kept_exec_id}/logs", headers=HEADERS)
            ).status_code == 200
            kept_verify = await c.get(
                f"/api/v1/executions/{kept_exec_id}/evidence/{kept_ev.id}/verify",
                headers=HEADERS,
            )
            assert kept_verify.status_code == 200 and kept_verify.json()["verified"] is True

            # Shared engagement, target, and audit trail remain intact.
            assert (
                await c.get(f"/api/v1/engagements/{assessment.engagement_id}", headers=HEADERS)
            ).status_code == 200
            assert (
                await c.get(
                    f"/api/v1/engagements/{assessment.engagement_id}/targets/{assessment.target_id}",
                    headers=HEADERS,
                )
            ).status_code == 200

            audits = (await c.get("/api/v1/audit/events", headers=HEADERS)).json()
            event_types = {e["event_type"] for e in audits["items"]}
            assert "assessment.deleted" in event_types

        # Verify DB rows, evidence bytes, and internal ResultsService.verify_one remain intact.
        async with db.session_factory() as s:
            assert (
                await s.execute(
                    text("SELECT COUNT(*) FROM assessments WHERE id = :id"),
                    {"id": assessment.id},
                )
            ).scalar_one() == 1
            assert (
                await s.execute(
                    text("SELECT COUNT(*) FROM assessment_executions WHERE id = :id"),
                    {"id": exec_id},
                )
            ).scalar_one() == 1
            assert (
                await s.execute(
                    text("SELECT COUNT(*) FROM execution_findings WHERE execution_id = :id"),
                    {"id": exec_id},
                )
            ).scalar_one() == 2
            assert (
                await s.execute(
                    text("SELECT COUNT(*) FROM execution_evidence WHERE execution_id = :id"),
                    {"id": exec_id},
                )
            ).scalar_one() == len(ev_items)
            results_svc = ResultsService(
                execution_repository=SQLAlchemyExecutionRepository(s),
                finding_repository=SQLAlchemyFindingRepository(s),
                evidence_repository=SQLAlchemyEvidenceRepository(s),
                evidence_store=evidence_store,
            )
            assert results_svc.verify_one(sample_ev).verified is True
        # File bytes still match recorded SHA-256 on disk.
        assert evidence_store.read_and_verify(
            storage_relpath=sample_ev.storage_relpath,
            expected_sha256=sample_ev.sha256_digest,
        )
    finally:
        await db.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("terminal_status", ["completed", "failed", "cancelled"])
async def test_soft_delete_allowed_for_terminal_executions(
    tmp_path: Path,
    terminal_status: str,
) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name=f"term_{terminal_status}.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            if terminal_status == "completed":
                await s.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'preparing', worker_id = 'w1', "
                        "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                        "updated_at = :ts "
                        "WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": exec_id},
                )
                ld = await seed_fence_decision(s, exec_id)
                await s.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'running', container_id = 'cs-1', "
                        "launch_decision_id = :ld, "
                        "started_at = :ts, updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": exec_id, "ld": ld},
                )
                await s.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'completed', exit_code = 0, cleanup_status = 'verified', "
                        "finished_at = :ts, updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": exec_id},
                )
            elif terminal_status == "failed":
                await s.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'failed', cleanup_status = 'verified', "
                        "finished_at = :ts, updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": exec_id},
                )
            elif terminal_status == "cancelled":
                await s.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'cancelled', cleanup_status = 'not_started', "
                        "cancellation_requested_at = :ts, cancellation_reason = 'done', "
                        "finished_at = :ts, updated_at = :ts WHERE id = :id"
                    ),
                    {"ts": BASE_NOW.isoformat(), "id": exec_id},
                )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp.status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_race_delete_during_execution_preparation_fails_closed(tmp_path: Path) -> None:
    db, dns, _, _ = await _make_env(tmp_path, db_name="race.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            # Mark prior execution failed so assessment is eligible for both retry & delete.
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.commit()

            assess_repo = SQLAlchemyAssessmentRepository(s)
            exec_repo = SQLAlchemyExecutionRepository(s)
            audit_svc = AuditService(SQLAlchemyAuditRepository(s))
            checkpoint = PolicyCheckpointService(
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                authorization_repository=SQLAlchemyAuthorizationRepository(s),
                exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                dns_client=dns,
                audit_service=audit_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=10),
            )
            exec_svc = ExecutionService(
                assessment_repository=assess_repo,
                execution_repository=exec_repo,
                checkpoint_service=checkpoint,
                audit_service=audit_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=10),
            )

            # Simulate another session soft-deleting the assessment right during DNS lookup
            # (between prepare_execution's preliminary read and its BEGIN IMMEDIATE callback).
            original_resolve = dns.resolve

            async def _delete_during_dns(hostname: str):  # type: ignore[no-untyped-def]
                async with db.session_factory() as other:
                    other_assess = SQLAlchemyAssessmentRepository(other)
                    other_svc = AssessmentService(
                        assessment_repository=other_assess,
                        engagement_repository=SQLAlchemyEngagementRepository(other),
                        target_repository=SQLAlchemyTargetRepository(other),
                        checkpoint_service=PolicyCheckpointService(
                            engagement_repository=SQLAlchemyEngagementRepository(other),
                            target_repository=SQLAlchemyTargetRepository(other),
                            authorization_repository=SQLAlchemyAuthorizationRepository(other),
                            exclusion_repository=SQLAlchemyScopeExclusionRepository(other),
                            snapshot_repository=SQLAlchemyPolicySnapshotRepository(other),
                            dns_client=dns,
                            audit_service=AuditService(SQLAlchemyAuditRepository(other)),
                        ),
                        audit_service=AuditService(SQLAlchemyAuditRepository(other)),
                        execution_repository=SQLAlchemyExecutionRepository(other),
                        now_fn=lambda: BASE_NOW + timedelta(seconds=5),
                    )
                    await other_svc.delete_assessment(assessment.id)
                return await original_resolve(hostname)

            with patch.object(dns, "resolve", side_effect=_delete_during_dns):
                with pytest.raises(ConflictError, match="no longer exists"):
                    await exec_svc.prepare_execution(
                        assessment_id=assessment.id,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        timeout_seconds=60,
                    )

            # Confirm no new execution row was created.
            count = (
                await s.execute(
                    text("SELECT COUNT(*) FROM assessment_executions WHERE assessment_id = :id"),
                    {"id": assessment.id},
                )
            ).scalar_one()
            assert count == 1
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_deleted_assessment_hides_runs_and_blocks_worker_and_prelaunch(
    tmp_path: Path,
) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name="worker_guard.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            run_repo = SQLAlchemyAssessmentRunRepository(s)
            run = await run_repo.create(
                run_id=str(uuid4()),
                assessment_id=assessment.id,
                engagement_id=assessment.engagement_id,
                target_id=assessment.target_id,
                execution_mode=RunExecutionMode.SEQUENTIAL,
                max_concurrency=1,
                selected_tools=[
                    ToolSlotPlan(
                        slot_index=0,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        tool_config={},
                    ).to_plan_dict()
                ],
                status=RunStatus.COMPLETED,
                now=BASE_NOW,
                commit=False,
            )
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'preparing', worker_id = 'w1', "
                    "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                    "updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            ld = await seed_fence_decision(s, exec_id)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'running', container_id = 'cs-1', "
                    "launch_decision_id = :ld, "
                    "started_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id, "ld": ld},
            )
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'completed', exit_code = 0, cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            del_resp = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert del_resp.status_code == 204
            assert (await c.get(f"/api/v1/runs/{run.id}", headers=HEADERS)).status_code == 404
            findings_resp = await c.get(f"/api/v1/runs/{run.id}/findings", headers=HEADERS)
            assert findings_resp.status_code == 404

        # Worker query and prelaunch gate refuse deleted assessments.
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="guard-worker",
            now_fn=lambda: BASE_NOW,
        )
        assert await worker.claim_next_queued() is None

        async with db.session_factory() as s:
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
                now_fn=lambda: BASE_NOW,
            )
            res = await gate.verify_before_launch(exec_id)
            assert res.authorized is False
    finally:
        await db.dispose()


def _build_assessment_service(session, dns: _FakeDNSClient) -> AssessmentService:  # type: ignore[no-untyped-def]
    audit_svc = AuditService(SQLAlchemyAuditRepository(session))
    cp_svc = PolicyCheckpointService(
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        authorization_repository=SQLAlchemyAuthorizationRepository(session),
        exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
        snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
        dns_client=dns,
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW,
        monotonic_fn=lambda: 100.0,
    )
    return AssessmentService(
        assessment_repository=SQLAlchemyAssessmentRepository(session),
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        checkpoint_service=cp_svc,
        audit_service=audit_svc,
        execution_repository=SQLAlchemyExecutionRepository(session),
        run_repository=SQLAlchemyAssessmentRunRepository(session),
        now_fn=lambda: BASE_NOW + timedelta(seconds=10),
    )


@pytest.mark.asyncio
async def test_concurrent_double_delete_across_separate_sessions(tmp_path: Path) -> None:
    """N4: prove real SQLite BEGIN IMMEDIATE lock contention across separate sessions."""
    db, dns, _, _ = await _make_env(tmp_path, db_name="double_delete.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.commit()

        a_holds_lock = asyncio.Event()
        release_a = asyncio.Event()
        b_entered_begin = asyncio.Event()
        b_acquired_lock = asyncio.Event()

        async def _delete_a() -> object:
            async with db.session_factory() as s_a:
                svc_a = _build_assessment_service(s_a, dns)
                assert svc_a._audit_service is not None
                orig_record = svc_a._audit_service.record_event

                async def _pause_while_locked(*args, **kwargs):  # type: ignore[no-untyped-def]
                    a_holds_lock.set()
                    await release_a.wait()
                    return await orig_record(*args, **kwargs)

                with patch.object(
                    svc_a._audit_service,
                    "record_event",
                    side_effect=_pause_while_locked,
                ):
                    return await svc_a.delete_assessment(assessment.id)

        async def _delete_b() -> object:
            async with db.session_factory() as s_b:
                svc_b = _build_assessment_service(s_b, dns)
                orig_execute = s_b.execute

                async def _trace_begin(statement, *args, **kwargs):  # type: ignore[no-untyped-def]
                    if "BEGIN IMMEDIATE" in str(statement):
                        b_entered_begin.set()
                        res = await orig_execute(statement, *args, **kwargs)
                        b_acquired_lock.set()
                        return res
                    return await orig_execute(statement, *args, **kwargs)

                with patch.object(s_b, "execute", side_effect=_trace_begin):
                    return await svc_b.delete_assessment(assessment.id)

        task_a = asyncio.create_task(_delete_a())
        await asyncio.wait_for(a_holds_lock.wait(), timeout=2.0)

        task_b = asyncio.create_task(_delete_b())
        await asyncio.wait_for(b_entered_begin.wait(), timeout=2.0)

        # Prove Session B is genuinely blocked waiting on Session A's BEGIN IMMEDIATE lock.
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(b_acquired_lock.wait(), timeout=0.15)
        assert not task_b.done()

        release_a.set()
        res_a, res_b = await asyncio.gather(task_a, task_b, return_exceptions=True)

        assert b_acquired_lock.is_set()
        assert not isinstance(res_a, BaseException)
        assert isinstance(res_b, ConflictError)
        assert "already been deleted" in res_b.message

        async with db.session_factory() as s:
            deleted_at = (
                await s.execute(
                    text("SELECT deleted_at FROM assessments WHERE id = :id"),
                    {"id": assessment.id},
                )
            ).scalar_one()
            assert deleted_at is not None
            audit_count = (
                await s.execute(
                    text(
                        "SELECT COUNT(*) FROM audit_events "
                        "WHERE event_type = 'assessment.deleted' AND resource_id = :id"
                    ),
                    {"id": assessment.id},
                )
            ).scalar_one()
            assert audit_count == 1
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_delete_blocked_against_queued_execution_and_worker_claim(tmp_path: Path) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name="worker_claim_race.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp.status_code == 409
            assert "queued" in resp.json()["error"]["message"]

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="claim-race-worker",
            now_fn=lambda: BASE_NOW,
        )

        async def _attempt_delete() -> object:
            async with db.session_factory() as s:
                return await _build_assessment_service(s, dns).delete_assessment(assessment.id)

        delete_result, claimed = await asyncio.gather(
            _attempt_delete(),
            worker.claim_next_queued(),
            return_exceptions=True,
        )
        assert isinstance(delete_result, ConflictError)
        assert claimed is not None and not isinstance(claimed, BaseException)
        assert claimed.id == exec_id
        assert claimed.status is ExecutionStatus.PREPARING

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp2 = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp2.status_code == 409
            assert "preparing" in resp2.json()["error"]["message"]

        async with db.session_factory() as s:
            exec_status = (
                await s.execute(
                    text("SELECT status FROM assessment_executions WHERE id = :id"),
                    {"id": exec_id},
                )
            ).scalar_one()
            assert exec_status == "preparing"
            task_state = (
                await s.execute(
                    text("SELECT state FROM execution_cleanup_tasks WHERE execution_id = :id"),
                    {"id": exec_id},
                )
            ).scalar_one()
            assert task_state == "pending"
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_race_execution_preparation_commits_before_delete_blocks_delete(
    tmp_path: Path,
) -> None:
    db, dns, _, _ = await _make_env(tmp_path, db_name="prep_then_delete.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.commit()

            audit_svc = AuditService(SQLAlchemyAuditRepository(s))
            cp_svc = PolicyCheckpointService(
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                authorization_repository=SQLAlchemyAuthorizationRepository(s),
                exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                dns_client=dns,
                audit_service=audit_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=10),
                monotonic_fn=lambda: 100.0,
            )
            exec_svc = ExecutionService(
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                execution_repository=SQLAlchemyExecutionRepository(s),
                checkpoint_service=cp_svc,
                audit_service=audit_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=10),
            )
            prep = await exec_svc.prepare_execution(
                assessment_id=assessment.id,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                timeout_seconds=60,
            )
            assert prep.execution is not None and prep.execution.status is ExecutionStatus.QUEUED

        async with db.session_factory() as other:
            with pytest.raises(ConflictError, match="queued"):
                await _build_assessment_service(other, dns).delete_assessment(assessment.id)

        async with db.session_factory() as s:
            status_row = (
                await s.execute(
                    text("SELECT status FROM assessment_executions WHERE id = :id"),
                    {"id": prep.execution.id},
                )
            ).scalar_one()
            assert status_row == "queued"
            deleted_at = (
                await s.execute(
                    text("SELECT deleted_at FROM assessments WHERE id = :id"),
                    {"id": assessment.id},
                )
            ).scalar_one()
            assert deleted_at is None
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_delete_blocked_for_multi_slot_run_with_unprepared_slots(tmp_path: Path) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name="multi_slot_run.db")
    try:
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
            slots = [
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
            run_repo = SQLAlchemyAssessmentRunRepository(s)
            run = await run_repo.create(
                run_id=str(uuid4()),
                assessment_id=assessment.id,
                engagement_id=assessment.engagement_id,
                target_id=assessment.target_id,
                execution_mode=RunExecutionMode.SEQUENTIAL,
                max_concurrency=1,
                selected_tools=[slot.to_plan_dict() for slot in slots],
                status=RunStatus.QUEUED,
                preparation_state=RunPreparationState.PREPARING,
                now=BASE_NOW,
                commit=True,
            )

        # 0 children prepared -> blocked citing preparing tool slots.
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp.status_code == 409
            assert "preparing tool slots" in resp.json()["error"]["message"]

        # Prepare only slot 0 and finish it; slot 1 remains unprepared.
        async with db.session_factory() as s:
            audit_svc = AuditService(SQLAlchemyAuditRepository(s))
            cp_svc = PolicyCheckpointService(
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                authorization_repository=SQLAlchemyAuthorizationRepository(s),
                exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                dns_client=dns,
                audit_service=audit_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=5),
                monotonic_fn=lambda: 100.0,
            )
            exec_svc = ExecutionService(
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                execution_repository=SQLAlchemyExecutionRepository(s),
                checkpoint_service=cp_svc,
                audit_service=audit_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=5),
            )
            slot0 = await exec_svc.prepare_execution(
                assessment_id=assessment.id,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                run_id=run.id,
                tool_slot_index=0,
            )
            assert slot0.execution is not None
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'preparing', worker_id = 'w1', "
                    "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                    "updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": slot0.execution.id},
            )
            ld = await seed_fence_decision(s, slot0.execution.id)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'running', container_id = 'cs-0', "
                    "launch_decision_id = :ld, "
                    "started_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": slot0.execution.id, "ld": ld},
            )
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'completed', exit_code = 0, cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": slot0.execution.id},
            )
            await s.commit()
            run_svc = AssessmentRunService(
                run_repository=SQLAlchemyAssessmentRunRepository(s),
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                execution_repository=SQLAlchemyExecutionRepository(s),
                execution_service=exec_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=6),
            )
            reconciled_mid = await run_svc.reconcile_run(run.id)
            assert reconciled_mid.status is RunStatus.RUNNING

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp2 = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp2.status_code == 409
            assert "preparing tool slots" in resp2.json()["error"]["message"]

        # Prepare slot 1 -> mark run ready -> blocked while slot 1 is queued.
        async with db.session_factory() as s:
            audit_svc = AuditService(SQLAlchemyAuditRepository(s))
            cp_svc = PolicyCheckpointService(
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                authorization_repository=SQLAlchemyAuthorizationRepository(s),
                exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                dns_client=dns,
                audit_service=audit_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=10),
                monotonic_fn=lambda: 100.0,
            )
            exec_svc = ExecutionService(
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                execution_repository=SQLAlchemyExecutionRepository(s),
                checkpoint_service=cp_svc,
                audit_service=audit_svc,
                now_fn=lambda: BASE_NOW + timedelta(seconds=10),
            )
            slot1 = await exec_svc.prepare_execution(
                assessment_id=assessment.id,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                run_id=run.id,
                tool_slot_index=1,
            )
            assert slot1.execution is not None
            await s.execute(
                text("UPDATE assessment_runs SET preparation_state = 'ready' WHERE id = :id"),
                {"id": run.id},
            )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp3 = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp3.status_code == 409

        # Finish slot 1 and reconcile -> run COMPLETED, delete now succeeds.
        async with db.session_factory() as s:
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'preparing', worker_id = 'w1', "
                    "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                    "updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": slot1.execution.id},
            )
            ld = await seed_fence_decision(s, slot1.execution.id)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'running', container_id = 'cs-1', "
                    "launch_decision_id = :ld, "
                    "started_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": slot1.execution.id, "ld": ld},
            )
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'completed', exit_code = 0, cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": slot1.execution.id},
            )
            await s.commit()
            run_svc = AssessmentRunService(
                run_repository=SQLAlchemyAssessmentRunRepository(s),
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                execution_repository=SQLAlchemyExecutionRepository(s),
                execution_service=ExecutionService(
                    assessment_repository=SQLAlchemyAssessmentRepository(s),
                    execution_repository=SQLAlchemyExecutionRepository(s),
                    checkpoint_service=PolicyCheckpointService(
                        engagement_repository=SQLAlchemyEngagementRepository(s),
                        target_repository=SQLAlchemyTargetRepository(s),
                        authorization_repository=SQLAlchemyAuthorizationRepository(s),
                        exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                        snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                        dns_client=dns,
                    ),
                ),
                now_fn=lambda: BASE_NOW + timedelta(seconds=12),
            )
            reconciled_final = await run_svc.reconcile_run(run.id)
            assert reconciled_final.status is RunStatus.COMPLETED

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            ).status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("cleanup_state", ["pending", "failed", "ownership_unknown"])
async def test_delete_blocked_while_cleanup_unresolved_and_allowed_once_verified(
    tmp_path: Path,
    cleanup_state: str,
) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name=f"cleanup_{cleanup_state}.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'pending', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.execute(
                text(
                    """
                    INSERT INTO execution_cleanup_tasks (
                        execution_id, runtime_kind, state, attempts, created_at, updated_at
                    ) VALUES (:eid, 'rootless', :state, 1, :ts, :ts)
                    """
                ),
                {"eid": exec_id, "state": cleanup_state, "ts": BASE_NOW.isoformat()},
            )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp.status_code == 409
            assert cleanup_state in resp.json()["error"]["message"]

        # Verify cleanup task row was left untouched.
        async with db.session_factory() as s:
            task_state = (
                await s.execute(
                    text("SELECT state FROM execution_cleanup_tasks WHERE execution_id = :id"),
                    {"id": exec_id},
                )
            ).scalar_one()
            assert task_state == cleanup_state
            # Now verify cleanup on the task ledger (immutable execution row stays 'pending').
            await s.execute(
                text(
                    "UPDATE execution_cleanup_tasks SET state = 'verified' WHERE execution_id = :id"
                ),
                {"id": exec_id},
            )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            ).status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_delete_blocked_for_legacy_taskless_pending_cleanup(tmp_path: Path) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name="legacy_cleanup.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'pending', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            resp = await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            assert resp.status_code == 409
            assert "pending" in resp.json()["error"]["message"]
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_audit_failure_rolls_back_soft_deletion(tmp_path: Path) -> None:
    db, dns, app, _ = await _make_env(tmp_path, db_name="audit_rollback.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.commit()

        async with db.session_factory() as s:
            svc = _build_assessment_service(s, dns)
            assert svc._audit_service is not None
            with patch.object(
                svc._audit_service,
                "record_event",
                side_effect=RuntimeError("simulated audit write failure"),
            ):
                with pytest.raises(RuntimeError, match="simulated audit write failure"):
                    await svc.delete_assessment(assessment.id)

        async with db.session_factory() as s:
            deleted_at = (
                await s.execute(
                    text("SELECT deleted_at FROM assessments WHERE id = :id"),
                    {"id": assessment.id},
                )
            ).scalar_one()
            assert deleted_at is None

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.get(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            ).status_code == 200
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_non_sqlite_dialect_fails_closed_for_soft_deletion(tmp_path: Path) -> None:
    db, dns, _, _ = await _make_env(tmp_path, db_name="non_sqlite.db")
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_id},
            )
            await s.commit()

            svc = _build_assessment_service(s, dns)
            fake_bind = MagicMock()
            fake_bind.dialect.name = "postgresql"
            with patch.object(s, "get_bind", return_value=fake_bind):
                with pytest.raises(ServiceUnavailableError) as exc_info:
                    await svc.delete_assessment(assessment.id)
            assert exc_info.value.status_code == 503
            assert exc_info.value.code == "unsupported_database_dialect"

        async with db.session_factory() as s:
            deleted_at = (
                await s.execute(
                    text("SELECT deleted_at FROM assessments WHERE id = :id"),
                    {"id": assessment.id},
                )
            ).scalar_one()
            assert deleted_at is None
            audit_count = (
                await s.execute(
                    text(
                        "SELECT COUNT(*) FROM audit_events "
                        "WHERE event_type = 'assessment.deleted' AND resource_id = :id"
                    ),
                    {"id": assessment.id},
                )
            ).scalar_one()
            assert audit_count == 0
    finally:
        await db.dispose()


def _build_run_service(session, dns: _FakeDNSClient) -> AssessmentRunService:  # type: ignore[no-untyped-def]
    audit_svc = AuditService(SQLAlchemyAuditRepository(session))
    cp_svc = PolicyCheckpointService(
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        authorization_repository=SQLAlchemyAuthorizationRepository(session),
        exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
        snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
        dns_client=dns,
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW + timedelta(seconds=10),
        monotonic_fn=lambda: 100.0,
    )
    assess_repo = SQLAlchemyAssessmentRepository(session)
    exec_repo = SQLAlchemyExecutionRepository(session)
    exec_svc = ExecutionService(
        assessment_repository=assess_repo,
        execution_repository=exec_repo,
        checkpoint_service=cp_svc,
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW + timedelta(seconds=10),
    )
    return AssessmentRunService(
        run_repository=SQLAlchemyAssessmentRunRepository(session),
        assessment_repository=assess_repo,
        execution_repository=exec_repo,
        execution_service=exec_svc,
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW + timedelta(seconds=10),
    )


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


@pytest.mark.asyncio
async def test_create_run_slot1_failure_finalizes_failed_preserves_slot0_and_unblocks_delete(
    tmp_path: Path,
) -> None:
    """N1: slot 1 failure finalizes run FAILED without discarding slot 0 or wedging delete."""
    db, dns, app, _ = await _make_env(tmp_path, db_name="n1_slot1_fail.db")
    try:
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

            run_svc = _build_run_service(s, dns)
            orig_prepare = run_svc._execution_service.prepare_execution
            calls = 0

            async def _fail_slot1(*args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise RuntimeError("slot 1 dns boom")
                return await orig_prepare(*args, **kwargs)

            with patch.object(
                run_svc._execution_service, "prepare_execution", side_effect=_fail_slot1
            ):
                with pytest.raises(RuntimeError, match="slot 1 dns boom"):
                    await run_svc.create_run(
                        assessment_id=assessment.id,
                        tool_slots=_two_slots(),
                    )

        async with db.session_factory() as s:
            run_row = (
                await s.execute(
                    text(
                        "SELECT id, status, preparation_state, finished_at "
                        "FROM assessment_runs WHERE assessment_id = :aid"
                    ),
                    {"aid": assessment.id},
                )
            ).one()
            run_id, run_status, prep_state, finished_at = run_row
            assert run_status == "failed"
            assert prep_state == "failed"
            assert finished_at is not None

            # Slot 0 execution MUST remain preserved (not deleted) and be cancelled (N-A).
            slot0_row = (
                await s.execute(
                    text(
                        "SELECT id, status FROM assessment_executions "
                        "WHERE run_id = :rid ORDER BY tool_slot_index ASC"
                    ),
                    {"rid": run_id},
                )
            ).all()
            assert len(slot0_row) == 1
            slot0_id, slot0_status = slot0_row[0]
            assert slot0_status == "cancelled"

            audit_count = (
                await s.execute(
                    text(
                        "SELECT COUNT(*) FROM audit_events "
                        "WHERE event_type = 'assessment_run.preparation_failed' "
                        "AND resource_id = :rid"
                    ),
                    {"rid": run_id},
                )
            ).scalar_one()
            assert audit_count == 1
            exec_cancel_audit = (
                await s.execute(
                    text(
                        "SELECT COUNT(*) FROM audit_events "
                        "WHERE event_type = 'execution.cancelled' "
                        "AND resource_id = :eid"
                    ),
                    {"eid": slot0_id},
                )
            ).scalar_one()
            assert exec_cancel_audit == 1

        # Worker MUST NOT claim cancelled slot 0.
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="n1-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=15),
            monotonic_fn=lambda: 100.0,
        )
        assert await worker.claim_next_queued() is None

        async with db.session_factory() as s:
            run_svc = _build_run_service(s, dns)
            reconciled = await run_svc.reconcile_run(run_id)
            assert reconciled.status is RunStatus.FAILED
            assert reconciled.preparation_state is RunPreparationState.FAILED
            assert reconciled.cancelled_children == 1

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            ).status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_create_run_slot0_failure_zero_children_does_not_wedge(tmp_path: Path) -> None:
    """N1: failure at slot 0 leaves 0 children, finalizes FAILED, and allows deletion."""
    db, dns, app, _ = await _make_env(tmp_path, db_name="n1_slot0_fail.db")
    try:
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

            run_svc = _build_run_service(s, dns)
            with patch.object(
                run_svc._execution_service,
                "prepare_execution",
                side_effect=RuntimeError("slot 0 boom"),
            ):
                with pytest.raises(RuntimeError, match="slot 0 boom"):
                    await run_svc.create_run(
                        assessment_id=assessment.id,
                        tool_slots=_two_slots(),
                    )

        async with db.session_factory() as s:
            run_row = (
                await s.execute(
                    text(
                        "SELECT id, status, preparation_state, finished_at "
                        "FROM assessment_runs WHERE assessment_id = :aid"
                    ),
                    {"aid": assessment.id},
                )
            ).one()
            run_id, status_val, prep_val, finished_at = run_row
            assert status_val == "failed" and prep_val == "failed" and finished_at is not None
            child_count = (
                await s.execute(
                    text("SELECT COUNT(*) FROM assessment_executions WHERE run_id = :rid"),
                    {"rid": run_id},
                )
            ).scalar_one()
            assert child_count == 0

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            ).status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_create_run_cancelled_during_slot_preparation(tmp_path: Path) -> None:
    """N1: asyncio.CancelledError during slot prep finalizes CANCELLED and keeps slot 0."""
    db, dns, app, _ = await _make_env(tmp_path, db_name="n1_cancel_prep.db")
    try:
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

            run_svc = _build_run_service(s, dns)
            orig_prepare = run_svc._execution_service.prepare_execution
            calls = 0

            async def _cancel_slot1(*args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise asyncio.CancelledError("operator cancelled task")
                return await orig_prepare(*args, **kwargs)

            with patch.object(
                run_svc._execution_service, "prepare_execution", side_effect=_cancel_slot1
            ):
                with pytest.raises(asyncio.CancelledError):
                    await run_svc.create_run(
                        assessment_id=assessment.id,
                        tool_slots=_two_slots(),
                    )

        async with db.session_factory() as s:
            run_row = (
                await s.execute(
                    text(
                        "SELECT id, status, preparation_state, finished_at "
                        "FROM assessment_runs WHERE assessment_id = :aid"
                    ),
                    {"aid": assessment.id},
                )
            ).one()
            run_id, status_val, prep_val, finished_at = run_row
            assert status_val == "cancelled"
            assert prep_val == "cancelled"
            assert finished_at is not None

            audit_count = (
                await s.execute(
                    text(
                        "SELECT COUNT(*) FROM audit_events "
                        "WHERE event_type = 'assessment_run.preparation_cancelled' "
                        "AND resource_id = :rid"
                    ),
                    {"rid": run_id},
                )
            ).scalar_one()
            assert audit_count == 1

            # Slot 0 execution is preserved and cancelled (not claimable).
            child_status = (
                await s.execute(
                    text("SELECT status FROM assessment_executions WHERE run_id = :rid"),
                    {"rid": run_id},
                )
            ).scalar_one()
            assert child_status == "cancelled"

        # Worker MUST NOT claim cancelled slot 0; run stays CANCELLED.
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="n1-cancel-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=15),
            monotonic_fn=lambda: 100.0,
        )
        assert await worker.claim_next_queued() is None

        async with db.session_factory() as s:
            reconciled = await _build_run_service(s, dns).reconcile_run(run_id)
            assert reconciled.status is RunStatus.CANCELLED
            assert reconciled.preparation_state is RunPreparationState.CANCELLED
            assert reconciled.cancelled_children == 1

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            ).status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_create_run_genuine_completion_and_preparing_block(tmp_path: Path) -> None:
    """N1: genuinely preparing run blocks delete; completed multi-tool run allows delete."""
    db, dns, app, _ = await _make_env(tmp_path, db_name="n1_happy.db")
    try:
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

            run_svc = _build_run_service(s, dns)
            orig_prepare = run_svc._execution_service.prepare_execution
            calls = 0
            delete_during_prep_status: int | None = None

            async def _check_delete_mid_prep(*args, **kwargs):  # type: ignore[no-untyped-def]
                nonlocal calls, delete_during_prep_status
                calls += 1
                if calls == 2:
                    async with AsyncClient(
                        transport=ASGITransport(app=app), base_url="http://t"
                    ) as c:
                        resp = await c.delete(
                            f"/api/v1/assessments/{assessment.id}", headers=HEADERS
                        )
                        delete_during_prep_status = resp.status_code
                return await orig_prepare(*args, **kwargs)

            with patch.object(
                run_svc._execution_service,
                "prepare_execution",
                side_effect=_check_delete_mid_prep,
            ):
                detail = await run_svc.create_run(
                    assessment_id=assessment.id,
                    tool_slots=_two_slots(),
                )
            assert delete_during_prep_status == 409
            assert detail.run.preparation_state is RunPreparationState.READY
            assert detail.run.status is RunStatus.QUEUED

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="n1-happy-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=15),
            monotonic_fn=lambda: 100.0,
        )
        assert await worker.process_one() is not None
        assert await worker.process_one() is not None

        async with db.session_factory() as s:
            final_run = await SQLAlchemyAssessmentRunRepository(s).get_by_id(detail.run.id)
            assert final_run is not None
            assert final_run.status is RunStatus.COMPLETED
            assert final_run.preparation_state is RunPreparationState.READY

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{assessment.id}", headers=HEADERS)
            ).status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_startup_recovery_unwedges_crashed_preparing_runs(tmp_path: Path) -> None:
    """N1: startup reconciliation finalizes crashed preparing runs without discarding children."""
    db, dns, app, _ = await _make_env(tmp_path, db_name="n1_recovery.db")
    try:
        async with db.session_factory() as s:
            assessment_zero, _, _, exec_zero = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_zero},
            )
            run_repo = SQLAlchemyAssessmentRunRepository(s)
            crashed_run_id = str(uuid4())
            await run_repo.create(
                run_id=crashed_run_id,
                assessment_id=assessment_zero.id,
                engagement_id=assessment_zero.engagement_id,
                target_id=assessment_zero.target_id,
                execution_mode=RunExecutionMode.SEQUENTIAL,
                max_concurrency=1,
                selected_tools=[slot.to_plan_dict() for slot in _two_slots()],
                status=RunStatus.QUEUED,
                preparation_state=RunPreparationState.PREPARING,
                now=BASE_NOW,
                commit=True,
            )

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{assessment_zero.id}", headers=HEADERS)
            ).status_code == 409

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="n1-recovery-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=30),
            monotonic_fn=lambda: 100.0,
        )
        recovered = await worker.reconcile_interrupted_on_startup()
        assert recovered == 1

        async with db.session_factory() as s:
            run_row = (
                await s.execute(
                    text(
                        "SELECT status, preparation_state, finished_at "
                        "FROM assessment_runs WHERE id = :id"
                    ),
                    {"id": crashed_run_id},
                )
            ).one()
            assert run_row[0] == "failed"
            assert run_row[1] == "failed"
            assert run_row[2] is not None
            audit_count = (
                await s.execute(
                    text(
                        "SELECT COUNT(*) FROM audit_events "
                        "WHERE event_type = 'assessment_run.preparation_interrupted' "
                        "AND resource_id = :rid"
                    ),
                    {"rid": crashed_run_id},
                )
            ).scalar_one()
            assert audit_count == 1

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            assert (
                await c.delete(f"/api/v1/assessments/{assessment_zero.id}", headers=HEADERS)
            ).status_code == 204
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_public_cancellation_routes_enforce_visibility_after_soft_delete(
    tmp_path: Path,
) -> None:
    """N2: all three public POST cancel routes return 404 after delete without leaks/mutations."""
    db, dns, app, _ = await _make_env(tmp_path, db_name="n2_cancel_vis.db")
    try:
        async with db.session_factory() as s:
            # Assessment A: non-deleted positive control for all 3 cancel endpoints.
            assessment_a, _, _, exec_a_id = await _seed_and_queue(s, dns)
            # Assessment B: cancelled execution + terminal run, then soft-deleted.
            assess_svc = _build_assessment_service(s, dns)
            assessment_b = await assess_svc.create_assessment(
                engagement_id=assessment_a.engagement_id,
                target_id=assessment_a.target_id,
                name="Deleted Cancel Target",
            )
            run_svc = _build_run_service(s, dns)
            run_b = await run_svc.create_run(
                assessment_id=assessment_b.id,
                tool_slots=_two_slots(),
            )
            child_b0_id = run_b.children[0].id
            child_b1_id = run_b.children[1].id
            run_b_id = run_b.run.id

            # Positive control run on A.
            assessment_a_run = await assess_svc.create_assessment(
                engagement_id=assessment_a.engagement_id,
                target_id=assessment_a.target_id,
                name="Kept Run Target",
            )
            run_a = await run_svc.create_run(
                assessment_id=assessment_a_run.id,
                tool_slots=_two_slots(),
            )
            run_a_id = run_a.run.id
            child_a0_id = run_a.children[0].id

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            # Non-deleted controls work (including idempotent repeat on execution cancel).
            r1 = await c.post(
                f"/api/v1/executions/{exec_a_id}/cancel",
                headers=HEADERS,
                json={"reason": "cancel control"},
            )
            assert r1.status_code == 200 and r1.json()["status"] == "cancelled"
            r1_idem = await c.post(
                f"/api/v1/executions/{exec_a_id}/cancel",
                headers=HEADERS,
                json={"reason": "repeat cancel"},
            )
            assert r1_idem.status_code == 200 and r1_idem.json()["status"] == "cancelled"

            r2 = await c.post(
                f"/api/v1/runs/{run_a_id}/executions/{child_a0_id}/cancel",
                headers=HEADERS,
                json={"reason": "cancel child"},
            )
            assert r2.status_code == 200

            r3 = await c.post(
                f"/api/v1/runs/{run_a_id}/cancel",
                headers=HEADERS,
                json={"reason": "cancel run"},
            )
            assert r3.status_code == 200

            # Cancel run_b on assessment_b so B becomes eligible for soft deletion.
            rb = await c.post(
                f"/api/v1/runs/{run_b_id}/cancel",
                headers=HEADERS,
                json={"reason": "stop before delete"},
            )
            assert rb.status_code == 200
            del_b = await c.delete(f"/api/v1/assessments/{assessment_b.id}", headers=HEADERS)
            assert del_b.status_code == 204

            # Snapshot audit count and timestamps before hitting deleted-assessment cancel routes.
            async with db.session_factory() as s:
                audit_before = (
                    await s.execute(text("SELECT COUNT(*) FROM audit_events"))
                ).scalar_one()
                run_updated_before = (
                    await s.execute(
                        text("SELECT updated_at FROM assessment_runs WHERE id = :id"),
                        {"id": run_b_id},
                    )
                ).scalar_one()
                exec_updated_before = (
                    await s.execute(
                        text("SELECT updated_at FROM assessment_executions WHERE id = :id"),
                        {"id": child_b0_id},
                    )
                ).scalar_one()

            # All three public POST cancel routes MUST return 404 for deleted assessment B.
            for cancel_url in (
                f"/api/v1/executions/{child_b0_id}/cancel",
                f"/api/v1/executions/{child_b1_id}/cancel",
                f"/api/v1/runs/{run_b_id}/executions/{child_b0_id}/cancel",
                f"/api/v1/runs/{run_b_id}/cancel",
            ):
                resp = await c.post(cancel_url, headers=HEADERS, json={"reason": "after delete"})
                assert resp.status_code == 404, cancel_url

            async with db.session_factory() as s:
                audit_after = (
                    await s.execute(text("SELECT COUNT(*) FROM audit_events"))
                ).scalar_one()
                run_updated_after = (
                    await s.execute(
                        text("SELECT updated_at FROM assessment_runs WHERE id = :id"),
                        {"id": run_b_id},
                    )
                ).scalar_one()
                exec_updated_after = (
                    await s.execute(
                        text("SELECT updated_at FROM assessment_executions WHERE id = :id"),
                        {"id": child_b0_id},
                    )
                ).scalar_one()
                assert audit_after == audit_before
                assert run_updated_after == run_updated_before
                assert exec_updated_after == exec_updated_before
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_worker_and_prelaunch_reject_queued_and_preparing_for_deleted_assessment(
    tmp_path: Path,
) -> None:
    """N3: mutation-sensitive test ensuring worker skips older queued row on deleted assessment."""
    db, dns, _, _ = await _make_env(tmp_path, db_name="n3_worker_mutation.db")
    try:
        async with db.session_factory() as s:
            assessment_a, _, _, exec_a_id = await _seed_and_queue(s, dns)
            # Create newer non-deleted assessment B with queued execution exec_b.
            cp_b = PolicyCheckpointService(
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                authorization_repository=SQLAlchemyAuthorizationRepository(s),
                exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                dns_client=dns,
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
                now_fn=lambda: BASE_NOW + timedelta(seconds=5),
                monotonic_fn=lambda: 105.0,
            )
            assess_b = await AssessmentService(
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                checkpoint_service=cp_b,
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
                now_fn=lambda: BASE_NOW + timedelta(seconds=5),
            ).create_assessment(
                engagement_id=assessment_a.engagement_id,
                target_id=assessment_a.target_id,
                name="Active Non-Deleted Sibling",
            )
            prep_b = await ExecutionService(
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                execution_repository=SQLAlchemyExecutionRepository(s),
                checkpoint_service=cp_b,
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
                now_fn=lambda: BASE_NOW + timedelta(seconds=5),
            ).prepare_execution(
                assessment_id=assess_b.id,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                tool_config={"scenario": "empty", "finding_count": 0},
            )
            assert prep_b.execution is not None
            exec_b_id = prep_b.execution.id

            # Temporarily bypass ONLY the update trigger to manufacture an illegal state
            # (queued execution on a soft-deleted assessment), then restore the exact trigger.
            trigger_sql = (
                await s.execute(
                    text(
                        "SELECT sql FROM sqlite_master "
                        "WHERE type='trigger' "
                        "AND name='trg_assessments_immutable_invariants_update'"
                    )
                )
            ).scalar_one()
            try:
                await s.execute(text("DROP TRIGGER trg_assessments_immutable_invariants_update"))
                await s.execute(
                    text("UPDATE assessments SET deleted_at = :ts WHERE id = :id"),
                    {"ts": BASE_NOW.isoformat(), "id": assessment_a.id},
                )
                await s.commit()
            finally:
                await s.execute(text(trigger_sql))
                await s.commit()

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="n3-worker",
            now_fn=lambda: BASE_NOW + timedelta(seconds=10),
            monotonic_fn=lambda: 110.0,
        )
        # Worker MUST skip older exec_a (deleted assessment) and claim newer exec_b.
        claimed = await worker.claim_next_queued()
        assert claimed is not None and claimed.id == exec_b_id
        # Second claim MUST return None; exec_a remains untouched in queued.
        assert await worker.claim_next_queued() is None

        async with db.session_factory() as s:
            status_a = (
                await s.execute(
                    text("SELECT status FROM assessment_executions WHERE id = :id"),
                    {"id": exec_a_id},
                )
            ).scalar_one()
            assert status_a == "queued"

            # Transition exec_a to preparing to verify PrelaunchAuthorizationGate rejects it
            # specifically because the parent assessment is deleted/missing.
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'preparing', worker_id = 'w-test', "
                    "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                    "updated_at = :ts "
                    "WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_a_id},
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
            res = await gate.verify_before_launch(exec_a_id)
            assert res.authorized is False
            assert "missing or no longer POLICY_VERIFIED" in res.explanation
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_soft_delete_policy_under_latched_emergency_stop(tmp_path: Path) -> None:
    """N6: emergency stop blocks new work, while eligible soft delete remains allowed."""
    db, dns, app, _ = await _make_env(tmp_path, db_name="n6_estop.db")
    try:
        async with db.session_factory() as s:
            # Assessment A: terminal execution (eligible for soft delete).
            assessment_a, _, _, exec_a_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": exec_a_id},
            )
            await s.commit()
            # Assessment B: active cancelling execution (still blocked during emergency stop).
            assessment_b = await _build_assessment_service(s, dns).create_assessment(
                engagement_id=assessment_a.engagement_id,
                target_id=assessment_a.target_id,
                name="Active During Stop",
            )
            run_svc = _build_run_service(s, dns)
            prep_b = await run_svc._execution_service.prepare_execution(
                assessment_id=assessment_b.id,
                tool_id=MOCK_SCANNER_ID,
                tool_version=MOCK_SCANNER_VERSION,
                timeout_seconds=60,
            )
            assert prep_b.execution is not None
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'preparing', worker_id = 'w1', "
                    "runtime_kind = 'rootless', daemon_id = 'test-daemon', "
                    "updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": prep_b.execution.id},
            )
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'cancelling', cancellation_requested_at = :ts, "
                    "cancellation_reason = 'emergency_stop', updated_at = :ts WHERE id = :id"
                ),
                {"ts": BASE_NOW.isoformat(), "id": prep_b.execution.id},
            )
            # Latch emergency stop.
            await s.execute(
                text(
                    "INSERT INTO control_state (id, stop_latched, stop_requested_at, stop_reason) "
                    "VALUES (1, 1, :ts, 'operator stop')"
                ),
                {"ts": BASE_NOW.isoformat()},
            )
            await s.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            # New executions and runs remain blocked by require_work_allowed.
            exec_resp = await c.post(
                f"/api/v1/assessments/{assessment_a.id}/executions",
                headers=HEADERS,
                json={"tool_id": MOCK_SCANNER_ID, "tool_version": MOCK_SCANNER_VERSION},
            )
            assert exec_resp.status_code == 409
            assert exec_resp.json()["error"]["code"] == "emergency_stop_active"

            run_resp = await c.post(
                f"/api/v1/assessments/{assessment_a.id}/runs",
                headers=HEADERS,
                json={
                    "tool_slots": [
                        {"tool_id": MOCK_SCANNER_ID, "tool_version": MOCK_SCANNER_VERSION}
                    ]
                },
            )
            assert run_resp.status_code == 409
            assert run_resp.json()["error"]["code"] == "emergency_stop_active"

            # Active cancelling execution still blocks deletion during emergency stop.
            blocked = await c.delete(f"/api/v1/assessments/{assessment_b.id}", headers=HEADERS)
            assert blocked.status_code == 409

            # Eligible assessment A can be soft-deleted during emergency stop.
            allowed = await c.delete(f"/api/v1/assessments/{assessment_a.id}", headers=HEADERS)
            assert allowed.status_code == 204
    finally:
        await db.dispose()
