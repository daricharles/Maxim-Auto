"""Real SQLite + Alembic migration 0007 persistence & trigger tests (Phase 3D.1)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, ValidationAppError
from app.db.session import DatabaseManager
from app.domain.assessments import AssessmentStatus
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.executions import CleanupStatus, ExecutionStatus
from app.domain.policy import PolicyCheckpoint, PolicyOutcome, PolicyReasonCode
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from tests.launch_helpers import seed_fence_decision

BACKEND_DIR = Path(__file__).resolve().parents[1]
VALID_DIGEST = "sha256:" + "b" * 64
NOW = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
VALID_V1_DNS_CANONICAL_JSON = json.dumps(
    {
        "schema_version": "1.0",
        "policy_decision": {
            "outcome": "indeterminate",
            "allows_execution": False,
            "reason_codes": [
                "SCOPE_MATCHED_OFFLINE",
                "EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED",
            ],
        },
        "dns_context": {
            "applicable": True,
            "status": "valid",
            "pinned_destinations": [
                {"address_family": "ipv4", "pinned_ip": "93.184.216.34"},
            ],
        },
    },
    sort_keys=True,
    separators=(",", ":"),
)
VALID_V1_NON_DNS_CANONICAL_JSON = json.dumps(
    {
        "schema_version": "1.0",
        "policy_decision": {
            "outcome": "indeterminate",
            "allows_execution": False,
            "reason_codes": [
                "SCOPE_MATCHED_OFFLINE",
                "EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED",
            ],
        },
        "dns_context": {
            "applicable": False,
            "status": "not_applicable",
            "pinned_destinations": [],
        },
    },
    sort_keys=True,
    separators=(",", ":"),
)


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.attributes["database_url"] = db_url
    cfg.attributes["skip_logging_config"] = True
    return cfg


async def _seed_assessment_context(
    session: AsyncSession,
    *,
    name_suffix: str = "A",
) -> dict[str, str]:
    eng_repo = SQLAlchemyEngagementRepository(session)
    tgt_repo = SQLAlchemyTargetRepository(session)
    snap_repo = SQLAlchemyPolicySnapshotRepository(session)
    assess_repo = SQLAlchemyAssessmentRepository(session)

    eng = await eng_repo.create(
        name=f"Engagement {name_suffix}",
        description=None,
        status=EngagementStatus.ACTIVE,
        now=NOW,
    )
    tgt = await tgt_repo.create(
        engagement_id=eng.id,
        name=f"Target {name_suffix}",
        target_type=TargetType.HOSTNAME,
        value=f"app-{name_suffix.lower()}.example.com",
        description=None,
        now=NOW,
    )

    snap_a_id = str(uuid4())
    snap_b_id = str(uuid4())
    for snap_id, checkpoint in (
        (snap_a_id, PolicyCheckpoint.ASSESSMENT_CREATE),
        (snap_b_id, PolicyCheckpoint.PRE_EXECUTION),
    ):
        await snap_repo.create(
            snapshot_id=snap_id,
            engagement_id=eng.id,
            target_id=tgt.id,
            checkpoint=checkpoint,
            schema_version="1.0",
            policy_engine_version="3b.2",
            scope_matcher_version="3b.2",
            address_classifier_version="3b.2",
            dns_policy_version="3b.3",
            resolver_version="dnspython-2.9.2",
            decision_outcome=PolicyOutcome.INDETERMINATE,
            allows_execution=False,
            canonical_json=VALID_V1_DNS_CANONICAL_JSON,
            sha256_digest="c" * 64,
            captured_at=NOW,
        )

    assess = await assess_repo.create(
        assessment_id=str(uuid4()),
        engagement_id=eng.id,
        target_id=tgt.id,
        name=f"Assessment {name_suffix}",
        description=None,
        status=AssessmentStatus.POLICY_VERIFIED,
        checkpoint_a_outcome=PolicyOutcome.ALLOW,
        checkpoint_a_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
        checkpoint_a_snapshot_id=snap_a_id,
        allows_execution=False,
        now=NOW,
    )
    return {
        "engagement_id": eng.id,
        "target_id": tgt.id,
        "assessment_id": assess.id,
        "snap_a_id": snap_a_id,
        "snap_b_id": snap_b_id,
    }


@pytest.mark.asyncio
async def test_execution_lifecycle_transitions_and_attempt_allocation(tmp_path: Path) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_lifecycle.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            ctx = await _seed_assessment_context(session, name_suffix="Main")
            repo = SQLAlchemyExecutionRepository(session)

            # Attempt 1: POLICY_BLOCKED (terminal, never active)
            n1 = await repo.allocate_next_attempt_number(ctx["assessment_id"])
            assert n1 == 1
            blocked = await repo.create(
                execution_id=str(uuid4()),
                assessment_id=ctx["assessment_id"],
                engagement_id=ctx["engagement_id"],
                target_id=ctx["target_id"],
                attempt_number=n1,
                checkpoint_a_snapshot_id=ctx["snap_a_id"],
                checkpoint_b_snapshot_id=ctx["snap_b_id"],
                checkpoint_b_outcome=PolicyOutcome.DENY,
                checkpoint_b_reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={"mode": "baseline"},
                status=ExecutionStatus.POLICY_BLOCKED,
                now=NOW,
            )
            assert blocked.status is ExecutionStatus.POLICY_BLOCKED
            assert await repo.get_active_for_assessment(ctx["assessment_id"]) is None

            # Attempt 2: QUEUED -> PREPARING -> RUNNING -> CANCELLING -> CANCELLED
            n2 = await repo.allocate_next_attempt_number(ctx["assessment_id"])
            assert n2 == 2
            queued = await repo.create(
                execution_id=str(uuid4()),
                assessment_id=ctx["assessment_id"],
                engagement_id=ctx["engagement_id"],
                target_id=ctx["target_id"],
                attempt_number=n2,
                checkpoint_a_snapshot_id=ctx["snap_a_id"],
                checkpoint_b_snapshot_id=ctx["snap_b_id"],
                checkpoint_b_outcome=PolicyOutcome.ALLOW,
                checkpoint_b_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={"mode": "baseline"},
                status=ExecutionStatus.QUEUED,
                now=NOW + timedelta(seconds=1),
            )
            active = await repo.get_active_for_assessment(ctx["assessment_id"])
            assert active is not None and active.id == queued.id
            assert len(await repo.list_active()) == 1

            # Duplicate active execution for same assessment rejected by partial unique index
            with pytest.raises(ConflictError):
                await repo.create(
                    execution_id=str(uuid4()),
                    assessment_id=ctx["assessment_id"],
                    engagement_id=ctx["engagement_id"],
                    target_id=ctx["target_id"],
                    attempt_number=3,
                    checkpoint_a_snapshot_id=ctx["snap_a_id"],
                    checkpoint_b_snapshot_id=ctx["snap_b_id"],
                    checkpoint_b_outcome=PolicyOutcome.ALLOW,
                    checkpoint_b_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                    tool_image_digest=VALID_DIGEST,
                    tool_config={},
                    status=ExecutionStatus.QUEUED,
                    now=NOW + timedelta(seconds=2),
                )

            preparing = await repo.transition_status(
                queued.id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.PREPARING,
                updated_at=NOW + timedelta(seconds=3),
                worker_id="local-worker-1",
                heartbeat_at=NOW + timedelta(seconds=3),
                runtime_kind="rootless",
                daemon_id="test-daemon",
            )
            assert preparing is not None and preparing.status is ExecutionStatus.PREPARING

            # Conditional update conflict (stale expected_status -> returns None)
            stale = await repo.transition_status(
                queued.id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.FAILED,
                updated_at=NOW + timedelta(seconds=4),
                finished_at=NOW + timedelta(seconds=4),
            )
            assert stale is None

            ld = await seed_fence_decision(session, queued.id)
            running = await repo.transition_status(
                queued.id,
                expected_status=ExecutionStatus.PREPARING,
                target_status=ExecutionStatus.RUNNING,
                launch_decision_id=ld,
                updated_at=NOW + timedelta(seconds=5),
                container_id="ctr-abc",
                network_id="net-abc",
                started_at=NOW + timedelta(seconds=5),
                heartbeat_at=NOW + timedelta(seconds=5),
            )
            assert running is not None and running.status is ExecutionStatus.RUNNING

            # Narrow runtime metadata update while RUNNING
            hb = await repo.update_runtime_metadata(
                queued.id,
                expected_status=ExecutionStatus.RUNNING,
                updated_at=NOW + timedelta(seconds=6),
                heartbeat_at=NOW + timedelta(seconds=6),
            )
            assert hb is not None and hb.heartbeat_at == NOW + timedelta(seconds=6)

            cancelling = await repo.transition_status(
                queued.id,
                expected_status=ExecutionStatus.RUNNING,
                target_status=ExecutionStatus.CANCELLING,
                updated_at=NOW + timedelta(seconds=7),
                cancellation_requested_at=NOW + timedelta(seconds=7),
                cancellation_reason="Emergency stop",
            )
            assert cancelling is not None and cancelling.status is ExecutionStatus.CANCELLING

            cancelled = await repo.transition_status(
                queued.id,
                expected_status=ExecutionStatus.CANCELLING,
                target_status=ExecutionStatus.CANCELLED,
                updated_at=NOW + timedelta(seconds=8),
                cleanup_status=CleanupStatus.VERIFIED,
                finished_at=NOW + timedelta(seconds=8),
            )
            assert cancelled is not None and cancelled.status is ExecutionStatus.CANCELLED
            assert await repo.get_active_for_assessment(ctx["assessment_id"]) is None

            # List & latest queries
            items, total = await repo.list_by_assessment(ctx["assessment_id"])
            assert total == 2
            assert [item.attempt_number for item in items] == [2, 1]
            latest = await repo.get_latest_for_assessment(ctx["assessment_id"])
            assert latest is not None and latest.id == queued.id
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_sqlite_triggers_block_direct_sql_bypasses_and_allow_independent_assessments(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_triggers.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            ctx_a = await _seed_assessment_context(session, name_suffix="One")
            ctx_b = await _seed_assessment_context(session, name_suffix="Two")
            repo = SQLAlchemyExecutionRepository(session)

            # Both assessments can have independent active executions simultaneously
            exec_a = await repo.create(
                execution_id=str(uuid4()),
                assessment_id=ctx_a["assessment_id"],
                engagement_id=ctx_a["engagement_id"],
                target_id=ctx_a["target_id"],
                attempt_number=1,
                checkpoint_a_snapshot_id=ctx_a["snap_a_id"],
                checkpoint_b_snapshot_id=ctx_a["snap_b_id"],
                checkpoint_b_outcome=PolicyOutcome.ALLOW,
                checkpoint_b_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={},
                status=ExecutionStatus.QUEUED,
                now=NOW,
            )
            exec_b = await repo.create(
                execution_id=str(uuid4()),
                assessment_id=ctx_b["assessment_id"],
                engagement_id=ctx_b["engagement_id"],
                target_id=ctx_b["target_id"],
                attempt_number=1,
                checkpoint_a_snapshot_id=ctx_b["snap_a_id"],
                checkpoint_b_snapshot_id=ctx_b["snap_b_id"],
                checkpoint_b_outcome=PolicyOutcome.ALLOW,
                checkpoint_b_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={},
                status=ExecutionStatus.QUEUED,
                now=NOW,
            )
            assert exec_a.id != exec_b.id

            # 1. Invalid Checkpoint A provenance rejected by trigger
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :eid, :tid, 2, :bad_a, :sb,
                            'deny', '["AUTHORIZATION_REVOKED"]',
                            0, 'mock-scanner', '0.1.0', '{}',
                            'policy_blocked', 'not_started', 300, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": ctx_a["assessment_id"],
                        "eid": ctx_a["engagement_id"],
                        "tid": ctx_a["target_id"],
                        "bad_a": ctx_b["snap_a_id"],
                        "sb": ctx_a["snap_b_id"],
                        "now": NOW.isoformat(),
                    },
                )
            await session.rollback()

            # 2. Invalid Checkpoint B provenance (assessment_create snapshot used as B) rejected
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :eid, :tid, 2, :sa, :sa,
                            'deny', '["AUTHORIZATION_REVOKED"]',
                            0, 'mock-scanner', '0.1.0', '{}',
                            'policy_blocked', 'not_started', 300, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": ctx_a["assessment_id"],
                        "eid": ctx_a["engagement_id"],
                        "tid": ctx_a["target_id"],
                        "sa": ctx_a["snap_a_id"],
                        "now": NOW.isoformat(),
                    },
                )
            await session.rollback()

            # 3. Cross-engagement / cross-target insertion rejected
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :other_eid, :other_tid, 2, :sa, :sb,
                            'deny', '["AUTHORIZATION_REVOKED"]',
                            0, 'mock-scanner', '0.1.0', '{}',
                            'policy_blocked', 'not_started', 300, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": ctx_a["assessment_id"],
                        "other_eid": ctx_b["engagement_id"],
                        "other_tid": ctx_b["target_id"],
                        "sa": ctx_a["snap_a_id"],
                        "sb": ctx_b["snap_b_id"],
                        "now": NOW.isoformat(),
                    },
                )
            await session.rollback()

            # 4. Missing Checkpoint B snapshot (NULL) rejected for QUEUED and POLICY_BLOCKED
            for status_val, outcome_val in (("queued", "allow"), ("policy_blocked", "deny")):
                with pytest.raises(IntegrityError):
                    await session.execute(
                        text(
                            """
                            INSERT INTO assessment_executions (execution_class, network_mode,
                                id, assessment_id, engagement_id, target_id, attempt_number,
                                checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                                checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                                allows_execution, tool_id, tool_version, tool_config_json,
                                status, cleanup_status, timeout_seconds, created_at, updated_at
                            ) VALUES ('simulation', 'none',
                                :id, :aid, :eid, :tid, 2, :sa, NULL,
                                :outcome, '["AUTHORIZATION_REVOKED"]',
                                0, 'mock-scanner', '0.1.0', '{}',
                                :status, 'not_started', 300, :now, :now
                            )
                            """
                        ),
                        {
                            "id": str(uuid4()),
                            "aid": ctx_a["assessment_id"],
                            "eid": ctx_a["engagement_id"],
                            "tid": ctx_a["target_id"],
                            "sa": ctx_a["snap_a_id"],
                            "outcome": outcome_val,
                            "status": status_val,
                            "now": NOW.isoformat(),
                        },
                    )
                await session.rollback()

            # 5. Direct SQL invalid transition (queued -> running) rejected by trigger
            with pytest.raises(IntegrityError):
                await session.execute(
                    text("UPDATE assessment_executions SET status = 'running' WHERE id = :id"),
                    {"id": exec_a.id},
                )
            await session.rollback()

            # 6. Provenance & allows_execution=1 mutation rejected by trigger
            with pytest.raises(IntegrityError):
                await session.execute(
                    text("UPDATE assessment_executions SET allows_execution = 1 WHERE id = :id"),
                    {"id": exec_a.id},
                )
            await session.rollback()
            with pytest.raises(IntegrityError):
                await session.execute(
                    text("UPDATE assessment_executions SET tool_id = 'other' WHERE id = :id"),
                    {"id": exec_a.id},
                )
            await session.rollback()

            # 7. Terminal-state mutation rejected by trigger
            await repo.transition_status(
                exec_a.id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.FAILED,
                updated_at=NOW + timedelta(seconds=10),
                finished_at=NOW + timedelta(seconds=10),
            )
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET cleanup_status = 'verified' WHERE id = :id"
                    ),
                    {"id": exec_a.id},
                )
            await session.rollback()

            # 8. Direct SQL DELETE rejected by trigger
            with pytest.raises(IntegrityError):
                await session.execute(
                    text("DELETE FROM assessment_executions WHERE id = :id"),
                    {"id": exec_a.id},
                )
            await session.rollback()
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_commit_false_enclosing_transaction_savepoint_and_concurrent_attempt_contention(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_tx.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            ctx = await _seed_assessment_context(session, name_suffix="Tx")
            repo = SQLAlchemyExecutionRepository(session)

            # Enclosing transaction with commit=False: first insert succeeds, second collides
            # inside a SAVEPOINT without rolling back the caller's outer transaction.
            first_id = str(uuid4())
            await repo.create(
                execution_id=first_id,
                assessment_id=ctx["assessment_id"],
                engagement_id=ctx["engagement_id"],
                target_id=ctx["target_id"],
                attempt_number=1,
                checkpoint_a_snapshot_id=ctx["snap_a_id"],
                checkpoint_b_snapshot_id=ctx["snap_b_id"],
                checkpoint_b_outcome=PolicyOutcome.DENY,
                checkpoint_b_reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={},
                status=ExecutionStatus.POLICY_BLOCKED,
                now=NOW,
                commit=False,
            )

            with pytest.raises(ConflictError):
                async with session.begin_nested():
                    await repo.create(
                        execution_id=str(uuid4()),
                        assessment_id=ctx["assessment_id"],
                        engagement_id=ctx["engagement_id"],
                        target_id=ctx["target_id"],
                        attempt_number=1,  # duplicate attempt_number
                        checkpoint_a_snapshot_id=ctx["snap_a_id"],
                        checkpoint_b_snapshot_id=ctx["snap_b_id"],
                        checkpoint_b_outcome=PolicyOutcome.DENY,
                        checkpoint_b_reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
                        tool_id="mock-scanner",
                        tool_version="1.0.0",
                        tool_image_digest=VALID_DIGEST,
                        tool_config={},
                        status=ExecutionStatus.POLICY_BLOCKED,
                        now=NOW,
                        commit=False,
                    )

            # Outer transaction is still intact and commits first_id cleanly!
            await repo.commit()
            assert await repo.get_by_id(first_id) is not None

        # Concurrent attempt-number allocation contention across two sessions
        async def _insert_attempt_two() -> str:
            async with db.session_factory() as s:
                r = SQLAlchemyExecutionRepository(s)
                rec = await r.create(
                    execution_id=str(uuid4()),
                    assessment_id=ctx["assessment_id"],
                    engagement_id=ctx["engagement_id"],
                    target_id=ctx["target_id"],
                    attempt_number=2,
                    checkpoint_a_snapshot_id=ctx["snap_a_id"],
                    checkpoint_b_snapshot_id=ctx["snap_b_id"],
                    checkpoint_b_outcome=PolicyOutcome.DENY,
                    checkpoint_b_reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
                    tool_id="mock-scanner",
                    tool_version="1.0.0",
                    tool_image_digest=VALID_DIGEST,
                    tool_config={},
                    status=ExecutionStatus.POLICY_BLOCKED,
                    now=NOW + timedelta(seconds=1),
                )
                return rec.id

        results = await asyncio.gather(
            _insert_attempt_two(),
            _insert_attempt_two(),
            return_exceptions=True,
        )
        successes = [r for r in results if isinstance(r, str)]
        conflicts = [r for r in results if isinstance(r, ConflictError)]
        assert len(successes) == 1
        assert len(conflicts) == 1
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_phase_3d12_hardened_triggers_block_all_direct_sql_bypasses(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'exec_3d12_hardening.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            ctx = await _seed_assessment_context(session, name_suffix="Hardened")
            repo = SQLAlchemyExecutionRepository(session)
            snap_repo = SQLAlchemyPolicySnapshotRepository(session)
            assess_repo = SQLAlchemyAssessmentRepository(session)

            # Create pre_execution snapshots with DENY and INDETERMINATE offline outcomes
            snap_b_deny = str(uuid4())
            snap_b_indet = str(uuid4())
            for sid, outcome, cjson in (
                (snap_b_deny, PolicyOutcome.DENY, '{"policy_decision":{"outcome":"deny"}}'),
                (snap_b_indet, PolicyOutcome.INDETERMINATE, VALID_V1_DNS_CANONICAL_JSON),
            ):
                await snap_repo.create(
                    snapshot_id=sid,
                    engagement_id=ctx["engagement_id"],
                    target_id=ctx["target_id"],
                    checkpoint=PolicyCheckpoint.PRE_EXECUTION,
                    schema_version="1.0",
                    policy_engine_version="3b.2",
                    scope_matcher_version="3b.2",
                    address_classifier_version="3b.2",
                    dns_policy_version="3b.3",
                    resolver_version="dnspython-2.9.2",
                    decision_outcome=outcome,
                    allows_execution=False,
                    canonical_json=cjson,
                    sha256_digest="d" * 64,
                    captured_at=NOW,
                )

            # --- M-2 / 0009 alignment: Checkpoint B snapshot outcome consistency ---
            # QUEUED + ALLOW referencing DENY snapshot -> REJECTED
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :eid, :tid, 1, :sa, :sb,
                            'allow', '["SCOPE_MATCHED_OFFLINE"]',
                            0, 'mock-scanner', '0.1.0', '{}',
                            'queued', 'not_started', 300, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": ctx["assessment_id"],
                        "eid": ctx["engagement_id"],
                        "tid": ctx["target_id"],
                        "sa": ctx["snap_a_id"],
                        "sb": snap_b_deny,
                        "now": NOW.isoformat(),
                    },
                )
            await session.rollback()

            # Under migration 0009 (Schema v1.0), offline INDETERMINATE (SCOPE_MATCHED_OFFLINE)
            # is accepted for QUEUED + ALLOW; verify via SAVEPOINT so attempt_number stays clean.
            async with session.begin_nested() as sp:
                await session.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :eid, :tid, 99, :sa, :sb,
                            'allow', '["SCOPE_MATCHED_OFFLINE"]',
                            0, 'mock-scanner', '0.1.0', '{}',
                            'queued', 'not_started', 300, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": ctx["assessment_id"],
                        "eid": ctx["engagement_id"],
                        "tid": ctx["target_id"],
                        "sa": ctx["snap_a_id"],
                        "sb": snap_b_indet,
                        "now": NOW.isoformat(),
                    },
                )
                await sp.rollback()

            # POLICY_BLOCKED + DENY referencing offline ALLOW snapshot (DNS downgrade) -> ACCEPTED
            dns_downgraded = await repo.create(
                execution_id=str(uuid4()),
                assessment_id=ctx["assessment_id"],
                engagement_id=ctx["engagement_id"],
                target_id=ctx["target_id"],
                attempt_number=1,
                checkpoint_a_snapshot_id=ctx["snap_a_id"],
                checkpoint_b_snapshot_id=ctx["snap_b_id"],  # offline ALLOW
                checkpoint_b_outcome=PolicyOutcome.DENY,
                checkpoint_b_reason_codes=(PolicyReasonCode.DNS_RESOLUTION_FAILED,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={},
                status=ExecutionStatus.POLICY_BLOCKED,
                now=NOW,
            )
            assert dns_downgraded.status is ExecutionStatus.POLICY_BLOCKED

            # POLICY_BLOCKED + DENY referencing DENY snapshot -> ACCEPTED
            offline_denied = await repo.create(
                execution_id=str(uuid4()),
                assessment_id=ctx["assessment_id"],
                engagement_id=ctx["engagement_id"],
                target_id=ctx["target_id"],
                attempt_number=2,
                checkpoint_a_snapshot_id=ctx["snap_a_id"],
                checkpoint_b_snapshot_id=snap_b_deny,
                checkpoint_b_outcome=PolicyOutcome.DENY,
                checkpoint_b_reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={},
                status=ExecutionStatus.POLICY_BLOCKED,
                now=NOW,
            )
            assert offline_denied.status is ExecutionStatus.POLICY_BLOCKED

            # --- M-1: Runtime metadata invariants ---
            # Direct SQL INSERT QUEUED with cleanup_status='verified' -> REJECTED
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :eid, :tid, 3, :sa, :sb,
                            'allow', '["SCOPE_MATCHED_OFFLINE"]',
                            0, 'mock-scanner', '0.1.0', '{}',
                            'queued', 'verified', 300, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": ctx["assessment_id"],
                        "eid": ctx["engagement_id"],
                        "tid": ctx["target_id"],
                        "sa": ctx["snap_a_id"],
                        "sb": ctx["snap_b_id"],
                        "now": NOW.isoformat(),
                    },
                )
            await session.rollback()

            # Valid QUEUED + ALLOW referencing ALLOW snapshot -> ACCEPTED
            active_exec = await repo.create(
                execution_id=str(uuid4()),
                assessment_id=ctx["assessment_id"],
                engagement_id=ctx["engagement_id"],
                target_id=ctx["target_id"],
                attempt_number=3,
                checkpoint_a_snapshot_id=ctx["snap_a_id"],
                checkpoint_b_snapshot_id=ctx["snap_b_id"],
                checkpoint_b_outcome=PolicyOutcome.ALLOW,
                checkpoint_b_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={"mode": "baseline"},
                status=ExecutionStatus.QUEUED,
                now=NOW,
            )

            # Repository rejects cleanup_status=VERIFIED on active state
            with pytest.raises(ValidationAppError):
                await repo.update_runtime_metadata(
                    active_exec.id,
                    expected_status=ExecutionStatus.QUEUED,
                    updated_at=NOW + timedelta(seconds=1),
                    cleanup_status=CleanupStatus.VERIFIED,
                )

            await repo.transition_status(
                active_exec.id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.PREPARING,
                updated_at=NOW + timedelta(seconds=1),
                worker_id="w-1",
                runtime_kind="rootless",
                daemon_id="test-daemon",
            )
            ld = await seed_fence_decision(session, active_exec.id)
            await repo.transition_status(
                active_exec.id,
                expected_status=ExecutionStatus.PREPARING,
                target_status=ExecutionStatus.RUNNING,
                launch_decision_id=ld,
                updated_at=NOW + timedelta(seconds=2),
                started_at=NOW + timedelta(seconds=2),
                container_id="ctr-1",
            )

            # Direct SQL on RUNNING: exit_code, verified cleanup, cancellation -> REJECTED
            for bad_sql in (
                "UPDATE assessment_executions SET exit_code = 0 WHERE id = :id",
                "UPDATE assessment_executions SET cleanup_status = 'verified' WHERE id = :id",
                "UPDATE assessment_executions SET cancellation_requested_at = :now WHERE id = :id",
                "UPDATE assessment_executions SET cancellation_reason = 'bad' WHERE id = :id",
            ):
                with pytest.raises(IntegrityError):
                    await session.execute(
                        text(bad_sql),
                        {"id": active_exec.id, "now": NOW.isoformat()},
                    )
                await session.rollback()

            # --- L-2: Immutability of created_at, reason_codes, tool_config, timeout_seconds ---
            for bad_mut in (
                "UPDATE assessment_executions SET created_at = :later WHERE id = :id",
                (
                    "UPDATE assessment_executions "
                    "SET checkpoint_b_reason_codes_json = '[]' WHERE id = :id"
                ),
                "UPDATE assessment_executions SET tool_config_json = :cfg WHERE id = :id",
                "UPDATE assessment_executions SET timeout_seconds = 600 WHERE id = :id",
            ):
                with pytest.raises(IntegrityError):
                    await session.execute(
                        text(bad_mut),
                        {
                            "id": active_exec.id,
                            "later": (NOW + timedelta(minutes=5)).isoformat(),
                            "cfg": '{"x":1}',
                        },
                    )
                await session.rollback()

            # Valid runtime heartbeat update still succeeds
            hb = await repo.update_runtime_metadata(
                active_exec.id,
                expected_status=ExecutionStatus.RUNNING,
                updated_at=NOW + timedelta(seconds=5),
                heartbeat_at=NOW + timedelta(seconds=5),
            )
            assert hb is not None

            # L-2: finished_at < started_at rejected at DB level
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'completed', finished_at = :earlier WHERE id = :id"
                    ),
                    {
                        "id": active_exec.id,
                        "earlier": (NOW + timedelta(seconds=1)).isoformat(),
                    },
                )
            await session.rollback()

            # L-1: COMPLETED with cancellation_reason rejected at DB level
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        "UPDATE assessment_executions "
                        "SET status = 'completed', finished_at = :later, "
                        "cancellation_reason = 'bad' WHERE id = :id"
                    ),
                    {
                        "id": active_exec.id,
                        "later": (NOW + timedelta(seconds=10)).isoformat(),
                    },
                )
            await session.rollback()

            # Valid completion succeeds
            done = await repo.transition_status(
                active_exec.id,
                expected_status=ExecutionStatus.RUNNING,
                target_status=ExecutionStatus.COMPLETED,
                updated_at=NOW + timedelta(seconds=10),
                exit_code=0,
                cleanup_status=CleanupStatus.VERIFIED,
                finished_at=NOW + timedelta(seconds=10),
            )
            assert done is not None and done.status is ExecutionStatus.COMPLETED

            # --- L-3: Parent assessment eligibility (cancelled & policy_indeterminate) ---
            # Cancel parent assessment, then attempt direct-SQL QUEUED -> REJECTED
            await assess_repo.cancel_for_engagement(
                ctx["engagement_id"],
                ctx["assessment_id"],
                cancelled_at=NOW + timedelta(seconds=20),
                cancellation_reason="Operator cancelled",
                updated_at=NOW + timedelta(seconds=20),
            )
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :eid, :tid, 4, :sa, :sb,
                            'allow', '["SCOPE_MATCHED_OFFLINE"]',
                            0, 'mock-scanner', '0.1.0', '{}',
                            'queued', 'not_started', 300, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": ctx["assessment_id"],
                        "eid": ctx["engagement_id"],
                        "tid": ctx["target_id"],
                        "sa": ctx["snap_a_id"],
                        "sb": ctx["snap_b_id"],
                        "now": NOW.isoformat(),
                    },
                )
            await session.rollback()

            # POLICY_BLOCKED against cancelled assessment still accepted (records refusal)
            blocked_on_cancelled = await repo.create(
                execution_id=str(uuid4()),
                assessment_id=ctx["assessment_id"],
                engagement_id=ctx["engagement_id"],
                target_id=ctx["target_id"],
                attempt_number=4,
                checkpoint_a_snapshot_id=ctx["snap_a_id"],
                checkpoint_b_snapshot_id=snap_b_deny,
                checkpoint_b_outcome=PolicyOutcome.DENY,
                checkpoint_b_reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
                tool_id="mock-scanner",
                tool_version="1.0.0",
                tool_image_digest=VALID_DIGEST,
                tool_config={},
                status=ExecutionStatus.POLICY_BLOCKED,
                now=NOW + timedelta(seconds=25),
            )
            assert blocked_on_cancelled.status is ExecutionStatus.POLICY_BLOCKED

            # QUEUED against policy_indeterminate assessment -> REJECTED
            ctx_indet = await _seed_assessment_context(session, name_suffix="Indet")
            await assess_repo.reconcile_post_commit_expiry(
                ctx_indet["engagement_id"],
                ctx_indet["assessment_id"],
                reason_codes=(PolicyReasonCode.DNS_PIN_EXPIRED,),
                updated_at=NOW + timedelta(seconds=30),
            )
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        """
                        INSERT INTO assessment_executions (execution_class, network_mode,
                            id, assessment_id, engagement_id, target_id, attempt_number,
                            checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                            checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                            allows_execution, tool_id, tool_version, tool_config_json,
                            status, cleanup_status, timeout_seconds, created_at, updated_at
                        ) VALUES ('simulation', 'none',
                            :id, :aid, :eid, :tid, 1, :sa, :sb,
                            'allow', '["SCOPE_MATCHED_OFFLINE"]',
                            0, 'mock-scanner', '0.1.0', '{}',
                            'queued', 'not_started', 300, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid4()),
                        "aid": ctx_indet["assessment_id"],
                        "eid": ctx_indet["engagement_id"],
                        "tid": ctx_indet["target_id"],
                        "sa": ctx_indet["snap_a_id"],
                        "sb": ctx_indet["snap_b_id"],
                        "now": NOW.isoformat(),
                    },
                )
            await session.rollback()
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_migration_0010_json1_adversarial_probes_and_reversibility(tmp_path: Path) -> None:
    """Verify migration 0010 upgrade/downgrade/re-upgrade and all JSON1 trigger probes."""
    db_file = tmp_path / "exec_0010_probes.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    cfg = _alembic_config(db_url)

    # 1. Upgrade to 0009, capture exact trigger SQL
    await asyncio.to_thread(command.upgrade, cfg, "20261218_0009")
    con = sqlite3.connect(db_file)
    trg_0009 = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' "
        "AND name='trg_executions_snap_b_belongs_to_context'"
    ).fetchone()[0]
    con.close()

    # 2. Upgrade to head (0010), capture exact trigger SQL
    await asyncio.to_thread(command.upgrade, cfg, "head")
    con = sqlite3.connect(db_file)
    trg_0010 = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' "
        "AND name='trg_executions_snap_b_belongs_to_context'"
    ).fetchone()[0]
    con.close()
    assert "json_valid(canonical_json)" in trg_0010

    # 3. Downgrade to 0009 and confirm exact restoration of 0009 trigger SQL
    await asyncio.to_thread(command.downgrade, cfg, "20261218_0009")
    con = sqlite3.connect(db_file)
    trg_down = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' "
        "AND name='trg_executions_snap_b_belongs_to_context'"
    ).fetchone()[0]
    con.close()
    assert trg_down.strip() == trg_0009.strip()

    # 4. Re-upgrade to head (0010) and confirm exact restoration of 0010 trigger SQL
    await asyncio.to_thread(command.upgrade, cfg, "head")
    con = sqlite3.connect(db_file)
    trg_reup = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='trigger' "
        "AND name='trg_executions_snap_b_belongs_to_context'"
    ).fetchone()[0]
    con.close()
    assert trg_reup.strip() == trg_0010.strip()

    # 5. Direct-SQL adversarial probes against migration 0010 trigger
    db = DatabaseManager(db_url)
    try:
        async with db.session_factory() as session:
            ctx = await _seed_assessment_context(session, name_suffix="0010")
            snap_repo = SQLAlchemyPolicySnapshotRepository(session)

            async def _seed_snap(outcome: PolicyOutcome, raw_json: str) -> str:
                sid = str(uuid4())
                await snap_repo.create(
                    snapshot_id=sid,
                    engagement_id=ctx["engagement_id"],
                    target_id=ctx["target_id"],
                    checkpoint=PolicyCheckpoint.PRE_EXECUTION,
                    schema_version="1.0",
                    policy_engine_version="3b.2",
                    scope_matcher_version="3b.2",
                    address_classifier_version="3b.2",
                    dns_policy_version="3b.3",
                    resolver_version="dnspython-2.9.2",
                    decision_outcome=outcome,
                    allows_execution=False,
                    canonical_json=raw_json,
                    sha256_digest="e" * 64,
                    captured_at=NOW,
                )
                return sid

            # Valid snapshots for ALLOW: DNS-applicable and non-DNS-applicable
            snap_valid_dns = await _seed_snap(
                PolicyOutcome.INDETERMINATE, VALID_V1_DNS_CANONICAL_JSON
            )
            snap_valid_non_dns = await _seed_snap(
                PolicyOutcome.INDETERMINATE, VALID_V1_NON_DNS_CANONICAL_JSON
            )

            # Invalid snapshots for ALLOW (all MUST be rejected by trigger)
            invalid_cases: list[tuple[str, PolicyOutcome, str]] = [
                ("offline_deny", PolicyOutcome.DENY, VALID_V1_DNS_CANONICAL_JSON),
                ("forged_allow_col", PolicyOutcome.ALLOW, VALID_V1_DNS_CANONICAL_JSON),
                (
                    "indeterminate_without_scope_matched",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED"],
                            },
                            "dns_context": {"applicable": False, "status": "not_applicable"},
                        }
                    ),
                ),
                (
                    "contradictory_json_outcome_deny",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "deny",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {"applicable": False, "status": "not_applicable"},
                        }
                    ),
                ),
                (
                    "contradictory_allows_execution_true",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": True,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {"applicable": False, "status": "not_applicable"},
                        }
                    ),
                ),
                ("malformed_json", PolicyOutcome.INDETERMINATE, "{not valid json"),
                (
                    "missing_dns_context",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            }
                        }
                    ),
                ),
                (
                    "dns_applicable_invalid_status",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {
                                "applicable": True,
                                "status": "invalid",
                                "pinned_destinations": [{"pinned_ip": "93.184.216.34"}],
                            },
                        }
                    ),
                ),
                (
                    "dns_applicable_empty_pins",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {
                                "applicable": True,
                                "status": "valid",
                                "pinned_destinations": [],
                            },
                        }
                    ),
                ),
                (
                    "dns_non_applicable_wrong_status",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {"applicable": False, "status": "valid"},
                        }
                    ),
                ),
                (
                    "unsupported_applicable_int_1",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {
                                "applicable": 1,
                                "status": "valid",
                                "pinned_destinations": [{"pinned_ip": "93.184.216.34"}],
                            },
                        }
                    ),
                ),
                (
                    "unsupported_applicable_int_0",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {"applicable": 0, "status": "not_applicable"},
                        }
                    ),
                ),
                (
                    "unsupported_applicable_string",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {"applicable": "true", "status": "valid"},
                        }
                    ),
                ),
                (
                    "unsupported_applicable_null",
                    PolicyOutcome.INDETERMINATE,
                    json.dumps(
                        {
                            "policy_decision": {
                                "outcome": "indeterminate",
                                "allows_execution": False,
                                "reason_codes": ["SCOPE_MATCHED_OFFLINE"],
                            },
                            "dns_context": {"applicable": None, "status": "not_applicable"},
                        }
                    ),
                ),
            ]

            insert_allow_sql = text(
                """
                INSERT INTO assessment_executions (execution_class, network_mode,
                    id, assessment_id, engagement_id, target_id, attempt_number,
                    checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                    checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                    allows_execution, tool_id, tool_version, tool_config_json,
                    status, cleanup_status, timeout_seconds, created_at, updated_at
                ) VALUES ('simulation', 'none',
                    :id, :aid, :eid, :tid, :attempt, :sa, :sb,
                    'allow', '["SCOPE_MATCHED_OFFLINE"]',
                    0, 'mock-scanner', '0.1.0', '{}',
                    'queued', 'not_started', 300, :now, :now
                )
                """
            )

            # Every valid Schema v1.0 snapshot succeeds inside a savepoint
            for idx, valid_snap in enumerate((snap_valid_dns, snap_valid_non_dns), start=1):
                async with session.begin_nested() as sp:
                    await session.execute(
                        insert_allow_sql,
                        {
                            "id": str(uuid4()),
                            "aid": ctx["assessment_id"],
                            "eid": ctx["engagement_id"],
                            "tid": ctx["target_id"],
                            "attempt": idx,
                            "sa": ctx["snap_a_id"],
                            "sb": valid_snap,
                            "now": NOW.isoformat(),
                        },
                    )
                    await sp.rollback()

            # Every invalid snapshot is rejected by trg_executions_snap_b_belongs_to_context
            for idx, (_label, outcome, bad_json) in enumerate(invalid_cases, start=10):
                bad_snap = await _seed_snap(outcome, bad_json)
                with pytest.raises(IntegrityError, match=r"Schema v1\.0 allow snapshot"):
                    await session.execute(
                        insert_allow_sql,
                        {
                            "id": str(uuid4()),
                            "aid": ctx["assessment_id"],
                            "eid": ctx["engagement_id"],
                            "tid": ctx["target_id"],
                            "attempt": idx,
                            "sa": ctx["snap_a_id"],
                            "sb": bad_snap,
                            "now": NOW.isoformat(),
                        },
                    )
                await session.rollback()

            # POLICY_BLOCKED with DENY snapshot still accepted
            deny_snap = await _seed_snap(
                PolicyOutcome.DENY,
                '{"policy_decision":{"outcome":"deny"}}',
            )
            await session.execute(
                text(
                    """
                    INSERT INTO assessment_executions (execution_class, network_mode,
                        id, assessment_id, engagement_id, target_id, attempt_number,
                        checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                        checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                        allows_execution, tool_id, tool_version, tool_config_json,
                        status, cleanup_status, timeout_seconds, created_at, updated_at
                    ) VALUES ('simulation', 'none',
                        :id, :aid, :eid, :tid, 1, :sa, :sb,
                        'deny', '["AUTHORIZATION_REVOKED"]',
                        0, 'mock-scanner', '0.1.0', '{}',
                        'policy_blocked', 'not_started', 300, :now, :now
                    )
                    """
                ),
                {
                    "id": str(uuid4()),
                    "aid": ctx["assessment_id"],
                    "eid": ctx["engagement_id"],
                    "tid": ctx["target_id"],
                    "sa": ctx["snap_a_id"],
                    "sb": deny_snap,
                    "now": NOW.isoformat(),
                },
            )
            await session.commit()
    finally:
        await db.dispose()
