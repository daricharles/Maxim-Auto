"""Pure domain tests for Phase 3D.1 Assessment Executions state machine & invariants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from app.core.exceptions import ConflictError, ValidationAppError
from app.domain.executions import (
    ALLOWED_EXECUTION_TRANSITIONS,
    TERMINAL_EXECUTION_STATUSES,
    AssessmentExecutionRecord,
    CleanupStatus,
    ExecutionStatus,
    validate_execution_transition,
)
from app.domain.policy import PolicyOutcome, PolicyReasonCode

EXEC_ID = "11111111-2222-4333-8444-555555555555"
ASSESS_ID = "22222222-3333-4444-8555-666666666666"
ENG_ID = "33333333-4444-4555-8666-777777777777"
TGT_ID = "44444444-5555-4666-8777-888888888888"
SNAP_A_ID = "55555555-6666-4777-8888-999999999999"
SNAP_B_ID = "66666666-7777-4888-8999-aaaaaaaaaaaa"
VALID_DIGEST = "sha256:" + "a" * 64
NOW = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)


def _make_record(**overrides: Any) -> AssessmentExecutionRecord:
    defaults: dict[str, Any] = {
        "id": EXEC_ID,
        "assessment_id": ASSESS_ID,
        "engagement_id": ENG_ID,
        "target_id": TGT_ID,
        "attempt_number": 1,
        "checkpoint_a_snapshot_id": SNAP_A_ID,
        "checkpoint_b_snapshot_id": SNAP_B_ID,
        "checkpoint_b_outcome": PolicyOutcome.ALLOW,
        "checkpoint_b_reason_codes": (
            PolicyReasonCode.SCOPE_MATCHED_OFFLINE,
            PolicyReasonCode.CHECKPOINT_EXECUTION_DISABLED,
        ),
        "allows_execution": False,
        "tool_id": "mock-scanner",
        "tool_version": "0.1.0",
        "tool_image_digest": VALID_DIGEST,
        "tool_config": {"mode": "baseline"},
        "status": ExecutionStatus.QUEUED,
        "cleanup_status": CleanupStatus.NOT_STARTED,
        "timeout_seconds": 300,
        "created_at": NOW,
        "updated_at": NOW,
    }
    defaults.update(overrides)
    return AssessmentExecutionRecord(**defaults)


def test_every_legal_and_illegal_transition_in_full_matrix() -> None:
    for current in ExecutionStatus:
        allowed = ALLOWED_EXECUTION_TRANSITIONS[current]
        for target in ExecutionStatus:
            if target in allowed:
                validate_execution_transition(current, target)
            else:
                with pytest.raises(ConflictError):
                    validate_execution_transition(current, target)


def test_terminal_states_reject_all_transitions() -> None:
    for terminal in TERMINAL_EXECUTION_STATUSES:
        assert ALLOWED_EXECUTION_TRANSITIONS[terminal] == frozenset()
        for target in ExecutionStatus:
            with pytest.raises(ConflictError):
                validate_execution_transition(terminal, target)


def test_valid_records_for_all_statuses() -> None:
    blocked = _make_record(
        status=ExecutionStatus.POLICY_BLOCKED,
        checkpoint_b_outcome=PolicyOutcome.DENY,
        checkpoint_b_reason_codes=(PolicyReasonCode.AUTHORIZATION_REVOKED,),
    )
    assert blocked.status is ExecutionStatus.POLICY_BLOCKED
    assert blocked.allows_execution is False

    queued = _make_record(status=ExecutionStatus.QUEUED)
    assert queued.status is ExecutionStatus.QUEUED

    preparing = _make_record(
        status=ExecutionStatus.PREPARING,
        worker_id="local-worker-1",
        heartbeat_at=NOW,
    )
    assert preparing.status is ExecutionStatus.PREPARING

    running = _make_record(
        status=ExecutionStatus.RUNNING,
        worker_id="local-worker-1",
        container_id="ctr-1234",
        network_id="net-1234",
        started_at=NOW,
        heartbeat_at=NOW,
    )
    assert running.status is ExecutionStatus.RUNNING

    cancelling = _make_record(
        status=ExecutionStatus.CANCELLING,
        worker_id="local-worker-1",
        container_id="ctr-1234",
        started_at=NOW,
        cancellation_requested_at=NOW + timedelta(seconds=5),
        cancellation_reason="Operator emergency stop",
    )
    assert cancelling.status is ExecutionStatus.CANCELLING

    completed = _make_record(
        status=ExecutionStatus.COMPLETED,
        worker_id="local-worker-1",
        exit_code=0,
        cleanup_status=CleanupStatus.VERIFIED,
        started_at=NOW,
        finished_at=NOW + timedelta(seconds=10),
    )
    assert completed.status is ExecutionStatus.COMPLETED

    cancelled = _make_record(
        status=ExecutionStatus.CANCELLED,
        cleanup_status=CleanupStatus.VERIFIED,
        cancellation_requested_at=NOW + timedelta(seconds=2),
        cancellation_reason="Stopped before start",
        finished_at=NOW + timedelta(seconds=3),
    )
    assert cancelled.status is ExecutionStatus.CANCELLED


@pytest.mark.parametrize(
    "field_name,bad_value",
    [
        ("id", "not-a-uuid"),
        ("id", "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"),
        ("assessment_id", "   "),
        ("engagement_id", "bad"),
        ("target_id", "bad"),
        ("checkpoint_a_snapshot_id", "bad"),
        ("checkpoint_b_snapshot_id", "bad"),
    ],
)
def test_invalid_uuids_rejected(field_name: str, bad_value: str) -> None:
    with pytest.raises(ValidationAppError):
        _make_record(**{field_name: bad_value})


@pytest.mark.parametrize("bad_attempt", [0, -1, True, False, "1"])
def test_invalid_attempt_numbers_rejected(bad_attempt: Any) -> None:
    with pytest.raises(ValidationAppError):
        _make_record(attempt_number=bad_attempt)


@pytest.mark.parametrize(
    "field_name",
    [
        "created_at",
        "updated_at",
        "started_at",
        "finished_at",
        "heartbeat_at",
        "cancellation_requested_at",
    ],
)
def test_naive_timestamps_rejected(field_name: str) -> None:
    naive = datetime(2026, 12, 18, 12, 0, 0)
    kwargs: dict[str, Any] = {field_name: naive}
    if field_name in ("started_at", "heartbeat_at"):
        kwargs["status"] = ExecutionStatus.RUNNING
    elif field_name == "finished_at":
        kwargs["status"] = ExecutionStatus.COMPLETED
    elif field_name == "cancellation_requested_at":
        kwargs["status"] = ExecutionStatus.CANCELLING
    with pytest.raises(ValidationAppError):
        _make_record(**kwargs)


def test_allows_execution_true_and_cross_field_mismatches_rejected() -> None:
    with pytest.raises(ValidationAppError):
        _make_record(allows_execution=True)

    # POLICY_BLOCKED with ALLOW outcome
    with pytest.raises(ValidationAppError):
        _make_record(
            status=ExecutionStatus.POLICY_BLOCKED,
            checkpoint_b_outcome=PolicyOutcome.ALLOW,
        )

    # POLICY_BLOCKED with runtime metadata or non-NOT_STARTED cleanup
    with pytest.raises(ValidationAppError):
        _make_record(
            status=ExecutionStatus.POLICY_BLOCKED,
            checkpoint_b_outcome=PolicyOutcome.DENY,
            worker_id="worker-1",
        )
    with pytest.raises(ValidationAppError):
        _make_record(
            status=ExecutionStatus.POLICY_BLOCKED,
            checkpoint_b_outcome=PolicyOutcome.INDETERMINATE,
            cleanup_status=CleanupStatus.PENDING,
        )

    # QUEUED with DENY outcome or container_id
    with pytest.raises(ValidationAppError):
        _make_record(status=ExecutionStatus.QUEUED, checkpoint_b_outcome=PolicyOutcome.DENY)
    with pytest.raises(ValidationAppError):
        _make_record(status=ExecutionStatus.QUEUED, container_id="ctr-1")

    # CANCELLING / CANCELLED without cancellation_requested_at
    with pytest.raises(ValidationAppError):
        _make_record(status=ExecutionStatus.CANCELLING)
    with pytest.raises(ValidationAppError):
        _make_record(status=ExecutionStatus.CANCELLED, finished_at=NOW)

    # COMPLETED without finished_at, or finished_at < started_at
    with pytest.raises(ValidationAppError):
        _make_record(status=ExecutionStatus.COMPLETED)
    with pytest.raises(ValidationAppError):
        _make_record(
            status=ExecutionStatus.COMPLETED,
            started_at=NOW + timedelta(seconds=10),
            finished_at=NOW,
        )


def test_invalid_tool_runtime_cleanup_and_config_rejected() -> None:
    with pytest.raises(ValidationAppError):
        _make_record(tool_id="INVALID TOOL!")
    with pytest.raises(ValidationAppError):
        _make_record(tool_version="  ")
    with pytest.raises(ValidationAppError):
        _make_record(tool_image_digest="sha256:not-hex")
    with pytest.raises(ValidationAppError):
        _make_record(timeout_seconds=0)
    with pytest.raises(ValidationAppError):
        _make_record(timeout_seconds=1801)
    with pytest.raises(ValidationAppError):
        _make_record(timeout_seconds=True)
    with pytest.raises(ValidationAppError):
        _make_record(cleanup_status="invalid")
    with pytest.raises(ValidationAppError):
        _make_record(tool_config={"bad": float("nan")})
    with pytest.raises(ValidationAppError):
        _make_record(
            status=ExecutionStatus.COMPLETED,
            finished_at=NOW,
            exit_code=True,
        )
    with pytest.raises(ValidationAppError):
        _make_record(
            status=ExecutionStatus.RUNNING,
            worker_id=" padded ",
        )


def test_phase_3d12_runtime_cleanup_and_cancellation_invariants() -> None:
    # M-1: QUEUED requires cleanup_status='not_started'
    with pytest.raises(ValidationAppError):
        _make_record(status=ExecutionStatus.QUEUED, cleanup_status=CleanupStatus.PENDING)
    with pytest.raises(ValidationAppError):
        _make_record(status=ExecutionStatus.QUEUED, cleanup_status=CleanupStatus.VERIFIED)

    # M-1: PREPARING, RUNNING, CANCELLING reject exit_code and cleanup_status='verified'
    for active_status in (
        ExecutionStatus.PREPARING,
        ExecutionStatus.RUNNING,
        ExecutionStatus.CANCELLING,
    ):
        extra = (
            {"cancellation_requested_at": NOW}
            if active_status is ExecutionStatus.CANCELLING
            else {}
        )
        with pytest.raises(ValidationAppError):
            _make_record(status=active_status, exit_code=0, **extra)
        with pytest.raises(ValidationAppError):
            _make_record(
                status=active_status,
                cleanup_status=CleanupStatus.VERIFIED,
                **extra,
            )

    # L-1: PREPARING, RUNNING, COMPLETED reject cancellation metadata
    for non_cancel_status in (ExecutionStatus.PREPARING, ExecutionStatus.RUNNING):
        with pytest.raises(ValidationAppError):
            _make_record(status=non_cancel_status, cancellation_requested_at=NOW)
        with pytest.raises(ValidationAppError):
            _make_record(status=non_cancel_status, cancellation_reason="unexpected")

    with pytest.raises(ValidationAppError):
        _make_record(
            status=ExecutionStatus.COMPLETED,
            finished_at=NOW,
            cancellation_requested_at=NOW,
        )
    with pytest.raises(ValidationAppError):
        _make_record(
            status=ExecutionStatus.COMPLETED,
            finished_at=NOW,
            cancellation_reason="unexpected",
        )
