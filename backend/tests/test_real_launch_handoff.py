"""The real-launch hand-off: claim, shared prelaunch steps, facts, pipeline, start, failure.

Temporary databases only. A queued simulation row is reshaped to ``real`` *on a throw-away
database* (the production class is immutable and ``real`` stays denied). The pipeline is a fake
unless a test is about the denial that the real evaluators produce while the controls are off.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.executions import ExecutionStatus
from app.domain.runtime import RuntimeKind
from app.services.authority import AuthorityClock
from app.services.execution_worker import LocalExecutionWorker
from app.services.real_launch.gateway import GatewayRecord, RealLaunchGateway
from app.services.real_launch.handoff import (
    NoPlanner,
    NoSupervisor,
    RealLaunchHandoff,
    RealPlan,
)
from app.services.real_launch.pipeline import PipelineOutcome, Stage
from tests.test_launch_decisions_stage3 import _db_file, _make_env, _rows
from tests.test_scanning_engine import BASE_NOW, _FakeContainerRuntime, _seed_and_queue

pytestmark = pytest.mark.asyncio


class FakeService:
    """Stands in for ``FencedLaunchService``: records calls, returns what the test sets."""

    def __init__(self, outcome: PipelineOutcome | Exception) -> None:
        self.outcome, self.launches, self.finishes = outcome, 0, []  # type: ignore[var-annotated]

    async def launch(self, inputs: Any, *, engagement_id: str, base_facts: Any) -> PipelineOutcome:
        self.launches += 1
        self.inputs = inputs
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome

    async def finish(self, execution_id: str, *, scan_stopped: bool, destination: Any) -> Any:
        self.finishes.append((execution_id, scan_stopped, destination))


class Supervisor:
    available = True

    def __init__(self) -> None:
        self.seen: list[str] = []

    async def supervise(self, execution_id: str, started: PipelineOutcome) -> None:
        self.seen.append(execution_id)


class Planner:
    def __init__(self, plan: RealPlan | None) -> None:
        self._plan = plan

    async def plan(self, execution_id: str) -> RealPlan | None:
        return self._plan


def _plan(row_tool: tuple[str, str]) -> RealPlan:
    caps = (
        ExecutionAdapterRegistry.default()
        .resolve(tool_id=row_tool[0], tool_version=row_tool[1])
        .capabilities
    )
    return RealPlan(
        adapter=caps, image_digest="sha256:" + "a" * 64, entrypoint_id="run-scan", args=("--fast",)
    )


async def _pinned_identity() -> str:
    return "test-daemon-id"


async def _env(tmp_path: Path, name: str, *, kind: RuntimeKind = RuntimeKind.ROOTLESS) -> Any:
    db, dns, _ = await _make_env(tmp_path, name)
    async with db.session_factory() as s:
        _, _, _, exec_id = await _seed_and_queue(s, dns)
    path = _db_file(tmp_path, name)
    conn = sqlite3.connect(path)
    conn.execute("DROP TRIGGER trg_executions_class_immutable_update")
    conn.execute(
        "UPDATE assessment_executions SET execution_class='real', runtime_kind=?", (kind.value,)
    )
    conn.commit()
    tool = conn.execute("SELECT tool_id, tool_version FROM assessment_executions").fetchone()
    conn.close()
    worker = LocalExecutionWorker(
        db_manager=db,
        runtime=_FakeContainerRuntime(),
        evidence_store=None,  # type: ignore[arg-type]
        dns_client=dns,
        worker_id="w-handoff",
        now_fn=lambda: BASE_NOW,
        monotonic_fn=lambda: 100.0,
        runtime_kind=kind,
        real_daemon_identity=_pinned_identity,  # ADR-020 §36: never the backend's own socket
    )
    return db, path, worker, exec_id, tuple(tool)


def _handoff(
    db: Any, worker: Any, service: Any, planner: Any, supervisor: Any = None
) -> RealLaunchHandoff:
    return RealLaunchHandoff(
        steps=worker,
        service=service,
        planner=planner,
        supervisor=supervisor or Supervisor(),
        session_factory=db.session_factory,
        adapter_registry=ExecutionAdapterRegistry.default(),
        authority=AuthorityClock(),
        now_fn=lambda: BASE_NOW,
    )


def _status(path: Path) -> str:
    return str(_rows(path, "SELECT status FROM assessment_executions")[0]["status"])


# -- while the controls are off ---------------------------------------------------------------


async def test_the_recorded_prelaunch_decision_denies_real_and_the_pipeline_is_never_reached(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, "denied.db")
    service = FakeService(PipelineOutcome(Stage.STARTED, True))
    handoff = _handoff(db, worker, service, Planner(_plan(tool)))
    try:
        plan, why = await handoff.precheck(exec_id)
        assert plan is not None and why == ""
        outcome = await handoff.run(exec_id, plan)
        assert not outcome.launched and outcome.reason == "launch_denied"
        assert outcome.status == "failed" and _status(path) == "failed"
        assert service.launches == 0  # no peer was contacted
        (decision,) = _rows(path, "SELECT stage, outcome FROM execution_launch_decisions")
        assert decision["stage"] == "prelaunch" and decision["outcome"] != "provision_authorized"
        events = [r[0] for r in _rows(path, "SELECT event_type FROM audit_events")]
        assert "execution.claimed" in events and "execution.launch_denied" in events
    finally:
        await db.dispose()


# -- refusals that change nothing ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("planner", "supervisor", "reason"),
    [
        (NoPlanner(), Supervisor(), "real_adapter_planner_missing"),
        ("plan", NoSupervisor(), "real_supervisor_missing"),
    ],
)
async def test_missing_seams_refuse_before_the_claim(
    tmp_path: Path, planner: Any, supervisor: Any, reason: str
) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, "seams.db")
    planner = Planner(_plan(tool)) if planner == "plan" else planner
    handoff = _handoff(db, worker, FakeService(RuntimeError()), planner, supervisor)
    try:
        assert await handoff.precheck(exec_id) == (None, reason)
        assert _status(path) == "queued"
    finally:
        await db.dispose()


async def test_a_rootful_runtime_is_refused_before_the_claim(tmp_path: Path) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, "rootful.db", kind=RuntimeKind.ROOTFUL)
    handoff = _handoff(db, worker, FakeService(RuntimeError()), Planner(_plan(tool)))
    try:
        assert await handoff.precheck(exec_id) == (None, "runtime_kind_unsupported")
        assert _status(path) == "queued"
    finally:
        await db.dispose()


async def test_only_a_queued_real_row_of_this_runtime_can_be_claimed(tmp_path: Path) -> None:
    db, _path, worker, exec_id, _tool = await _env(tmp_path, "claim.db")
    try:
        assert await worker.claim_real(str(Path("not-an-execution"))) is None
        claimed = await worker.claim_real(exec_id)
        assert claimed is not None and claimed.status is ExecutionStatus.PREPARING
        assert await worker.claim_real(exec_id) is None  # already claimed
    finally:
        await db.dispose()


async def test_the_simulation_class_is_never_claimed_by_the_real_claim(tmp_path: Path) -> None:
    db, path, worker, exec_id, _tool = await _env(tmp_path, "simclaim.db")
    conn = sqlite3.connect(path)
    conn.execute("UPDATE assessment_executions SET execution_class='simulation'")
    conn.commit()
    conn.close()
    try:
        assert await worker.claim_real(exec_id) is None
        assert _status(path) == "queued"
    finally:
        await db.dispose()


# -- after the decision (the pipeline is a fake) ------------------------------------------------


def _authorized(worker: Any, exec_id: str) -> Any:
    async def authorize(execution: Any) -> Any:
        return SimpleNamespace(
            prelaunch=SimpleNamespace(authorized=True, checkpoint_result=None),
            target_value="app.example.com",
            deadline=10_000_000.0,
            decision=SimpleNamespace(decision_id="d" * 36, request_hash="e" * 64),
        )

    worker.authorize_launch = authorize  # the shared steps have their own tests


async def test_a_refused_pipeline_fails_the_execution_and_leaves_cleanup_pending(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, "refused.db")
    _authorized(worker, exec_id)
    service = FakeService(PipelineOutcome(Stage.FENCE, False, ("fence_denied",), provisioned=True))
    handoff = _handoff(db, worker, service, Planner(_plan(tool)))
    try:
        plan, _ = await handoff.precheck(exec_id)
        assert plan is not None
        outcome = await handoff.run(exec_id, plan)
        assert (outcome.launched, outcome.reason, outcome.reasons) == (
            False, "launch_failed", ("fence_denied",),
        )  # fmt: skip
        (row,) = _rows(path, "SELECT status, cleanup_status FROM assessment_executions")
        assert row["status"] == "failed" and row["cleanup_status"] == "pending"
        ctx = service.inputs.ctx
        assert ctx.execution_id == exec_id and ctx.image_digest.startswith("sha256:")
        assert ctx.runtime_kind == "rootless" and ctx.controls_hash and ctx.deployment_fingerprint
        assert service.inputs.facts.persisted_class.value == "real"
        assert service.inputs.facts.execution_status == "preparing"
        assert service.inputs.facts.stop_latched is False
    finally:
        await db.dispose()


async def test_the_plans_egress_destination_reaches_the_launch_context(tmp_path: Path) -> None:
    import dataclasses

    from app.services.real_launch.builder import EgressPins

    db, _path, worker, exec_id, tool = await _env(tmp_path, "egress.db")
    _authorized(worker, exec_id)
    service = FakeService(PipelineOutcome(Stage.FENCE, False, ("fence_denied",), provisioned=True))
    pins = EgressPins("10.0.0.5", 8080)
    planner = Planner(dataclasses.replace(_plan(tool), egress=pins))
    handoff = _handoff(db, worker, service, planner)
    try:
        plan, _ = await handoff.precheck(exec_id)
        assert plan is not None
        await handoff.run(exec_id, plan)
        assert service.inputs.ctx.egress == pins
    finally:
        await db.dispose()


async def test_a_refusal_before_anything_was_provisioned_records_cleanup_as_not_needed(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, "unprov.db")
    _authorized(worker, exec_id)
    service = FakeService(PipelineOutcome(Stage.PRELAUNCH, False, ("readiness:x",)))
    handoff = _handoff(db, worker, service, Planner(_plan(tool)))
    try:
        plan, _ = await handoff.precheck(exec_id)
        assert plan is not None
        await handoff.run(exec_id, plan)
        (row,) = _rows(path, "SELECT status, cleanup_status FROM assessment_executions")
        assert row["status"] == "failed" and row["cleanup_status"] == "not_started"
    finally:
        await db.dispose()


async def test_an_error_after_the_claim_fails_closed_with_cleanup_pending(tmp_path: Path) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, "error.db")
    _authorized(worker, exec_id)
    handoff = _handoff(db, worker, FakeService(RuntimeError("boom")), Planner(_plan(tool)))
    try:
        plan, _ = await handoff.precheck(exec_id)
        assert plan is not None
        outcome = await handoff.run(exec_id, plan)
        assert outcome.reasons == ("launch_error",) and "boom" not in repr(outcome)
        (row,) = _rows(path, "SELECT status, cleanup_status FROM assessment_executions")
        assert row["status"] == "failed" and row["cleanup_status"] == "pending"
    finally:
        await db.dispose()


async def test_a_started_run_that_cannot_be_bound_to_a_fence_decision_is_cleaned_up(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, "unbound.db")
    _authorized(worker, exec_id)
    service = FakeService(
        PipelineOutcome(Stage.STARTED, True, provisioned=True, started_ids=("c",))
    )
    supervisor = Supervisor()
    handoff = _handoff(db, worker, service, Planner(_plan(tool)), supervisor)
    try:
        plan, _ = await handoff.precheck(exec_id)
        assert plan is not None
        outcome = await handoff.run(exec_id, plan)  # no recorded fence decision
        assert outcome.reasons == ("start_not_recorded",) and not outcome.launched
        assert service.finishes == [(exec_id, True, None)]  # the reaper kills and removes it
        assert supervisor.seen == []
        assert _status(path) == "failed"
    finally:
        await db.dispose()


async def test_a_started_and_recorded_run_goes_to_the_supervisor(tmp_path: Path) -> None:
    db, _path, worker, exec_id, tool = await _env(tmp_path, "started.db")
    _authorized(worker, exec_id)
    service = FakeService(
        PipelineOutcome(Stage.STARTED, True, provisioned=True, started_ids=("c",))
    )
    supervisor = Supervisor()
    handoff = _handoff(db, worker, service, Planner(_plan(tool)), supervisor)

    async def decision(_id: str) -> str:
        return "fence-decision"

    marks: list[tuple[str, str, tuple[str, ...]]] = []

    async def mark(eid: str, *, decision_id: str, container_ids: tuple[str, ...]) -> Any:
        marks.append((eid, decision_id, container_ids))
        return SimpleNamespace(status=ExecutionStatus.RUNNING)

    handoff._fence_decision_id = decision  # type: ignore[method-assign]
    worker.mark_real_started = mark
    try:
        plan, _ = await handoff.precheck(exec_id)
        assert plan is not None
        outcome = await handoff.run(exec_id, plan)
        assert outcome.launched and outcome.reason == "started" and outcome.status == "running"
        assert marks == [(exec_id, "fence-decision", ("c",))]
        assert supervisor.seen == [exec_id]
    finally:
        await db.dispose()


# -- the gateway in front of it -----------------------------------------------------------------


def _gw(
    record: GatewayRecord | None,
    *,
    configured: bool = True,
    healthy: bool = True,
    handoff: Any = None,
) -> RealLaunchGateway:
    async def lookup(_id: str) -> GatewayRecord | None:
        return record

    return RealLaunchGateway(
        configured, lookup, handoff=lambda: handoff, heartbeat_healthy=lambda: healthy
    )


async def test_the_database_refuses_running_without_a_recorded_fence_decision(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id, _tool = await _env(tmp_path, "norun.db")
    try:
        assert await worker.claim_real(exec_id) is not None
        try:
            result = await worker.mark_real_started(
                exec_id, decision_id="x" * 36, container_ids=("c",)
            )
        except Exception:  # a trigger or foreign key refusing the unbound row
            result = None
        assert result is None
        assert _status(path) == "preparing"  # never RUNNING without a permitted fence decision
    finally:
        await db.dispose()
