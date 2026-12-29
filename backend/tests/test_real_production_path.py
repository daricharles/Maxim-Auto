"""ADR-020 §35 (Item 6): the production ``real`` launch path, host-free.

Temporary databases only. A queued simulation row is reshaped to ``real`` on a throw-away database
(the production class is immutable). Nothing here contacts a peer, flips a flag or accepts a class.
"""

from __future__ import annotations

import ast
import dataclasses
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from app.core.exceptions import ConflictError
from app.db.models.hostname_attestation import HostnameScopeAttestationModel
from app.domain.execution_classification import (
    ELIGIBLE_EXECUTION_CLASSES,
    ExecutionClass,
    RecordedNetworkMode,
)
from app.domain.executions import ExecutionStatus
from app.domain.hostname_attestation import attestation_reasons
from app.domain.launch_decision import HostnameScopeBasis
from app.reaper.engine import Reaper, Role
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.hostname_attestation_repository import SQLAlchemyHostnameAttestationRepository
from app.services.audit_service import AuditService
from app.services.control_service import ControlPlane
from app.services.engagement_class_permission_service import EngagementClassPermissionService
from app.services.real_launch.broker_client import PrepareResult
from app.services.real_launch.builder import EgressPins
from app.services.real_launch.fence_recorder import SqlFenceRecorder
from app.services.real_launch.pipeline import PipelineOutcome, Stage
from app.services.real_launch.stop_port import RealPathRevoker, RealStopState
from app.services.tool_library_service import ToolImportCoordinator
from app.services.work_guard import WorkRegistry
from tests.reaper_helpers import INSTALL, NOW_NS, intent
from tests.reaper_helpers import World as ReaperWorld
from tests.test_engagement_lab_flag_and_fence_recorder import _real_shaped
from tests.test_launch_decisions_stage3 import _rows
from tests.test_real_launch_handoff import (
    FakeService,
    Planner,
    Supervisor,
    _authorized,
    _env,
    _handoff,
    _plan,
)
from tests.test_real_launch_pipeline import World as PipelineWorld
from tests.test_scanning_engine import BASE_NOW

# -- the cleanup task row: created at claim, so ``attest`` always finds one -----------------------


@pytest.mark.asyncio
async def test_the_claim_creates_the_cleanup_task_row_the_attestation_needs(tmp_path: Path) -> None:
    db, path, worker, exec_id, _tool = await _env(tmp_path, "cleanup_row.db")
    try:
        assert _rows(path, "SELECT 1 FROM execution_cleanup_tasks") == []
        claimed = await worker.claim_real(exec_id)
        assert claimed is not None and claimed.status is ExecutionStatus.PREPARING
        (task,) = _rows(path, "SELECT * FROM execution_cleanup_tasks")
        assert task["execution_id"] == exec_id
        assert (task["state"], task["runtime_kind"]) == ("pending", "rootless")
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_an_unprovisioned_failure_verifies_the_cleanup_and_a_provisioned_one_does_not(
    tmp_path: Path,
) -> None:
    for name, provisioned, expected in (("c1.db", False, "verified"), ("c2.db", True, "pending")):
        db, path, worker, exec_id, tool = await _env(tmp_path, name)
        _authorized(worker, exec_id)
        stage = Stage.FENCE if provisioned else Stage.PRELAUNCH
        service = FakeService(PipelineOutcome(stage, False, ("x",), provisioned=provisioned))
        handoff = _handoff(db, worker, service, Planner(_plan(tool)))
        try:
            plan, _ = await handoff.precheck(exec_id)
            assert plan is not None
            await handoff.run(exec_id, plan)
            (task,) = _rows(path, "SELECT state FROM execution_cleanup_tasks")
            assert task["state"] == expected  # only the reaper's attestation can verify the rest
        finally:
            await db.dispose()


# -- end to end: a valid real request reaches the shipped reaper and is refused ----------------


class _Paths:
    def __init__(self, name: str, log: list[str]) -> None:
        self.name, self.log = name, log

    async def reserve(self, execution_id: str, _arg: object) -> None:
        self.log.append(f"{self.name}:reserve")

    async def activate(self, execution_id: str) -> None:
        self.log.append(f"{self.name}:activate")

    async def teardown(self, execution_id: str) -> None:
        self.log.append(f"{self.name}:teardown")


@pytest.mark.asyncio
async def test_the_shipped_reaper_refuses_a_real_probe_and_everything_is_torn_down(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, "e2e_refused.db")
    _authorized(worker, exec_id)
    rw = ReaperWorld(tmp_path / "reaper")
    bare = Reaper(
        ledger=rw.ledger,
        signer=rw.signer,
        installation_id=INSTALL,
        boot_id=rw.reaper.boot_id,
        daemon=rw.daemon,
        dirs=rw.dirs,
    )  # fmt: skip  (the shipped default: accepted_classes is empty)
    world = PipelineWorld(tmp_path / "pipeline")
    log: list[str] = []

    async def provision(_signed: Any, _request: Any) -> PrepareResult:
        log.append("provision")
        reply = bare.register_intent(Role.BROKER, intent().model_dump_json(), now_boot_ns=NOW_NS)
        assert not reply.ok
        return PrepareResult(False, reply.reason)

    world.rt.provision = provision  # type: ignore[method-assign]

    class Service:
        async def launch(self, inputs: Any, *, engagement_id: str, base_facts: Any) -> Any:
            pipe = world.pipeline(egress=_Paths("egress", log), llm=_Paths("llm", log))
            return await pipe.run(inputs)

        async def finish(self, *a: Any, **k: Any) -> Any:  # never reached: nothing started
            raise AssertionError("finish must not run for a refused launch")

    plan = dataclasses.replace(_plan(tool), egress=EgressPins("10.0.0.5", 8080))
    supervisor = Supervisor()
    handoff = _handoff(db, worker, Service(), Planner(plan), supervisor)
    try:
        pre, _ = await handoff.precheck(exec_id)
        assert pre is not None
        outcome = await handoff.run(exec_id, pre)
        assert not outcome.launched and outcome.reasons == ("class_not_accepted",)
        assert log[:2] == ["egress:reserve", "provision"]
        assert "egress:teardown" in log and "llm:teardown" in log  # network and model access end
        assert "start" not in world.rt.log and "finished" not in world.rt.log
        assert world.rec.calls == 0 and supervisor.seen == []
        assert not rw.dirs.state  # the reaper created nothing for the refused intent
        (row,) = _rows(path, "SELECT status, cleanup_status FROM assessment_executions")
        assert (row["status"], row["cleanup_status"]) == ("failed", "not_started")  # not stuck
        (task,) = _rows(path, "SELECT state FROM execution_cleanup_tasks")
        assert task["state"] == "verified"  # nothing was created, so nothing is left to clean
    finally:
        await db.dispose()


# -- Emergency Stop ---------------------------------------------------------------------------


class _Stop:
    def __init__(self, log: list[str], state: RealStopState) -> None:
        self.log, self.current = log, state

    async def request_stop(self, reason: str) -> RealStopState:
        self.log.append("reaper:request_stop")
        return self.current

    async def state(self) -> RealStopState:
        return self.current

    async def revoke_credentials(self) -> int:
        self.log.append("reaper:revoke_credentials")
        return 0

    async def reset(self) -> bool:
        return True


class _Revoker:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    async def revoke(self, execution_id: str) -> None:
        self.log.append(f"paths:{execution_id}")


@pytest.mark.asyncio
async def test_emergency_stop_revokes_network_and_model_access_before_the_reaper_latch(
    tmp_path: Path,
) -> None:
    db, _path, worker, exec_id, _tool = await _env(tmp_path, "estop.db")
    log: list[str] = []
    try:
        assert await worker.claim_real(exec_id) is not None  # PREPARING, class real
        stop = _Stop(log, RealStopState("stopping"))
        plane = ControlPlane(
            db_manager=db, registry=WorkRegistry(), coordinator=ToolImportCoordinator(),
            broker=None, session_required=False, real_stop=stop, real_paths=_Revoker(log),
        )  # fmt: skip
        status = await plane.emergency_stop("operator pressed stop")
        assert log.index(f"paths:{exec_id}") < log.index("reaper:request_stop")
        assert log[-1] == "reaper:revoke_credentials"
        # termination is not confirmed: never ``stopped`` while the reaper or the row says otherwise
        assert status.state == "stopping" and status.latched
        assert any(i.kind == "execution" and i.item_id == exec_id for i in status.items)
        stop.current = RealStopState("stopped")
        assert (await plane.status()).state == "stopping"  # the execution is not terminal yet
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_emergency_stop_leaves_other_classes_and_finished_runs_alone(tmp_path: Path) -> None:
    db, path, _worker, _exec_id, _tool = await _env(tmp_path, "estop_scope.db")
    log: list[str] = []
    try:
        # still QUEUED (not in flight): nothing to revoke, and a simulation row is never named
        conn = sqlite3.connect(path)
        conn.execute("UPDATE assessment_executions SET execution_class='simulation'")
        conn.commit()
        conn.close()
        plane = ControlPlane(
            db_manager=db, registry=WorkRegistry(), coordinator=ToolImportCoordinator(),
            broker=None, session_required=False,
            real_stop=_Stop(log, RealStopState("stopped")), real_paths=_Revoker(log),
        )  # fmt: skip
        await plane.emergency_stop("x")
        assert not [e for e in log if e.startswith("paths:")]
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_the_revoker_ends_egress_then_model_access_and_one_failure_does_not_skip_the_other(
    tmp_path: Path,
) -> None:
    log: list[str] = []

    class Boom(_Paths):
        async def teardown(self, execution_id: str) -> None:
            await super().teardown(execution_id)
            raise RuntimeError("boom")

    await RealPathRevoker(_Paths("egress", log), _Paths("llm", log)).revoke("e1")
    assert log == ["egress:teardown", "llm:teardown"]
    log.clear()
    await RealPathRevoker(Boom("egress", log), _Paths("llm", log)).revoke("e1")
    assert log == ["egress:teardown", "llm:teardown"]
    await RealPathRevoker(None, None).revoke("e1")  # nothing configured: nothing to do


# -- mid-run engagement withdrawal --------------------------------------------------------------


@pytest.mark.asyncio
async def test_withdrawing_real_is_refused_while_a_real_run_is_in_flight(tmp_path: Path) -> None:
    db, path, worker, exec_id, _tool = await _env(tmp_path, "withdraw.db")
    try:
        assert await worker.claim_real(exec_id) is not None
        (eng,) = _rows(path, "SELECT engagement_id FROM assessment_executions")
        eid = eng["engagement_id"]
        conn = sqlite3.connect(path)
        conn.execute(
            'UPDATE engagements SET permitted_execution_classes_json=\'["simulation","real"]\''
        )
        conn.commit()
        conn.close()
        async with db.session_factory() as s:
            service = EngagementClassPermissionService(
                s, AuditService(SQLAlchemyAuditRepository(s))
            )
            with pytest.raises(ConflictError) as exc:
                await service.set(eid, ["simulation"], confirm_real_network_actions=False)
            assert exc.value.code == "engagement_has_active_run"
        (stored,) = _rows(path, "SELECT permitted_execution_classes_json AS v FROM engagements")
        assert (
            stored["v"] == '["simulation","real"]'
        )  # the live run keeps what it was launched under
    finally:
        await db.dispose()


# -- HTTPS attestation, read by the hand-off at launch time -------------------------------------


async def _seed_attestation(
    path: Path, db: Any, eid: str, **over: Any
) -> HostnameScopeAttestationModel:
    now = BASE_NOW
    base: dict[str, Any] = {
        "engagement_id": eid,
        "pinned_ip": "10.0.0.5",
        "hostnames_json": ["app.lab.test"],
        "evidence": "ticket 1",
        "attested_by": "owner",
        "valid_from": now - timedelta(days=1),
        "valid_until": now + timedelta(days=1),
        "content_hash": "c" * 64,
        "created_at": now - timedelta(hours=1),
    }
    base.update(over)
    async with db.session_factory() as s:
        row = await SQLAlchemyHostnameAttestationRepository(s).add(
            HostnameScopeAttestationModel(**base)
        )
        s.expunge(row)
    return row


@pytest.mark.parametrize("state", ["missing", "holding", "revoked", "expired", "replaced"])
@pytest.mark.asyncio
async def test_the_handoff_reads_the_attestation_state_and_each_bad_one_denies(
    tmp_path: Path, state: str
) -> None:
    db, path, worker, exec_id, tool = await _env(tmp_path, f"att_{state}.db")
    _authorized(worker, exec_id)
    service = FakeService(PipelineOutcome(Stage.FENCE, False, ("fence_denied",), provisioned=True))
    plan = dataclasses.replace(
        _plan(tool),
        egress=EgressPins("10.0.0.5", 443),
        hostname_scope_basis=HostnameScopeBasis.ATTESTED_DEDICATED_IP,
        https=True,
        hostnames=("app.lab.test",),
    )
    handoff = _handoff(db, worker, service, Planner(plan))
    try:
        (eng,) = _rows(path, "SELECT engagement_id FROM assessment_executions")
        eid = eng["engagement_id"]
        first = None
        if state != "missing":
            first = await _seed_attestation(
                path, db, eid,
                revoked_at=BASE_NOW - timedelta(minutes=1) if state == "revoked" else None,
                valid_until=BASE_NOW - timedelta(seconds=1) if state == "expired"
                else BASE_NOW + timedelta(days=1),
            )  # fmt: skip
        if state == "replaced":
            await _seed_attestation(
                path, db, eid, evidence="renewed", content_hash="d" * 64, created_at=BASE_NOW
            )
        pre, _ = await handoff.precheck(exec_id)
        assert pre is not None
        await handoff.run(exec_id, pre)
        got = service.inputs.ctx.attestation
        from app.domain.hostname_attestation import AttestationExpectation

        if state == "missing":
            assert got is None  # the builder denies a hostname launch without one
            return
        assert got is not None
        expectation = AttestationExpectation(
            engagement_id=eid,
            pinned_ips=("10.0.0.5",),
            hostnames=("app.lab.test",),
            bound_hash=None if first is None else first.content_hash,
        )
        reasons = attestation_reasons(got, expectation, now=BASE_NOW)
        expected = {
            "holding": (),
            "revoked": ("attestation_revoked",),
            "expired": ("attestation_expired",),
            "replaced": ("attestation_changed",),
        }[state]
        assert tuple(reasons) == expected or set(expected) <= set(reasons)
    finally:
        await db.dispose()


# -- a probe-shaped real fence decision against a real database ---------------------------------


@pytest.mark.asyncio
async def test_a_probe_shaped_fence_decision_is_recorded_and_binds_running(tmp_path: Path) -> None:
    db, path, _exec_id, spec = await _real_shaped(tmp_path, "probe_fence.db", flag=1)
    try:
        conn = sqlite3.connect(path)
        # throw-away database only: lift the immutability trigger to give the row the probe's
        # identity, and network mode; every launch trigger stays in place
        for (trigger,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' "
            "AND name IN ('trg_executions_immutable_and_transitions_update')"
        ).fetchall():
            conn.execute(f"DROP TRIGGER {trigger}")
        conn.execute(
            "UPDATE assessment_executions SET tool_id='http-probe', tool_version='1.0.0', "
            "network_mode='internal_only'"
        )
        conn.execute(
            "UPDATE execution_launch_decisions SET adapter_id='http-probe', "
            "adapter_version='1.0.0', network_mode='internal_only'"
        )
        conn.commit()
        conn.close()
        probe = dataclasses.replace(
            spec,
            adapter_id="http-probe",
            adapter_version="1.0.0",
            network_mode=RecordedNetworkMode.INTERNAL_ONLY,
        )
        ref = await SqlFenceRecorder(db.session_factory).record_permitted(
            probe,
            provision_request_hash="b" * 64,
            provision_receipt_hash="r" * 64,
            reaper_intent_ack_id="ack-1",
        )
        (fence,) = _rows(path, "SELECT * FROM execution_launch_decisions WHERE stage='fence'")
        assert fence["outcome"] == "launch_permitted" and fence["adapter_id"] == "http-probe"
        assert fence["id"] == ref.decision_id
        # the trigger that binds RUNNING to a permitted fence decision accepts this shape too
        conn = sqlite3.connect(path)
        conn.execute(
            "UPDATE assessment_executions SET status='running', launch_decision_id=?",
            (ref.decision_id,),
        )
        conn.commit()
        conn.close()
        (state,) = _rows(path, "SELECT status, launch_decision_id AS d FROM assessment_executions")
        assert (state["status"], state["d"]) == ("running", ref.decision_id)
    finally:
        await db.dispose()


# -- what stays closed --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_worker_default_claim_never_selects_real_and_the_gates_stay_closed(
    tmp_path: Path,
) -> None:
    import inspect

    from app.domain.controls_manifest import REAL_REQUIRED_CONTROLS

    db, _path, worker, _exec_id, _tool = await _env(tmp_path, "default_claim.db")
    try:
        assert ELIGIBLE_EXECUTION_CLASSES == frozenset({ExecutionClass.SIMULATION})
        assert await worker.claim_next_queued() is None  # the default claim skips a queued real row
        assert all(REAL_REQUIRED_CONTROLS.values()) and len(REAL_REQUIRED_CONTROLS) == 23
        assert inspect.signature(Reaper.__init__).parameters["accepted_classes"].default == (
            frozenset()
        )
    finally:
        await db.dispose()


# -- the scratch rehearsal driver is not part of the product ------------------------------------

_REPO = Path(__file__).resolve().parents[2]
_SCRATCH_MARKERS = ("scratchpad", "claude-1000", "sessionM", "sessionN", "wp0s-lab")


def test_no_product_module_or_test_fixture_imports_the_scratch_driver() -> None:
    this = Path(__file__).resolve()
    offenders: list[str] = []
    for root in (_REPO / "backend" / "app", _REPO / "backend" / "tests", _REPO / "execution"):
        for source in root.rglob("*.py"):
            if source.resolve() == this:
                continue
            tree = ast.parse(source.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                elif (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"insert", "append"}
                    and "path" in ast.unparse(node.func.value)
                    and node.args
                    and isinstance(node.args[-1], ast.Constant)
                    and isinstance(node.args[-1].value, str)
                ):
                    names = [node.args[-1].value]  # sys.path.insert(0, "...")
                if any(m in n for n in names for m in _SCRATCH_MARKERS) or any(
                    n.split(".")[0] in {"N", "stub", "orchN", "driver"} for n in names
                ):
                    offenders.append(f"{source.relative_to(_REPO)}: {names}")
    assert offenders == []
