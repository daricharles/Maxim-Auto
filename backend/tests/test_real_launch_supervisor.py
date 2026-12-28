"""The run supervisor, the reaper ``scan_state`` verb and the worker's real-run recording."""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from app.domain.scanners import FindingSeverity, ParsedScannerFinding, ParsedScannerOutput
from app.reaper.engine import Role
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.harvest import HarvestResult
from app.services.real_launch.pipeline import FinishOutcome, PipelineOutcome, Stage
from app.services.real_launch.supervisor import HarvestingSupervisor, Interpreted
from tests.reaper_helpers import EXEC, World, res

# -- the reaper verb ---------------------------------------------------------------------------


@pytest.fixture
def w(tmp_path: Path) -> World:
    return World(tmp_path / "ledger")


def _put(w: World, *running: bool | None) -> None:
    for i, state in enumerate(running, start=1):
        w.daemon.resources[res(i).id] = replace(res(i), running=state)


def test_scan_state_reports_exited_only_when_every_container_says_not_running(w: World) -> None:
    assert w.register().ok
    _put(w, False, False)
    reply = w.reaper.scan_state(Role.BACKEND, EXEC)
    assert reply.ok and reply.data == {"state": "exited", "containers": 2}


def test_scan_state_is_running_when_any_container_runs(w: World) -> None:
    assert w.register().ok
    _put(w, False, True)
    assert w.reaper.scan_state(Role.BACKEND, EXEC).data == {"state": "running", "containers": 2}


@pytest.mark.parametrize("states", [(), (None,), (False, None)])
def test_scan_state_never_confirms_a_stop_it_cannot_see(w: World, states: tuple[Any, ...]) -> None:
    assert w.register().ok
    _put(w, *states)
    reply = w.reaper.scan_state(Role.BACKEND, EXEC)
    assert reply.ok and reply.data is not None and reply.data["state"] == "unknown"


def test_scan_state_ignores_networks_and_other_executions(w: World) -> None:
    assert w.register().ok
    net = replace(res(5, "network"), running=False)
    w.daemon.resources[net.id] = net
    assert w.reaper.scan_state(Role.BACKEND, EXEC).data == {"state": "unknown", "containers": 0}


def test_scan_state_is_backend_only_and_refuses_unknown_or_closed_executions(w: World) -> None:
    assert w.reaper.scan_state(Role.BACKEND, EXEC).reason == "unknown_execution"
    assert w.register().ok
    assert w.reaper.scan_state(Role.BROKER, EXEC).reason == "method_not_permitted"
    w.daemon.unavailable = True
    assert w.reaper.scan_state(Role.BACKEND, EXEC).reason == "port_unavailable"


# -- the supervisor ----------------------------------------------------------------------------

STARTED = PipelineOutcome(Stage.STARTED, True, provisioned=True, started_ids=("c",))
PARSED = ParsedScannerOutput(
    "http-probe",
    "1.0.0",
    False,
    (
        ParsedScannerFinding(
            "k",
            "t",
            "d",
            FindingSeverity.INFO,
            "http://127.0.0.1:9",
            False,
            {"verification": "unverified"},
        ),
    ),
    "s",
)


class Observer:
    def __init__(self, *states: str | Exception) -> None:
        self.states, self.calls = list(states), 0

    def scan_state(self, execution_id: str) -> str:
        self.calls += 1
        item = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        if isinstance(item, Exception):
            raise item
        return item


class Finisher:
    def __init__(self, outcome: FinishOutcome | Exception) -> None:
        self.outcome, self.calls = outcome, []  # type: ignore[var-annotated]

    async def finish(
        self, execution_id: str, *, scan_stopped: bool, destination: Path | None
    ) -> Any:
        self.calls.append((execution_id, scan_stopped, destination))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class Recorder:
    def __init__(self, completes: bool = True) -> None:
        self.completed: list[Any] = []
        self.failed: list[Any] = []
        self.completes = completes

    async def complete_real_run(self, execution_id: str, *, parsed: Any, raw: bytes) -> Any:
        self.completed.append((execution_id, parsed, raw))
        return object() if self.completes else None

    async def fail_real_run(
        self, execution_id: str, *, reason: str, reason_codes: list[str]
    ) -> Any:
        self.failed.append((execution_id, reason, reason_codes))
        return object()


def _harvest(tmp_path: Path) -> HarvestResult:
    return HarvestResult(tmp_path / "h", (("results.jsonl", 1, "0" * 64),), ())


def _supervisor(
    tmp_path: Path, observer: Observer, finisher: Finisher, recorder: Recorder,
    interpreted: Interpreted | None = None, **over: Any,
) -> HarvestingSupervisor:  # fmt: skip
    async def no_sleep(_s: float) -> None:
        return None

    return HarvestingSupervisor(
        observer=observer,
        finisher=finisher,
        recorder=recorder,
        interpret=lambda _e, _h: interpreted or Interpreted(PARSED, b"raw\n"),
        harvest_root=tmp_path / "root",
        sleep=no_sleep,
        **over,
    )


async def _go(sup: HarvestingSupervisor) -> None:
    await sup.supervise(EXEC, STARTED)
    await sup.drain()


async def test_an_exited_scan_is_harvested_then_recorded_as_completed(tmp_path: Path) -> None:
    obs, fin, rec = (
        Observer("running", "running", "exited"),
        Finisher(FinishOutcome(True, (), True, _harvest(tmp_path))),
        Recorder(),
    )
    await _go(_supervisor(tmp_path, obs, fin, rec))
    assert obs.calls == 3
    assert fin.calls == [(EXEC, True, tmp_path / "root" / EXEC)]  # a NEW directory per run
    assert rec.completed == [(EXEC, PARSED, b"raw\n")] and rec.failed == []


async def test_finish_is_never_called_before_the_reaper_says_exited(tmp_path: Path) -> None:
    obs, fin, rec = Observer("running"), Finisher(FinishOutcome(False)), Recorder()
    sup = _supervisor(tmp_path, obs, fin, rec, max_wait_seconds=0.0)
    await _go(sup)
    assert fin.calls == [] and rec.completed == []
    ((_, _, codes),) = rec.failed
    assert codes == ["scan_wait_timeout", "cleanup_pending"]


@pytest.mark.parametrize("state", ["unknown", "running"])
async def test_an_unconfirmed_stop_is_never_treated_as_a_stop(tmp_path: Path, state: str) -> None:
    fin = Finisher(FinishOutcome(False))
    await _go(_supervisor(tmp_path, Observer(state), fin, Recorder(), max_wait_seconds=0.0))
    assert fin.calls == []


async def test_a_reaper_that_cannot_be_asked_fails_the_run_without_claiming_a_stop(
    tmp_path: Path,
) -> None:
    fin, rec = Finisher(FinishOutcome(False)), Recorder()
    sup = _supervisor(tmp_path, Observer(ClientUnavailable("down")), fin, rec,
                      max_observer_failures=3)  # fmt: skip
    await _go(sup)
    assert fin.calls == []
    assert rec.failed[0][2] == ["scan_state_unavailable", "cleanup_pending"]


async def test_a_failed_harvest_or_refused_cleanup_fails_the_run_with_the_reasons(
    tmp_path: Path,
) -> None:
    fin = Finisher(FinishOutcome(False, ("harvest_manifest_malformed", "cleanup_request_failed")))
    rec = Recorder()
    await _go(_supervisor(tmp_path, Observer("exited"), fin, rec))
    assert rec.completed == []
    assert rec.failed[0][2] == [
        "harvest_manifest_malformed", "cleanup_request_failed", "no_harvest", "cleanup_pending",
    ]  # fmt: skip


async def test_an_interpreter_rejection_fails_the_run_and_keeps_its_codes(tmp_path: Path) -> None:
    fin = Finisher(FinishOutcome(True, (), True, _harvest(tmp_path)))
    rec = Recorder()
    bad = Interpreted(None, b"x", ("line_not_json",))
    await _go(_supervisor(tmp_path, Observer("exited"), fin, rec, bad))
    assert rec.completed == [] and rec.failed[0][2] == ["line_not_json"]


async def test_valid_output_is_kept_when_the_cleanup_request_was_refused(
    tmp_path: Path,
) -> None:
    fin = Finisher(FinishOutcome(True, ("cleanup_request_refused",), False, _harvest(tmp_path)))
    rec = Recorder()
    await _go(_supervisor(tmp_path, Observer("exited"), fin, rec))
    assert (
        rec.failed == [] and len(rec.completed) == 1
    )  # valid output is kept; cleanup stays pending


async def test_an_unexpected_error_fails_the_run_instead_of_vanishing(tmp_path: Path) -> None:
    rec = Recorder()
    await _go(_supervisor(tmp_path, Observer("exited"), Finisher(RuntimeError("boom")), rec))
    assert rec.failed[0][2] == ["supervisor_error"] and "boom" not in repr(rec.failed)


async def test_a_cancelled_row_is_left_alone(tmp_path: Path) -> None:
    fin = Finisher(FinishOutcome(True, (), True, _harvest(tmp_path)))
    rec = Recorder(completes=False)
    await _go(_supervisor(tmp_path, Observer("exited"), fin, rec))
    assert rec.failed == []


def test_the_supervisor_reports_itself_available() -> None:
    sup = HarvestingSupervisor(
        Observer("exited"),
        Finisher(FinishOutcome(False)),
        Recorder(),
        lambda _e, _h: Interpreted(None, b""),
        Path("/x"),
    )
    assert sup.available is True


# -- the reaper client method ------------------------------------------------------------------


def test_the_client_accepts_only_the_three_states() -> None:
    from app.services.real_launch.reaper_client import ReaperBackendClient

    client = ReaperBackendClient.__new__(ReaperBackendClient)
    for good in ("running", "exited", "unknown"):
        client._raw = lambda _g=good, **_k: {"ok": True, "data": {"state": _g}}  # type: ignore[method-assign]
        assert client.scan_state(EXEC) == good
    for bad in ({"ok": True, "data": {"state": "gone"}}, {"ok": False, "reason": "x"},
                {"ok": True, "data": None}):  # fmt: skip
        client._raw = lambda _b=bad, **_k: _b  # type: ignore[method-assign]
        with pytest.raises(ClientUnavailable):
            client.scan_state(EXEC)


# -- the worker records a real run ---------------------------------------------------------------


async def _running_env(tmp_path: Path, name: str, *, running: bool = True) -> Any:
    from app.services.evidence_store import LocalEvidenceStore
    from tests.test_launch_decisions_stage3 import _db_file
    from tests.test_real_launch_handoff import _env

    db, path, worker, exec_id, _tool = await _env(tmp_path, name)
    worker._evidence_store = LocalEvidenceStore(tmp_path / "evidence")
    assert await worker.claim_real(exec_id) is not None
    if running:
        conn = sqlite3.connect(_db_file(tmp_path, name))
        conn.execute("DROP TRIGGER trg_executions_launch_binding_update")  # scratch DB only
        conn.execute("UPDATE assessment_executions SET status='running', cleanup_status='pending'")
        conn.commit()
        conn.close()
    return db, path, worker, exec_id


def _q(path: Path, sql: str) -> list[sqlite3.Row]:
    from tests.test_launch_decisions_stage3 import _rows

    return _rows(path, sql)


async def test_a_clean_real_run_completes_with_raw_evidence_unverified_findings_and_pending_cleanup(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id = await _running_env(tmp_path, "ok.db")
    try:
        done = await worker.complete_real_run(exec_id, parsed=PARSED, raw=b'{"raw":1}\n')
        assert done is not None and done.status.value == "completed"
        (row,) = _q(path, "SELECT status, cleanup_status FROM assessment_executions")
        assert (row["status"], row["cleanup_status"]) == ("completed", "pending")
        (ev,) = _q(path, "SELECT artifact_kind, size_bytes FROM execution_evidence")
        assert ev["artifact_kind"] == "structured_output" and ev["size_bytes"] == 10
        (finding,) = _q(
            path, "SELECT severity, is_simulated, affected_asset FROM execution_findings"
        )
        assert (finding["severity"], finding["is_simulated"]) == ("info", 0)
        assert any(
            r["event_type"] == "execution.completed"
            for r in _q(path, "SELECT event_type FROM audit_events")
        )
    finally:
        await db.dispose()


async def test_recording_a_run_that_is_no_longer_running_changes_nothing(tmp_path: Path) -> None:
    db, path, worker, exec_id = await _running_env(tmp_path, "gone.db", running=False)
    try:
        assert await worker.complete_real_run(exec_id, parsed=PARSED, raw=b"x\n") is None
        assert _q(path, "SELECT 1 FROM execution_findings") == []
    finally:
        await db.dispose()


async def test_a_rejected_real_run_fails_with_reason_codes_and_pending_cleanup(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id = await _running_env(tmp_path, "fail.db")
    try:
        failed = await worker.fail_real_run(
            exec_id, reason="The scan output was not accepted.", reason_codes=["line_not_json"]
        )
        assert failed.status.value == "failed"
        (row,) = _q(path, "SELECT status, cleanup_status FROM assessment_executions")
        assert (row["status"], row["cleanup_status"]) == ("failed", "pending")
        assert _q(path, "SELECT 1 FROM execution_findings") == []
    finally:
        await db.dispose()


def test_scan_state_is_unknown_for_a_container_that_never_started(w: World) -> None:
    """A created-never-started container (running is None) is never a confirmed stop."""
    assert w.register().ok
    w.daemon.resources[res(1).id] = replace(res(1), running=None)
    reply = w.reaper.scan_state(Role.BACKEND, EXEC)
    assert reply.ok and reply.data == {"state": "unknown", "containers": 1}
