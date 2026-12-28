"""The stop state judges this stop's work; an older failure needs an operator (Session D)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.reaper.engine import Role
from app.reaper.ledger import DB_NAME, Ledger
from app.reaper.models import RETRY_BUDGET
from app.reaper_service import operator_retry
from tests.reaper_helpers import EXEC, EXEC2, NOW_NS, World


@pytest.fixture
def w(tmp_path: Path) -> World:
    return World(tmp_path / "ledger")


def exhaust(w: World, execution_id: str = EXEC) -> None:
    """A cleanup that never gets its credentials attested ends ``failed`` (terminal)."""
    w.register(execution_id)
    w.populate(execution_id)
    w.reaper.execution_finished(Role.BACKEND, execution_id)
    for _ in range(RETRY_BUDGET):
        w.reaper.run_cleanup_pass(execution_id, now_ns=NOW_NS)
    assert w.ledger.get_intent(execution_id)["state"] == "failed"  # type: ignore[index]


def test_an_older_failure_does_not_make_this_stop_fail_but_it_is_never_stopped(w: World) -> None:
    exhaust(w, EXEC)
    w.register(EXEC2)
    w.populate(EXEC2)
    reply = w.reaper.stop(Role.BACKEND, 0, "operator")
    assert reply.ok and reply.state == "stopping"  # this stop's own work is still going
    assert reply.data == {"older_failed": [EXEC], "awaiting_credentials": [EXEC2]}
    w.reaper.credentials_revoked(Role.BACKEND, EXEC2)
    assert w.reaper.run_cleanup_pass(EXEC2, now_ns=NOW_NS).state == "verified"
    assert w.reaper.stop_state() == "stop_unconfirmed"  # not "stopped", not "stop_failed"
    assert w.reaper.older_failed() == [EXEC]
    assert w.reaper.reset_latch(Role.BACKEND, backend_stopped=True).reason == "stop_not_complete"


def test_a_failure_during_this_stop_is_still_stop_failed(w: World) -> None:
    w.register()
    w.populate()
    w.daemon.unavailable = True
    reply = w.reaper.stop(Role.BACKEND, 0, "operator")
    assert reply.data == {"awaiting_credentials": [EXEC]}
    for _ in range(RETRY_BUDGET):
        w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS)
    assert w.reaper.stop_state() == "stop_failed" and w.reaper.older_failed() == []


def test_a_retried_row_is_this_stops_work_again_and_the_latch_can_then_reset(w: World) -> None:
    exhaust(w, EXEC)
    w.reaper.stop(Role.BACKEND, 0, "operator")
    assert w.reaper.operator_retry(EXEC, "alice").ok
    assert w.reaper.older_failed() == []  # retried after the latch: counted again
    w.reaper.credentials_revoked(Role.BACKEND, EXEC)
    assert w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).state == "verified"
    assert w.reaper.stop_state() == "stopped"
    assert w.reaper.reset_latch(Role.BACKEND, backend_stopped=True).ok


def test_without_a_latch_there_is_nothing_older(w: World) -> None:
    exhaust(w, EXEC)
    assert w.reaper.older_failed() == []


def test_no_peer_verb_can_retry_a_failed_row() -> None:
    from app.reaper_service import server

    src = Path(server.__file__).read_text()
    assert "operator_retry" not in src and "retry_failed" not in src


# --- the host command ------------------------------------------------------------------------


@pytest.fixture
def state(tmp_path: Path) -> tuple[Path, World]:
    w = World(tmp_path / "ledger")
    exhaust(w, EXEC)
    w.ledger.close()
    return tmp_path / "ledger", w


def test_the_command_shows_by_default_and_changes_nothing(state: tuple[Path, World]) -> None:
    d, _ = state
    out = operator_retry.run(d, EXEC, "alice", apply=False, euid=0)
    assert out.startswith("would retry") and "failed" in out
    assert Ledger.open(d).get_intent(EXEC)["state"] == "failed"  # type: ignore[index]


def test_apply_needs_root_and_a_failed_row(state: tuple[Path, World]) -> None:
    d, _ = state
    with pytest.raises(operator_retry.RetryError, match="only root"):
        operator_retry.run(d, EXEC, "alice", apply=True, euid=1000)
    assert "retry recorded" in operator_retry.run(d, EXEC, "alice", apply=True, euid=0)
    ledger = Ledger.open(d)
    row = ledger.get_intent(EXEC)
    assert row is not None and row["state"] == "pending" and row["reason"] == "operator_retry"
    assert any(k == "operator_retry" and detail == "alice" for _, k, detail in ledger.events(EXEC))
    assert ledger.verify_chain()
    ledger.close()
    with pytest.raises(operator_retry.RetryError, match="only a failed row"):
        operator_retry.run(d, EXEC, "alice", apply=True, euid=0)


@pytest.mark.parametrize(
    ("eid", "operator", "message"),
    [
        ("nope", "alice", "not an execution id"),
        (EXEC, "Alice!", "operator name"),
        (EXEC2, "alice", "unknown execution"),
    ],
)
def test_bad_arguments_are_refused(
    state: tuple[Path, World], eid: str, operator: str, message: str
) -> None:
    d, _ = state
    with pytest.raises(operator_retry.RetryError, match=message):
        operator_retry.run(d, eid, operator, apply=False, euid=0)


def test_the_command_never_creates_a_ledger(tmp_path: Path) -> None:
    with pytest.raises(operator_retry.RetryError, match="never creates"):
        operator_retry.run(tmp_path, EXEC, "alice", apply=False, euid=0)
    assert not (tmp_path / DB_NAME).exists()


def test_main_returns_a_refusal_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = operator_retry.main(
        ["--state-dir", str(tmp_path), "--execution-id", EXEC, "--operator", "alice"]
    )
    assert rc == operator_retry.EX_REFUSED and "refused" in capsys.readouterr().err


def test_stop_and_status_name_the_open_intents_still_waiting_for_credentials(w: World) -> None:
    w.register(EXEC)
    w.populate(EXEC)
    w.register(EXEC2)
    w.populate(EXEC2)
    w.reaper.credentials_revoked(Role.BACKEND, EXEC2)  # this one already said so
    reply = w.reaper.stop(Role.BACKEND, 0, "operator")
    assert reply.data == {"awaiting_credentials": [EXEC]}
    status = w.reaper.status(Role.BACKEND)
    assert status.data is not None and status.data["awaiting_credentials"] == [EXEC]
    w.reaper.credentials_revoked(Role.BACKEND, EXEC)
    status = w.reaper.status(Role.BACKEND)
    assert status.data is not None and "awaiting_credentials" not in status.data


def test_a_stop_that_is_told_the_credentials_are_revoked_does_not_end_failed(w: World) -> None:
    w.register(EXEC)
    w.populate(EXEC)
    w.reaper.stop(Role.BACKEND, 0, "operator")
    for _ in range(RETRY_BUDGET - 1):
        w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS)
    assert w.reaper.stop_state() == "stopping"  # waiting on the backend's statement
    w.reaper.credentials_revoked(Role.BACKEND, EXEC)
    assert w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).state == "verified"
    assert w.reaper.stop_state() == "stopped"
