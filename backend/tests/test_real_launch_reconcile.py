"""Restart reconciliation of finished ``real`` runs (ADR-020 §22.16). Temporary databases only."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import pytest_asyncio

from app.creation_broker.signing import RecordSigner
from app.domain.execution_classification import ExecutionClass
from app.reaper.models import SIGNING_DOMAIN
from app.services.cleanup_ledger import RoutedCleanupVerifier
from app.services.real_launch.attestation_fetch import CleanupAttester, sql_projector
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.reaper_client import ReaperReply
from app.services.real_launch.reconcile import RealRunReconciler
from tests.test_migration_0021_execution_classification import (
    _clone_execution,
    _connect,
    _head_with_execution,
)
from tests.test_real_launch_attestation_fetch import Source, has
from tests.test_reaper_projection import EPOCH, INSTALL, Rig

VERIFIED = {"state": "verified", "reason": "all_classes_clean"}


class Reaper:
    """The reaper verbs the reconciler uses; every call is recorded."""

    def __init__(
        self,
        scan: str | Exception = "exited",
        revoke: ReaperReply | None = None,
        finish: ReaperReply | None = None,
    ) -> None:
        self.scan = scan
        self.replies = {
            "credentials_revoked": revoke or ReaperReply(True, None),
            "execution_finished": finish or ReaperReply(True, None),
        }
        self.calls: list[str] = []

    def scan_state(self, execution_id: str) -> str:
        self.calls.append("scan_state")
        if isinstance(self.scan, Exception):
            raise self.scan
        return self.scan

    def credentials_revoked(self, execution_id: str) -> ReaperReply:
        self.calls.append("credentials_revoked")
        return self.replies["credentials_revoked"]

    def execution_finished(self, execution_id: str) -> ReaperReply:
        self.calls.append("execution_finished")
        return self.replies["execution_finished"]


@pytest_asyncio.fixture
async def rig(tmp_path: Path) -> AsyncIterator[tuple[Rig, str]]:
    """A finished ``real`` run with a pending rootless cleanup, plus a simulation run alongside."""
    from app.db.session import DatabaseManager

    path, sim_id = await _head_with_execution(tmp_path)
    conn = _connect(path)
    try:
        real_id = _clone_execution(
            conn, sim_id, execution_class="real", network_mode="internal_only"
        )
        for eid in (sim_id, real_id):
            conn.execute(
                "INSERT INTO execution_cleanup_tasks "
                "(execution_id, runtime_kind, state, attempts, created_at, updated_at) "
                "VALUES (?, 'rootless', 'pending', 0, "
                "'2026-12-25 00:00:00', '2026-12-25 00:00:00')",
                (eid,),
            )
        conn.commit()
    finally:
        conn.close()
    db = DatabaseManager(f"sqlite+aiosqlite:///{path}")
    try:
        yield Rig(db, path, real_id), sim_id
    finally:
        await db.dispose()


async def _no_sleep(_s: float) -> None:
    return None


def reconciler(r: Rig, source: Source, reaper: Reaper) -> RealRunReconciler:
    clock = iter(range(0, 100_000))
    attester = CleanupAttester(
        source=source,
        projector=sql_projector(
            r.db.session_factory, verifier=r.verifier, installation_id=INSTALL, ledger_epoch=EPOCH
        ),
        sleep=_no_sleep,
        monotonic=lambda: float(next(clock)),
        max_wait_seconds=10,
    )
    return RealRunReconciler(r.db.session_factory, reaper, attester)


async def test_only_finished_real_runs_with_an_unverified_rootless_cleanup_are_considered(
    rig: tuple[Rig, str],
) -> None:
    r, sim_id = rig
    rec = reconciler(r, Source(has(r.sign())), Reaper())
    assert await rec.pending_ids() == [r.exec_id] and sim_id != r.exec_id


async def test_an_attestation_the_reaper_already_holds_is_recorded_without_touching_it(
    rig: tuple[Rig, str],
) -> None:
    r, _ = rig
    reaper = Reaper()
    source = Source(has(r.sign(**VERIFIED)))
    (item,) = await reconciler(r, source, reaper).reconcile_once()
    assert (item.state, item.reasons) == ("verified", ())
    assert await r.task_state() == "verified" and reaper.calls == []
    assert await reconciler(r, source, reaper).pending_ids() == []  # settled: not looked at again


async def test_a_stopped_scan_gets_its_credentials_revoked_and_cleanup_requested_then_verifies(
    rig: tuple[Rig, str],
) -> None:
    r, _ = rig
    reaper = Reaper("exited")
    source = Source(has(r.sign()), has(r.sign(attestation_seq=2, **VERIFIED)))
    (item,) = await reconciler(r, source, reaper).reconcile_once()
    assert item.state == "verified"
    assert reaper.calls == ["scan_state", "credentials_revoked", "execution_finished"]
    assert await r.task_state() == "verified"


@pytest.mark.parametrize("scan", ["running", "unknown"])
async def test_a_scan_nobody_confirmed_stopped_is_never_cleaned_up_on_a_guess(
    rig: tuple[Rig, str], scan: str
) -> None:
    r, _ = rig
    reaper = Reaper(scan)
    (item,) = await reconciler(r, Source(has(r.sign())), reaper).reconcile_once()
    assert item.reasons == (f"scan_{scan}",) and reaper.calls == ["scan_state"]
    assert await r.task_state() == "pending"


async def test_a_refused_revocation_stops_before_any_cleanup_request(rig: tuple[Rig, str]) -> None:
    r, _ = rig
    reaper = Reaper(revoke=ReaperReply(False, "unknown_execution"))
    (item,) = await reconciler(r, Source(has(r.sign())), reaper).reconcile_once()
    assert item.reasons == ("credentials_revocation_refused",)
    assert reaper.calls == ["scan_state", "credentials_revoked"]


async def test_a_refused_cleanup_request_is_reported_and_leaves_the_cleanup_pending(
    rig: tuple[Rig, str],
) -> None:
    r, _ = rig
    reaper = Reaper(finish=ReaperReply(False, "unknown_execution"))
    (item,) = await reconciler(r, Source(has(r.sign())), reaper).reconcile_once()
    assert item.reasons == ("cleanup_request_refused",) and await r.task_state() == "pending"


async def test_a_reaper_that_cannot_be_reached_changes_nothing(rig: tuple[Rig, str]) -> None:
    r, _ = rig
    (down,) = await reconciler(r, Source(ClientUnavailable("down")), Reaper()).reconcile_once()
    assert down.reasons == ("reaper_unavailable",)
    (scan,) = await reconciler(
        r, Source(has(r.sign())), Reaper(ClientUnavailable("down"))
    ).reconcile_once()
    assert scan.reasons == ("reaper_unavailable",) and await r.task_state() == "pending"


async def test_a_reaper_with_no_record_of_the_run_is_reported_for_an_operator(
    rig: tuple[Rig, str],
) -> None:
    r, _ = rig
    reaper = Reaper()
    source = Source(ReaperReply(False, "unknown_execution"))
    (item,) = await reconciler(r, source, reaper).reconcile_once()
    assert item.reasons == ("reaper_has_no_record",) and reaper.calls == []
    assert await r.task_state() == "pending"


async def test_a_failed_cleanup_is_reported_and_never_marked_verified(rig: tuple[Rig, str]) -> None:
    r, _ = rig
    reaper = Reaper()
    source = Source(has(r.sign(state="failed", reason="retry_budget_exhausted")))
    (item,) = await reconciler(r, source, reaper).reconcile_once()
    assert item.state == "failed" and item.reasons == ("cleanup_failed",)
    assert reaper.calls == [] and await r.task_state() == "failed"


async def test_a_forged_attestation_cannot_verify_even_after_a_real_cleanup_request(
    rig: tuple[Rig, str],
) -> None:
    r, _ = rig
    forged = r.sign(RecordSigner.generate(SIGNING_DOMAIN), **VERIFIED)
    reaper = Reaper()
    (item,) = await reconciler(r, Source(has(forged)), reaper).reconcile_once()
    assert item.state is None and await r.task_state() == "pending"
    assert "attestation_rejected:signature_invalid" in item.reasons


async def test_an_unexpected_error_is_contained_per_run(rig: tuple[Rig, str]) -> None:
    r, _ = rig

    class Boom(Reaper):
        def scan_state(self, execution_id: str) -> str:
            raise RuntimeError("boom")

    (item,) = await reconciler(r, Source(has(r.sign())), Boom()).reconcile_once()
    assert item.reasons == ("reconcile_error",)


async def test_the_loop_waits_for_the_heartbeat_and_stops_on_request(rig: tuple[Rig, str]) -> None:
    r, _ = rig
    reaper = Reaper()
    rec = reconciler(r, Source(has(r.sign(**VERIFIED))), reaper)
    rec.interval = 0.01
    stop, ready = asyncio.Event(), {"up": False}
    task = asyncio.create_task(rec.run(stop, lambda: ready["up"]))
    await asyncio.sleep(0.05)
    assert await r.task_state() == "pending"  # no heartbeat: nothing was asked
    ready["up"] = True
    for _ in range(100):
        if await r.task_state() == "verified":
            break
        await asyncio.sleep(0.02)
    stop.set()
    await asyncio.wait_for(task, 2)
    assert await r.task_state() == "verified"


# -- the Docker verifier no longer answers for a ``real`` run ----------------------------------


async def test_the_docker_verifier_never_decides_the_cleanup_of_a_real_run() -> None:
    def runtime_for(_kind: Any) -> Any:
        raise AssertionError("a real run's cleanup must not consult a daemon")

    class NoDb:
        def session_factory(self) -> Any:
            raise AssertionError("nothing may be recorded")

    verifier = RoutedCleanupVerifier(
        runtime_for=runtime_for,
        db_manager=NoDb(),  # type: ignore[arg-type]
        broker=None,
        work_dir=None,
        now_fn=lambda: datetime(2026, 12, 25, tzinfo=UTC),
    )
    record = SimpleNamespace(
        id="11111111-1111-4111-8111-111111111111",
        runtime_kind="rootless",
        execution_class=ExecutionClass.REAL,
    )
    receipt = await verifier.verify_cleanup(record)  # type: ignore[arg-type]
    assert receipt.cleanup_status.value != "verified"
    assert "reaper" in (receipt.summary or "").lower()
