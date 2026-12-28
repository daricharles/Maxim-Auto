"""Fetching and projecting the reaper's cleanup attestation (ADR-017 §7, ADR-020 §22.9).

The loop is host-free (a fake source and projector); the projection itself is the real writer over a
temporary database, so a forged, foreign or premature attestation is shown to leave ``pending``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from app.creation_broker.signing import RecordSigner, SignedRecord
from app.reaper.models import SIGNING_DOMAIN
from app.services.real_launch.attestation_fetch import (
    AttestOutcome,
    CleanupAttester,
    sql_projector,
)
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.pipeline import FinishOutcome
from app.services.real_launch.projection import ProjectionResult
from app.services.real_launch.reaper_client import ReaperReply
from tests.test_real_launch_supervisor import (
    EXEC,
    Finisher,
    Observer,
    Recorder,
    _go,
    _harvest,
    _supervisor,
)
from tests.test_reaper_projection import EPOCH, INSTALL, Rig, _rig

SIGNED = SignedRecord(record_json="{}", signature="AA==")


class Source:
    """Replies in order (the last one repeats); an Exception item is raised."""

    def __init__(self, *items: ReaperReply | Exception) -> None:
        self.items, self.calls = list(items), 0

    def get_attestation(self, execution_id: str) -> ReaperReply:
        self.calls += 1
        item = self.items.pop(0) if len(self.items) > 1 else self.items[0]
        if isinstance(item, Exception):
            raise item
        return item


def has(att: SignedRecord | None = SIGNED) -> ReaperReply:
    return ReaperReply(True, None, "pending", att)


class Projector:
    def __init__(self, *results: ProjectionResult) -> None:
        self.results, self.calls = list(results), 0

    async def __call__(self, signed: SignedRecord) -> ProjectionResult:
        self.calls += 1
        return self.results.pop(0) if len(self.results) > 1 else self.results[0]


def attester(source: Source, projector: Projector, **over: Any) -> CleanupAttester:
    clock = iter(range(0, 10_000))

    async def no_sleep(_s: float) -> None:
        return None

    return CleanupAttester(
        source=source,
        projector=projector,
        sleep=no_sleep,
        monotonic=lambda: float(next(clock)),
        **over,
    )


def applied(state: str) -> ProjectionResult:
    return ProjectionResult(True, "projected", state)


# -- the loop ------------------------------------------------------------------------------------


async def test_a_verified_attestation_is_the_only_way_to_a_verified_outcome() -> None:
    src, proj = Source(has()), Projector(applied("verified"))
    out = await attester(src, proj).attest(EXEC)
    assert out == AttestOutcome("verified", ()) and out.verified
    assert (src.calls, proj.calls) == (1, 1)


async def test_a_pending_attestation_is_polled_until_it_turns_verified() -> None:
    src, proj = (
        Source(has()),
        Projector(applied("pending"), applied("pending"), applied("verified")),
    )
    out = await attester(src, proj).attest(EXEC)
    assert out.verified and proj.calls == 3


async def test_the_wait_is_bounded_and_a_still_pending_cleanup_stays_unverified() -> None:
    out = await attester(Source(has()), Projector(applied("pending")), max_wait_seconds=5).attest(
        EXEC
    )
    assert out == AttestOutcome("pending", ("attestation_wait_timeout",)) and not out.verified


@pytest.mark.parametrize("final", ["failed", "ownership_unknown"])
async def test_a_failed_cleanup_is_final_reported_and_never_verified(final: str) -> None:
    src = Source(has())
    out = await attester(src, Projector(applied(final))).attest(EXEC)
    assert out == AttestOutcome(final, (f"cleanup_{final}",)) and not out.verified
    assert src.calls == 1  # an operator's problem, not something to poll


async def test_a_refusal_changes_nothing_and_stops() -> None:
    out = await attester(
        Source(ReaperReply(False, "unknown_execution")), Projector(applied("verified"))
    ).attest(EXEC)
    assert out == AttestOutcome(None, ("attestation_refused:unknown_execution",))


async def test_a_reply_without_an_attestation_is_not_a_verdict() -> None:
    proj = Projector(applied("verified"))
    out = await attester(Source(has(None)), proj).attest(EXEC)
    assert out == AttestOutcome(None, ("attestation_missing",)) and proj.calls == 0


@pytest.mark.parametrize("why", ["signature_invalid", "epoch_mismatch", "execution_not_finished"])
async def test_a_rejected_attestation_stops_the_loop_with_the_projections_reason(why: str) -> None:
    src = Source(has())
    out = await attester(src, Projector(ProjectionResult(False, why))).attest(EXEC)
    assert out == AttestOutcome(None, (f"attestation_rejected:{why}",)) and src.calls == 1


async def test_an_attestation_that_is_not_newer_is_waited_out_not_trusted() -> None:
    proj = Projector(applied("pending"), ProjectionResult(False, "seq_not_increasing"))
    out = await attester(Source(has()), proj, max_wait_seconds=4).attest(EXEC)
    assert out == AttestOutcome("pending", ("attestation_wait_timeout",)) and proj.calls > 2


async def test_an_unreachable_reaper_is_retried_a_bounded_number_of_times() -> None:
    src = Source(ClientUnavailable("down"))
    out = await attester(src, Projector(applied("verified")), max_unavailable=3).attest(EXEC)
    assert out == AttestOutcome(None, ("attestation_source_unavailable",)) and src.calls == 3


async def test_a_transient_outage_recovers() -> None:
    src = Source(ClientUnavailable("blip"), has())
    assert (await attester(src, Projector(applied("verified"))).attest(EXEC)).verified


# -- the real projection -------------------------------------------------------------------------


@pytest_asyncio.fixture
async def rig(tmp_path: Path) -> AsyncIterator[Rig]:
    async for r in _rig(tmp_path, finished=True, runtime="rootless"):
        yield r


@pytest_asyncio.fixture
async def unfinished(tmp_path: Path) -> AsyncIterator[Rig]:
    (tmp_path / "u").mkdir()
    async for r in _rig(tmp_path / "u", finished=False, runtime="rootless"):
        yield r


async def _no_sleep(_s: float) -> None:
    return None


def real(r: Rig, source: Source) -> CleanupAttester:
    clock = iter(range(0, 10_000))
    return CleanupAttester(
        source=source,
        projector=sql_projector(
            r.db.session_factory, verifier=r.verifier, installation_id=INSTALL, ledger_epoch=EPOCH
        ),
        sleep=_no_sleep,
        monotonic=lambda: float(next(clock)),
    )


async def test_pending_then_verified_attestations_move_the_task_to_verified(rig: Rig) -> None:
    source = Source(
        has(rig.sign()),
        has(rig.sign(state="verified", reason="all_classes_clean", attestation_seq=2)),
    )
    out = await real(rig, source).attest(rig.exec_id)
    assert out.verified and await rig.task_state() == "verified" and await rig.rows() == 2


async def test_an_attestation_signed_by_another_key_leaves_the_cleanup_pending(rig: Rig) -> None:
    forged = rig.sign(
        RecordSigner.generate(SIGNING_DOMAIN),
        state="verified",
        reason="all_classes_clean",
        attestation_seq=1,
    )
    out = await real(rig, Source(has(forged))).attest(rig.exec_id)
    assert out == AttestOutcome(None, ("attestation_rejected:signature_invalid",))
    assert await rig.task_state() == "pending" and await rig.rows() == 0


async def test_a_verified_claim_for_a_run_that_has_not_finished_is_refused(
    unfinished: Rig,
) -> None:
    claim = unfinished.sign(state="verified", reason="all_classes_clean")
    out = await real(unfinished, Source(has(claim))).attest(unfinished.exec_id)
    assert out == AttestOutcome(None, ("attestation_rejected:execution_not_finished",))
    assert await unfinished.task_state() == "pending"


async def test_a_verified_claim_without_witnesses_for_every_class_is_refused(rig: Rig) -> None:
    from tests.test_reaper_projection import witnesses

    claim = rig.sign(state="verified", reason="all_classes_clean", witnesses=witnesses(False))
    out = await real(rig, Source(has(claim))).attest(rig.exec_id)
    assert out.state is None and out.reasons == ("attestation_rejected:verified_unwitnessed",)
    assert await rig.task_state() == "pending"


async def test_an_attestation_for_another_installation_or_epoch_is_refused(rig: Rig) -> None:
    for over, why in (
        ({"installation_id": "other"}, "installation_mismatch"),
        ({"ledger_epoch": "other-epoch"}, "epoch_mismatch"),
    ):
        out = await real(rig, Source(has(rig.sign(**over)))).attest(rig.exec_id)
        assert out.reasons == (f"attestation_rejected:{why}",)
    assert await rig.task_state() == "pending"


# -- the supervisor hook -------------------------------------------------------------------------


class Attest:
    def __init__(self, error: Exception | None = None) -> None:
        self.calls: list[str] = []
        self.error = error

    async def __call__(self, execution_id: str) -> object:
        self.calls.append(execution_id)
        if self.error:
            raise self.error
        return AttestOutcome("verified")


async def test_the_supervisor_attests_only_after_the_cleanup_was_requested(tmp_path: Path) -> None:
    hook = Attest()
    fin = Finisher(FinishOutcome(True, (), True, _harvest(tmp_path)))
    await _go(_supervisor(tmp_path, Observer("exited"), fin, Recorder(), attest=hook))
    assert hook.calls == [EXEC]


async def test_no_attestation_is_awaited_when_no_cleanup_was_requested(tmp_path: Path) -> None:
    hook = Attest()
    fin = Finisher(FinishOutcome(True, (), False, _harvest(tmp_path)))
    await _go(_supervisor(tmp_path, Observer("exited"), fin, Recorder(), attest=hook))
    assert hook.calls == []
    unconfirmed = Attest()
    await _go(
        _supervisor(
            tmp_path,
            Observer("running"),
            Finisher(FinishOutcome(False)),
            Recorder(),
            attest=unconfirmed,
            max_wait_seconds=0.0,
        )
    )
    assert unconfirmed.calls == []


async def test_a_failing_attestation_hook_never_changes_the_recorded_run(tmp_path: Path) -> None:
    hook, rec = Attest(RuntimeError("boom")), Recorder()
    fin = Finisher(FinishOutcome(True, (), True, _harvest(tmp_path)))
    await _go(_supervisor(tmp_path, Observer("exited"), fin, rec, attest=hook))
    assert hook.calls == [EXEC] and len(rec.completed) == 1 and rec.failed == []


async def test_a_wait_that_ends_while_the_reaper_is_unreachable_says_so() -> None:
    out = await attester(
        Source(ClientUnavailable("down")), Projector(applied("verified")), max_wait_seconds=0
    ).attest(EXEC)
    assert out == AttestOutcome(None, ("attestation_source_unavailable",))
