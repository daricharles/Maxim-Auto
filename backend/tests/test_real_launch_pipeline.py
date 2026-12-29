"""The fenced launch pipeline: ordering, fail-closed stops and cleanup. Fakes only; no host."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.records import ProvisionRecord
from app.creation_broker.signing import RecordVerifier, SignedRecord
from app.domain.launch_decision import R_CONTROLS_UNMET, R_REAL_NOT_SUPPORTED, FenceFacts
from app.services.real_launch.broker_client import PrepareResult, StartResult
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.coordinator import (
    PrelaunchReport,
    RealLaunchCoordinator,
    RealLaunchFacts,
)
from app.services.real_launch.fence import RealFenceFacts, RealFenceReport
from app.services.real_launch.final_spec import (
    EntryEvidence,
    HostBinding,
    derive_real_final_spec,
)
from app.services.real_launch.launch_record import FenceDecisionRef
from app.services.real_launch.pipeline import (
    EvidenceUnavailable,
    FenceNotRecorded,
    PipelineClock,
    PipelineInputs,
    RealLaunchPipeline,
    Stage,
)
from app.services.real_launch.readiness import READY, Verdict
from app.services.real_launch.reaper_client import ReaperReply
from app.services.real_launch.runtime import RealRuntimeDenied
from tests.test_real_launch_builder_readiness import (
    FakeClient,
    adapter,
    broker,
    ctx,
    gate,
    reaper,
)
from tests.test_real_launch_coordinator import good_facts
from tests.test_real_launch_record import NOW_MS, Rig

pytestmark = pytest.mark.filterwarnings("ignore")
DECISION = "66666666-6666-4666-8666-666666666666"


class FakeRuntime:
    def __init__(self, rig: Rig) -> None:
        self.rig = rig
        self.log: list[str] = []
        self.provision_result: Any = PrepareResult(True, None, rig.signed_receipt, rig.receipt)
        self.start_result: Any = StartResult(True, None, ("a" * 64,))
        self.finish_result: Any = ReaperReply(True, None)
        self.verdict = READY
        self.started_text: str | None = None
        self.started_signed: SignedRecord | None = None
        self.provisioned_with: SignedRecord | None = None

    async def provision(self, signed: SignedRecord, request: Any) -> PrepareResult:
        self.log.append("provision")
        self.provisioned_with = signed
        if isinstance(self.provision_result, Exception):
            raise self.provision_result
        return self.provision_result  # type: ignore[no-any-return]

    async def start(self, signed: SignedRecord, final_spec_json: str) -> StartResult:
        self.log.append("start")
        self.started_signed, self.started_text = signed, final_spec_json
        if isinstance(self.start_result, Exception):
            raise self.start_result
        return self.start_result  # type: ignore[no-any-return]

    async def readiness(self) -> Verdict:
        self.log.append("readiness")
        return self.verdict

    async def credentials_revoked(self, execution_id: str) -> ReaperReply:
        self.log.append("revoked")
        return ReaperReply(True, None)

    async def execution_finished(self, execution_id: str) -> ReaperReply:
        self.log.append("finished")
        if isinstance(self.finish_result, Exception):
            raise self.finish_result
        return self.finish_result  # type: ignore[no-any-return]


class Recorder:
    def __init__(self) -> None:
        self.calls = 0
        self.fail = False

    async def record_permitted(self, spec: Any, **kw: Any) -> FenceDecisionRef:
        self.calls += 1
        self.last_ack = kw["reaper_intent_ack_id"]
        if self.fail:
            raise FenceNotRecorded("down")
        return FenceDecisionRef(
            DECISION,
            spec.execution_id,
            kw["provision_request_hash"],
            kw["provision_receipt_hash"],
            spec.final_spec_hash,
        )


class World:
    def __init__(self, tmp: Path) -> None:
        self.rig = Rig(tmp)
        self.rt = FakeRuntime(self.rig)
        self.rec = Recorder()
        self.prelaunch_allowed = True
        self.fence_allowed = True
        self.fence_boom = False
        self.evidence_error = False
        self.n = 0
        self.spec = derive_real_final_spec(
            self.rig.bundle,
            self.rig.receipt,
            (),
            now_boot_ns=self.rig.bundle.backend_request.lifetime_deadline_boot_ns - 600 * 10**9,
            effective_deadline_boot_ns=self.rig.bundle.backend_request.lifetime_deadline_boot_ns,
            host=HostBinding("operator_attested_lab", "d" * 64, True),
        )

    # injected collaborators
    def prelaunch(self, *_: Any) -> PrelaunchReport:
        self.rt.log.append("prelaunch")
        if not self.prelaunch_allowed:
            return PrelaunchReport(False, (), (), ("real_not_supported",))
        return PrelaunchReport(True, (), (), (), bundle=self.rig.bundle)

    def fence_facts(self, *_: Any) -> RealFenceFacts:
        return RealFenceFacts(base=FenceFacts())

    def assess(self, facts: RealFenceFacts, readiness: Verdict) -> RealFenceReport:
        if self.fence_boom:
            raise KeyError("boom")
        if not self.fence_allowed:
            return RealFenceReport(False, (), ("real_not_supported",), ())
        return RealFenceReport(True, (), (), (), spec=self.spec)

    def nonce(self) -> str:
        self.n += 1
        return f"{self.n:064x}"

    def evidence(self) -> Any:
        outer = self

        class Src:
            def collect(self, request: Any) -> tuple[EntryEvidence, ...]:
                if outer.evidence_error:
                    raise EvidenceUnavailable("none")
                return ()

        return Src()

    def pipeline(self, **over: Any) -> RealLaunchPipeline:
        kw: dict[str, Any] = {
            "assess_prelaunch": self.prelaunch,
            "runtime": self.rt,
            "signer": self.rig.backend_signer,
            "receipt_verifier": self.rig.env.verifier,
            "fence_facts": self.fence_facts,
            "clock": PipelineClock(lambda: NOW_MS + 100, lambda: 0),
            "recorder": self.rec,
            "evidence": self.evidence(),
            "assess_fence": self.assess,
            "nonce": self.nonce,
        }
        kw.update(over)
        return RealLaunchPipeline(**kw)

    def inputs(self) -> PipelineInputs:
        return PipelineInputs(adapter(), ctx(), RealLaunchFacts(), DECISION, "d" * 64)


@pytest.fixture
def w(tmp_path: Path) -> World:
    return World(tmp_path)


async def run(w: World, **over: Any) -> Any:
    return await w.pipeline(**over).run(w.inputs())


@pytest.mark.asyncio
async def test_the_full_pass_runs_every_stage_in_order(w: World) -> None:
    out = await run(w)
    assert out.started and out.stage is Stage.STARTED and out.reasons == ()
    assert w.rt.log == ["prelaunch", "provision", "readiness", "start"]
    assert out.started_ids == ("a" * 64,) and not out.cleanup_requested
    assert w.rec.calls == 1
    assert (
        w.rec.last_ack == w.rig.receipt.reaper_intent_ack_id
    )  # the reaper ack reaches the recorder


@pytest.mark.asyncio
async def test_the_records_are_signed_by_the_backend_key_and_bind_the_spec(w: World) -> None:
    out = await run(w)
    verifier = RecordVerifier(w.rig.backend_signer.public_key)
    prov = verifier.verify(w.rt.provisioned_with, ProvisionRecord, "provision")  # type: ignore[arg-type]
    assert prov.request_hash == w.rig.bundle.broker_request.request_hash()
    assert w.rt.started_text == w.spec.canonical()
    assert hashlib.sha256(w.rt.started_text.encode()).hexdigest() == out.final_spec_hash
    from app.creation_broker.records import LaunchRecord

    launch = verifier.verify(w.rt.started_signed, LaunchRecord, "launch")  # type: ignore[arg-type]
    assert launch.final_spec_hash == out.final_spec_hash
    assert launch.digest() == out.launch_record_hash
    assert launch.nonce != prov.nonce and launch.fence_decision_id == DECISION


@pytest.mark.asyncio
async def test_production_guards_stop_at_prelaunch_and_contact_no_peer(w: World) -> None:
    coordinator = RealLaunchCoordinator(gate(FakeClient(broker()), FakeClient(reaper())))
    pipe = w.pipeline(assess_prelaunch=coordinator.assess_prelaunch)
    out = await pipe.run(PipelineInputs(adapter(), ctx(), good_facts(), DECISION, "d" * 64))
    assert not out.started and out.stage is Stage.PRELAUNCH
    # every fact is present, so what denies is the guard itself, not missing input
    assert "evaluation:execution_class_not_eligible" in out.reasons
    assert f"evaluation:{R_REAL_NOT_SUPPORTED}" not in out.reasons  # no blanket denial (§32)
    assert f"evaluation:{R_CONTROLS_UNMET}" not in out.reasons  # manifest satisfied (Item 2)
    assert not any("missing_fact" in r for r in out.reasons)
    assert w.rt.log == [] and w.rec.calls == 0


@pytest.mark.asyncio
async def test_a_denied_prelaunch_creates_nothing(w: World) -> None:
    w.prelaunch_allowed = False
    out = await run(w)
    assert out.stage is Stage.PRELAUNCH and not out.provisioned and w.rt.log == ["prelaunch"]


@pytest.mark.asyncio
async def test_readiness_refusal_at_provision_means_the_broker_was_not_asked(w: World) -> None:
    w.rt.provision_result = RealRuntimeDenied(("class_not_accepted",))
    out = await run(w)
    assert out.stage is Stage.PROVISION and out.reasons == ("class_not_accepted",)
    assert not out.provisioned and "finished" not in w.rt.log


@pytest.mark.asyncio
async def test_a_broker_refusal_creates_nothing_and_asks_for_no_cleanup(w: World) -> None:
    w.rt.provision_result = PrepareResult(False, "reaper_not_ready")
    out = await run(w)
    assert out.stage is Stage.PROVISION and out.reasons == ("reaper_not_ready",)
    assert not out.provisioned and "finished" not in w.rt.log


@pytest.mark.asyncio
async def test_a_lost_connection_during_prepare_still_asks_the_reaper_to_clean(w: World) -> None:
    w.rt.provision_result = ClientUnavailable("gone")
    out = await run(w)
    assert out.stage is Stage.PROVISION and out.provisioned and out.cleanup_requested
    assert w.rt.log[-2:] == ["revoked", "finished"] and "start" not in w.rt.log


@pytest.mark.asyncio
async def test_a_receipt_the_backend_rejects_means_cleanup(w: World) -> None:
    w.rt.provision_result = PrepareResult(False, "receipt_signature_invalid")
    out = await run(w)
    assert out.provisioned and out.cleanup_requested and w.rt.log[-1] == "finished"


@pytest.mark.asyncio
async def test_missing_entry_evidence_stops_before_the_fence(w: World) -> None:
    w.evidence_error = True
    out = await run(w)
    assert out.stage is Stage.EVIDENCE and out.cleanup_requested
    assert "readiness" not in w.rt.log and w.rec.calls == 0


@pytest.mark.asyncio
async def test_a_denied_fence_records_nothing_signs_nothing_and_cleans_up(w: World) -> None:
    w.fence_allowed = False
    out = await run(w)
    assert out.stage is Stage.FENCE and any("real_not_supported" in r for r in out.reasons)
    assert w.rec.calls == 0 and "start" not in w.rt.log and out.cleanup_requested
    assert w.rt.started_signed is None


@pytest.mark.asyncio
async def test_a_fence_that_blows_up_denies(w: World) -> None:
    w.fence_boom = True
    out = await run(w)
    assert out.stage is Stage.FENCE and out.reasons == ("fence_error",) and out.cleanup_requested


@pytest.mark.asyncio
async def test_without_a_durable_fence_decision_there_is_no_launch(w: World) -> None:
    out = await run(w, recorder=None)  # the default recorder refuses
    assert out.stage is Stage.RECORD and out.reasons == ("fence_not_recorded",)
    assert out.cleanup_requested and w.rt.started_signed is None and "start" not in w.rt.log
    w.rec.fail = True
    out = await run(w)
    assert out.stage is Stage.RECORD and w.rt.started_signed is None


@pytest.mark.asyncio
async def test_a_start_refusal_or_a_readiness_change_cleans_up(w: World) -> None:
    w.rt.start_result = StartResult(False, "start_failed")
    out = await run(w)
    assert out.stage is Stage.START and out.reasons == ("start_failed",) and out.cleanup_requested
    w.rt.log.clear()
    w.rt.start_result = RealRuntimeDenied(("reaper_latched",))
    out = await run(w)
    assert out.stage is Stage.START and out.reasons == ("reaper_latched",)
    assert out.cleanup_requested and w.rt.log[-1] == "finished"
    w.rt.start_result = ClientUnavailable("gone")
    out = await run(w)
    assert out.stage is Stage.START and out.provisioned and out.cleanup_requested


@pytest.mark.asyncio
async def test_a_failed_cleanup_request_is_reported_not_hidden(w: World) -> None:
    w.fence_allowed = False
    w.rt.finish_result = ReaperReply(False, "refused")
    out = await run(w)
    assert not out.cleanup_requested and "cleanup_request_refused" in out.reasons
    w.rt.finish_result = ClientUnavailable("down")
    out = await run(w)
    assert not out.cleanup_requested and "cleanup_request_failed" in out.reasons


@pytest.mark.asyncio
async def test_a_receipt_from_another_key_cannot_become_a_launch_record(
    w: World, tmp_path: Path
) -> None:
    foreign = Rig(tmp_path / "foreign")
    w.rt.provision_result = PrepareResult(True, None, foreign.signed_receipt, foreign.receipt)
    out = await run(w)
    assert not out.started and out.stage is Stage.RECORD and out.cleanup_requested
    assert out.reasons == ("receipt_signature_invalid",) and "start" not in w.rt.log


def test_nothing_in_the_app_imports_the_pipeline() -> None:
    app = Path(__file__).resolve().parents[1] / "app"
    me = app / "services" / "real_launch" / "pipeline.py"
    evidence = app / "services" / "real_launch" / "entry_evidence.py"  # uses its error type only
    provisioner = app / "services" / "real_launch" / "entry_provisioner.py"  # its error type only
    factory = app / "services" / "real_launch" / "factory.py"  # the (unwired) dependency factory
    handoff = app / "services" / "real_launch" / "handoff.py"  # its outcome type only
    supervisor = app / "services" / "real_launch" / "supervisor.py"  # its outcome types only
    egress = app / "services" / "real_launch" / "egress.py"  # its error type only
    llm = app / "services" / "real_launch" / "llm_broker.py"  # its error type only
    for path in app.rglob("*.py"):
        if path not in (me, evidence, provisioner, factory, handoff, supervisor, egress, llm):
            assert "real_launch.pipeline" not in path.read_text(), path


@pytest.mark.asyncio
async def test_entry_provisioning_runs_before_the_evidence_and_a_failure_stops_the_launch(
    w: World,
) -> None:
    from app.services.real_launch.pipeline import EntryProvisioningError

    seen: list[str] = []

    class Entries:
        def __init__(self, fail: bool) -> None:
            self.fail = fail

        def create(self, request: Any) -> None:
            seen.append(request.execution_id)
            if self.fail:
                raise EntryProvisioningError("entry_creation_failed")

    ok = await w.pipeline(entries=Entries(False)).run(w.inputs())
    assert seen and ok.stage is not Stage.EVIDENCE
    w.evidence_error = False
    out = await w.pipeline(entries=Entries(True)).run(w.inputs())
    assert out.stage is Stage.EVIDENCE and out.cleanup_requested
    assert out.reasons == ("entry_provisioning_failed:entry_creation_failed",)
    assert "readiness" not in w.rt.log or w.rec.calls <= 1
