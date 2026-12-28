"""The fenced launch pipeline for ``real`` (ADR-020 §6, §7.2, §8.2): one pass, every gate kept.

    prelaunch assessment -> signed provision record -> broker ``prepare`` (receipt verified)
      -> independent entry evidence -> fence assessment -> durable fence decision
      -> derived final spec -> signed launch record -> broker ``start``

It *sequences* the pieces that already decide; it decides nothing itself and widens nothing. The
prelaunch evaluator and the fence evaluator keep their ``real`` guards, so with the production
callables this pipeline stops at ``prelaunch`` today (``real_not_supported``, ``controls_unmet``)
and no peer is contacted. A launch record is signed only from a spec the fence assessment attached,
and only after a fence decision was recorded durably. The decision recorder defaults to a refusing
one: without a persisted, append-only decision there is no launch.

After the scan has stopped, ``finish`` harvests the output through the reaper and *then* asks the
reaper to clean up (the reaper's staging directory is removed by that cleanup, so the order is
fixed). A harvest failure is reported and never skips the cleanup request.

Anything that goes wrong *after* objects were created asks the reaper to clean up
(``execution_finished``) and says so in the outcome; a failed cleanup request is reported, never
hidden. Nothing here retries, and nothing imports this module until the launch path is wired.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from app.creation_broker.records import ProvisionRecord, ProvisionRequest
from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord
from app.domain.execution_adapters import AdapterCapabilities
from app.services.real_launch.broker_client import PrepareResult, StartResult
from app.services.real_launch.builder import (
    EgressPins,
    LlmGrant,
    RealLaunchContext,
    RealRequestBundle,
    RealRequestDenied,
    make_provision_record,
)
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.coordinator import PrelaunchReport, RealLaunchFacts
from app.services.real_launch.fence import RealFenceFacts, RealFenceReport, assess_real_fence
from app.services.real_launch.final_spec import EntryEvidence, RealFinalLaunchSpec
from app.services.real_launch.harvest import (
    HarvestError,
    HarvestResult,
    HarvestSource,
    harvest_output,
)
from app.services.real_launch.launch_record import (
    FenceDecisionRef,
    FenceNotRecorded,
    build_launch_record,
)
from app.services.real_launch.readiness import Verdict
from app.services.real_launch.reaper_client import ReaperReply
from app.services.real_launch.runtime import RealRuntimeDenied

log = logging.getLogger(__name__)


class Stage(StrEnum):
    PRELAUNCH = "prelaunch"
    PROVISION = "provision"
    EVIDENCE = "evidence"
    FENCE = "fence"
    RECORD = "record"
    START = "start"
    STARTED = "started"


class EvidenceUnavailable(Exception):
    """Independent entry evidence could not be gathered."""


class EntryProvisioningError(Exception):
    """The backend could not create its declared runtime-directory entries as declared."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class EgressUnavailable(Exception):
    """The egress path cannot be provided; ``reason`` is a stable code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class LlmUnavailable(Exception):
    """The LLM broker path cannot be provided; ``reason`` is a stable code (ADR-020 §24.2)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class LlmPath(Protocol):
    """The per-execution Tool LLM Broker server an LLM-using run reaches its model through."""

    async def reserve(self, execution_id: str, grant: LlmGrant) -> None:
        """Before provisioning: check consent, prove issue and revoke, issue the lease, or raise."""
        ...

    async def activate(self, execution_id: str) -> None:
        """Just before the container starts: begin serving, or raise."""
        ...

    async def teardown(self, execution_id: str) -> None:
        """Revoke and stop. Idempotent; never raises."""
        ...


class NoLlmPath:
    """No broker exists: a request that needs one is refused before anything is created."""

    async def reserve(self, execution_id: str, grant: LlmGrant) -> None:
        raise LlmUnavailable("llm_not_configured")

    async def activate(self, execution_id: str) -> None:
        raise LlmUnavailable("llm_not_configured")

    async def teardown(self, execution_id: str) -> None:
        return None


class EgressPath(Protocol):
    """The proxy that carries an ``internal_only`` run to its one pinned target (§7.3)."""

    async def reserve(self, execution_id: str, pins: EgressPins) -> None:
        """Before provisioning: validate the destination and prepare the proxy, or raise."""
        ...

    async def activate(self, execution_id: str) -> None:
        """Just before the container starts: begin serving, or raise."""
        ...

    async def teardown(self, execution_id: str) -> None:
        """Revoke and stop. Idempotent; never raises."""
        ...


class NoEgressPath:
    """No proxy exists: a request that needs one is refused before anything is created."""

    async def reserve(self, execution_id: str, pins: EgressPins) -> None:
        raise EgressUnavailable("egress_not_configured")

    async def activate(self, execution_id: str) -> None:
        raise EgressUnavailable("egress_not_configured")

    async def teardown(self, execution_id: str) -> None:
        return None


class EntryProvisioner(Protocol):
    def create(self, request: ProvisionRequest) -> None:
        """Create the declared entries with only the declared policy, or raise."""
        ...


class NoEntryProvisioner:
    """Creates nothing: the evidence source then refuses any request that declares entries."""

    def create(self, request: ProvisionRequest) -> None:
        return None


class FenceRecorder(Protocol):
    async def record_permitted(
        self,
        spec: RealFinalLaunchSpec,
        *,
        provision_request_hash: str,
        provision_receipt_hash: str,
        reaper_intent_ack_id: str,
    ) -> FenceDecisionRef:
        """Append the permitted decision durably (append-only) or raise ``FenceNotRecorded``."""
        ...


class NoFenceRecorder:
    async def record_permitted(
        self,
        spec: RealFinalLaunchSpec,
        *,
        provision_request_hash: str,
        provision_receipt_hash: str,
        reaper_intent_ack_id: str,
    ) -> FenceDecisionRef:
        raise FenceNotRecorded("no durable fence recorder is configured")


class EntryEvidenceSource(Protocol):
    def collect(self, request: ProvisionRequest) -> tuple[EntryEvidence, ...]:
        """Evidence from a verifier that is not the backend, or raise ``EvidenceUnavailable``."""
        ...


class NoEntryEvidence:
    """No independent verifier exists yet: fine only for a request with no runtime entries."""

    def collect(self, request: ProvisionRequest) -> tuple[EntryEvidence, ...]:
        if any(s.kind == "runtime_dir_entry" for s in request.slots):
            raise EvidenceUnavailable("no independent entry verifier is configured")
        return ()


class LaunchRuntime(Protocol):
    async def provision(self, signed: SignedRecord, request: ProvisionRequest) -> PrepareResult: ...

    async def start(self, signed: SignedRecord, final_spec_json: str) -> StartResult: ...

    async def readiness(self) -> Verdict: ...

    async def credentials_revoked(self, execution_id: str) -> ReaperReply: ...
    async def execution_finished(self, execution_id: str) -> ReaperReply: ...


@dataclass(frozen=True, slots=True)
class PipelineInputs:
    adapter: AdapterCapabilities
    ctx: RealLaunchContext
    facts: RealLaunchFacts
    prelaunch_decision_id: str
    prelaunch_decision_hash: str


@dataclass(frozen=True, slots=True)
class PipelineOutcome:
    stage: Stage  # the stage reached (the failing one when not ``started``)
    started: bool
    reasons: tuple[str, ...] = ()
    provisioned: bool = False
    cleanup_requested: bool = False
    final_spec_hash: str | None = None
    launch_record_hash: str | None = None
    started_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FinishOutcome:
    """What happened after the scan stopped: harvest first, cleanup request always (if stopped)."""

    harvested: bool
    reasons: tuple[str, ...] = ()
    cleanup_requested: bool = False
    harvest: HarvestResult | None = None


Harvester = Callable[[HarvestSource, str, Path], HarvestResult]


@dataclass(frozen=True, slots=True)
class PipelineClock:
    now_ms: Callable[[], int]  # the broker/reaper boot clock, in ms
    now_boot_ns: Callable[[], int]


# May be async: the facts must be read when the fence is assessed, after provisioning, not before.
FenceFactsFor = Callable[
    [RealRequestBundle, SignedRecord, tuple[EntryEvidence, ...]],
    RealFenceFacts | Awaitable[RealFenceFacts],
]
PrelaunchAssessor = Callable[
    [AdapterCapabilities, RealLaunchContext, RealLaunchFacts], PrelaunchReport
]
FenceAssessor = Callable[[RealFenceFacts, Verdict], RealFenceReport]


def _default_fence(facts: RealFenceFacts, readiness: Verdict) -> RealFenceReport:
    return assess_real_fence(facts, readiness=readiness)


class RealLaunchPipeline:
    def __init__(
        self,
        *,
        assess_prelaunch: PrelaunchAssessor,
        runtime: LaunchRuntime,
        signer: RecordSigner,  # K1: the backend's record key
        receipt_verifier: RecordVerifier,
        fence_facts: FenceFactsFor,
        clock: PipelineClock,
        recorder: FenceRecorder | None = None,
        evidence: EntryEvidenceSource | None = None,
        entries: EntryProvisioner | None = None,
        assess_fence: FenceAssessor = _default_fence,
        nonce: Callable[[], str] = lambda: secrets.token_hex(32),
        harvest_source: HarvestSource | None = None,
        harvester: Harvester = harvest_output,
        egress: EgressPath | None = None,
        llm: LlmPath | None = None,
    ) -> None:
        self._egress = egress or NoEgressPath()
        self._llm = llm or NoLlmPath()
        self._harvest_source, self._harvester = harvest_source, harvester
        self._prelaunch, self._runtime, self._signer = assess_prelaunch, runtime, signer
        self._receipts = receipt_verifier
        self._fence_facts, self._clock = fence_facts, clock
        self._recorder = recorder or NoFenceRecorder()
        self._evidence = evidence or NoEntryEvidence()
        self._entries = entries or NoEntryProvisioner()
        self._assess_fence, self._nonce = assess_fence, nonce

    # -- helpers -----------------------------------------------------------------------------

    async def _teardown_paths(self, execution_id: str) -> None:
        """Network access and model access end together; each teardown is idempotent."""
        await self._egress.teardown(execution_id)
        await self._llm.teardown(execution_id)

    async def _revoke(self, execution_id: str) -> list[str]:
        """The credentials-revoked attestation. No execution credentials are issued to a container
        in this build, so there is nothing to keep alive; when some are added they must be revoked
        before this is sent. A refused or failed attestation is reported, never hidden."""
        try:
            reply = await self._runtime.credentials_revoked(execution_id)
        except (ClientUnavailable, OSError):
            return ["credentials_revocation_failed"]
        return [] if reply.ok else ["credentials_revocation_refused"]

    async def _abort(
        self, stage: Stage, reasons: tuple[str, ...], *, execution_id: str, provisioned: bool,
        spec_hash: str | None = None,
    ) -> PipelineOutcome:  # fmt: skip
        """Stop; if objects exist, ask the reaper to clean them up and say whether that worked."""
        await self._teardown_paths(execution_id)  # network access first, then the objects
        cleanup = False
        extra: list[str] = []
        if provisioned:
            # The reaper's cleanup cannot become ``verified`` until the backend has attested that
            # the credentials are revoked, and it gives up (``failed``, terminal) once its retry
            # budget is spent. So the attestation always goes first (see ``finish``).
            extra += await self._revoke(execution_id)
            try:
                reply = await self._runtime.execution_finished(execution_id)
                cleanup = reply.ok
                if not reply.ok:
                    extra.append("cleanup_request_refused")
            except (ClientUnavailable, OSError):
                extra.append("cleanup_request_failed")
        return PipelineOutcome(
            stage,
            False,
            (*reasons, *extra),
            provisioned=provisioned,
            cleanup_requested=cleanup,
            final_spec_hash=spec_hash,
        )

    # -- the pass ----------------------------------------------------------------------------

    async def run(self, inputs: PipelineInputs) -> PipelineOutcome:
        """One pass. The egress proxy never outlives a pass that did not start the scan."""
        execution_id = inputs.ctx.execution_id
        try:
            outcome = await self._run(inputs)
        except BaseException:  # includes cancellation: the proxy must not keep listening
            await self._teardown_paths(execution_id)
            raise
        if not outcome.started:
            await self._teardown_paths(execution_id)
        return outcome

    async def _run(self, inputs: PipelineInputs) -> PipelineOutcome:
        execution_id = inputs.ctx.execution_id
        report = await asyncio.to_thread(self._prelaunch, inputs.adapter, inputs.ctx, inputs.facts)
        if not report.allowed or report.bundle is None:
            return PipelineOutcome(Stage.PRELAUNCH, False, report.reasons or ("prelaunch_denied",))
        bundle = report.bundle
        request = bundle.broker_request

        try:
            provision_record: ProvisionRecord = make_provision_record(
                bundle,
                prelaunch_decision_id=inputs.prelaunch_decision_id,
                prelaunch_decision_hash=inputs.prelaunch_decision_hash,
                now_ms=self._clock.now_ms(),
                nonce=self._nonce(),
            )
        except RealRequestDenied as exc:
            return PipelineOutcome(Stage.PROVISION, False, (exc.reason,))
        signed_provision = self._signer.sign(provision_record)

        if inputs.ctx.egress is not None:  # before anything exists: a refusal needs no cleanup
            try:
                await self._egress.reserve(execution_id, inputs.ctx.egress)
            except EgressUnavailable as exc:
                return PipelineOutcome(
                    Stage.PROVISION, False, (f"egress_unavailable:{exc.reason}",)
                )

        if inputs.ctx.llm is not None:  # reserved after egress: a refusal here releases egress too
            try:
                await self._llm.reserve(execution_id, inputs.ctx.llm)
            except LlmUnavailable as exc:
                await self._egress.teardown(execution_id)
                return PipelineOutcome(Stage.PROVISION, False, (f"llm_unavailable:{exc.reason}",))

        try:
            prepared = await self._runtime.provision(signed_provision, request)
        except (ClientUnavailable, OSError) as exc:
            # The broker may have created objects before the failure: always ask for cleanup.
            return await self._abort(
                Stage.PROVISION, (f"provision_unavailable:{type(exc).__name__}",),
                execution_id=execution_id, provisioned=True,
            )  # fmt: skip
        except RealRuntimeDenied as exc:  # readiness refused: the broker was never asked
            return PipelineOutcome(Stage.PROVISION, False, exc.reasons)
        if not prepared.ok or prepared.receipt is None or prepared.receipt_record is None:
            # A refusal creates nothing; a bad receipt means objects may exist.
            bad_receipt = bool(prepared.reason and prepared.reason.startswith("receipt_"))
            return await self._abort(
                Stage.PROVISION, (prepared.reason or "provision_refused",),
                execution_id=execution_id, provisioned=bad_receipt,
            )  # fmt: skip
        signed_receipt, receipt = prepared.receipt, prepared.receipt_record

        try:
            await asyncio.to_thread(self._entries.create, request)
        except EntryProvisioningError as exc:
            return await self._abort(
                Stage.EVIDENCE, (f"entry_provisioning_failed:{exc.reason}",),
                execution_id=execution_id, provisioned=True,
            )  # fmt: skip

        try:
            evidence = await asyncio.to_thread(self._evidence.collect, request)
        except EvidenceUnavailable:
            return await self._abort(
                Stage.EVIDENCE, ("entry_evidence_unavailable",),
                execution_id=execution_id, provisioned=True,
            )  # fmt: skip

        try:
            readiness = await self._runtime.readiness()
            facts = self._fence_facts(bundle, signed_receipt, evidence)
            if inspect.isawaitable(facts):
                facts = await facts
            fence = self._assess_fence(facts, readiness)
        except Exception:
            log.exception("real_pipeline_fence_error")
            return await self._abort(
                Stage.FENCE, ("fence_error",), execution_id=execution_id, provisioned=True
            )
        if not fence.allowed or fence.spec is None:
            return await self._abort(
                Stage.FENCE, fence.reasons or ("fence_denied",),
                execution_id=execution_id, provisioned=True,
            )  # fmt: skip
        spec = fence.spec

        try:
            decision = await self._recorder.record_permitted(
                spec,
                provision_request_hash=request.request_hash(),
                provision_receipt_hash=receipt.receipt_hash(),
                reaper_intent_ack_id=receipt.reaper_intent_ack_id,
            )
            built = build_launch_record(
                self._signer, bundle, spec=spec, fence=decision,
                provision_record=provision_record, signed_receipt=signed_receipt,
                receipt_verifier=self._receipts, now_ms=self._clock.now_ms(), nonce=self._nonce(),
            )  # fmt: skip
        except FenceNotRecorded:
            return await self._abort(
                Stage.RECORD, ("fence_not_recorded",), execution_id=execution_id,
                provisioned=True, spec_hash=spec.final_spec_hash,
            )  # fmt: skip
        except RealRequestDenied as exc:
            return await self._abort(
                Stage.RECORD, (exc.reason,), execution_id=execution_id,
                provisioned=True, spec_hash=spec.final_spec_hash,
            )  # fmt: skip

        if inputs.ctx.egress is not None:
            try:
                await self._egress.activate(execution_id)
            except EgressUnavailable as exc:
                return await self._abort(
                    Stage.START, (f"egress_{exc.reason}",), execution_id=execution_id,
                    provisioned=True, spec_hash=spec.final_spec_hash,
                )  # fmt: skip
        if inputs.ctx.llm is not None:
            try:
                await self._llm.activate(execution_id)
            except LlmUnavailable as exc:
                return await self._abort(
                    Stage.START, (f"llm_{exc.reason}",), execution_id=execution_id,
                    provisioned=True, spec_hash=spec.final_spec_hash,
                )  # fmt: skip
        try:
            started = await self._runtime.start(built.signed, spec.canonical())
        except (ClientUnavailable, OSError) as exc:
            return await self._abort(
                Stage.START, (f"start_unavailable:{type(exc).__name__}",),
                execution_id=execution_id, provisioned=True, spec_hash=spec.final_spec_hash,
            )  # fmt: skip
        except RealRuntimeDenied as exc:  # readiness changed since the fence: do not start
            return await self._abort(
                Stage.START, exc.reasons, execution_id=execution_id, provisioned=True,
                spec_hash=spec.final_spec_hash,
            )  # fmt: skip
        if not started.ok:
            return await self._abort(
                Stage.START, (started.reason or "start_refused",), execution_id=execution_id,
                provisioned=True, spec_hash=spec.final_spec_hash,
            )  # fmt: skip
        return PipelineOutcome(
            Stage.STARTED, True, (), provisioned=True, final_spec_hash=spec.final_spec_hash,
            launch_record_hash=built.record_hash, started_ids=started.started,
        )  # fmt: skip

    # -- after the scan --------------------------------------------------------------------------

    async def finish(
        self, execution_id: str, *, scan_stopped: bool, destination: Path | None
    ) -> FinishOutcome:
        """Harvest the stopped scan's output, then ask the reaper to clean up.

        ``scan_stopped`` must be the backend's own confirmation that the scan is no longer running;
        without it nothing happens (no harvest, no cleanup), so cleanup can never race a live scan's
        output. Harvest needs the staging directory, which cleanup removes: harvest is therefore
        always first. The credentials-revoked attestation comes next and the cleanup request last;
        both are made even when harvest fails or is cancelled. A refused or failed request is
        reported, never hidden.
        """
        if not scan_stopped:
            return FinishOutcome(False, ("scan_not_stopped",))
        reasons: list[str] = []
        result: HarvestResult | None = None
        cleanup = False
        try:
            if destination is not None:
                if self._harvest_source is None:
                    reasons.append("harvest_unavailable")
                else:
                    try:
                        result = await asyncio.to_thread(
                            self._harvester, self._harvest_source, execution_id, destination
                        )
                    except HarvestError as exc:
                        reasons.append(f"harvest_{exc.reason}")
                    except Exception:
                        log.exception("real_pipeline_harvest_error")
                        reasons.append("harvest_error")
        finally:
            await self._teardown_paths(execution_id)  # the scan stopped: nothing may reach out
            reasons += await self._revoke(execution_id)
            try:
                reply = await self._runtime.execution_finished(execution_id)
                cleanup = reply.ok
                if not reply.ok:
                    reasons.append("cleanup_request_refused")
            except (ClientUnavailable, OSError):
                reasons.append("cleanup_request_failed")
        return FinishOutcome(result is not None, tuple(reasons), cleanup, result)
