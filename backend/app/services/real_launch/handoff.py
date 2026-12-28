"""The hand-off from an API request to the fenced launch pipeline (ADR-020 §6, §20).

    claim (QUEUED -> PREPARING) -> prelaunch gate + authority deadline + recorded prelaunch decision
      -> live facts from the database -> ``FencedLaunchService.launch`` (prelaunch assessment,
      provision, entries, evidence, fence, record, start) -> PREPARING -> RUNNING -> supervisor

It *sequences* steps that already decide and widens nothing. The first three steps are the worker's
own (``LocalExecutionWorker.authorize_launch`` is the one implementation the simulation path uses
too); the failure handling is the worker's ``fail_launch``. The decision evaluators keep their
``real`` guards, so while the controls manifest has any flag ``False`` the recorded prelaunch
decision denies and the execution ends ``failed`` with the reasons, before any peer is contacted.

Two seams keep the hand-off closed until they are filled by reviewed code:

* a ``RealLaunchPlanner`` names the image, entrypoint and arguments for an execution (the adapter);
* a ``RunSupervisor`` watches a started execution, harvests and finishes it. Without one nothing
  is provisioned, because nothing could stop or clean up a run that nobody watches.

Anything that goes wrong after objects may exist leaves the cleanup ``pending`` for the reaper (it
owns cleanup) and says so. Nothing here retries.
"""

from __future__ import annotations

import logging
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.execution import AssessmentExecutionModel
from app.db.models.launch_decision import ExecutionLaunchDecisionModel
from app.domain.controls_manifest import controls_manifest_hash
from app.domain.execution_adapters import AdapterCapabilities, ExecutionAdapterRegistry
from app.domain.execution_classification import ExecutionClass
from app.domain.executions import AssessmentExecutionRecord
from app.domain.launch_decision import FenceFacts, HostnameScopeBasis, LaunchOutcome, LaunchStage
from app.domain.runtime import RuntimeKind
from app.repositories.hostname_attestation_repository import read_attestation
from app.services.authority import AuthorityClock
from app.services.execution_eligibility import load_engagement_permitted_classes
from app.services.execution_worker import AuthorizedLaunch
from app.services.launch_fence import LaunchFenceService
from app.services.launch_permission import (
    boot_seconds_to_ns,
    deployment_fingerprint,
    read_boot_id,
    run_binding_ok,
)
from app.services.real_launch.builder import (
    EgressPins,
    LlmGrant,
    RealLaunchContext,
    RealRequestBundle,
)
from app.services.real_launch.coordinator import RealLaunchFacts
from app.services.real_launch.factory import BaseFenceFacts, FencedLaunchService
from app.services.real_launch.pipeline import PipelineInputs, PipelineOutcome
from app.services.work_guard import stop_latched

log = logging.getLogger(__name__)

_NS = 1_000_000_000


@dataclass(frozen=True, slots=True)
class RealPlan:
    """What an adapter says it will run. Reviewed code produces it; the hand-off only checks it."""

    adapter: AdapterCapabilities
    image_digest: str
    entrypoint_id: str
    args: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    hostname_scope_basis: HostnameScopeBasis = HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK
    pinned_target_set_hash: str | None = None
    egress: EgressPins | None = None  # ``internal_only``: the one destination the proxy may dial
    llm: LlmGrant | None = None  # an adapter that declares ``requires_llm_broker``: its grant
    https: bool = False  # the target is reached over HTTPS
    hostnames: tuple[str, ...] = ()  # the hostnames it is reached by (ADR-020 §7.7)


class RealLaunchPlanner(Protocol):
    async def plan(self, execution_id: str) -> RealPlan | None: ...


class NoPlanner:
    async def plan(self, execution_id: str) -> RealPlan | None:
        return None


class RunSupervisor(Protocol):
    """Watches a started execution to its end: waits for the scan to stop, harvests, finishes."""

    @property
    def available(self) -> bool: ...

    async def supervise(self, execution_id: str, started: PipelineOutcome) -> None: ...


class NoSupervisor:
    @property
    def available(self) -> bool:
        return False

    async def supervise(self, execution_id: str, started: PipelineOutcome) -> None:
        raise RuntimeError("no run supervisor is configured")


class LaunchSteps(Protocol):
    """The worker's side of the hand-off (``LocalExecutionWorker`` implements it)."""

    @property
    def runtime_kind(self) -> RuntimeKind: ...

    async def claim_real(self, execution_id: str) -> AssessmentExecutionRecord | None: ...

    async def authorize_launch(
        self, execution: AssessmentExecutionRecord
    ) -> AuthorizedLaunch | AssessmentExecutionRecord: ...

    async def fail_launch(
        self, execution_id: str, *, reason: str, reason_codes: list[str], provisioned: bool
    ) -> AssessmentExecutionRecord: ...

    async def mark_real_started(
        self, execution_id: str, *, decision_id: str, container_ids: tuple[str, ...]
    ) -> AssessmentExecutionRecord | None: ...


@dataclass(frozen=True, slots=True)
class HandoffOutcome:
    execution_id: str
    launched: bool
    reason: str
    reasons: tuple[str, ...] = ()
    status: str | None = None  # the execution's status after this call, when it was touched


class RealLaunchHandoff:
    def __init__(
        self,
        *,
        steps: LaunchSteps,
        service: FencedLaunchService,
        planner: RealLaunchPlanner,
        supervisor: RunSupervisor,
        session_factory: async_sessionmaker[AsyncSession],
        adapter_registry: ExecutionAdapterRegistry,
        authority: AuthorityClock,
        now_fn: Callable[[], datetime] = lambda: datetime.now(UTC),
        now_boot_fn: Callable[[], float] | None = None,
    ) -> None:
        self._steps, self._service = steps, service
        self._planner, self._supervisor = planner, supervisor
        self._sessions, self._registry, self._authority = (
            session_factory,
            adapter_registry,
            authority,
        )
        self._now = now_fn
        self._now_boot = now_boot_fn or authority.now

    # -- checks that change nothing ------------------------------------------------------------

    async def precheck(self, execution_id: str) -> tuple[RealPlan | None, str]:
        """(plan, "") when the hand-off may claim, else (None, reason). Touches no state."""
        if self._steps.runtime_kind is not RuntimeKind.ROOTLESS:
            return None, "runtime_kind_unsupported"
        plan = await self._planner.plan(execution_id)
        if plan is None:
            return None, "real_adapter_planner_missing"
        if not self._supervisor.available:
            return None, "real_supervisor_missing"
        return plan, ""

    # -- the hand-off --------------------------------------------------------------------------

    async def run(self, execution_id: str, plan: RealPlan) -> HandoffOutcome:
        claimed = await self._steps.claim_real(execution_id)
        if claimed is None:
            return HandoffOutcome(execution_id, False, "claim_refused")
        authorized = await self._steps.authorize_launch(claimed)
        if isinstance(authorized, AssessmentExecutionRecord):
            return HandoffOutcome(
                execution_id, False, "launch_denied", status=authorized.status.value
            )
        try:
            inputs = await self._inputs(claimed, plan, authorized)
            outcome = await self._service.launch(
                inputs, engagement_id=claimed.engagement_id, base_facts=self._base_facts(claimed)
            )
        except Exception:
            # Objects may exist: the reaper owns cleanup (its lifetime deadline backs this up).
            log.exception("real_handoff_error")
            return await self._fail(execution_id, ("launch_error",), provisioned=True)
        if not outcome.started:
            return await self._fail(
                execution_id, outcome.reasons or ("launch_failed",), provisioned=outcome.provisioned
            )
        return await self._started(execution_id, outcome)

    async def _fail(
        self, execution_id: str, reasons: tuple[str, ...], *, provisioned: bool
    ) -> HandoffOutcome:
        failed = await self._steps.fail_launch(
            execution_id,
            reason="Real launch failed: " + ", ".join(reasons),
            reason_codes=list(reasons),
            provisioned=provisioned,
        )
        return HandoffOutcome(
            execution_id, False, "launch_failed", reasons, status=failed.status.value
        )

    async def _started(self, execution_id: str, outcome: PipelineOutcome) -> HandoffOutcome:
        running = None
        try:
            decision_id = await self._fence_decision_id(execution_id)
            if decision_id is not None:
                # The database refuses a RUNNING row unbound to a permitted fence decision.
                running = await self._steps.mark_real_started(
                    execution_id, decision_id=decision_id, container_ids=outcome.started_ids
                )
        except Exception:
            log.exception("real_handoff_start_not_recorded")
        if running is None:
            # Started, but the row cannot be bound to a permitted fence decision (or was
            # cancelled meanwhile): the reaper's cleanup kills and removes it. No destination, so
            # nothing is harvested from a run that was never recorded.
            await self._service.finish(execution_id, scan_stopped=True, destination=None)
            return await self._fail(execution_id, ("start_not_recorded",), provisioned=True)
        await self._supervisor.supervise(execution_id, outcome)
        return HandoffOutcome(execution_id, True, "started", status=running.status.value)

    async def _fence_decision_id(self, execution_id: str) -> str | None:
        async with self._sessions() as session:
            return (
                await session.execute(
                    select(ExecutionLaunchDecisionModel.id).where(
                        ExecutionLaunchDecisionModel.execution_id == execution_id,
                        ExecutionLaunchDecisionModel.stage == LaunchStage.FENCE.value,
                        ExecutionLaunchDecisionModel.outcome
                        == LaunchOutcome.LAUNCH_PERMITTED.value,
                    )
                )
            ).scalar_one_or_none()

    # -- facts, read from the database now -------------------------------------------------------

    async def _inputs(
        self, execution: AssessmentExecutionRecord, plan: RealPlan, authorized: AuthorizedLaunch
    ) -> PipelineInputs:
        async with self._sessions() as session:
            row = await session.get(AssessmentExecutionModel, execution.id)
            if row is None or row.daemon_id is None or row.runtime_kind is None:
                raise LookupError("execution facts unavailable")
            now_ns = boot_seconds_to_ns(self._now_boot())
            authority_ns = boot_seconds_to_ns(authorized.deadline)
            timeout = min(row.timeout_seconds, plan.adapter.resource_limits.max_timeout_seconds)
            registry_class = self._registry.classify(
                tool_id=row.tool_id, tool_version=row.tool_version
            ).execution_class
            facts = RealLaunchFacts(
                registry_class=registry_class,
                persisted_class=ExecutionClass(row.execution_class),
                engagement_permitted_classes=await load_engagement_permitted_classes(
                    session, row.engagement_id
                ),
                execution_status=row.status,
                checkpoint_b_allow=authorized.prelaunch.authorized,
                policy_snapshot_id=(
                    authorized.prelaunch.checkpoint_result.snapshot_id
                    if authorized.prelaunch.checkpoint_result is not None
                    else None
                ),
                stop_latched=await stop_latched(session),
                cancellation_requested=row.cancellation_requested_at is not None,
                run_binding_ok=await run_binding_ok(session, row),
                authority_valid_until_boot_ns=authority_ns,
            )
            attestation = None
            if (
                plan.hostname_scope_basis is HostnameScopeBasis.ATTESTED_DEDICATED_IP
                and plan.egress is not None
            ):  # read now, from the database; the plan cannot carry one
                attestation = await read_attestation(session, row.engagement_id, plan.egress.ip)
            ctx = RealLaunchContext(
                execution_id=row.id,
                assessment_id=row.assessment_id,
                engagement_id=row.engagement_id,
                target_id=row.target_id,
                run_id=row.run_id,
                image_digest=plan.image_digest,
                entrypoint_id=plan.entrypoint_id,
                args=plan.args,
                env=plan.env,
                timeout_seconds=timeout,
                daemon_id=row.daemon_id,
                deployment_fingerprint=deployment_fingerprint(),
                controls_hash=controls_manifest_hash(),
                pinned_target_set_hash=plan.pinned_target_set_hash,
                hostname_scope_basis=plan.hostname_scope_basis,
                boot_id=read_boot_id(),
                now_boot_ns=now_ns,
                lifetime_deadline_boot_ns=min(now_ns + timeout * _NS, authority_ns),
                request_id=secrets.token_hex(32),
                runtime_kind=row.runtime_kind,
                egress=plan.egress,
                llm=plan.llm,
                https=plan.https,
                hostnames=plan.hostnames,
                attestation=attestation,
                now_wall=self._now().astimezone(UTC),
            )
        decision = authorized.decision
        if decision.decision_id is None or decision.request_hash is None:
            raise LookupError("the prelaunch decision was not recorded")
        return PipelineInputs(
            adapter=plan.adapter,
            ctx=ctx,
            facts=facts,
            prelaunch_decision_id=decision.decision_id,
            # The recorded decision's own hash is its request hash: the broker only checks the form.
            prelaunch_decision_hash=decision.request_hash,
        )

    def _base_facts(self, execution: AssessmentExecutionRecord) -> BaseFenceFacts:
        async def facts(_bundle: RealRequestBundle) -> FenceFacts:
            async def live_authority(session: AsyncSession, engagement_id: str) -> float | None:
                live = await self._authority.for_engagement(
                    session, engagement_id, wall=self._now().astimezone(UTC)
                )
                return live.deadline

            async with self._sessions() as session:
                return await LaunchFenceService(
                    session,
                    adapter_registry=self._registry,
                    now_boot_fn=self._now_boot,
                    now_fn=self._now,
                    authority_live_fn=live_authority,
                ).gather_for(execution.id)

        return facts
