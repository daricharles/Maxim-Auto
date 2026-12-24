"""Prelaunch launch decision (ADR-020 section 6, Stage 3, simulation only).

`LaunchPermissionService` gathers the live facts, builds the `ProvisionRequest`, calls the
pure evaluator and records the result **append-only in one transaction** together with the
request artifact and audit events. A `provision_authorized` row is not permission to start:
only a fence decision (a later stage) authorizes that. Any failure to establish a fact or to
write the record denies (default deny).
"""

from __future__ import annotations

import logging
import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.db.models.execution import AssessmentExecutionModel
from app.db.models.launch_decision import (
    ExecutionLaunchArtifactModel,
    ExecutionLaunchDecisionModel,
)
from app.db.models.run import AssessmentRunModel
from app.domain.audit import AuditOutcome
from app.domain.controls_manifest import controls_manifest_hash
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.execution_classification import (
    ExecutionClass,
    RecordedNetworkMode,
)
from app.domain.launch_decision import (
    ArtifactKind,
    HostnameScopeBasis,
    LaunchEvaluation,
    LaunchOutcome,
    LaunchStage,
    PrelaunchFacts,
    ProvisionRequest,
    canonical_json,
    evaluate,
    sha256_hex,
    simulation_resource_requirements,
)
from app.domain.runs import RunPreparationState, RunStatus
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.services.audit_service import AuditService
from app.services.execution_eligibility import load_engagement_permitted_classes
from app.services.work_guard import stop_latched

logger = logging.getLogger(__name__)

BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
R_RECORD_FAILED = "decision_record_failed"
R_FACTS_UNAVAILABLE = "launch_facts_unavailable"


def read_boot_id() -> str:
    """Kernel boot id (Linux). Raises OSError/ValueError when unavailable (then: deny)."""
    value = BOOT_ID_PATH.read_text(encoding="ascii").strip()
    if not value or len(value) > 64:
        raise ValueError("boot id unavailable")
    return value


def boot_seconds_to_ns(seconds: float) -> int:
    """Floor, so the conversion can only narrow a deadline (ADR-020 section 6.6)."""
    return math.floor(seconds * 1_000_000_000)


def deployment_fingerprint() -> str:
    """Digest of the effective deployment authority. Stage 3: simulation-only ceiling."""
    return sha256_hex(
        canonical_json(
            {
                "controls_manifest_hash": controls_manifest_hash(),
                "effective_classes": ["simulation"],
            }
        )
    )


async def run_binding_ok(session: AsyncSession, execution: AssessmentExecutionModel) -> bool:
    """The execution's run exists, matches its context and class, and is still live."""
    if execution.run_id is None:
        return True
    run = await session.get(AssessmentRunModel, execution.run_id)
    return bool(
        run is not None
        and run.assessment_id == execution.assessment_id
        and run.engagement_id == execution.engagement_id
        and run.target_id == execution.target_id
        and run.execution_class == execution.execution_class
        and run.status in (RunStatus.QUEUED.value, RunStatus.RUNNING.value)
        and run.cancellation_requested_at is None
        and run.preparation_state == RunPreparationState.READY.value
    )


@dataclass(frozen=True, slots=True)
class LaunchDecisionResult:
    evaluation: LaunchEvaluation
    decision_id: str | None
    request_hash: str | None

    @property
    def allowed(self) -> bool:
        return self.evaluation.allowed


class LaunchPermissionService:
    def __init__(
        self,
        session: AsyncSession,
        *,
        adapter_registry: ExecutionAdapterRegistry | None = None,
        now_boot_fn: Callable[[], float],
        now_fn: Callable[[], datetime] | None = None,
        boot_id_fn: Callable[[], str] = read_boot_id,
    ) -> None:
        self._session = session
        self._registry = adapter_registry or ExecutionAdapterRegistry.default()
        self._now_boot = now_boot_fn
        self._now = now_fn or (lambda: datetime.now(UTC))
        self._boot_id = boot_id_fn
        self._audit = AuditService(SQLAlchemyAuditRepository(session))

    async def decide_prelaunch(
        self,
        *,
        execution_id: str,
        policy_snapshot_id: str | None,
        checkpoint_allowed: bool,
        authority_deadline_boot_s: float | None,
        actor: str,
        source: str = "launch_permission",
    ) -> LaunchDecisionResult:
        """Evaluate and record the prelaunch decision. Never raises for a denial."""
        execution = await self._session.get(AssessmentExecutionModel, execution_id)
        if execution is None:
            return self._unrecorded(R_FACTS_UNAVAILABLE)
        try:
            boot_id = self._boot_id()
            now_ns = boot_seconds_to_ns(self._now_boot())
            registry_cls = self._registry.classify(
                tool_id=execution.tool_id, tool_version=execution.tool_version
            )
            capabilities = self._registry.resolve(
                tool_id=execution.tool_id, tool_version=execution.tool_version
            ).capabilities
        except (OSError, ValueError, NotFoundError):
            logger.warning("Launch facts unavailable for %s", execution_id, exc_info=True)
            await self._record_unrecorded_denial(execution, actor, source, R_FACTS_UNAVAILABLE)
            return self._unrecorded(R_FACTS_UNAVAILABLE)

        persisted_class = ExecutionClass(execution.execution_class)
        persisted_network = RecordedNetworkMode(execution.network_mode)
        if persisted_class is ExecutionClass.UNCLASSIFIED:
            # Legacy rows cannot be described by a request or a decision row.
            await self._record_unrecorded_denial(
                execution, actor, source, "persisted_class_differs_from_registry"
            )
            return self._unrecorded("persisted_class_differs_from_registry")

        authority_ns = (
            boot_seconds_to_ns(authority_deadline_boot_s)
            if authority_deadline_boot_s is not None
            else None
        )
        t_exec = min(execution.timeout_seconds, capabilities.resource_limits.max_timeout_seconds)
        lifetime_deadline = now_ns + t_exec * 1_000_000_000
        if authority_ns is not None:
            lifetime_deadline = min(lifetime_deadline, authority_ns)

        request = ProvisionRequest(
            execution_id=execution.id,
            assessment_id=execution.assessment_id,
            engagement_id=execution.engagement_id,
            target_id=execution.target_id,
            run_id=execution.run_id,
            execution_class=persisted_class,
            adapter_id=execution.tool_id,
            adapter_version=execution.tool_version,
            network_mode=persisted_network,
            runtime_kind=execution.runtime_kind or "",
            daemon_id=execution.daemon_id or "",
            deployment_fingerprint=deployment_fingerprint(),
            controls_manifest_hash=controls_manifest_hash(),
            pinned_target_set_hash=None,
            lifetime_deadline_boot_ns=lifetime_deadline,
            hostname_scope_basis=(
                HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK
                if persisted_network is RecordedNetworkMode.NONE
                else HostnameScopeBasis.NOT_ENFORCED
            ),
            boot_id=boot_id,
            resource_requirements=simulation_resource_requirements(
                adapter_id=execution.tool_id,
                adapter_version=execution.tool_version,
                timeout_seconds=t_exec,
            ),
        )
        permitted = await load_engagement_permitted_classes(self._session, execution.engagement_id)
        facts = PrelaunchFacts(
            request=request,
            claimed_request_hash=sha256_hex(request.canonical()),
            registry_class=registry_cls.execution_class,
            persisted_class=persisted_class,
            engagement_permitted_classes=permitted,
            execution_status=execution.status,
            checkpoint_b_allow=checkpoint_allowed,
            policy_snapshot_id=policy_snapshot_id,
            stop_latched=await stop_latched(self._session),
            cancellation_requested=execution.cancellation_requested_at is not None,
            run_binding_ok=await self._run_binding_ok(execution),
            authority_valid_until_boot_ns=authority_ns,
            now_boot_ns=now_ns,
        )
        evaluation = evaluate(LaunchStage.PRELAUNCH, facts)
        return await self._record(execution, request, facts, evaluation, actor=actor, source=source)

    async def _run_binding_ok(self, execution: AssessmentExecutionModel) -> bool:
        return await run_binding_ok(self._session, execution)

    async def _record(
        self,
        execution: AssessmentExecutionModel,
        request: ProvisionRequest,
        facts: PrelaunchFacts,
        evaluation: LaunchEvaluation,
        *,
        actor: str,
        source: str,
    ) -> LaunchDecisionResult:
        now = self._now().astimezone(UTC)
        decision_id = str(uuid4())
        execution_id = execution.id  # read before any rollback expires the instance
        assessment_id = execution.assessment_id
        authority_ns = facts.authority_valid_until_boot_ns or 0
        metadata = {
            "assessment_id": execution.assessment_id,
            "engagement_id": execution.engagement_id,
            "target_id": execution.target_id,
            "run_id": execution.run_id,
            "stage": LaunchStage.PRELAUNCH.value,
            "decision_id": decision_id,
            "execution_class": request.execution_class.value,
            "adapter_id": request.adapter_id,
            "adapter_version": request.adapter_version,
            "network_mode": request.network_mode.value,
            "provision_request_hash": request.request_hash,
            "envelope_hash": request.envelope_hash,
            "resource_requirements_hash": request.resource_requirements_hash,
            "hostname_scope_basis": request.hostname_scope_basis.value,
            "boot_id": request.boot_id,
            "reason_codes": list(evaluation.reason_codes),
            "allows_execution": False,
        }
        try:
            self._session.add(
                ExecutionLaunchArtifactModel(
                    id=str(uuid4()),
                    execution_id=execution.id,
                    assessment_id=execution.assessment_id,
                    engagement_id=execution.engagement_id,
                    target_id=execution.target_id,
                    kind=ArtifactKind.PROVISION_REQUEST.value,
                    canonical_json=request.canonical(),
                    sha256=request.request_hash,
                    boot_id=request.boot_id,
                    created_at=now,
                )
            )
            await self._session.flush()
            self._session.add(
                ExecutionLaunchDecisionModel(
                    id=decision_id,
                    execution_id=execution.id,
                    assessment_id=execution.assessment_id,
                    engagement_id=execution.engagement_id,
                    target_id=execution.target_id,
                    run_id=execution.run_id,
                    stage=LaunchStage.PRELAUNCH.value,
                    outcome=evaluation.outcome.value,
                    reason_codes_json=list(evaluation.reason_codes),
                    execution_class=request.execution_class.value,
                    adapter_id=request.adapter_id,
                    adapter_version=request.adapter_version,
                    network_mode=request.network_mode.value,
                    runtime_kind=execution.runtime_kind,
                    daemon_id=execution.daemon_id,
                    deployment_fingerprint=request.deployment_fingerprint,
                    controls_manifest_hash=request.controls_manifest_hash,
                    boot_id=request.boot_id,
                    engagement_permitted_classes_json=[
                        c.value for c in (facts.engagement_permitted_classes or ())
                    ],
                    policy_snapshot_id=facts.policy_snapshot_id,
                    pinned_target_set_hash=request.pinned_target_set_hash,
                    pins_valid_until_boot_ns=None,
                    lifetime_deadline_boot_ns=request.lifetime_deadline_boot_ns,
                    authority_valid_until_boot_ns=authority_ns,
                    hostname_scope_basis=request.hostname_scope_basis.value,
                    provision_request_hash=request.request_hash,
                    envelope_hash=request.envelope_hash,
                    resource_requirements_hash=request.resource_requirements_hash,
                    decided_at=now,
                )
            )
            await self._session.flush()
            await self._audit.record_event(
                event_type="execution.provision_requested",
                actor=actor,
                source=source,
                outcome=AuditOutcome.INFO,
                resource_type="assessment_execution",
                resource_id=execution.id,
                metadata=metadata,
                commit=False,
            )
            allowed = evaluation.outcome is LaunchOutcome.PROVISION_AUTHORIZED
            await self._audit.record_event(
                event_type="execution.provision_authorized"
                if allowed
                else "execution.launch_denied",
                actor=actor,
                source=source,
                outcome=AuditOutcome.SUCCESS if allowed else AuditOutcome.DENIED,
                resource_type="assessment_execution",
                resource_id=execution.id,
                metadata=metadata,
                commit=False,
            )
            await self._session.commit()
        except SQLAlchemyError:
            # The database refused or could not take the record (trigger, constraint, lock,
            # I/O): default deny, never an unrecorded launch and never an escaping error.
            await self._session.rollback()
            logger.exception("Launch decision could not be recorded for %s", execution_id)
            await self._audit_unrecorded(execution_id, assessment_id, actor, source)
            return self._unrecorded(R_RECORD_FAILED)
        return LaunchDecisionResult(evaluation, decision_id, request.request_hash)

    async def _audit_unrecorded(
        self, execution_id: str, assessment_id: str, actor: str, source: str
    ) -> None:
        """Audit a denial whose decision row could not be written. Never raises."""
        try:
            await self._audit.record_event(
                event_type="execution.launch_denied",
                actor=actor,
                source=source,
                outcome=AuditOutcome.DENIED,
                resource_type="assessment_execution",
                resource_id=execution_id,
                metadata={
                    "assessment_id": assessment_id,
                    "stage": LaunchStage.PRELAUNCH.value,
                    "reason_codes": [R_RECORD_FAILED],
                    "decision_recorded": False,
                    "allows_execution": False,
                },
            )
        except Exception:
            logger.exception("Unrecorded launch denial could not be audited for %s", execution_id)

    async def _record_unrecorded_denial(
        self, execution: AssessmentExecutionModel, actor: str, source: str, reason: str
    ) -> None:
        await self._audit.record_event(
            event_type="execution.launch_denied",
            actor=actor,
            source=source,
            outcome=AuditOutcome.DENIED,
            resource_type="assessment_execution",
            resource_id=execution.id,
            metadata={
                "assessment_id": execution.assessment_id,
                "stage": LaunchStage.PRELAUNCH.value,
                "reason_codes": [reason],
                "decision_recorded": False,
                "allows_execution": False,
            },
        )

    @staticmethod
    def _unrecorded(reason: str) -> LaunchDecisionResult:
        return LaunchDecisionResult(
            LaunchEvaluation(LaunchStage.PRELAUNCH, LaunchOutcome.DENIED, (reason,)), None, None
        )
