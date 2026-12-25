"""Prelaunch assessment for ``real`` across every layer (ADR-020 §6, §6.8, §7.2).

One entry point joins the three independent gates a real launch must pass at prelaunch:

1. live readiness of the broker and reaper (fresh hellos, nothing cached),
2. the request builder (a launch that cannot be expressed safely is refused), and
3. the pure domain evaluator, which is the only authority on the verdict.

Every layer is consulted and every reason is reported, so an operator sees *all* that
stands in the way rather than the first. The result is **read-only**: nothing is
persisted, no peer is told to create anything and no permit is minted. ``allowed`` is
derived from the real ``evaluate()``, never set here, and today that evaluator denies
``real`` (``real_not_supported`` and ``controls_unmet``).

Deliberately not wired into the live launch path: the fence evaluator and the final-spec
derivation are simulation-shaped and need a real implementation first (see the module
docs of ``launch_record``). No module outside this package imports this one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.domain.execution_adapters import AdapterCapabilities
from app.domain.execution_classification import ExecutionClass
from app.domain.launch_decision import (
    LaunchEvaluation,
    LaunchStage,
    PrelaunchFacts,
    evaluate,
)
from app.services.real_launch.builder import (
    RealLaunchContext,
    RealRequestBundle,
    RealRequestDenied,
    build_real_request,
)
from app.services.real_launch.readiness import LiveReadiness


@dataclass(frozen=True, slots=True)
class RealLaunchFacts:
    """Live facts about the execution, gathered by the caller. ``None`` = not established."""

    registry_class: ExecutionClass | None = None
    persisted_class: ExecutionClass | None = None
    engagement_permitted_classes: tuple[ExecutionClass, ...] | None = None
    execution_status: str | None = None
    checkpoint_b_allow: bool | None = None
    policy_snapshot_id: str | None = None
    stop_latched: bool | None = None
    cancellation_requested: bool | None = None
    run_binding_ok: bool | None = None
    authority_valid_until_boot_ns: int | None = None


@dataclass(frozen=True, slots=True)
class PrelaunchReport:
    allowed: bool
    readiness: tuple[str, ...]
    request: tuple[str, ...]
    evaluation: tuple[str, ...]
    bundle: RealRequestBundle | None = field(default=None, repr=False)
    verdict: LaunchEvaluation | None = None

    @property
    def reasons(self) -> tuple[str, ...]:
        """Every blocking reason, namespaced by layer, in a stable order."""
        return (
            *(f"readiness:{r}" for r in self.readiness),
            *(f"request:{r}" for r in self.request),
            *(f"evaluation:{r}" for r in self.evaluation),
        )


def combine(
    *, ready: bool, bundle: RealRequestBundle | None, verdict: LaunchEvaluation | None
) -> bool:
    """A prelaunch is allowed only if every layer passed. Any missing layer denies."""
    return bool(ready and bundle is not None and verdict is not None and verdict.allowed)


class RealLaunchCoordinator:
    def __init__(self, readiness: LiveReadiness) -> None:
        self._readiness = readiness

    def assess_prelaunch(
        self,
        adapter: AdapterCapabilities,
        ctx: RealLaunchContext,
        facts: RealLaunchFacts,
    ) -> PrelaunchReport:
        readiness = self._readiness.check(
            execution_class=ExecutionClass.REAL.value,
            expected_daemon_id=ctx.daemon_id,
            expected_fingerprint=ctx.deployment_fingerprint,
        )
        request_reasons: tuple[str, ...] = ()
        bundle: RealRequestBundle | None = None
        try:
            bundle = build_real_request(adapter, ctx)
        except RealRequestDenied as exc:
            request_reasons = (exc.reason,)

        verdict: LaunchEvaluation | None = None
        evaluation_reasons: tuple[str, ...] = ()
        if bundle is not None:
            verdict = evaluate(
                LaunchStage.PRELAUNCH,
                PrelaunchFacts(
                    request=bundle.backend_request,
                    claimed_request_hash=bundle.backend_request.request_hash,
                    registry_class=facts.registry_class,
                    persisted_class=facts.persisted_class,
                    engagement_permitted_classes=facts.engagement_permitted_classes,
                    execution_status=facts.execution_status,
                    checkpoint_b_allow=facts.checkpoint_b_allow,
                    policy_snapshot_id=facts.policy_snapshot_id,
                    stop_latched=facts.stop_latched,
                    cancellation_requested=facts.cancellation_requested,
                    run_binding_ok=facts.run_binding_ok,
                    authority_valid_until_boot_ns=facts.authority_valid_until_boot_ns,
                    now_boot_ns=ctx.now_boot_ns,
                ),
            )
            evaluation_reasons = verdict.reason_codes

        allowed = combine(ready=readiness.ready, bundle=bundle, verdict=verdict)
        return PrelaunchReport(
            allowed=allowed,
            readiness=readiness.reasons,
            request=request_reasons,
            evaluation=evaluation_reasons,
            bundle=bundle,
            verdict=verdict,
        )
