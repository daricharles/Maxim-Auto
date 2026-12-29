"""The request-path gateway to the fenced real-launch hand-off (ADR-020 §6).

Everything this gateway can refuse *before* touching state it refuses, with a stable reason:

* no configuration -> ``real_launch_not_configured``;
* the reaper heartbeat is not healthy -> ``reaper_heartbeat_unhealthy``;
* no execution, or not a ``queued`` ``real`` row -> ``execution_not_found`` /
  ``execution_not_launchable``;
* no worker to claim with -> ``real_launcher_unavailable``;
* a runtime that is not rootless -> ``runtime_kind_unsupported``;
* no adapter planner -> ``real_adapter_planner_missing`` (the seam where a reviewed tool adapter
  names its image and entrypoint);
* no run supervisor -> ``real_supervisor_missing`` (nothing is provisioned that nobody watches).

Only then does ``RealLaunchHandoff.run`` claim the execution. From there every denial is recorded
and the execution ends ``failed`` with the reasons. The prelaunch decision, the class gate (``real``
only for the probe adapter pair), the fence and the reaper (``accepted_classes``, empty in the
shipped build: ``class_not_accepted``) each deny on their own, with everything provisioned torn
down. Scope, authorization and the controls are never decided here.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from app.domain.execution_classification import ExecutionClass
from app.domain.executions import ExecutionStatus
from app.services.real_launch.handoff import HandoffOutcome, RealLaunchHandoff


@dataclass(frozen=True, slots=True)
class GatewayRecord:
    execution_id: str
    execution_class: ExecutionClass
    status: ExecutionStatus


class ExecutionLookup(Protocol):
    async def __call__(self, execution_id: str) -> GatewayRecord | None: ...


@dataclass(frozen=True, slots=True)
class GatewayOutcome:
    execution_id: str
    launched: bool
    reason: str
    reasons: tuple[str, ...] = ()
    status: str | None = None  # set once the execution was claimed (it is then no longer queued)

    @property
    def touched(self) -> bool:
        return self.status is not None


class RealLaunchGateway:
    def __init__(
        self,
        configured: bool,
        lookup: ExecutionLookup,
        *,
        handoff: Callable[[], RealLaunchHandoff | None] = lambda: None,
        heartbeat_healthy: Callable[[], bool] = lambda: False,
    ) -> None:
        self._configured, self._lookup = configured, lookup
        self._handoff, self._healthy = handoff, heartbeat_healthy

    @property
    def configured(self) -> bool:
        return self._configured

    async def launch(self, execution_id: str) -> GatewayOutcome:
        def deny(why: str) -> GatewayOutcome:
            return GatewayOutcome(execution_id, False, why)

        if not self._configured:
            return deny("real_launch_not_configured")
        if not self._healthy():
            return deny("reaper_heartbeat_unhealthy")
        record = await self._lookup(execution_id)
        if record is None:
            return deny("execution_not_found")
        if record.execution_class is not ExecutionClass.REAL or (
            record.status is not ExecutionStatus.QUEUED
        ):
            return deny("execution_not_launchable")
        handoff = self._handoff()
        if handoff is None:
            return deny("real_launcher_unavailable")
        plan, reason = await handoff.precheck(execution_id)
        if plan is None:
            return deny(reason)
        outcome: HandoffOutcome = await handoff.run(execution_id, plan)
        return GatewayOutcome(
            execution_id, outcome.launched, outcome.reason, outcome.reasons, outcome.status
        )
