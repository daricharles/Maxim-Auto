"""The request-path gateway to the fenced real-launch service (ADR-020 §6).

It is deliberately an *assessment-first, fail-closed* gateway and **not** a launch path. It
returns a typed denial for everything it cannot prove, and never claims, fences or starts an
execution:

* no configuration → ``real_launch_not_configured``;
* an execution that is not a ``real`` row, or is not ``queued`` → ``execution_not_launchable``;
* no adapter planner registered → ``real_adapter_planner_missing`` (the planner is the seam where
  a reviewed tool adapter, e.g. the first Nuclei adapter, will build the launch context);
* a plan that was produced → ``launch_handoff_not_built``: the claim → decision → fence →
  ``pipeline.run`` hand-off is not built, so nothing is changed.

Scope, authorization and the ``real`` controls are not decided here: ``accepted_classes`` stays
empty in the reaper and every ``REAL_REQUIRED_CONTROLS`` flag stays ``False``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.domain.execution_classification import ExecutionClass
from app.domain.executions import ExecutionStatus
from app.services.real_launch.factory import FencedLaunchService


@dataclass(frozen=True, slots=True)
class GatewayRecord:
    execution_id: str
    execution_class: ExecutionClass
    status: ExecutionStatus


class ExecutionLookup(Protocol):
    async def __call__(self, execution_id: str) -> GatewayRecord | None: ...


class RealLaunchPlanner(Protocol):
    """Turns a launchable execution into a reviewed plan, or ``None`` when it has none."""

    async def plan(self, record: GatewayRecord) -> object | None: ...


class NoPlanner:
    async def plan(self, record: GatewayRecord) -> object | None:
        return None


@dataclass(frozen=True, slots=True)
class GatewayOutcome:
    execution_id: str
    launched: bool
    reason: str


class RealLaunchGateway:
    def __init__(
        self,
        service: FencedLaunchService | None,
        lookup: ExecutionLookup,
        planner: RealLaunchPlanner | None = None,
    ) -> None:
        self._service = service
        self._lookup = lookup
        self._planner: RealLaunchPlanner = planner or NoPlanner()

    @property
    def configured(self) -> bool:
        return self._service is not None

    async def launch(self, execution_id: str) -> GatewayOutcome:
        def deny(why: str) -> GatewayOutcome:
            return GatewayOutcome(execution_id, False, why)

        if self._service is None:
            return deny("real_launch_not_configured")
        record = await self._lookup(execution_id)
        if record is None:
            return deny("execution_not_found")
        if record.execution_class is not ExecutionClass.REAL or (
            record.status is not ExecutionStatus.QUEUED
        ):
            return deny("execution_not_launchable")
        if await self._planner.plan(record) is None:
            return deny("real_adapter_planner_missing")
        return deny("launch_handoff_not_built")
