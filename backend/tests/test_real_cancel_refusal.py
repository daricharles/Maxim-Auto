"""A real run in flight is refused a per-run cancel; only Emergency Stop reaches it (§22.17)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest

from app.api.v1.endpoints.executions import cancel_execution, refuses_per_run_cancel
from app.core.exceptions import ConflictError
from app.domain.execution_classification import ExecutionClass
from app.domain.executions import ExecutionStatus
from app.schemas.executions import ExecutionCancelRequest

EID = UUID("22222222-2222-4222-8222-222222222222")


class Repo:
    def __init__(self, record: Any) -> None:
        self.record = record

    async def get_visible_by_id(self, _id: str) -> Any:
        return self.record


class Service:
    def __init__(self) -> None:
        self.calls = 0

    async def request_cancellation(self, **_kw: Any) -> Any:
        self.calls += 1
        raise ConflictError("reached the service")


def record(cls: ExecutionClass, status: ExecutionStatus) -> Any:
    return SimpleNamespace(execution_class=cls, status=status)


@pytest.mark.parametrize("status", [ExecutionStatus.PREPARING, ExecutionStatus.RUNNING])
async def test_a_real_run_in_flight_is_refused_and_never_reaches_the_service(
    status: ExecutionStatus,
) -> None:
    service = Service()
    with pytest.raises(ConflictError) as err:
        await cancel_execution(
            EID,
            ExecutionCancelRequest(),
            service,  # type: ignore[arg-type]
            Repo(record(ExecutionClass.REAL, status)),  # type: ignore[arg-type]
        )
    assert err.value.code == "real_run_use_emergency_stop" and service.calls == 0
    assert "Emergency Stop" in str(err.value)


@pytest.mark.parametrize(
    ("cls", "status"),
    [
        (ExecutionClass.REAL, ExecutionStatus.QUEUED),
        (ExecutionClass.REAL, ExecutionStatus.CANCELLING),
        (ExecutionClass.SIMULATION, ExecutionStatus.RUNNING),
        (ExecutionClass.SIMULATION, ExecutionStatus.PREPARING),
        (ExecutionClass.UNCLASSIFIED, ExecutionStatus.RUNNING),
    ],
)
async def test_every_other_cancel_still_goes_to_the_service(
    cls: ExecutionClass, status: ExecutionStatus
) -> None:
    assert not refuses_per_run_cancel(cls, status)
    service = Service()
    with pytest.raises(ConflictError, match="reached the service"):
        await cancel_execution(
            EID,
            ExecutionCancelRequest(),
            service,  # type: ignore[arg-type]
            Repo(record(cls, status)),  # type: ignore[arg-type]
        )
    assert service.calls == 1


async def test_an_unknown_execution_is_left_to_the_service_to_report() -> None:
    service = Service()
    with pytest.raises(ConflictError, match="reached the service"):
        await cancel_execution(EID, ExecutionCancelRequest(), service, Repo(None))  # type: ignore[arg-type]
    assert service.calls == 1


def test_the_emergency_stop_path_does_not_go_through_the_api_refusal() -> None:
    """The control plane calls the service directly, so Emergency Stop still reaches real runs."""
    import inspect

    from app.services import control_service

    assert "refuses_per_run_cancel" not in inspect.getsource(control_service)
