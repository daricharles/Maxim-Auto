"""``CreationBrokerRuntime``: readiness-gated broker calls, fail-closed container methods."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.signing import SignedRecord
from app.services.docker_endpoint import RuntimeUnavailableError
from app.services.docker_runtime import ContainerRuntime
from app.services.real_launch.broker_client import PrepareResult, StartResult
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.reaper_client import ReaperReply
from app.services.real_launch.runtime import CreationBrokerRuntime, RealRuntimeDenied
from tests.creation_broker_helpers import H
from tests.test_real_launch_builder_readiness import FakeClient, broker, gate, inputs, reaper

REC = SignedRecord(record_json="{}", signature="")


class Broker:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def prepare(self, signed: SignedRecord, request: Any) -> PrepareResult:
        self.calls.append("prepare")
        return PrepareResult(True, None)

    def start(self, signed: SignedRecord, final_spec_json: str) -> StartResult:
        self.calls.append("start")
        return StartResult(True, None, ("a" * 64,))


class Reaper:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    def execution_finished(self, execution_id: str) -> ReaperReply:
        self.calls.append(("finished", execution_id))
        return ReaperReply(True, None)

    def credentials_revoked(self, execution_id: str) -> ReaperReply:
        self.calls.append(("revoked", execution_id))
        return ReaperReply(True, None)

    def stop(self, generation: int, reason: str) -> ReaperReply:
        self.calls.append(("stop", generation, reason))
        return ReaperReply(True, None)


def build(
    b: Any = None, r: Any = None, **gate_over: Any
) -> tuple[CreationBrokerRuntime, Broker, Reaper]:
    bo, re_ = Broker(), Reaper()
    rt = CreationBrokerRuntime(
        gate(FakeClient(b or broker()), FakeClient(r or reaper()), **gate_over),
        bo,
        re_,
        expected_daemon_id="daemon-1",
        expected_fingerprint=H,
    )
    return rt, bo, re_


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_it_satisfies_the_container_runtime_protocol() -> None:
    rt: ContainerRuntime = build()[0]
    assert rt is not None


def test_ready_peers_let_provision_and_start_through() -> None:
    rt, bo, _ = build()
    assert run(rt.provision(REC, None)).ok  # type: ignore[arg-type]
    assert run(rt.start(REC, "{}")).started == ("a" * 64,)
    assert bo.calls == ["prepare", "start"]
    assert run(rt.verify_daemon()) == "daemon-1"


def test_an_empty_accepted_classes_denies_real_before_the_broker_is_asked() -> None:
    rt, bo, _ = build(r=reaper(accepted_classes=frozenset()))
    with pytest.raises(RealRuntimeDenied) as exc:
        run(rt.provision(REC, None))  # type: ignore[arg-type]
    assert "class_not_accepted" in exc.value.reasons
    with pytest.raises(RealRuntimeDenied):
        run(rt.start(REC, "{}"))
    with pytest.raises(RealRuntimeDenied):
        run(rt.verify_daemon())
    assert bo.calls == []


@pytest.mark.parametrize(
    ("b", "r", "reason"),
    [
        ({"real_enabled": False}, {}, "broker_real_disabled"),
        ({}, {"stop_latched": True}, "reaper_latched"),
        ({}, {"ready": False}, "reaper_not_ready"),
        ({"daemon_id": "other"}, {}, "daemon_mismatch"),
        ({"controls_hash": "0" * 64}, {}, "controls_hash_mismatch"),
    ],
)
def test_every_readiness_failure_denies(b: dict[str, Any], r: dict[str, Any], reason: str) -> None:
    rt, bo, _ = build(broker(**b), reaper(**r))
    with pytest.raises(RealRuntimeDenied) as exc:
        run(rt.provision(REC, None))  # type: ignore[arg-type]
    assert reason in exc.value.reasons and bo.calls == []


def test_an_unavailable_peer_or_a_clamped_process_denies() -> None:
    rt, bo, _ = build(b=ClientUnavailable("down"))
    with pytest.raises(RealRuntimeDenied) as down:
        run(rt.provision(REC, None))  # type: ignore[arg-type]
    assert down.value.reasons == ("peer_unavailable",)
    clamped, bo2, _ = build(inputs=inputs(controls_satisfied=False))
    with pytest.raises(RealRuntimeDenied) as exc:
        run(clamped.start(REC, "{}"))
    assert "controls_unmet" in exc.value.reasons and bo2.calls == []
    assert bo.calls == []


def test_the_default_clamp_with_unmet_controls_keeps_real_denied() -> None:
    rt, bo, _ = build(inputs=inputs(controls_satisfied=False))
    with pytest.raises(RealRuntimeDenied):
        run(rt.provision(REC, None))  # type: ignore[arg-type]
    assert bo.calls == []


def test_container_methods_fail_closed_even_when_everything_is_ready() -> None:
    rt, _, _ = build()
    with pytest.raises(RuntimeUnavailableError):
        run(rt.run_scanner(None))  # type: ignore[arg-type]
    for call in (rt.stop_and_remove_container, rt.inspect_container, rt.inspect_container_labels):
        with pytest.raises(RuntimeUnavailableError):
            run(call("a" * 64))


def test_reaper_lifecycle_calls_only_narrow_and_skip_readiness() -> None:
    rt, bo, re_ = build(r=reaper(ready=False, stop_latched=True))
    assert run(rt.request_stop(3, "operator")).ok
    assert run(rt.execution_finished("e1")).ok and run(rt.credentials_revoked("e1")).ok
    assert re_.calls == [("stop", 3, "operator"), ("finished", "e1"), ("revoked", "e1")]
    assert bo.calls == []


def test_nothing_in_the_app_reaches_the_runtime_or_the_docker_cli_from_it() -> None:
    app = Path(__file__).resolve().parents[1] / "app"
    me = app / "services" / "real_launch" / "runtime.py"
    pipeline = app / "services" / "real_launch" / "pipeline.py"
    factory = app / "services" / "real_launch" / "factory.py"  # the (unwired) dependency factory
    for path in app.rglob("*.py"):
        text = path.read_text()
        if path not in (me, pipeline, factory):  # the pipeline may use its denial type
            assert "real_launch.runtime" not in text and "CreationBrokerRuntime" not in text, path
    own = me.read_text()
    assert not re.search(r"^\s*(from|import)\s.*(DockerCliRuntime|runtime_factory)", own, re.M)
    assert "create_subprocess" not in own and "subprocess" not in own
