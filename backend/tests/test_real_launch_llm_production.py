"""ADR-020 §31 (Item 2): the production LLM path of a ``real`` run. Host-free.

The lifecycle, broker and pipeline already had their own tests (§24.2); these add the claude-proxy
dispatcher to that chain: the dispatcher is revoked with the lease before teardown continues, on
every exit, and the production builder fails closed. Nothing here reaches a network.
"""

from __future__ import annotations

import asyncio
import dataclasses
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from app.core.config import Settings
from app.domain.llm import LLMProviderLocality
from app.services.llm_manager.broker_runtime import (
    BrokerRuntimeService,
    BrokerUpstreamRequest,
    BrokerUpstreamResponse,
)
from app.services.llm_manager.claude_proxy_dispatcher import (
    ClaudeProxyConfig,
    ClaudeProxyDispatcher,
    DispatcherConfigError,
    DispatchRevoked,
)
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.real_launch.llm_broker import LlmBrokerLifecycle, build_llm_lifecycle
from app.services.real_launch.pipeline import LlmUnavailable, NoLlmPath
from tests.creation_broker_helpers import EXEC
from tests.test_real_launch_llm_broker import GRANT, provider
from tests.test_real_launch_pipeline import World


def _request(execution_id: str = EXEC, provider_id: str = "p") -> BrokerUpstreamRequest:
    return BrokerUpstreamRequest(
        execution_id=execution_id,
        tool_id="real-tool",
        provider_id=provider_id,
        model="model-a",
        dialect="openai",
        messages=({"role": "user", "content": "hello"},),
        max_tokens=16,
    )


class Gate:
    """A transport that never answers until released, so a call stays in flight."""

    def __init__(self) -> None:
        self.release = asyncio.Event()
        self.started = asyncio.Event()

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.started.set()
        await self.release.wait()
        return httpx.Response(200, json={"message": "late", "latency": 1})


def _real_dispatcher(gate: Gate, provider_id: str = "p") -> ClaudeProxyDispatcher:
    cfg = ClaudeProxyConfig(base_url="http://127.0.0.1:8765", provider_id=provider_id)
    return ClaudeProxyDispatcher(cfg, transport=httpx.MockTransport(gate))


class SpyDispatcher:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    async def complete(self, request: BrokerUpstreamRequest) -> BrokerUpstreamResponse:
        raise AssertionError("no upstream call in this test")  # pragma: no cover

    def revoke_execution(self, execution_id: str) -> int:
        self.log.append(f"dispatcher_revoke:{execution_id}")
        return 0


def _lifecycle(dispatcher: Any, *, consent: bool = False) -> LlmBrokerLifecycle:
    broker = ToolLLMBroker()

    async def lookup(_pid: str) -> Any:
        return provider()

    async def granted(_eid: str) -> bool:
        return consent

    return LlmBrokerLifecycle(
        broker=broker,
        service=BrokerRuntimeService(broker=broker, dispatcher=dispatcher),
        provider=lookup,
        consent=granted,
    )


async def test_teardown_cancels_an_inflight_upstream_call_and_refuses_later_ones() -> None:
    gate = Gate()
    life = _lifecycle(_real_dispatcher(gate))
    dispatcher = life.service._dispatcher
    call = asyncio.ensure_future(dispatcher.complete(_request()))
    await asyncio.wait_for(gate.started.wait(), 2)
    await life.reserve(EXEC, GRANT)
    await life.teardown(EXEC)
    with pytest.raises(DispatchRevoked):
        await asyncio.wait_for(call, 2)
    with pytest.raises(DispatchRevoked):
        await dispatcher.complete(_request())
    gate.release.set()


async def test_teardown_without_a_reservation_still_revokes_the_dispatcher() -> None:
    log: list[str] = []
    life = _lifecycle(SpyDispatcher(log))
    await life.teardown(EXEC)  # a refused reservation, a restart: nothing held, still revoked
    await life.teardown(EXEC)  # idempotent
    assert log == [f"dispatcher_revoke:{EXEC}"] * 2


async def test_revoking_one_execution_leaves_another_running() -> None:
    gate = Gate()
    life = _lifecycle(_real_dispatcher(gate))
    dispatcher = life.service._dispatcher
    other = str(uuid4())
    call = asyncio.ensure_future(dispatcher.complete(_request(other)))
    await asyncio.wait_for(gate.started.wait(), 2)
    await life.teardown(EXEC)
    gate.release.set()
    assert (await asyncio.wait_for(call, 2)).content == "late"


async def test_a_denied_fence_revokes_the_dispatcher(tmp_path: Path) -> None:
    w, log = World(tmp_path), []
    life = _lifecycle(SpyDispatcher(log))
    life.service._dispatcher.log = w.rt.log
    base = w.inputs()
    inputs = dataclasses.replace(base, ctx=dataclasses.replace(base.ctx, llm=GRANT))
    w.fence_allowed = False
    out = await w.pipeline(llm=life).run(inputs)
    assert out.cleanup_requested
    assert any(e.startswith("dispatcher_revoke:") for e in w.rt.log)
    assert life.active == ()


async def test_a_cancelled_pass_revokes_the_dispatcher(tmp_path: Path) -> None:
    w = World(tmp_path)
    life = _lifecycle(SpyDispatcher(w.rt.log))

    async def cancelled(*_a: Any) -> Any:
        raise asyncio.CancelledError

    w.rt.provision = cancelled  # type: ignore[method-assign]
    base = w.inputs()
    inputs = dataclasses.replace(base, ctx=dataclasses.replace(base.ctx, llm=GRANT))
    with pytest.raises(asyncio.CancelledError):
        await w.pipeline(llm=life).run(inputs)
    assert any(e.startswith("dispatcher_revoke:") for e in w.rt.log)


async def test_finish_revokes_the_dispatcher_before_the_credentials_are_reported(
    tmp_path: Path,
) -> None:
    """The stop path (emergency stop, end of run, supervisor) ends in ``finish``."""
    w = World(tmp_path)
    life = _lifecycle(SpyDispatcher(w.rt.log))
    pipeline = w.pipeline(llm=life)
    early = await pipeline.finish("e", scan_stopped=False, destination=None)
    assert early.reasons == ("scan_not_stopped",)
    assert "dispatcher_revoke:e" not in w.rt.log  # nothing is torn down while the scan runs
    done = await pipeline.finish("e", scan_stopped=True, destination=None)
    assert done.cleanup_requested
    assert w.rt.log.index("dispatcher_revoke:e") < w.rt.log.index("finished")


async def test_close_all_at_shutdown_revokes_every_held_run() -> None:
    log: list[str] = []
    life = _lifecycle(SpyDispatcher(log))
    await life.reserve(EXEC, GRANT)
    await life.close_all()
    assert log and set(log) == {f"dispatcher_revoke:{EXEC}"}  # the server revokes it again
    assert life.active == ()


# -- the production builder ----------------------------------------------------------------------


class _Sessions:
    """A session factory whose provider table is empty."""

    def __call__(self) -> Any:
        class Ctx:
            async def __aenter__(self_inner) -> Any:
                class Session:
                    async def get(self_s, *_a: Any) -> None:
                        return None

                return Session()

            async def __aexit__(self_inner, *_a: Any) -> None:
                return None

        return Ctx()


def _settings(**over: Any) -> Settings:
    return Settings(env="testing", **over)


def test_without_a_configured_proxy_there_is_no_lifecycle_and_the_pipeline_refuses() -> None:
    assert build_llm_lifecycle(_settings(), ToolLLMBroker(), _Sessions()) is None  # type: ignore[arg-type]


async def test_a_run_that_needs_a_model_is_refused_when_no_proxy_is_configured() -> None:
    with pytest.raises(LlmUnavailable) as exc:
        await NoLlmPath().reserve(EXEC, GRANT)
    assert exc.value.reason == "llm_not_configured"


def test_a_configured_proxy_without_a_provider_id_stops_startup() -> None:
    with pytest.raises(DispatcherConfigError):
        build_llm_lifecycle(
            _settings(llm_proxy_url="http://127.0.0.1:8765"),
            ToolLLMBroker(),
            _Sessions(),  # type: ignore[arg-type]
        )


async def test_the_production_lifecycle_serves_only_the_configured_proxy_and_refuses_consent() -> (
    None
):
    pid = str(uuid4())
    life = build_llm_lifecycle(
        _settings(llm_proxy_url="http://127.0.0.1:8765", llm_proxy_provider_id=pid),
        ToolLLMBroker(),
        _Sessions(),  # type: ignore[arg-type]
    )
    assert life is not None
    assert isinstance(life.service._dispatcher, ClaudeProxyDispatcher)
    assert await life.consent(EXEC) is False  # no persisted data-sharing consent: external denied
    with pytest.raises(LlmUnavailable) as exc:  # an unknown provider row denies, no fallback
        await life.reserve(EXEC, dataclasses.replace(GRANT, provider_id=pid))
    assert exc.value.reason == "llm_provider_unavailable"


async def test_an_external_provider_is_refused_because_no_consent_is_stored() -> None:
    pid = str(uuid4())
    life = build_llm_lifecycle(
        _settings(llm_proxy_url="http://127.0.0.1:8765", llm_proxy_provider_id=pid),
        ToolLLMBroker(),
        _Sessions(),  # type: ignore[arg-type]
    )
    assert life is not None

    async def external(_pid: str) -> Any:
        return provider(locality=LLMProviderLocality.EXTERNAL_CLOUD)

    life.provider = external
    with pytest.raises(LlmUnavailable) as exc:
        await life.reserve(EXEC, GRANT)
    assert exc.value.reason == "llm_external_consent_required"
