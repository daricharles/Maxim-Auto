"""ADR-020 §24.2: the Tool LLM Broker path of a ``real`` run. Host-free.

Builder (entries, runtime mount, agreement), the broker's closed entry-name policy, the lifecycle
(reserve with consent and a revoke proof, credential, activate, teardown), the pipeline hooks
(including every failure and cancellation exit) and the pre-bound UDS server.
"""

from __future__ import annotations

import asyncio
import dataclasses
import socket
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from app.core.exceptions import UnauthorizedError
from app.creation_broker.policy import slot_policy_reason
from app.creation_broker.records import ContainerSlot, EntrySlot, MountRef
from app.domain.llm import (
    LLMHealthStatus,
    LLMProviderKind,
    LLMProviderLocality,
    LLMProviderRecord,
)
from app.services.llm_manager.broker_runtime import (
    BrokerRuntimeService,
    ExecutionBrokerUdsServer,
    parse_broker_bearer_token,
)
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.real_launch import builder as b
from app.services.real_launch.builder import LlmGrant, RealRequestDenied, build_real_request
from app.services.real_launch.content_source import ContentUnavailable
from app.services.real_launch.llm_broker import LlmBrokerLifecycle
from app.services.real_launch.pipeline import LlmUnavailable, Stage
from tests.creation_broker_helpers import EXEC
from tests.test_real_launch_builder_readiness import adapter, ctx
from tests.test_real_launch_egress import PINS, broker_policy, egress_ctx, internal_adapter
from tests.test_real_launch_pipeline import World

GRANT = LlmGrant(provider_id=str(uuid4()), model="model-a")
NOW = datetime(2026, 12, 28, tzinfo=UTC)


def llm_adapter(**over: Any) -> Any:
    return adapter(requires_llm_broker=True, **over)


def llm_ctx(**over: Any) -> Any:
    return ctx(llm=GRANT, **over)


def provider(
    *, locality: LLMProviderLocality = LLMProviderLocality.LOCAL, enabled: bool = True
) -> LLMProviderRecord:
    return LLMProviderRecord(
        id=GRANT.provider_id,
        name="lab",
        provider_kind=LLMProviderKind.OPENAI_COMPATIBLE,
        locality=locality,
        base_url="http://127.0.0.1:1234/v1",
        default_model="model-a",
        credential_ref=None,
        credential_configured=False,
        is_enabled=enabled,
        last_health_status=LLMHealthStatus.OK,
        last_health_error=None,
        last_checked_at=None,
        created_at=NOW,
        updated_at=NOW,
    )


# -- builder -------------------------------------------------------------------------------------


def test_an_llm_request_declares_the_socket_the_token_and_a_readonly_runtime_mount() -> None:
    bundle = build_real_request(llm_adapter(), llm_ctx())
    assert b.requests_agree(bundle) == ()
    entries = [s for s in bundle.broker_request.slots if isinstance(s, EntrySlot)]
    assert [(e.name, e.entry_kind, e.permission_profile_id) for e in entries] == [
        ("llm.sock", "socket", "rt-socket-v1"),
        ("llm.auth", "file", "rt-file-v1"),
    ]
    assert entries[0].policy == b.SOCKET_POLICY and entries[1].policy == b.FILE_POLICY
    (container,) = [s for s in bundle.broker_request.slots if isinstance(s, ContainerSlot)]
    assert [(m.handle, m.mode) for m in container.mounts] == [("runtime", "ro"), ("output", "rw")]
    assert bundle.broker_request.network_mode == "none"  # the model is reached through the socket
    assert slot_policy_reason(bundle.broker_request, broker_policy()) is None


def test_egress_and_llm_share_one_runtime_mount_and_declare_four_entries() -> None:
    bundle = build_real_request(
        llm_adapter(network_mode=internal_adapter().network_mode), egress_ctx(llm=GRANT)
    )
    assert b.requests_agree(bundle) == ()
    names = [s.name for s in bundle.broker_request.slots if isinstance(s, EntrySlot)]
    assert names == ["egress.sock", "egress.auth", "llm.sock", "llm.auth"]
    (container,) = [s for s in bundle.broker_request.slots if isinstance(s, ContainerSlot)]
    assert [m.handle for m in container.mounts].count("runtime") == 1
    assert slot_policy_reason(bundle.broker_request, broker_policy()) is None


def test_an_llm_adapter_needs_a_grant_and_a_grant_needs_an_llm_adapter() -> None:
    with pytest.raises(RealRequestDenied) as missing:
        build_real_request(llm_adapter(), ctx())
    assert missing.value.reason == "llm_grant_required"
    with pytest.raises(RealRequestDenied) as undeclared:
        build_real_request(adapter(), llm_ctx())
    assert undeclared.value.reason == "llm_not_declared"


def test_a_sidecar_stays_unsupported_even_with_an_llm_grant() -> None:
    with pytest.raises(RealRequestDenied) as exc:
        build_real_request(llm_adapter(requires_temporal_sidecar=True), llm_ctx())
    assert exc.value.reason == "sidecar_unsupported"


def test_a_request_without_llm_is_unchanged() -> None:
    bundle = build_real_request(adapter(), ctx())
    assert not [s for s in bundle.broker_request.slots if isinstance(s, EntrySlot)]


# -- the broker's closed entry policy ------------------------------------------------------------


def _entry(name: str, kind: str) -> EntrySlot:
    sock = kind == "socket"
    return EntrySlot(
        slot_id=name.replace(".", "")[:30],
        name=name,
        entry_kind=kind,  # type: ignore[arg-type]
        permission_profile_id=b.SOCKET_PROFILE_ID if sock else b.FILE_PROFILE_ID,
        policy=dict(b.SOCKET_POLICY if sock else b.FILE_POLICY),
    )


def _with_entries(entries: tuple[EntrySlot, ...], *, runtime_mount: bool = True) -> Any:
    request = build_real_request(llm_adapter(), llm_ctx()).broker_request
    keep = [s for s in request.slots if not isinstance(s, EntrySlot)]
    if not runtime_mount:
        keep = [
            s.model_copy(update={"mounts": tuple(m for m in s.mounts if m.handle != "runtime")})
            if isinstance(s, ContainerSlot)
            else s
            for s in keep
        ]
    return request.model_copy(update={"slots": (*keep[:1], *entries, *keep[1:])})


@pytest.mark.parametrize(
    ("entries", "reason"),
    [
        ((_entry("agent.sock", "socket"),), "entry_name_not_allowed"),
        ((_entry("llm.sock", "file"), _entry("llm.auth", "file")), "entry_name_not_allowed"),
        ((_entry("llm.sock", "socket"), _entry("llm.sock", "socket")), "entry_name_duplicate"),
        ((_entry("llm.sock", "socket"),), "llm_entries_incomplete"),
        ((_entry("llm.auth", "file"),), "llm_entries_incomplete"),
    ],
)
def test_the_broker_refuses_unknown_misnamed_duplicate_or_half_entries(
    entries: tuple[EntrySlot, ...], reason: str
) -> None:
    assert slot_policy_reason(_with_entries(entries), broker_policy()) == reason


def test_the_llm_pair_needs_the_runtime_directory_mounted_readonly() -> None:
    pair = (_entry("llm.sock", "socket"), _entry("llm.auth", "file"))
    assert slot_policy_reason(_with_entries(pair), broker_policy()) is None
    assert (
        slot_policy_reason(_with_entries(pair, runtime_mount=False), broker_policy())
        == "llm_without_runtime_mount"
    )
    rw = _with_entries(pair)
    rw = rw.model_copy(
        update={
            "slots": tuple(
                s.model_copy(update={"mounts": (MountRef(handle="runtime", mode="rw"),)})
                if isinstance(s, ContainerSlot)
                else s
                for s in rw.slots
            )
        }
    )
    assert slot_policy_reason(rw, broker_policy()) == "mount_not_allowed"  # refused even earlier


# -- the lifecycle -------------------------------------------------------------------------------


class FakeServer:
    def __init__(self) -> None:
        self.served: socket.socket | None = None
        self.revoked = False
        self.stopped = 0
        self.fail = False

    async def serve_on(self, sock: socket.socket) -> None:
        if self.fail:
            raise OSError("boom")
        self.served = sock

    def revoke(self) -> None:
        self.revoked = True

    async def stop(self) -> None:
        self.stopped += 1


class Taker:
    def __init__(self) -> None:
        self.sockets: dict[str, dict[str, socket.socket]] = {}
        self.released: list[str] = []

    def take(self, execution_id: str, name: str) -> socket.socket | None:
        held = self.sockets.get(execution_id, {})
        sock = held.pop(name, None)
        if not held:
            self.sockets.pop(execution_id, None)
        return sock

    def release(self, execution_id: str) -> None:
        self.released.append(execution_id)
        for s in self.sockets.pop(execution_id, {}).values():
            s.close()


class Dispatcher:
    async def complete(self, request: Any) -> Any:  # pragma: no cover - never reached
        raise AssertionError("no upstream call in these tests")


def lifecycle(
    prov: LLMProviderRecord | None = None, *, consent: bool = False
) -> tuple[LlmBrokerLifecycle, ToolLLMBroker, FakeServer, Taker]:
    broker = ToolLLMBroker()
    server, taker = FakeServer(), Taker()

    async def lookup(_pid: str) -> LLMProviderRecord | None:
        return prov

    async def granted(_eid: str) -> bool:
        return consent

    life = LlmBrokerLifecycle(
        broker=broker,
        service=BrokerRuntimeService(broker=broker, dispatcher=Dispatcher()),
        provider=lookup,
        consent=granted,
        server_factory=lambda _eid: server,
    )
    life.attach(take_socket=taker.take, release=taker.release)
    return life, broker, server, taker


async def test_reserve_issues_one_lease_and_serves_it_as_the_llm_auth_entry() -> None:
    life, broker, _, _ = lifecycle(provider())
    await life.reserve(EXEC, GRANT)
    assert life.active == (EXEC,)
    token = life.content(EXEC, "llm.auth")
    assert token.endswith(b"\n") and token.count(b"\n") == 1
    token_id, secret = parse_broker_bearer_token(token.decode().strip())
    lease = broker.verify_lease(token_id=token_id, token_secret=secret, expected_execution_id=EXEC)
    assert (lease.model, lease.max_requests) == ("model-a", 50) and lease.execution_id == EXEC
    with pytest.raises(LlmUnavailable) as again:
        await life.reserve(EXEC, GRANT)
    assert again.value.reason == "llm_already_reserved"


async def test_only_the_llm_auth_entry_of_a_reserved_run_has_content() -> None:
    life, _, _, _ = lifecycle(provider())
    with pytest.raises(ContentUnavailable):
        life.content(EXEC, "llm.auth")  # not reserved
    await life.reserve(EXEC, GRANT)
    for name in ("egress.auth", "token.txt", "llm.sock"):
        with pytest.raises(ContentUnavailable):
            life.content(EXEC, name)


@pytest.mark.parametrize(
    ("prov", "consent", "reason"),
    [
        (None, False, "llm_provider_unavailable"),
        (provider(enabled=False), False, "llm_provider_unavailable"),
        (
            provider(locality=LLMProviderLocality.EXTERNAL_CLOUD),
            False,
            "llm_external_consent_required",
        ),
    ],
)
async def test_an_unknown_disabled_or_unconsented_external_provider_is_refused(
    prov: LLMProviderRecord | None, consent: bool, reason: str
) -> None:
    life, broker, _, _ = lifecycle(prov, consent=consent)
    with pytest.raises(LlmUnavailable) as exc:
        await life.reserve(EXEC, GRANT)
    assert exc.value.reason == reason
    assert life.active == () and broker.revoke_execution_tokens(EXEC) == 0  # no lease left over


async def test_an_external_provider_with_the_engagements_consent_is_allowed() -> None:
    life, _, _, _ = lifecycle(provider(locality=LLMProviderLocality.EXTERNAL_CLOUD), consent=True)
    await life.reserve(EXEC, GRANT)
    assert life.active == (EXEC,)


async def test_an_unreadable_provider_or_consent_means_no() -> None:
    life, _, _, _ = lifecycle(provider())

    async def boom(_x: str) -> Any:
        raise RuntimeError("db down")

    life.provider = boom
    with pytest.raises(LlmUnavailable) as one:
        await life.reserve(EXEC, GRANT)
    assert one.value.reason == "llm_provider_error"
    life2, _, _, _ = lifecycle(provider(locality=LLMProviderLocality.EXTERNAL_CLOUD))
    life2.consent = boom
    with pytest.raises(LlmUnavailable) as two:
        await life2.reserve(EXEC, GRANT)
    assert two.value.reason == "llm_consent_error"


async def test_a_revoke_that_does_not_take_effect_denies_the_launch() -> None:
    life, broker, _, _ = lifecycle(provider())
    broker.revoke_execution_tokens = lambda _eid: 0  # type: ignore[method-assign]
    with pytest.raises(LlmUnavailable) as exc:
        await life.reserve(EXEC, GRANT)
    assert exc.value.reason == "llm_revoke_not_effective"
    assert life.active == ()


async def test_a_budget_the_broker_refuses_is_a_closed_reason() -> None:
    life, _, _, _ = lifecycle(provider())
    with pytest.raises(LlmUnavailable) as exc:
        await life.reserve(EXEC, dataclasses.replace(GRANT, ttl_seconds=1))
    assert exc.value.reason == "llm_lease_refused"


async def test_activate_serves_the_provisioners_socket_and_teardown_revokes_and_stops() -> None:
    life, broker, server, taker = lifecycle(provider())
    a, b_ = socket.socketpair()
    taker.sockets[EXEC] = {"llm.sock": a}
    await life.reserve(EXEC, GRANT)
    token_id, secret = parse_broker_bearer_token(life.content(EXEC, "llm.auth").decode().strip())
    await life.activate(EXEC)
    assert server.served is a
    await life.teardown(EXEC)
    assert server.revoked and server.stopped == 1 and life.active == ()
    with pytest.raises(UnauthorizedError):
        broker.verify_lease(token_id=token_id, token_secret=secret)
    await life.teardown(EXEC)  # idempotent
    b_.close()
    a.close()


async def test_activate_needs_a_reservation_and_a_bound_socket_and_never_leaks_one() -> None:
    life, _, server, taker = lifecycle(provider())
    with pytest.raises(LlmUnavailable) as none:
        await life.activate(EXEC)
    assert none.value.reason == "llm_not_reserved"
    await life.reserve(EXEC, GRANT)
    with pytest.raises(LlmUnavailable) as missing:
        await life.activate(EXEC)
    assert missing.value.reason == "llm_socket_missing"
    a, b_ = socket.socketpair()
    taker.sockets[EXEC] = {"llm.sock": a}
    server.fail = True
    with pytest.raises(LlmUnavailable) as failed:
        await life.activate(EXEC)
    assert failed.value.reason == "llm_activation_failed" and a.fileno() == -1  # closed
    b_.close()


async def test_teardown_releases_a_socket_that_never_listened_and_close_all_stops_every_run() -> (
    None
):
    life, _, _, taker = lifecycle(provider())
    a, b_ = socket.socketpair()
    taker.sockets[EXEC] = {"llm.sock": a}
    await life.reserve(EXEC, GRANT)
    await life.close_all()
    assert taker.released == [EXEC] and a.fileno() == -1 and life.active == ()
    b_.close()


# -- the pre-bound server --------------------------------------------------------------------------


async def test_the_server_serves_a_prebound_socket_and_refuses_unauthenticated_requests() -> None:
    broker = ToolLLMBroker()
    service = BrokerRuntimeService(broker=broker, dispatcher=Dispatcher())
    eid = str(uuid4())
    with tempfile.TemporaryDirectory(prefix="llm") as tmp:
        path = Path(tmp) / "llm.sock"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(path))
        server = ExecutionBrokerUdsServer(service=service, execution_id=eid, socket_dir=Path(tmp))
        await server.serve_on(sock)
        reader, writer = await asyncio.open_unix_connection(str(path))
        writer.write(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
        await writer.drain()
        head = await asyncio.wait_for(reader.readline(), 5)
        assert b"401" in head  # no credential: refused, nothing forwarded
        writer.close()
        with pytest.raises(Exception):  # noqa: B017 - any refusal to serve twice
            await server.serve_on(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        await server.stop()  # the server itself never unlinks the entry (the reaper removes it)


# -- the pipeline's hooks ------------------------------------------------------------------------


class FakeLlm:
    def __init__(self, log: list[str]) -> None:
        self.log = log
        self.fail_reserve: str | None = None
        self.fail_activate: str | None = None
        self.torn: list[str] = []

    async def reserve(self, execution_id: str, grant: LlmGrant) -> None:
        self.log.append("llm_reserve")
        if self.fail_reserve:
            raise LlmUnavailable(self.fail_reserve)

    async def activate(self, execution_id: str) -> None:
        self.log.append("llm_activate")
        if self.fail_activate:
            raise LlmUnavailable(self.fail_activate)

    async def teardown(self, execution_id: str) -> None:
        self.log.append("llm_teardown")
        self.torn.append(execution_id)


def llm_inputs(w: World) -> Any:
    base = w.inputs()
    return dataclasses.replace(base, ctx=dataclasses.replace(base.ctx, llm=GRANT))


@pytest.fixture
def w(tmp_path: Path) -> World:
    return World(tmp_path)


async def test_the_lease_is_reserved_before_provisioning_and_activated_just_before_start(
    w: World,
) -> None:
    llm = FakeLlm(w.rt.log)
    out = await w.pipeline(llm=llm).run(llm_inputs(w))
    assert out.started and out.stage is Stage.STARTED
    assert w.rt.log == [
        "prelaunch", "llm_reserve", "provision", "readiness", "llm_activate", "start",
    ]  # fmt: skip
    assert llm.torn == []  # a started run keeps its broker until the scan has stopped


async def test_a_run_without_llm_never_touches_the_broker(w: World) -> None:
    llm = FakeLlm(w.rt.log)
    out = await w.pipeline(llm=llm).run(w.inputs())
    assert out.started and not any(e.startswith("llm") for e in w.rt.log)


async def test_a_refused_reservation_stops_before_anything_is_created(w: World) -> None:
    llm = FakeLlm(w.rt.log)
    llm.fail_reserve = "llm_external_consent_required"
    out = await w.pipeline(llm=llm).run(llm_inputs(w))
    assert not out.started and out.stage is Stage.PROVISION and not out.provisioned
    assert out.reasons == ("llm_unavailable:llm_external_consent_required",)
    assert "provision" not in w.rt.log and "finished" not in w.rt.log
    assert llm.torn == [w.inputs().ctx.execution_id]


async def test_without_a_configured_broker_a_request_that_needs_one_is_refused(w: World) -> None:
    out = await w.pipeline().run(llm_inputs(w))  # the default has no broker
    assert out.reasons == ("llm_unavailable:llm_not_configured",)
    assert "provision" not in w.rt.log


async def test_every_stop_after_provisioning_tears_the_broker_down(w: World) -> None:
    llm = FakeLlm(w.rt.log)
    w.fence_allowed = False
    denied = await w.pipeline(llm=llm).run(llm_inputs(w))
    assert denied.stage is Stage.FENCE and denied.cleanup_requested and llm.torn
    w.fence_allowed = True
    from types import SimpleNamespace

    llm2 = FakeLlm(w.rt.log)
    w.rt.start_result = SimpleNamespace(ok=False, reason="start_refused", started=())
    refused = await w.pipeline(llm=llm2).run(llm_inputs(w))
    assert refused.stage is Stage.START and llm2.torn


async def test_a_failed_activation_cleans_up_instead_of_starting(w: World) -> None:
    llm = FakeLlm(w.rt.log)
    llm.fail_activate = "llm_activation_failed"
    out = await w.pipeline(llm=llm).run(llm_inputs(w))
    assert not out.started and out.stage is Stage.START and out.cleanup_requested
    assert out.reasons == ("llm_llm_activation_failed",) and "start" not in w.rt.log
    assert w.rt.log.index("llm_teardown") < w.rt.log.index("finished")


async def test_a_failed_reservation_also_releases_the_egress_path(w: World) -> None:
    from tests.test_real_launch_egress import FakeEgress

    eg, llm = FakeEgress(w.rt.log), FakeLlm(w.rt.log)
    llm.fail_reserve = "llm_provider_unavailable"
    base = llm_inputs(w)
    inputs = dataclasses.replace(base, ctx=dataclasses.replace(base.ctx, egress=PINS))
    out = await w.pipeline(egress=eg, llm=llm).run(inputs)
    assert not out.started and eg.torn and llm.torn


async def test_cancellation_during_the_pass_tears_the_broker_down_and_propagates(
    w: World,
) -> None:
    llm = FakeLlm(w.rt.log)

    async def cancelled(*_a: Any) -> Any:
        raise asyncio.CancelledError

    w.rt.provision = cancelled  # type: ignore[method-assign]
    with pytest.raises(asyncio.CancelledError):
        await w.pipeline(llm=llm).run(llm_inputs(w))
    assert llm.torn


async def test_finish_revokes_the_broker_before_the_credentials_and_only_once_the_scan_stopped(
    w: World,
) -> None:
    llm = FakeLlm(w.rt.log)
    pipeline = w.pipeline(llm=llm)
    early = await pipeline.finish("e", scan_stopped=False, destination=None)
    assert early.reasons == ("scan_not_stopped",) and llm.torn == []
    done = await pipeline.finish("e", scan_stopped=True, destination=None)
    assert done.cleanup_requested and llm.torn == ["e"]
    assert w.rt.log.index("llm_teardown") < w.rt.log.index("finished")
