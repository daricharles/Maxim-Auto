"""ADR-020 §7.3 / §22.12: the egress path of an ``internal_only`` real run. Host-free.

Builder (entries, runtime mount, broker policy), the proxy's pre-bound mode, the lifecycle
(reserve, credential, activate, teardown), the pipeline hooks (including every failure and
cancellation exit) and the probe binary's ``--egress`` mode against a fake proxy.
"""

# ruff: noqa: S603  (the tests run binaries they just compiled from this repository)
from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import errno
import shutil
import socket
import subprocess
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.core.exceptions import ValidationAppError
from app.creation_broker.canonical import sha256_hex
from app.creation_broker.policy import slot_policy_reason
from app.creation_broker.records import ContainerSlot, EntrySlot
from app.domain.execution_adapters import AdapterCapabilities
from app.domain.launch_decision import HostnameScopeBasis
from app.services.egress_proxy import (
    PROXY_ERROR_HEADER,
    ExecutionEgressProxy,
    TargetEgressScope,
)
from app.services.network_policy import ExecutionNetworkMode
from app.services.real_launch import builder as b
from app.services.real_launch import http_probe as hp
from app.services.real_launch.builder import EgressPins, RealRequestDenied, build_real_request
from app.services.real_launch.content_source import ContentUnavailable
from app.services.real_launch.egress import EgressLifecycle
from app.services.real_launch.factory import EntryGrantConfig, _provisioner
from app.services.real_launch.pipeline import (
    EgressUnavailable,
    FinishOutcome,
    PipelineOutcome,
    Stage,
)
from app.services.real_launch.supervisor import HarvestingSupervisor
from tests.creation_broker_helpers import EXEC, policy
from tests.test_real_launch_builder_readiness import adapter, ctx, internal_ctx
from tests.test_real_launch_pipeline import World

ROOT = Path(__file__).resolve().parents[2]
PINS = EgressPins("10.0.0.5", 8080)
URL = "http://10.0.0.5:8080"


def internal_adapter() -> AdapterCapabilities:
    return adapter(network_mode=ExecutionNetworkMode.INTERNAL_ONLY)


def egress_ctx(**over: Any) -> Any:
    base: dict[str, Any] = {
        "egress": PINS,
        "pinned_target_set_hash": PINS.set_hash(),
        "hostname_scope_basis": HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET,
    }
    return ctx(**{**base, **over})


def broker_policy() -> Any:
    """What a broker configured for this tool holds (entrypoint id aside)."""
    return policy(
        entrypoints=frozenset({"run-scan"}),
        output_handles=frozenset({"output"}),
        permission_profiles={
            b.SOCKET_PROFILE_ID: dict(b.SOCKET_POLICY),
            b.FILE_PROFILE_ID: dict(b.FILE_POLICY),
        },
    )


# -- builder -------------------------------------------------------------------------------------


def test_an_egress_request_declares_the_socket_the_credential_and_a_readonly_runtime_mount() -> (
    None
):
    bundle = build_real_request(internal_adapter(), egress_ctx())
    assert b.requests_agree(bundle) == ()
    slots = bundle.broker_request.slots
    assert [s.kind for s in slots] == [
        "runtime_dir", "runtime_dir_entry", "runtime_dir_entry",
        "scanner_container", "output_staging",
    ]  # fmt: skip
    sock, auth = [s for s in slots if isinstance(s, EntrySlot)]
    assert (sock.name, sock.entry_kind, sock.permission_profile_id) == (
        "egress.sock", "socket", "rt-socket-v1",
    )  # fmt: skip
    assert (auth.name, auth.entry_kind, auth.permission_profile_id) == (
        "egress.auth", "file", "rt-file-v1",
    )  # fmt: skip
    assert sock.policy == b.SOCKET_POLICY and auth.policy == b.FILE_POLICY
    (container,) = [s for s in slots if isinstance(s, ContainerSlot)]
    assert [(m.handle, m.mode) for m in container.mounts] == [("runtime", "ro"), ("output", "rw")]
    assert bundle.broker_request.pinned_target_set_hash == PINS.set_hash()


def test_a_request_without_egress_is_unchanged() -> None:
    bundle = build_real_request(internal_adapter(), internal_ctx())
    kinds = [s.kind for s in bundle.broker_request.slots]
    assert "runtime_dir_entry" not in kinds
    (container,) = [s for s in bundle.broker_request.slots if isinstance(s, ContainerSlot)]
    assert [(m.handle, m.mode) for m in container.mounts] == [("output", "rw")]


def test_egress_needs_internal_only_and_the_pinned_set_of_that_destination() -> None:
    with pytest.raises(RealRequestDenied) as none_mode:
        build_real_request(adapter(), egress_ctx())  # adapter network mode is none
    assert none_mode.value.reason == "egress_requires_internal_only"
    with pytest.raises(RealRequestDenied) as mismatch:
        build_real_request(internal_adapter(), egress_ctx(pinned_target_set_hash="e" * 64))
    assert mismatch.value.reason == "egress_pin_mismatch"
    assert PINS.set_hash() == sha256_hex(["10.0.0.5:8080"])


def test_the_broker_policy_accepts_exactly_this_shape_and_refuses_drift() -> None:
    request = build_real_request(internal_adapter(), egress_ctx()).broker_request
    assert slot_policy_reason(request, broker_policy()) is None
    widened = {**b.SOCKET_POLICY, "mode": "0660"}
    drift = dataclasses.replace(
        broker_policy(),
        permission_profiles={"rt-socket-v1": widened, "rt-file-v1": dict(b.FILE_POLICY)},
    )
    assert slot_policy_reason(request, drift) == "permission_profile_mismatch"
    no_runtime = dataclasses.replace(broker_policy(), mount_handles={"output": "rw"})
    assert slot_policy_reason(request, no_runtime) in (
        "mount_not_allowed", "permission_profile_mismatch",
    )  # fmt: skip


def test_the_apparmor_profile_already_allows_exactly_the_runtime_socket_and_credential() -> None:
    text = (ROOT / "execution" / "policies" / "apparmor" / "cs-tool-v1").read_text()
    for rule in (
        "network unix stream,",
        "/mnt/runtime/egress.auth r,",
        "/mnt/runtime/egress.sock rw,",
        "/run/cybersentinel-reaper/*/egress.sock rw,",
    ):
        assert rule in text.splitlines()[0:0] or any(
            line.strip() == rule for line in text.splitlines()
        ), rule
    # nothing but sockets is writable under the runtime mount, and nothing under it may be listed
    runtime_writes = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip().startswith("/mnt/runtime") and " rw" in ln
    ]
    assert runtime_writes == ["/mnt/runtime/egress.sock rw,", "/mnt/runtime/llm.sock rw,"]


# -- the proxy on a pre-bound socket ------------------------------------------------------------


def short_dir() -> Path:
    return Path(tempfile.mkdtemp(prefix="cs-eg-", dir="/tmp"))  # AF_UNIX paths are short


def scope(**over: Any) -> TargetEgressScope:
    base: dict[str, Any] = {
        "execution_id": EXEC, "allowed_hostnames": (), "pinned_ips": ("10.0.0.5",),
        "allowed_ports": (8080,), "allow_private_targets": True,
    }  # fmt: skip
    base.update(over)
    return TargetEgressScope(**base)


def test_an_ip_only_scope_reaches_its_pinned_ip_and_no_hostname() -> None:
    s = scope()
    assert s.authorize_destination("10.0.0.5", 8080) == "10.0.0.5"
    for host, port in (("10.0.0.6", 8080), ("10.0.0.5", 80), ("example.com", 8080)):
        with pytest.raises(ValidationAppError):
            s.authorize_destination(host, port)


@pytest.mark.parametrize(
    ("ip", "allow_private"),
    [("127.0.0.1", True), ("169.254.169.254", True), ("10.0.0.5", False), ("0.0.0.0", True)],  # noqa: S104
)
def test_the_address_policy_still_refuses_loopback_metadata_and_unopted_private_targets(
    ip: str, allow_private: bool
) -> None:
    with pytest.raises(ValidationAppError):
        scope(pinned_ips=(ip,), allow_private_targets=allow_private)


async def _http(path: Path, request: bytes) -> bytes:
    reader, writer = await asyncio.open_unix_connection(str(path))
    writer.write(request)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), timeout=10)
    writer.close()
    return data


def _bound(directory: Path, name: str = "egress.sock") -> tuple[socket.socket, Path]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    path = directory / name
    sock.bind(str(path))
    return sock, path


async def test_a_prebound_proxy_serves_authenticated_requests_and_only_to_the_pinned_target() -> (
    None
):
    dialed: list[tuple[str, int]] = []

    async def dialer(ip: str, port: int) -> Any:
        dialed.append((ip, port))
        r = asyncio.StreamReader()
        r.feed_data(b"HTTP/1.0 200 OK\r\nServer: up/1\r\n\r\nhello")
        r.feed_eof()

        class W:
            def write(self, _d: bytes) -> None: ...
            async def drain(self) -> None: ...
            def close(self) -> None: ...
            async def wait_closed(self) -> None: ...

        return r, W()

    directory = short_dir()
    sock, path = _bound(directory)
    proxy = ExecutionEgressProxy(scope=scope(), socket_dir=None, dialer=dialer)
    await proxy.serve_on(sock)
    try:
        auth = f"Proxy-Authorization: Basic {proxy.proxy_auth_token}\r\n"
        ok = await _http(path, f"GET {URL}/ HTTP/1.0\r\nHost: x\r\n{auth}\r\n".encode())
        assert (
            ok.startswith(b"HTTP/1.0 200")
            and ok.endswith(b"hello")
            and dialed == [("10.0.0.5", 8080)]
        )
        noauth = await _http(path, f"GET {URL}/ HTTP/1.0\r\n\r\n".encode())
        assert noauth.startswith(b"HTTP/1.1 407") and PROXY_ERROR_HEADER.encode() in noauth
        other = await _http(path, f"GET http://10.0.0.6:8080/ HTTP/1.0\r\n{auth}\r\n".encode())
        assert other.startswith(b"HTTP/1.1 403") and PROXY_ERROR_HEADER.encode() in other
        assert dialed == [("10.0.0.5", 8080)]  # the refused ones dialed nothing
        with pytest.raises(RuntimeError):
            await proxy.serve_on(socket.socket(socket.AF_UNIX))  # already serving
        with pytest.raises(RuntimeError):
            _ = proxy.socket_path  # owns no path
    finally:
        await proxy.stop()
        shutil.rmtree(directory, ignore_errors=True)
    with pytest.raises(OSError):  # revoked and stopped: nothing listens any more
        await _http(path, b"")  # the file is gone with the directory


# -- the lifecycle -------------------------------------------------------------------------------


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


def lifecycle(*, allow: bool = True) -> tuple[EgressLifecycle, Taker]:
    async def allow_private(_eid: str) -> bool:
        return allow

    life, taker = EgressLifecycle(allow_private=allow_private), Taker()
    life.attach(take_socket=taker.take, release=taker.release)
    return life, taker


async def test_reserve_validates_the_destination_against_the_address_policy() -> None:
    life, _ = lifecycle()
    await life.reserve(EXEC, PINS)
    assert life.active == (EXEC,)
    with pytest.raises(EgressUnavailable) as again:
        await life.reserve(EXEC, PINS)
    assert again.value.reason == "egress_already_reserved"
    for pins, allow in ((EgressPins("127.0.0.1", 8080), True), (PINS, False)):
        denied, _ = lifecycle(allow=allow)
        with pytest.raises(EgressUnavailable) as exc:
            await denied.reserve(EXEC, pins)
        assert exc.value.reason == "egress_scope_refused" and denied.active == ()


async def test_an_unreadable_engagement_policy_means_no_private_target() -> None:
    async def boom(_eid: str) -> bool:
        raise RuntimeError("db down")

    life = EgressLifecycle(allow_private=boom)
    with pytest.raises(EgressUnavailable) as exc:
        await life.reserve(EXEC, PINS)
    assert exc.value.reason == "egress_scope_error" and life.active == ()


async def test_the_credential_is_served_only_for_the_auth_entry_of_a_reserved_run() -> None:
    life, _ = lifecycle()
    with pytest.raises(ContentUnavailable):
        life.content(EXEC, "egress.auth")  # not reserved
    await life.reserve(EXEC, PINS)
    data = life.content(EXEC, "egress.auth")
    token = data.decode("ascii")
    assert token.endswith("\n") and token.count("\n") == 1
    base64.b64decode(token.strip(), validate=True)  # exactly the base64 the probe sends
    with pytest.raises(ContentUnavailable):
        life.content(EXEC, "other.file")
    await life.teardown(EXEC)
    with pytest.raises(ContentUnavailable):
        life.content(EXEC, "egress.auth")  # gone with the proxy


async def test_activate_serves_the_provisioners_socket_and_teardown_stops_it() -> None:
    life, taker = lifecycle()
    await life.reserve(EXEC, PINS)
    directory = short_dir()
    try:
        sock, path = _bound(directory)
        taker.sockets[EXEC] = {"egress.sock": sock}
        await life.activate(EXEC)
        reply = await _http(path, b"GET http://10.0.0.5:8080/ HTTP/1.0\r\n\r\n")
        assert reply.startswith(b"HTTP/1.1 407")  # listening, and it wants the credential
        await life.teardown(EXEC)
        await life.teardown(EXEC)  # idempotent
        assert life.active == ()
        with pytest.raises(OSError) as refused:
            await _http(path, b"GET / HTTP/1.0\r\n\r\n")
        assert refused.value.errno in (errno.ECONNREFUSED, errno.ENOENT)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


async def test_activate_refuses_without_a_reservation_or_a_socket_and_never_leaks_one() -> None:
    life, taker = lifecycle()
    with pytest.raises(EgressUnavailable) as unreserved:
        await life.activate(EXEC)
    assert unreserved.value.reason == "egress_not_reserved"
    await life.reserve(EXEC, PINS)
    with pytest.raises(EgressUnavailable) as missing:
        await life.activate(EXEC)
    assert missing.value.reason == "egress_socket_missing"
    # a socket bound but never served is closed by teardown through the provisioner
    directory = short_dir()
    try:
        sock, _ = _bound(directory)
        taker.sockets[EXEC] = {"egress.sock": sock}
        await life.teardown(EXEC)
        assert taker.released == [EXEC] and sock.fileno() == -1
    finally:
        shutil.rmtree(directory, ignore_errors=True)


async def test_close_all_tears_down_every_run() -> None:
    life, _ = lifecycle()
    other = "22222222-2222-4222-8222-222222222222"
    await life.reserve(EXEC, PINS)
    await life.reserve(other, PINS)
    await life.close_all()
    assert life.active == ()


def test_the_provisioner_gets_the_credential_from_the_lifecycle_and_files_from_the_store(
    tmp_path: Path,
) -> None:
    life, _ = lifecycle()
    grants = EntryGrantConfig(
        runtime_root=tmp_path, reaper_uid=1, daemon_uid=2, runtime_account="x", container_uid=3
    )
    prov = _provisioner(grants, life)
    content = prov._content  # type: ignore[attr-defined]
    with pytest.raises(ContentUnavailable):
        content(EXEC, "egress.auth")  # served by the lifecycle: nothing reserved yet
    with pytest.raises(ContentUnavailable) as other:
        content(EXEC, "token.txt")  # no content store configured
    assert other.value.reason == "content_store_unavailable"
    assert life._take is not None and life._release is not None  # attached


# -- the pipeline's hooks ------------------------------------------------------------------------


class FakeEgress:
    def __init__(self, log: list[str]) -> None:
        self.log = log
        self.fail_reserve: str | None = None
        self.fail_activate: str | None = None
        self.torn: list[str] = []

    async def reserve(self, execution_id: str, pins: EgressPins) -> None:
        self.log.append("egress_reserve")
        if self.fail_reserve:
            raise EgressUnavailable(self.fail_reserve)

    async def activate(self, execution_id: str) -> None:
        self.log.append("egress_activate")
        if self.fail_activate:
            raise EgressUnavailable(self.fail_activate)

    async def teardown(self, execution_id: str) -> None:
        self.log.append("egress_teardown")
        self.torn.append(execution_id)


def egress_inputs(w: World) -> Any:
    return dataclasses.replace(w.inputs(), ctx=dataclasses.replace(w.inputs().ctx, egress=PINS))


@pytest.fixture
def w(tmp_path: Path) -> World:
    return World(tmp_path)


async def test_the_proxy_is_reserved_before_provisioning_and_activated_just_before_start(
    w: World,
) -> None:
    eg = FakeEgress(w.rt.log)
    out = await w.pipeline(egress=eg).run(egress_inputs(w))
    assert out.started and out.stage is Stage.STARTED
    assert w.rt.log == [
        "prelaunch", "egress_reserve", "provision", "readiness", "egress_activate", "start",
    ]  # fmt: skip
    assert eg.torn == []  # a started run keeps its proxy until the scan has stopped


async def test_a_run_without_egress_never_touches_the_proxy(w: World) -> None:
    eg = FakeEgress(w.rt.log)
    out = await w.pipeline(egress=eg).run(w.inputs())
    assert out.started and not any(e.startswith("egress") for e in w.rt.log)


async def test_a_refused_reservation_stops_before_anything_is_created(w: World) -> None:
    eg = FakeEgress(w.rt.log)
    eg.fail_reserve = "egress_scope_refused"
    out = await w.pipeline(egress=eg).run(egress_inputs(w))
    assert not out.started and out.stage is Stage.PROVISION and not out.provisioned
    assert out.reasons == ("egress_unavailable:egress_scope_refused",)
    assert "provision" not in w.rt.log and "finished" not in w.rt.log  # nothing to clean
    assert eg.torn == [w.inputs().ctx.execution_id]  # and the proxy object is dropped


async def test_without_a_configured_proxy_a_request_that_needs_one_is_refused(w: World) -> None:
    out = await w.pipeline().run(egress_inputs(w))  # the default has no proxy
    assert out.reasons == ("egress_unavailable:egress_not_configured",)
    assert "provision" not in w.rt.log


async def test_every_stop_after_provisioning_tears_the_proxy_down(w: World) -> None:
    eg = FakeEgress(w.rt.log)
    w.fence_allowed = False
    denied = await w.pipeline(egress=eg).run(egress_inputs(w))
    assert denied.stage is Stage.FENCE and denied.cleanup_requested and len(eg.torn) >= 1
    w.fence_allowed = True
    eg2 = FakeEgress(w.rt.log)
    w.rt.start_result = SimpleNamespace(ok=False, reason="start_refused", started=())
    refused = await w.pipeline(egress=eg2).run(egress_inputs(w))
    assert refused.stage is Stage.START and eg2.torn
    assert w.rt.log.index("egress_teardown") < len(w.rt.log)


async def test_a_failed_activation_cleans_up_instead_of_starting(w: World) -> None:
    eg = FakeEgress(w.rt.log)
    eg.fail_activate = "egress_activation_failed"
    out = await w.pipeline(egress=eg).run(egress_inputs(w))
    assert not out.started and out.stage is Stage.START and out.cleanup_requested
    assert out.reasons == ("egress_egress_activation_failed",) and "start" not in w.rt.log
    assert eg.torn  # network access is revoked before the cleanup request
    assert w.rt.log.index("egress_teardown") < w.rt.log.index("finished")


async def test_cancellation_during_the_pass_tears_the_proxy_down_and_propagates(
    w: World, tmp_path: Path
) -> None:
    eg = FakeEgress(w.rt.log)

    async def cancelled(*_a: Any) -> Any:
        raise asyncio.CancelledError

    w.rt.provision = cancelled  # type: ignore[method-assign]
    with pytest.raises(asyncio.CancelledError):
        await w.pipeline(egress=eg).run(egress_inputs(w))
    assert eg.torn
    boom_world = World(tmp_path / "second")
    eg2 = FakeEgress(boom_world.rt.log)
    boom_world.rt.provision_result = RuntimeError("unexpected")
    with pytest.raises(RuntimeError):
        await boom_world.pipeline(egress=eg2).run(egress_inputs(boom_world))
    assert eg2.torn


async def test_finish_revokes_the_proxy_before_the_credentials_and_only_once_the_scan_stopped(
    w: World,
) -> None:
    eg = FakeEgress(w.rt.log)
    pipeline = w.pipeline(egress=eg)
    early = await pipeline.finish("e", scan_stopped=False, destination=None)
    assert early.reasons == ("scan_not_stopped",) and eg.torn == []  # a live scan keeps it
    done = await pipeline.finish("e", scan_stopped=True, destination=None)
    assert done.cleanup_requested and eg.torn == ["e"]
    tail = w.rt.log[-3:]
    assert tail == ["egress_teardown", "revoked", "finished"]


# -- the supervisor ends the proxy however a run ends -------------------------------------------


class Observer:
    def __init__(self, states: list[str]) -> None:
        self.states = states

    def scan_state(self, _eid: str) -> str:
        return self.states.pop(0) if len(self.states) > 1 else self.states[0]


class Finisher:
    async def finish(
        self, execution_id: str, *, scan_stopped: bool, destination: Path | None
    ) -> Any:
        return FinishOutcome(False, ("harvest_unavailable",), True)


class Recorder:
    def __init__(self) -> None:
        self.failed: list[tuple[str, ...]] = []

    async def complete_real_run(self, *a: Any, **k: Any) -> object | None:
        return object()

    async def fail_real_run(
        self, execution_id: str, *, reason: str, reason_codes: list[str]
    ) -> object:
        self.failed.append(tuple(reason_codes))
        return object()


def supervisor(states: list[str], ended: list[str], tmp: Path, **over: Any) -> HarvestingSupervisor:
    async def on_end(execution_id: str) -> None:
        ended.append(execution_id)

    async def no_sleep(_s: float) -> None:
        await asyncio.sleep(0)

    kw: dict[str, Any] = {
        "observer": Observer(states), "finisher": Finisher(), "recorder": Recorder(),
        "interpret": lambda _e, _h: SimpleNamespace(parsed=None, raw=b"", reason_codes=()),
        "harvest_root": tmp, "on_end": on_end, "sleep": no_sleep,
    }  # fmt: skip
    kw.update(over)
    return HarvestingSupervisor(**kw)


async def test_the_supervisor_ends_the_egress_path_when_a_run_finishes_or_fails(
    tmp_path: Path,
) -> None:
    ended: list[str] = []
    sup = supervisor(["running", "exited"], ended, tmp_path)
    await sup.supervise("e1", PipelineOutcome(Stage.STARTED, True))
    await sup.drain()
    assert ended == ["e1"]
    gave_up = supervisor(["running"], ended, tmp_path, max_wait_seconds=0.0)
    await gave_up.supervise("e2", PipelineOutcome(Stage.STARTED, True))
    await gave_up.drain()
    assert ended == ["e1", "e2"]


async def test_the_supervisor_ends_the_egress_path_when_it_is_cancelled(tmp_path: Path) -> None:
    ended: list[str] = []
    gate = asyncio.Event()

    async def blocked(_s: float) -> None:
        await gate.wait()

    sup = supervisor(["running"], ended, tmp_path, sleep=blocked)
    await sup.supervise("e3", PipelineOutcome(Stage.STARTED, True))
    await asyncio.sleep(0.05)
    sup.cancel_all()
    await asyncio.gather(*list(sup._tasks), return_exceptions=True)
    assert ended == ["e3"]


async def test_a_failing_end_hook_is_logged_and_does_not_break_supervision(tmp_path: Path) -> None:
    async def broken(_eid: str) -> None:
        raise RuntimeError("stop failed")

    sup = supervisor(["exited"], [], tmp_path, on_end=broken)
    await sup.supervise("e4", PipelineOutcome(Stage.STARTED, True))
    await sup.drain()  # does not raise


# -- the probe binary's egress mode against a fake proxy ----------------------------------------

needs_cc = pytest.mark.skipif(shutil.which("gcc") is None, reason="no C compiler")


class FakeProxy:
    """A unix-socket server that records the request and answers with canned bytes."""

    def __init__(self, directory: Path, reply: bytes) -> None:
        self.path = directory / "egress.sock"
        self.reply, self.requests = reply, []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.path))
        self.server.listen(4)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        with contextlib.suppress(OSError):
            conn, _ = self.server.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                self.requests.append(data)
                conn.sendall(self.reply)

    def close(self) -> None:
        self.server.close()
        self.thread.join(timeout=5)


@pytest.fixture
def egress_build(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    cc = shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("probe-egress")
    run_dir = short_dir()
    results, auth = out / "results.jsonl", run_dir / "egress.auth"
    probe = out / "cs-http-probe"
    subprocess.run(
        [
            cc, "-O2", "-Wall", "-Wextra", "-Werror", f'-DOUT_PATH="{results}"',
            f'-DEGRESS_SOCK_PATH="{run_dir / "egress.sock"}"', f'-DEGRESS_AUTH_PATH="{auth}"',
            "-o", str(probe), str(ROOT / "execution" / "images" / "http-probe" / "probe.c"),
        ],
        check=True,
    )  # fmt: skip
    yield {"probe": probe, "results": results, "auth": auth, "dir": run_dir}
    shutil.rmtree(run_dir, ignore_errors=True)


TOKEN = "Y3MtZWdyZXNzLXRlc3Q6c2VjcmV0LXZhbHVl"


def run_probe(env: dict[str, Any], url: str = URL) -> subprocess.CompletedProcess[bytes]:
    env["results"].unlink(missing_ok=True)
    return subprocess.run(
        [str(env["probe"]), "--egress", url], capture_output=True, timeout=60, env={}
    )


def outcome(env: dict[str, Any], url: str = URL) -> hp.ProbeRecord:
    result = hp.parse_output(env["results"].read_bytes(), planned_url=url)
    assert result.errors == () and result.record is not None
    return result.record


@needs_cc
def test_egress_mode_sends_an_absolute_form_request_with_the_credential_and_reports_the_answer(
    egress_build: dict[str, Any],
) -> None:
    egress_build["auth"].write_text(TOKEN + "\n")
    proxy = FakeProxy(egress_build["dir"], b"HTTP/1.0 200 OK\r\nServer: up/1\r\n\r\nhello")
    try:
        done = run_probe(egress_build)
    finally:
        proxy.close()
    assert done.returncode == 0 and done.stdout == b"" and done.stderr == b""
    (request,) = proxy.requests
    assert request.startswith(b"GET http://10.0.0.5:8080/ HTTP/1.0\r\n")
    assert f"Proxy-Authorization: Basic {TOKEN}\r\n".encode() in request
    rec = outcome(egress_build)
    assert rec.status == 200 and rec.server == "up/1" and rec.bytes_read is not None
    assert TOKEN not in egress_build["results"].read_text()  # the credential is never written


@needs_cc
@pytest.mark.parametrize(
    "refusal",
    [
        b"HTTP/1.1 407 Proxy Authentication Required\r\nX-CS-Egress-Error: 1\r\n\r\n",
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nx-cs-egress-error: 1\r\n\r\nno",
        b"HTTP/1.1 502 Bad Gateway\r\nX-CS-Egress-Error: 1\r\nConnection: close\r\n\r\n",
    ],
)
def test_a_refusal_by_the_proxy_is_a_connect_failure_never_a_finding(
    egress_build: dict[str, Any], refusal: bytes
) -> None:
    egress_build["auth"].write_text(TOKEN + "\n")
    proxy = FakeProxy(egress_build["dir"], refusal)
    try:
        assert run_probe(egress_build).returncode == 0
    finally:
        proxy.close()
    assert outcome(egress_build).error == "connect_failed"


@needs_cc
def test_the_targets_own_error_status_is_still_an_observation(
    egress_build: dict[str, Any],
) -> None:
    egress_build["auth"].write_text(TOKEN + "\n")
    proxy = FakeProxy(egress_build["dir"], b"HTTP/1.0 404 Not Found\r\n\r\n")
    try:
        run_probe(egress_build)
    finally:
        proxy.close()
    assert outcome(egress_build).status == 404


@needs_cc
def test_a_missing_socket_is_a_connect_failure_and_a_bad_credential_file_is_an_io_error(
    egress_build: dict[str, Any],
) -> None:
    egress_build["auth"].write_text(TOKEN + "\n")
    assert run_probe(egress_build).returncode == 0  # nothing listens on the socket path
    assert outcome(egress_build).error == "connect_failed"
    for bad in ("", "\n", "has space\n", "tok\x00en\n", "a" * 400 + "\n"):
        egress_build["auth"].write_text(bad)
        assert run_probe(egress_build).returncode == 0
        assert outcome(egress_build).error == "io_error", repr(bad[:12])
    egress_build["auth"].unlink()
    assert run_probe(egress_build).returncode == 0
    assert outcome(egress_build).error == "io_error"


@needs_cc
def test_egress_mode_refuses_a_hostname_target_and_extra_arguments(
    egress_build: dict[str, Any],
) -> None:
    egress_build["auth"].write_text(TOKEN + "\n")
    assert run_probe(egress_build, "http://localhost:8080").returncode == 0
    doc = egress_build["results"].read_text()
    assert '"error":"invalid_target"' in doc
    for argv in (["--egress", URL, "extra"], ["--other", URL, "x"], []):
        done = subprocess.run(
            [str(egress_build["probe"]), *argv], capture_output=True, timeout=60, env={}
        )
        assert done.returncode == 64


def test_an_egress_run_has_no_network_slot_and_no_attachment_yet_stays_internal_only() -> None:
    """ADR-020 §22.13: the recorded mode is the policy fact; the container gets no interface."""
    request = build_real_request(internal_adapter(), egress_ctx()).broker_request
    assert not [s for s in request.slots if s.kind == "network"]
    (container,) = [s for s in request.slots if isinstance(s, ContainerSlot)]
    assert container.network_slot_ids == () and request.network_mode == "internal_only"
    assert not any(s.kind == "sidecar_container" for s in request.slots)
    assert slot_policy_reason(request, broker_policy()) is None


def test_the_broker_still_refuses_that_request_once_any_part_of_the_egress_shape_is_missing() -> (
    None
):
    request = build_real_request(internal_adapter(), egress_ctx()).broker_request
    without_socket = request.model_copy(
        update={"slots": tuple(s for s in request.slots if not isinstance(s, EntrySlot))}
    )
    assert slot_policy_reason(without_socket, broker_policy()) == "network_mode_mismatch"


def test_an_internal_only_run_without_egress_keeps_its_internal_network() -> None:
    request = build_real_request(internal_adapter(), internal_ctx()).broker_request
    nets = [s for s in request.slots if s.kind == "network"]
    assert len(nets) == 1 and nets[0].mode == "internal_only" and nets[0].icc is False
    (container,) = [s for s in request.slots if isinstance(s, ContainerSlot)]
    assert container.network_slot_ids == (nets[0].slot_id,)
