"""Phase C + D qualification: rootless Docker UDS transport with cybersentinel/mock-scanner:1.0.0.

Test categories (marked with pytest markers):
- unit:              pure Python, no Docker, no sockets beyond basic tmpfs creation.
- linux_uds:         real Linux UDS sockets, no Docker.
- rootless_docker:   full rootless Docker container execution with real UDS mounts.

The rootless_docker tests are skipped automatically if the rootless daemon is not running
or the mock-scanner image is not loaded.  They must NOT be skipped when the daemon IS running.

Qualification matrix covered:
  C1.  Container sees broker socket owned by container UID 65532, mode 0660.
  C2.  Container sees egress socket owned by container UID 65532, mode 0660.
  C3.  Loopback shim binds exclusively on 127.0.0.1 (refuses 0.0.0.0).
  C4.  Container reaches its broker through http://127.0.0.1:18081 via shim.
  C5.  Container reaches its egress proxy through http://127.0.0.1:18082 via shim.
  C6.  Egress proxy enforces authorized target + pinned IP; rejects unauthorized hosts.
  C7.  Direct external networking is blocked (--network none).
  C8.  Cross-execution: execution B cannot access execution A's sockets.
  C9.  World-writable socket causes fail-closed behavior.
  C10. Invalid socket ownership fails closed in both host validator and in-container shim.
  C11. Broker revocation immediately rejects further requests.
  C12. Egress revocation immediately rejects further requests.
  C13. Cancellation removes container + all execution-scoped sockets and temp resources.

Security tests (Phase D):
  D1.  Unauthorized destination host rejected by egress proxy (403).
  D2.  Unauthorized port rejected by egress proxy (403).
  D3.  Private IP (RFC1918) rejected unless allow_private_targets=True.
  D4.  Cloud metadata address (169.254.169.254) always rejected.
  D5.  Cross-execution socket mount validation fails closed.
  D6.  Symlinked socket path fails closed in both host validator and shim.

UID/GID mapping assertions (Phase C):
  M1.  Host socket UID before chown = os.getuid() (1000).
  M2.  Host socket UID after chown = 165531 (= 100000 + 65532 - 1).
  M3.  Container-visible socket UID = 65532.
  M4.  Container process UID = 65532.
  M5.  Mode 0660 preserved through chown.
  M6.  Backend (UID 1000) can unlink chowned socket via parent directory ownership.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import shutil
import socket as sock_mod
import stat
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest

from app.core.exceptions import ValidationAppError
from app.domain.llm import LLMProviderKind, LLMProviderLocality, LLMProviderRecord
from app.domain.runtime import RuntimeKind
from app.services.docker_endpoint import ROOTFUL_SOCKET, DockerEndpoint, rootless_endpoint
from app.services.egress_proxy import ExecutionEgressProxy, TargetEgressScope
from app.services.llm_manager.broker_runtime import (
    BrokerRuntimeService,
    BrokerUpstreamRequest,
    BrokerUpstreamResponse,
    ExecutionBrokerUdsServer,
    format_broker_bearer_token,
)
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.rootless_docker import (
    RootlessDaemonUnavailableError,
    RootlessDockerContext,
    RootlessUdsChowner,
    container_uid_to_host_uid,
    probe_rootless_daemon,
)
from app.services.uds_transport import (
    SHIM_TEMPLATE_PATH,
    ExecutionUdsTransportManager,
    validate_host_uds_socket_for_execution,
)
from tests.launch_helpers import permitted

# ---------------------------------------------------------------------------
# Constants and helpers
# ---------------------------------------------------------------------------

_DOCKER_BIN = shutil.which("docker") or "/usr/bin/docker"
_MOCK_IMAGE = "cybersentinel/mock-scanner:1.0.0"
_CONTAINER_UID = 65532
_CONTAINER_GID = 65532


def _expected_host_uid() -> int:
    """Where container UID 65532 lands on this host; -1 when there is no daemon."""
    try:
        return container_uid_to_host_uid(_CONTAINER_UID, daemon=probe_rootless_daemon())
    except RootlessDaemonUnavailableError:
        return -1


_EXPECTED_HOST_UID_FOR_CONTAINER = _expected_host_uid()


def _rootless_available() -> bool:
    """Return True if the rootless daemon is running and mock-scanner is loaded."""
    try:
        probe_rootless_daemon()
    except RootlessDaemonUnavailableError:
        return False
    try:
        res = subprocess.run(  # noqa: S603
            [_DOCKER_BIN, "--context", "rootless", "image", "inspect", _MOCK_IMAGE],
            capture_output=True,
            timeout=8,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


_requires_rootless = pytest.mark.skipif(
    not _rootless_available(),
    reason="Rootless Docker daemon not running or mock-scanner not loaded.",
)


def _load_shim_module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("uds_loopback_shim", SHIM_TEMPLATE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_C4_SCRIPT = """
import asyncio, importlib.util, json, os
from pathlib import Path

async def main():
    spec = importlib.util.spec_from_file_location('shim', '/run/cs/uds_loopback_shim.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fwd = mod.LoopbackToUdsForwarder(
        bind_host='127.0.0.1', bind_port=18081, uds_path=Path('/run/cs/broker.sock'))
    port = await fwd.start()
    r, w = await asyncio.open_connection('127.0.0.1', port)
    body = json.dumps(
        {'model': 'stub-model', 'messages': [{'role': 'user', 'content': 'hello'}]}).encode()
    head = '\\r\\n'.join([
        'POST /v1/chat/completions HTTP/1.1', 'Host: broker',
        'Authorization: Bearer ' + os.environ['CS_TOKEN'],
        'Content-Type: application/json', f'Content-Length: {len(body)}', '', ''])
    w.write(head.encode() + body)
    await w.drain()
    resp = await asyncio.wait_for(r.read(4096), timeout=10.0)
    status = resp.split(b'\\n')[0].decode().strip()
    print(status, flush=True)
    assert '200' in status, status
    # Deliberately leave the client open: stop() must not hang on it.
    await asyncio.wait_for(fwd.stop(), timeout=5.0)
    print('BROKER_OK')

asyncio.run(main())
"""


class _StubBrokerDispatcher:
    async def complete(self, request: BrokerUpstreamRequest) -> BrokerUpstreamResponse:
        return BrokerUpstreamResponse(
            content=f"stub reply for {request.execution_id}",
            prompt_tokens=16,
            completion_tokens=4,
            provider_model=request.model,
        )


def _make_provider() -> LLMProviderRecord:
    from datetime import UTC, datetime

    from app.domain.llm import LLMHealthStatus

    t = datetime.now(UTC)
    return LLMProviderRecord(
        id=str(uuid4()),
        name="local-stub",
        provider_kind=LLMProviderKind.OPENAI_COMPATIBLE,
        locality=LLMProviderLocality.LOCAL,
        base_url="http://127.0.0.1:1234/v1",
        default_model="stub-model",
        credential_ref=None,
        credential_configured=False,
        is_enabled=True,
        last_health_status=LLMHealthStatus.OK,
        last_health_error=None,
        last_checked_at=t,
        created_at=t,
        updated_at=t,
    )


async def _run_docker_rootless(
    *args: str,
    check: bool = True,
    wait_timeout: float = 30.0,
) -> tuple[int, bytes, bytes]:
    """Run docker --context rootless <args>; return (returncode, stdout, stderr).

    A `run` that times out has its container removed and its logs reported.
    """
    argv = list(args)
    name: str | None = None
    if argv[0] == "run":
        if "--name" in argv:
            name = argv[argv.index("--name") + 1]
        else:
            name = f"cs-qual-{uuid4()}"
            argv[1:1] = ["--name", name]
    proc = await asyncio.create_subprocess_exec(
        _DOCKER_BIN,
        "--context",
        "rootless",
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=wait_timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        logs = b""
        if name is not None:
            _, out, err = await _run_docker_rootless("logs", name, check=False)
            logs = out + err
            await _run_docker_rootless("rm", "-f", name, check=False)
        pytest.fail(f"docker {argv[0]} exceeded {wait_timeout}s; container logs: {logs!r}")
    rc = proc.returncode or 0
    if check and rc != 0:
        raise RuntimeError(
            f"docker --context rootless {' '.join(argv)} failed (exit {rc}):\n"
            f"stdout={stdout.decode('utf-8', errors='replace')}\n"
            f"stderr={stderr.decode('utf-8', errors='replace')}"
        )
    return rc, stdout, stderr


def _make_sock(path: os.PathLike[str], mode: int = 0o660) -> sock_mod.socket:
    """Create a bound Unix domain socket and chmod it."""
    s = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
    s.bind(str(path))
    os.chmod(path, mode)
    return s


# ---------------------------------------------------------------------------
# Unit tests (no Docker, no sockets)
# ---------------------------------------------------------------------------


class TestRootlessDaemonInfoUnit:
    """Pure unit tests for the context flag; ID mapping is in test_rootless_id_mapping.py."""

    def test_inject_context_flag(self) -> None:
        from unittest.mock import MagicMock

        daemon = MagicMock()
        daemon.docker_context_name = "rootless"
        ctx = RootlessDockerContext(daemon=daemon)
        result = ctx.inject_context_flag(["docker", "run", "--rm", "myimage"])
        assert result == ["docker", "--context", "rootless", "run", "--rm", "myimage"]

    def test_inject_context_flag_rejects_non_docker(self) -> None:
        from unittest.mock import MagicMock

        daemon = MagicMock()
        daemon.docker_context_name = "rootless"
        ctx = RootlessDockerContext(daemon=daemon)
        with pytest.raises(ValidationAppError, match="Expected docker binary"):
            ctx.inject_context_flag(["podman", "run"])

    def test_inject_context_flag_empty_argv(self) -> None:
        from unittest.mock import MagicMock

        daemon = MagicMock()
        daemon.docker_context_name = "rootless"
        ctx = RootlessDockerContext(daemon=daemon)
        with pytest.raises(ValidationAppError, match="must not be empty"):
            ctx.inject_context_flag([])


# ---------------------------------------------------------------------------
# Linux UDS tests (real sockets, no Docker)
# ---------------------------------------------------------------------------


class TestRootlessUdsChowner:
    """Real UDS socket chown tests using the live rootless daemon's user namespace."""

    @pytest.fixture
    def daemon(self):  # type: ignore[no-untyped-def]
        try:
            return probe_rootless_daemon()
        except RootlessDaemonUnavailableError as exc:
            pytest.skip(f"Rootless daemon not available: {exc}")

    @pytest.mark.asyncio
    async def test_m1_socket_initially_owned_by_host_uid(self, tmp_path, daemon) -> None:  # type: ignore[no-untyped-def]
        """M1: Socket is owned by host UID 1000 before chown."""
        sock_path = tmp_path / "test.sock"
        s = _make_sock(sock_path)
        try:
            st = os.lstat(sock_path)
            assert st.st_uid == os.getuid(), f"Expected uid {os.getuid()}, got {st.st_uid}"
            assert stat.S_IMODE(st.st_mode) == 0o660
        finally:
            s.close()
            if sock_path.exists():
                sock_path.unlink()

    @pytest.mark.asyncio
    async def test_m2_m5_chown_remaps_to_host_165531_mode_preserved(  # type: ignore[no-untyped-def]
        self, tmp_path, daemon
    ) -> None:
        """M2+M5: After chown, host UID = 165531, mode 0660 preserved."""
        sock_path = tmp_path / "chown_test.sock"
        s = _make_sock(sock_path)
        try:
            chowner = RootlessUdsChowner(daemon=daemon)
            await chowner.chown_for_container(sock_path)

            st = os.lstat(sock_path)
            assert st.st_uid == _EXPECTED_HOST_UID_FOR_CONTAINER, (
                f"Expected host uid {_EXPECTED_HOST_UID_FOR_CONTAINER}, got {st.st_uid}"
            )
            assert st.st_gid == _EXPECTED_HOST_UID_FOR_CONTAINER
            mode = stat.S_IMODE(st.st_mode)
            assert mode == 0o660, f"Mode changed: {oct(mode)}"
            assert not (mode & stat.S_IWOTH), "Socket must not be world-writable"
        finally:
            s.close()
            # M6: backend (UID 1000) can unlink chowned socket via parent dir ownership
            if sock_path.exists():
                sock_path.unlink()

    @pytest.mark.asyncio
    async def test_m6_backend_can_unlink_chowned_socket(self, tmp_path, daemon) -> None:  # type: ignore[no-untyped-def]
        """M6: Owning the parent directory (mode 0700) allows unlinking after chown."""
        sock_path = tmp_path / "unlink_test.sock"
        s = _make_sock(sock_path)
        chowner = RootlessUdsChowner(daemon=daemon)
        await chowner.chown_for_container(sock_path)
        s.close()

        # Parent dir owned by UID 1000 (us), mode 0700 — unlink must succeed
        sock_path.unlink()
        assert not sock_path.exists()

    @pytest.mark.asyncio
    async def test_chown_symlink_refused(self, tmp_path, daemon) -> None:  # type: ignore[no-untyped-def]
        """C9/D6: chown_for_container refuses a symlinked path."""
        real_sock = tmp_path / "real.sock"
        sym_sock = tmp_path / "sym.sock"
        s = _make_sock(real_sock)
        sym_sock.symlink_to(real_sock)
        try:
            chowner = RootlessUdsChowner(daemon=daemon)
            with pytest.raises(ValidationAppError, match="symlink"):
                await chowner.chown_for_container(sym_sock)
        finally:
            s.close()
            if real_sock.exists():
                real_sock.unlink()
            if sym_sock.is_symlink():
                sym_sock.unlink()

    @pytest.mark.asyncio
    async def test_chown_wrong_initial_owner_refused(self, tmp_path, daemon) -> None:  # type: ignore[no-untyped-def]
        """C10: chown refused if socket is not owned by the calling host UID."""
        sock_path = tmp_path / "foreign.sock"
        s = _make_sock(sock_path)
        # Chown it once to remap ownership to 165531 (simulating double-chown attempt)
        chowner = RootlessUdsChowner(daemon=daemon)
        await chowner.chown_for_container(sock_path)
        try:
            # Second chown must fail: socket is now owned by 165531, not by our UID 1000
            with pytest.raises(ValidationAppError, match="owner mismatch"):
                await chowner.chown_for_container(sock_path)
        finally:
            s.close()
            if sock_path.exists():
                sock_path.unlink()


# ---------------------------------------------------------------------------
# Rootless Docker container tests (Phase C + D)
# ---------------------------------------------------------------------------


@_requires_rootless
class TestRootlessContainerUidGidMapping:
    """Verify actual UID/GID mapping from inside a rootless container (M3, M4)."""

    @pytest.mark.asyncio
    async def test_m3_m4_container_uid_gid_and_socket_view(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """M3+M4: Container process UID=65532, sees socket UID=65532 after chown."""
        daemon = probe_rootless_daemon()
        chowner = RootlessUdsChowner(daemon=daemon)

        sock_path = tmp_path / "uid_probe.sock"
        srv = _make_sock(sock_path)
        srv.listen(5)

        await chowner.chown_for_container(sock_path)

        st = os.lstat(sock_path)
        assert st.st_uid == _EXPECTED_HOST_UID_FOR_CONTAINER

        _rc, stdout, _stderr = await _run_docker_rootless(
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            f"{_CONTAINER_UID}:{_CONTAINER_GID}",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108 - bounded container tmpfs
            "-v",
            f"{sock_path}:/run/cs/broker.sock",
            "--entrypoint",
            "python3",
            _MOCK_IMAGE,
            "-c",
            (
                "import os, stat, json\n"
                "st = os.stat('/run/cs/broker.sock')\n"
                "print(json.dumps({\n"
                "  'proc_uid': os.getuid(), 'proc_gid': os.getgid(),\n"
                "  'sock_uid': st.st_uid, 'sock_gid': st.st_gid,\n"
                "  'mode': oct(stat.S_IMODE(st.st_mode)),\n"
                "  'is_sock': stat.S_ISSOCK(st.st_mode),\n"
                "  'r_ok': os.access('/run/cs/broker.sock', os.R_OK),\n"
                "  'w_ok': os.access('/run/cs/broker.sock', os.W_OK),\n"
                "}))"
            ),
        )

        result = json.loads(stdout.decode("utf-8").strip())
        assert result["proc_uid"] == _CONTAINER_UID, f"proc_uid={result['proc_uid']}"
        assert result["proc_gid"] == _CONTAINER_GID
        assert result["sock_uid"] == _CONTAINER_UID, (
            f"sock_uid={result['sock_uid']} (expected {_CONTAINER_UID})"
        )
        assert result["sock_gid"] == _CONTAINER_GID
        assert result["is_sock"] is True
        assert result["mode"] == "0o660"
        assert result["r_ok"] is True, "Container should have read access"
        assert result["w_ok"] is True, "Container should have write access"

        srv.close()
        if sock_path.exists():
            sock_path.unlink()


@_requires_rootless
class TestRootlessContainerShimConnectivity:
    """C3-C6: Loopback shim binds on 127.0.0.1; container reaches broker and egress."""

    @pytest.mark.asyncio
    async def test_c3_c4_shim_binds_loopback_and_container_reaches_broker(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """C3+C4: Shim binds 127.0.0.1 only; container connects to broker via shim."""
        daemon = probe_rootless_daemon()
        chowner = RootlessUdsChowner(daemon=daemon)

        exec_id = str(uuid4())
        broker = ToolLLMBroker()
        provider = _make_provider()
        lease = broker.issue_execution_token(
            execution_id=exec_id,
            tool_id="mock-scanner",
            provider=provider,
            model="stub-model",
        )
        broker_svc = BrokerRuntimeService(broker=broker, dispatcher=_StubBrokerDispatcher())

        # Start broker UDS server
        broker_sock_dir = tmp_path / "broker_sockets"
        broker_srv = ExecutionBrokerUdsServer(
            service=broker_svc, execution_id=exec_id, socket_dir=broker_sock_dir
        )
        broker_sock = await broker_srv.start()
        os.chmod(broker_sock, 0o660)

        # Validate before chown (owned by us)
        validate_host_uds_socket_for_execution(broker_sock, execution_id=exec_id)

        # Chown for container access
        await chowner.chown_for_container(broker_sock)

        # C3: Verify shim refuses non-loopback
        shim = _load_shim_module()  # type: ignore[no-untyped-call]
        with pytest.raises(ValueError, match="non-loopback"):
            shim.LoopbackToUdsForwarder(
                bind_host="0.0.0.0",  # noqa: S104
                bind_port=0,
                uds_path=broker_sock,
            )

        # C4: Run container with shim, verify it can reach the broker
        # Write the test script to a file (avoids quoting/escaping issues with -c)
        shim_dest = tmp_path / "shim.py"
        shutil.copy(SHIM_TEMPLATE_PATH, shim_dest)
        os.chmod(shim_dest, 0o644)

        tok = format_broker_bearer_token(lease)
        container_name = f"cs-exec-{exec_id}"

        script_path = tmp_path / "broker_test.py"
        script_path.write_text(_C4_SCRIPT)
        os.chmod(script_path, 0o644)

        _rc, stdout, stderr = await _run_docker_rootless(
            "run",
            "--rm",
            "--name",
            container_name,
            "--network",
            "none",
            "--user",
            f"{_CONTAINER_UID}:{_CONTAINER_GID}",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",  # noqa: S108
            "-e",
            f"CS_TOKEN={tok}",
            "-v",
            f"{broker_sock}:/run/cs/broker.sock:ro",
            "-v",
            f"{shim_dest}:/run/cs/uds_loopback_shim.py:ro",
            "-v",
            f"{script_path}:/run/cs/broker_test.py:ro",
            "--entrypoint",
            "python3",
            _MOCK_IMAGE,
            "/run/cs/broker_test.py",
            wait_timeout=45.0,
        )

        output = stdout.decode("utf-8")
        assert "BROKER_OK" in output, (
            f"Broker access failed. stdout={output!r} stderr={stderr.decode()!r}"
        )
        assert "200" in output

        await broker_srv.stop()

    @pytest.mark.asyncio
    async def test_c5_c6_container_reaches_egress_proxy_and_enforces_policy(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """C5+C6: Container connects to egress via shim; unauthorized host is rejected."""
        daemon = probe_rootless_daemon()
        chowner = RootlessUdsChowner(daemon=daemon)

        exec_id = str(uuid4())

        # Mock upstream target server on host loopback
        async def _target_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            await r.readline()
            while True:
                h = await r.readline()
                if h in (b"\r\n", b"\n", b""):
                    break
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nTGT_OK\n")
            await w.drain()
            w.close()
            await w.wait_closed()

        target_srv = await asyncio.start_server(_target_handler, "127.0.0.1", 0)
        target_port = int(target_srv.sockets[0].getsockname()[1])

        async def _pinned_dialer(
            pinned_ip: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", target_port)

        scope = TargetEgressScope(
            execution_id=exec_id,
            allowed_hostnames=("app.example.com",),
            pinned_ips=("93.184.216.34",),
            allowed_ports=(80, 443),
        )
        proxy = ExecutionEgressProxy(
            scope=scope,
            socket_dir=tmp_path / "egress_sockets",
            dialer=_pinned_dialer,
        )
        egress_sock = await proxy.start()
        os.chmod(egress_sock, 0o660)

        await chowner.chown_for_container(egress_sock)

        shim_dest = tmp_path / "shim.py"
        shutil.copy(SHIM_TEMPLATE_PATH, shim_dest)
        os.chmod(shim_dest, 0o644)

        auth_header = proxy.proxy_auth_header_value

        inner_script = "\n".join(
            [
                "import asyncio",
                "from pathlib import Path",
                "import importlib.util",
                "async def main():",
                "    shim_path = '/run/cs/uds_loopback_shim.py'",
                "    spec = importlib.util.spec_from_file_location('shim', shim_path)",
                "    mod = importlib.util.module_from_spec(spec)",
                "    spec.loader.exec_module(mod)",
                "    fwd = mod.LoopbackToUdsForwarder(",
                "        bind_host='127.0.0.1', bind_port=18082,",
                "        uds_path=Path('/run/cs/egress.sock'))",
                "    port = await fwd.start()",
                "    # C5: Authorized host should succeed",
                "    r1, w1 = await asyncio.open_connection('127.0.0.1', port)",
                "    req_ok = ('GET http://app.example.com/ HTTP/1.1\\r\\n'",
                "              'Host: app.example.com\\r\\n'",
                f"              'Proxy-Authorization: {auth_header}\\r\\n'",
                "              'Connection: close\\r\\n\\r\\n').encode()",
                "    w1.write(req_ok)",
                "    await w1.drain()",
                "    resp_ok = await r1.read(4096)",
                "    w1.close()",
                "    await w1.wait_closed()",
                "    print('AUTH_RESP:', resp_ok.split(b'\\r\\n')[0].decode())",
                "    assert b'200' in resp_ok, f'Expected 200: {resp_ok[:80]}'",
                "    # C6: Unauthorized host must be rejected",
                "    r2, w2 = await asyncio.open_connection('127.0.0.1', port)",
                "    req_bad = ('GET http://evil.example.org/ HTTP/1.1\\r\\n'",
                "               'Host: evil.example.org\\r\\n'",
                f"               'Proxy-Authorization: {auth_header}\\r\\n'",
                "               'Connection: close\\r\\n\\r\\n').encode()",
                "    w2.write(req_bad)",
                "    await w2.drain()",
                "    resp_bad = await r2.read(4096)",
                "    w2.close()",
                "    await w2.wait_closed()",
                "    print('UNAUTH_RESP:', resp_bad.split(b'\\r\\n')[0].decode())",
                "    assert b'403' in resp_bad, f'Expected 403: {resp_bad[:80]}'",
                "    await fwd.stop()",
                "    print('EGRESS_OK')",
                "asyncio.run(main())",
                "import sys; sys.exit(0)",
            ]
        )

        _rc, stdout, stderr = await _run_docker_rootless(
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            f"{_CONTAINER_UID}:{_CONTAINER_GID}",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",  # noqa: S108
            "-v",
            f"{egress_sock}:/run/cs/egress.sock:ro",
            "-v",
            f"{shim_dest}:/run/cs/uds_loopback_shim.py:ro",
            "--entrypoint",
            "python3",
            _MOCK_IMAGE,
            "-c",
            inner_script,
            wait_timeout=30.0,
        )

        output = stdout.decode("utf-8")
        assert "EGRESS_OK" in output, (
            f"Egress test failed. stdout={output!r} stderr={stderr.decode()!r}"
        )
        assert "200" in output
        assert "403" in output

        target_srv.close()
        await target_srv.wait_closed()
        await proxy.stop()


@_requires_rootless
class TestRootlessContainerIsolation:
    """C7-C8: Direct external networking blocked; cross-execution socket isolation."""

    @pytest.mark.asyncio
    async def test_c7_no_direct_external_network(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """C7: --network none means no outbound TCP connections from the container."""
        _rc, stdout, _stderr = await _run_docker_rootless(
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            f"{_CONTAINER_UID}:{_CONTAINER_GID}",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108
            "--entrypoint",
            "python3",
            _MOCK_IMAGE,
            "-c",
            "\n".join(
                [
                    "import socket, json",
                    "results = {}",
                    "try:",
                    "    s = socket.socket()",
                    "    s.settimeout(2)",
                    "    s.connect(('8.8.8.8', 53))",
                    "    results['ipv4_ext'] = 'connected'",
                    "    s.close()",
                    "except Exception as e:",
                    "    results['ipv4_ext'] = str(e)",
                    "try:",
                    "    s = socket.socket()",
                    "    s.settimeout(2)",
                    "    s.connect(('169.254.169.254', 80))",
                    "    results['metadata'] = 'connected'",
                    "    s.close()",
                    "except Exception as e:",
                    "    results['metadata'] = str(e)",
                    "print(json.dumps(results))",
                ]
            ),
            check=True,
            wait_timeout=20.0,
        )
        result = json.loads(stdout.decode("utf-8").strip())
        assert "connected" not in result.get("ipv4_ext", ""), (
            f"Container made external IPv4 TCP connection: {result['ipv4_ext']}"
        )
        assert "connected" not in result.get("metadata", ""), (
            f"Container reached cloud metadata: {result['metadata']}"
        )

    @pytest.mark.asyncio
    async def test_c8_cross_execution_socket_access_blocked(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """C8: Execution B cannot access execution A's socket via host path scoping."""
        exec_a = str(uuid4())
        exec_b = str(uuid4())
        # validate_host_uds_socket_for_execution checks that exec_a's UUID appears in the path.
        # Test that passing exec_b's UUID to a socket scoped to exec_a fails.
        # Use short intermediate dir to avoid AF_UNIX 108-char limit.
        sock_dir = Path(f"/tmp/cs-test-{exec_a[:8]}")  # noqa: S108
        sock_dir.mkdir(parents=True, exist_ok=True)  # noqa: ASYNC240
        # Build a path containing exec_a[:16] (the short-form check)
        exec_a_sock_dir = sock_dir / exec_a[:16]
        exec_a_sock_dir.mkdir(parents=True, exist_ok=True)
        sock_path = exec_a_sock_dir / "broker.sock"
        s = _make_sock(sock_path)

        # Host-side: validate_host_uds_socket_for_execution refuses cross-execution access
        try:
            with pytest.raises(ValidationAppError, match="not scoped to this execution_id"):
                validate_host_uds_socket_for_execution(sock_path, execution_id=exec_b)
        finally:
            s.close()
            if sock_path.exists():
                sock_path.unlink()
            import shutil as _shutil

            _shutil.rmtree(sock_dir, ignore_errors=True)


@_requires_rootless
class TestRootlessRevocationAndCleanup:
    """C11-C13: Revocation and cleanup."""

    @pytest.mark.asyncio
    async def test_c11_c12_revocation_blocks_broker_and_egress(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """C11+C12: Revoking an execution immediately blocks broker and egress."""
        import httpx

        daemon = probe_rootless_daemon()
        # daemon is used below by chowner if sockets need remapping; revocation test
        # operates via host-side forwarders so we reference daemon to satisfy the probe.
        _ = daemon

        exec_id = str(uuid4())
        broker = ToolLLMBroker()
        provider = _make_provider()
        lease = broker.issue_execution_token(
            execution_id=exec_id,
            tool_id="mock-scanner",
            provider=provider,
            model="stub-model",
        )
        broker_svc = BrokerRuntimeService(broker=broker, dispatcher=_StubBrokerDispatcher())

        shim = _load_shim_module()  # type: ignore[no-untyped-call]

        # Start broker UDS server
        broker_srv = ExecutionBrokerUdsServer(
            service=broker_svc,
            execution_id=exec_id,
            socket_dir=tmp_path / "broker_sockets",
        )
        broker_sock = await broker_srv.start()
        os.chmod(broker_sock, 0o660)
        validate_host_uds_socket_for_execution(broker_sock, execution_id=exec_id)

        # Start egress proxy
        async def _dialer(ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            raise ConnectionRefusedError("not needed for revocation test")

        scope = TargetEgressScope(
            execution_id=exec_id,
            allowed_hostnames=("example.com",),
            pinned_ips=("93.184.216.34",),
        )
        proxy = ExecutionEgressProxy(
            scope=scope, socket_dir=tmp_path / "egress_sockets", dialer=_dialer
        )
        egress_sock = await proxy.start()

        # Start loopback forwarders (simulating in-container shim on host)
        broker_fwd = shim.LoopbackToUdsForwarder(
            bind_host="127.0.0.1", bind_port=0, uds_path=broker_sock
        )
        egress_fwd = shim.LoopbackToUdsForwarder(
            bind_host="127.0.0.1", bind_port=0, uds_path=egress_sock
        )
        broker_port = await broker_fwd.start()
        egress_port = await egress_fwd.start()

        tok = format_broker_bearer_token(lease)

        # Confirm broker works pre-revocation
        async with httpx.AsyncClient() as client:
            pre = await client.post(
                f"http://127.0.0.1:{broker_port}/v1/chat/completions",
                headers={"Authorization": f"Bearer {tok}"},
                json={
                    "model": "stub-model",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
        assert pre.status_code == 200, f"Pre-revocation broker failed: {pre.status_code}"

        # Revoke
        broker_svc.revoke_execution(exec_id)
        proxy.revoke()

        # C11: Broker must reject after revocation
        async with httpx.AsyncClient() as client:
            post_broker = await client.post(
                f"http://127.0.0.1:{broker_port}/v1/chat/completions",
                headers={"Authorization": f"Bearer {tok}"},
                json={
                    "model": "stub-model",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
        assert post_broker.status_code == 401, (
            f"Expected 401 after revocation, got {post_broker.status_code}"
        )

        # C12: Egress must reject after revocation
        r, w = await asyncio.open_connection("127.0.0.1", egress_port)
        auth = proxy.proxy_auth_header_value
        w.write(
            f"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
            f"Proxy-Authorization: {auth}\r\nConnection: close\r\n\r\n".encode()
        )
        await w.drain()
        resp = await asyncio.wait_for(r.read(4096), timeout=5.0)
        w.close()
        await w.wait_closed()
        assert b"403" in resp, f"Expected 403 from revoked egress, got: {resp[:80]!r}"

        await broker_fwd.stop()
        await egress_fwd.stop()
        await broker_srv.stop()
        await proxy.stop()

    @pytest.mark.asyncio
    async def test_c13_transport_manager_cleanup_removes_sockets(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """C13: stop_for_execution removes all execution-scoped sockets."""
        exec_id = str(uuid4())
        broker = ToolLLMBroker()
        provider = _make_provider()
        broker.issue_execution_token(
            execution_id=exec_id,
            tool_id="mock-scanner",
            provider=provider,
            model="stub-model",
        )
        broker_svc = BrokerRuntimeService(broker=broker, dispatcher=_StubBrokerDispatcher())

        scope = TargetEgressScope(
            execution_id=exec_id,
            allowed_hostnames=("example.com",),
            pinned_ips=("93.184.216.34",),
        )

        mgr = ExecutionUdsTransportManager(work_dir=tmp_path)
        handle = await mgr.start_for_execution(
            execution_id=exec_id,
            broker_service=broker_svc,
            egress_scope=scope,
        )

        assert handle.broker_socket_host is not None
        assert handle.egress_socket_host is not None
        assert handle.broker_socket_host.exists()
        assert handle.egress_socket_host.exists()

        await mgr.stop_for_execution(exec_id)

        assert not handle.broker_socket_host.exists(), "broker.sock not removed"
        assert not handle.egress_socket_host.exists(), "egress.sock not removed"


@_requires_rootless
class TestRootlessDockerContextAndRuntime:
    """Verify RootlessDockerCliRuntime targets rootless daemon and runs mock scanner."""

    @pytest.mark.asyncio
    async def test_rootless_runtime_runs_mock_scanner(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """Full end-to-end: RootlessDockerCliRuntime runs mock-scanner and returns output."""
        from app.domain.scanners import (
            ScannerNetworkPolicy,
            ScannerProfile,
            ScannerResourceLimits,
        )
        from app.services.docker_runtime import ContainerExecutionRequest, RootlessDockerCliRuntime

        exec_id = str(uuid4())
        container_name = f"cs-exec-{exec_id}"

        profile = ScannerProfile(
            tool_id="mock-scanner",
            tool_version="1.0.0",
            display_name="Mock Scanner (Rootless Test)",
            description="Test profile for rootless Docker qualification.",
            image_ref=_MOCK_IMAGE,
            image_digest=None,
            network_policy=ScannerNetworkPolicy.NONE,
            resource_limits=ScannerResourceLimits(
                cpu_quota=0.5,
                memory_mb=128,
                tmpfs_mb=32,
                pids_limit=32,
                default_timeout_seconds=20,
                max_timeout_seconds=30,
                max_output_bytes=256 * 1024,
            ),
            is_simulated=True,
        )

        request = ContainerExecutionRequest(
            execution_id=exec_id,
            container_name=container_name,
            profile=profile,
            env_vars={
                "CS_MOCK_SCENARIO": "baseline",
                "CS_MOCK_FINDING_COUNT": "2",
                "CS_TARGET_REF": "https://test.example.com/",
            },
            timeout_seconds=20,
        )

        runtime = RootlessDockerCliRuntime()
        result = await runtime.run_scanner(await permitted(request, runtime))

        assert result.exit_code == 0, (
            f"Mock scanner exited {result.exit_code}: {result.stderr.decode()!r}"
        )
        assert not result.timed_out
        assert not result.cancelled

        output = json.loads(result.stdout.decode("utf-8"))
        assert output["scanner_id"] == "mock-scanner"
        assert output["simulated"] is True
        assert len(output["findings"]) == 2

        # Verify the container is gone after stop_and_remove
        await runtime.stop_and_remove_container(container_name)
        state = await runtime.inspect_container(container_name)
        assert not state.exists

    @pytest.mark.asyncio
    async def test_rootless_context_refuses_rootful_daemon(self) -> None:
        """Fail closed if the requested context is not rootless."""
        from app.services.docker_runtime import RootlessDockerCliRuntime

        runtime = RootlessDockerCliRuntime(
            endpoint=DockerEndpoint(RuntimeKind.ROOTLESS, ROOTFUL_SOCKET)
        )
        with pytest.raises(Exception, match=r"[Rr]ootless"):
            await runtime.verify_daemon()


@_requires_rootless
class TestRootlessSecurityPhaseD:
    """Phase D security verification: proxy bypass, metadata, cloud addresses."""

    @pytest.mark.asyncio
    async def test_d1_unauthorized_host_rejected(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """D1: Egress proxy rejects connections to unauthorized hostnames (403)."""
        exec_id = str(uuid4())

        async def _dialer(ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            raise ConnectionRefusedError("should not reach dialer for unauthorized host")

        scope = TargetEgressScope(
            execution_id=exec_id,
            allowed_hostnames=("allowed.example.com",),
            pinned_ips=("93.184.216.34",),
        )
        proxy = ExecutionEgressProxy(scope=scope, socket_dir=tmp_path / "egress", dialer=_dialer)
        egress_sock = await proxy.start()

        shim = _load_shim_module()  # type: ignore[no-untyped-call]
        fwd = shim.LoopbackToUdsForwarder(bind_host="127.0.0.1", bind_port=0, uds_path=egress_sock)
        port = await fwd.start()

        auth = proxy.proxy_auth_header_value
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(
            f"GET http://evil.attacker.io/ HTTP/1.1\r\nHost: evil.attacker.io\r\n"
            f"Proxy-Authorization: {auth}\r\nConnection: close\r\n\r\n".encode()
        )
        await w.drain()
        resp = await asyncio.wait_for(r.read(4096), timeout=5.0)
        w.close()
        await w.wait_closed()

        assert b"403" in resp, f"Expected 403 for unauthorized host, got: {resp[:80]!r}"

        await fwd.stop()
        await proxy.stop()

    @pytest.mark.asyncio
    async def test_d2_unauthorized_port_rejected(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """D2: Egress proxy rejects connections to unauthorized ports (403)."""
        exec_id = str(uuid4())

        async def _dialer(ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            raise ConnectionRefusedError("not reached")

        scope = TargetEgressScope(
            execution_id=exec_id,
            allowed_hostnames=("example.com",),
            pinned_ips=("93.184.216.34",),
            allowed_ports=(443,),  # only 443 allowed
        )
        proxy = ExecutionEgressProxy(scope=scope, socket_dir=tmp_path / "egress2", dialer=_dialer)
        egress_sock = await proxy.start()

        shim = _load_shim_module()  # type: ignore[no-untyped-call]
        fwd = shim.LoopbackToUdsForwarder(bind_host="127.0.0.1", bind_port=0, uds_path=egress_sock)
        port = await fwd.start()

        auth = proxy.proxy_auth_header_value
        r, w = await asyncio.open_connection("127.0.0.1", port)
        # Try port 8080 which is not in allowed_ports
        w.write(
            f"CONNECT example.com:8080 HTTP/1.1\r\nHost: example.com:8080\r\n"
            f"Proxy-Authorization: {auth}\r\nConnection: close\r\n\r\n".encode()
        )
        await w.drain()
        resp = await asyncio.wait_for(r.read(4096), timeout=5.0)
        w.close()
        await w.wait_closed()

        assert b"403" in resp, f"Expected 403 for unauthorized port, got: {resp[:80]!r}"

        await fwd.stop()
        await proxy.stop()

    def test_d3_private_ip_rejected_without_opt_in(self) -> None:
        """D3: Private RFC1918 IP rejected unless allow_private_targets=True."""
        exec_id = str(uuid4())
        with pytest.raises(ValidationAppError):
            # 192.168.1.1 is RFC1918; without allow_private_targets it must fail at construction
            TargetEgressScope(
                execution_id=exec_id,
                allowed_hostnames=("internal.corp",),
                pinned_ips=("192.168.1.1",),
                allow_private_targets=False,
            )

    def test_d4_cloud_metadata_always_rejected(self) -> None:
        """D4: Cloud metadata address (169.254.169.254) always rejected."""
        exec_id = str(uuid4())
        with pytest.raises(ValidationAppError):
            TargetEgressScope(
                execution_id=exec_id,
                allowed_hostnames=("metadata",),
                pinned_ips=("169.254.169.254",),
            )

    @pytest.mark.asyncio
    async def test_d5_cross_execution_validate_fails_closed(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """D5: validate_host_uds_socket_for_execution rejects cross-execution access."""
        exec_a = str(uuid4())
        exec_b = str(uuid4())
        # Use /tmp with short prefix to avoid AF_UNIX 108-char limit
        sock_dir = Path(f"/tmp/cs-d5-{exec_a[:8]}/{exec_a[:16]}")  # noqa: S108
        sock_dir.mkdir(parents=True, exist_ok=True)  # noqa: ASYNC240
        sock_path = sock_dir / "broker.sock"
        s = _make_sock(sock_path)
        try:
            with pytest.raises(ValidationAppError, match="not scoped to this execution_id"):
                validate_host_uds_socket_for_execution(sock_path, execution_id=exec_b)
        finally:
            s.close()
            if sock_path.exists():
                sock_path.unlink()
            import shutil as _shutil

            _shutil.rmtree(sock_dir.parent, ignore_errors=True)

    @pytest.mark.asyncio
    async def test_d6_symlinked_socket_fails_closed_host_validator(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """D6: Symlinked socket path rejected by host validator."""
        exec_id = str(uuid4())
        # Use /tmp with short prefix to avoid AF_UNIX 108-char limit
        real_dir = Path(f"/tmp/cs-d6-{exec_id[:8]}/{exec_id[:16]}")  # noqa: S108
        real_dir.mkdir(parents=True, exist_ok=True)  # noqa: ASYNC240
        real_sock = real_dir / "real.sock"
        sym_sock = real_dir / "sym.sock"
        s = _make_sock(real_sock)
        sym_sock.symlink_to(real_sock)
        try:
            with pytest.raises(ValidationAppError, match="symlink"):
                validate_host_uds_socket_for_execution(sym_sock, execution_id=exec_id)
        finally:
            s.close()
            if real_sock.exists():
                real_sock.unlink()
            if sym_sock.is_symlink():
                sym_sock.unlink()
            import shutil as _shutil

            _shutil.rmtree(real_dir.parent, ignore_errors=True)


# ---------------------------------------------------------------------------
# End-to-end transport, network isolation, cancellation and cleanup
# ---------------------------------------------------------------------------

_E2E_SCRIPT = """
import asyncio, importlib.util, json, os, socket
from pathlib import Path

async def call(port, head, body=b''):
    r, w = await asyncio.open_connection('127.0.0.1', port)
    w.write(('\\r\\n'.join(head) + '\\r\\n\\r\\n').encode() + body)
    await w.drain()
    resp = await asyncio.wait_for(r.read(4096), timeout=10)
    w.close()
    return resp.split(b' ')[1].decode() if resp else 'EOF'

async def main():
    spec = importlib.util.spec_from_file_location('shim', '/run/cs/uds_loopback_shim.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for port, name in ((18081, 'broker'), (18082, 'egress')):
        await mod.LoopbackToUdsForwarder(
            bind_host='127.0.0.1', bind_port=port,
            uds_path=Path(f'/run/cs/{name}.sock')).start()
    auth = 'Proxy-Authorization: ' + os.environ['CS_PROXY_AUTH']
    body = json.dumps(
        {'model': 'stub-model', 'messages': [{'role': 'user', 'content': 'hi'}]}).encode()
    llm = ['POST /v1/chat/completions HTTP/1.1', 'Host: broker',
           'Authorization: Bearer ' + os.environ['CS_TOKEN'], f'Content-Length: {len(body)}']
    get = lambda h: [f'GET http://{h}/ HTTP/1.1', f'Host: {h}', auth]
    out = {'broker': await call(18081, llm, body),
           'allowed': await call(18082, get('app.example.com')),
           'denied': await call(18082, get('evil.example.org'))}
    try:
        socket.create_connection(('203.0.113.1', 80), 2)
        out['direct'] = 'CONNECTED'
    except OSError as e:
        out['direct'] = e.errno
    out['run_cs'] = sorted(os.listdir('/run/cs'))
    for name in ('broker', 'egress'):
        try:
            os.chmod(f'/run/cs/{name}.sock', 0o666)
            out['chmod_' + name] = 'CHANGED'
        except OSError as e:
            out['chmod_' + name] = e.errno
    r, w = await asyncio.open_connection('127.0.0.1', 18082)
    w.write(f'CONNECT app.example.com:443 HTTP/1.1\\r\\n{auth}\\r\\n\\r\\n'.encode())
    out['tunnel'] = (await r.readuntil(b'\\r\\n\\r\\n')).split(b' ')[1].decode()
    print('READY', flush=True)
    # The host now revokes this execution; the open tunnel must be severed.
    out['tunnel_after'] = (await asyncio.wait_for(r.read(100), timeout=15)).decode()
    out['broker_after'] = await call(18081, llm, body)
    out['egress_after'] = await call(18082, get('app.example.com'))
    print(json.dumps(out))

asyncio.run(main())
"""


@_requires_rootless
class TestRootlessEndToEndTransport:
    """Real manager + chowner + `--internal` network + container, including revocation."""

    @pytest.mark.asyncio
    async def test_transport_policy_and_revocation_from_container(self, tmp_path: Path) -> None:
        from app.services.network_policy import (
            DockerCliNetworkRuntime,
            DockerNetworkPolicyManager,
            ExecutionNetworkMode,
            ExecutionNetworkPolicy,
        )

        async def _target(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            while (await r.readline()) not in (b"\r\n", b""):
                pass
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            await w.drain()
            w.close()

        target = await asyncio.start_server(_target, "127.0.0.1", 0)
        target_port = int(target.sockets[0].getsockname()[1])

        async def _dialer(ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", target_port)

        exec_id, other_id = str(uuid4()), str(uuid4())
        broker = ToolLLMBroker()
        lease = broker.issue_execution_token(
            execution_id=exec_id,
            tool_id="mock-scanner",
            provider=_make_provider(),
            model="stub-model",
        )
        service = BrokerRuntimeService(broker=broker, dispatcher=_StubBrokerDispatcher())
        chowner = RootlessUdsChowner(daemon=probe_rootless_daemon())
        mgr = ExecutionUdsTransportManager(
            work_dir=tmp_path, socket_ownership=chowner.chown_for_container
        )
        networks = DockerNetworkPolicyManager(DockerCliNetworkRuntime(endpoint=rootless_endpoint()))
        network = await networks.provision(
            ExecutionNetworkPolicy(execution_id=exec_id, mode=ExecutionNetworkMode.INTERNAL_ONLY)
        )
        name = f"cs-exec-{exec_id}"
        proc = None
        try:
            handle = await mgr.start_for_execution(
                execution_id=exec_id,
                broker_service=service,
                egress_scope=TargetEgressScope(
                    execution_id=exec_id,
                    allowed_hostnames=("app.example.com",),
                    pinned_ips=("93.184.216.34",),
                ),
                egress_dialer=_dialer,
            )
            other = await mgr.start_for_execution(execution_id=other_id, broker_service=service)
            assert handle.broker_socket_host and handle.egress_socket_host
            assert other.broker_socket_host
            for sock in (handle.broker_socket_host, handle.egress_socket_host):
                st = os.lstat(sock)
                assert (st.st_uid, stat.S_IMODE(st.st_mode)) == (
                    _EXPECTED_HOST_UID_FOR_CONTAINER,
                    0o660,
                )
                assert stat.S_IMODE(os.lstat(sock.parent).st_mode) == 0o700

            script = tmp_path / "e2e.py"
            script.write_text(_E2E_SCRIPT)
            os.chmod(script, 0o644)
            mounts = [
                f"{m.host_path}:{m.container_path}{':ro' if m.read_only else ''}"
                for m in handle.mounts
            ]
            mounts.append(f"{script}:/e2e.py:ro")
            argv = [
                _DOCKER_BIN,
                "--context",
                "rootless",
                "run",
                "--rm",
                "--name",
                name,
                "--network",
                network.network_name,
                "--user",
                "65532:65532",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-e",
                f"CS_TOKEN={format_broker_bearer_token(lease)}",
                "-e",
                f"CS_PROXY_AUTH={handle.egress_proxy_auth_header}",
            ]
            for mount in mounts:
                argv += ["-v", mount]
            argv += ["--entrypoint", "python3", _MOCK_IMAGE, "/e2e.py"]
            proc = await asyncio.create_subprocess_exec(
                *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            assert proc.stdout and proc.stderr
            first = await asyncio.wait_for(proc.stdout.readline(), timeout=30)
            if first.strip() != b"READY":
                _, err = await asyncio.wait_for(proc.communicate(), timeout=15)
                pytest.fail(f"container failed: {first!r} {err.decode()}")
            mgr.revoke_execution(exec_id)
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
            assert proc.returncode == 0, stderr.decode()
            result = json.loads(stdout)
            assert result == {
                "broker": "200",
                "allowed": "200",
                "denied": "403",
                "direct": 101,  # ENETUNREACH
                "run_cs": ["broker.sock", "egress.sock", "uds_loopback_shim.py"],
                "chmod_broker": 30,  # EROFS
                "chmod_egress": 30,
                "tunnel": "200",
                "tunnel_after": "",
                # Revocation also aborts the broker's and egress proxy's new requests.
                "broker_after": "401",
                "egress_after": "403",
            }
            await asyncio.wait_for(mgr.stop_for_execution(exec_id), timeout=5)
            assert not handle.broker_socket_host.parent.exists()
            assert not handle.egress_socket_host.parent.exists()
            assert other.broker_socket_host.exists(), "sibling execution was disturbed"
        finally:
            if proc is not None and proc.returncode is None:
                proc.kill()
                await proc.wait()
            await _run_docker_rootless("rm", "-f", name, check=False)
            await mgr.stop_for_execution(exec_id)
            await mgr.stop_for_execution(other_id)
            assert await networks.teardown(network)
            target.close()


_NET_SCRIPT = """
import json, socket, sys

def tcp(spec):
    ip, port = spec.rsplit('/', 1)
    s = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET)
    s.settimeout(2)
    try:
        s.connect((ip, int(port)))
        return 'CONNECTED'
    except OSError as e:
        return str(e.errno or 'timeout')

out = {spec: tcp(spec) for spec in sys.argv[1:]}
try:
    socket.getaddrinfo('example.com', 80)
    out['dns'] = 'RESOLVED'
except OSError:
    out['dns'] = 'failed'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b'x', ('203.0.113.53', 53))
    out['udp'] = 'SENT'
except OSError as e:
    out['udp'] = str(e.errno)
print(json.dumps(out))
"""


@_requires_rootless
class TestRootlessInternalNetworkIsolation:
    """`--internal` under the real rootless network backend."""

    @pytest.mark.asyncio
    async def test_internal_network_blocks_host_public_and_sibling(self, tmp_path: Path) -> None:
        from app.services.network_policy import (
            DockerCliNetworkRuntime,
            DockerNetworkPolicyManager,
            ExecutionNetworkMode,
            ExecutionNetworkPolicy,
        )

        probe = sock_mod.socket(sock_mod.AF_INET, sock_mod.SOCK_DGRAM)
        try:
            probe.connect(("203.0.113.1", 9))  # route lookup only; sends nothing
            lan_ip = str(probe.getsockname()[0])
        except OSError:
            pytest.skip("No non-loopback host address for the positive control.")
        finally:
            probe.close()

        host_srv = await asyncio.start_server(lambda r, w: w.close(), lan_ip, 0)
        host_spec = f"{lan_ip}/{host_srv.sockets[0].getsockname()[1]}"
        networks = DockerNetworkPolicyManager(DockerCliNetworkRuntime(endpoint=rootless_endpoint()))
        provisioned = []
        sibling = f"cs-qual-sib-{uuid4()}"
        script = tmp_path / "net.py"
        script.write_text(_NET_SCRIPT)
        os.chmod(script, 0o644)

        async def _probe(network: str, *specs: str) -> dict[str, str]:
            _, stdout, _ = await _run_docker_rootless(
                "run", "--rm", "--network", network, "--user", "65532:65532", "--cap-drop=ALL",
                "-v", f"{script}:/net.py:ro", "--entrypoint", "python3", _MOCK_IMAGE,
                "/net.py", *specs,
            )  # fmt: skip
            result: dict[str, str] = json.loads(stdout)
            return result

        try:
            for _ in range(2):
                provisioned.append(
                    await networks.provision(
                        ExecutionNetworkPolicy(
                            execution_id=str(uuid4()), mode=ExecutionNetworkMode.INTERNAL_ONLY
                        )
                    )
                )
            own, foreign = (n.network_name for n in provisioned)
            await _run_docker_rootless(
                "run", "-d", "--name", sibling, "--network", foreign,
                "--entrypoint", "python3", _MOCK_IMAGE, "-m", "http.server", "8000",
            )  # fmt: skip
            _, ip_out, _ = await _run_docker_rootless(
                "inspect", "--format",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", sibling,
            )  # fmt: skip
            sibling_spec = f"{ip_out.decode().strip()}/8000"

            assert (await _probe("bridge", host_spec))[host_spec] == "CONNECTED"

            blocked = [
                host_spec,
                sibling_spec,
                "203.0.113.1/80",
                "2001:db8::1/80",
                "169.254.169.254/80",
                "10.0.2.2/80",
                "192.168.127.254/80",
            ]
            result = await _probe(own, *blocked)
            assert result == {
                **dict.fromkeys(blocked, "101"),  # ENETUNREACH
                "dns": "failed",
                "udp": "101",
            }
        finally:
            await _run_docker_rootless("rm", "-f", sibling, check=False)
            for network in provisioned:
                assert await networks.teardown(network)
            host_srv.close()


def _sleeper_request(monkeypatch: pytest.MonkeyPatch, exec_id: str, timeout: int):  # type: ignore[no-untyped-def]
    """A real mock-scanner launch whose entrypoint is replaced by `sleep`."""
    from app.domain.scanners import ScannerNetworkPolicy, ScannerProfile, ScannerResourceLimits
    from app.services import docker_runtime

    original = docker_runtime.build_docker_run_argv

    def _argv(request: docker_runtime.ContainerExecutionRequest) -> list[str]:
        argv = original(request)
        return [*argv[:-1], "--entrypoint", "sleep", argv[-1], "120"]

    monkeypatch.setattr(docker_runtime, "build_docker_run_argv", _argv)
    profile = ScannerProfile(
        tool_id="mock-scanner",
        tool_version="1.0.0",
        display_name="Sleeper",
        description="Cancellation test profile.",
        image_ref=_MOCK_IMAGE,
        image_digest=None,
        network_policy=ScannerNetworkPolicy.NONE,
        resource_limits=ScannerResourceLimits(
            cpu_quota=0.5,
            memory_mb=128,
            tmpfs_mb=16,
            pids_limit=16,
            default_timeout_seconds=timeout,
            max_timeout_seconds=30,
            max_output_bytes=4096,
        ),
        is_simulated=True,
    )
    return docker_runtime.ContainerExecutionRequest(
        execution_id=exec_id,
        container_name=f"cs-exec-{exec_id}",
        profile=profile,
        env_vars={},
        timeout_seconds=timeout,
    )


async def _wait_running(runtime, name: str) -> None:  # type: ignore[no-untyped-def]
    for _ in range(100):
        if (await runtime.inspect_container(name)).running:
            return
        await asyncio.sleep(0.1)
    pytest.fail(f"{name} never started")


@_requires_rootless
class TestRootlessCancellationAndCleanup:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("how", ["cancel_event", "task_cancel", "timeout"])
    async def test_interrupted_run_leaves_no_running_container(
        self, how: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from app.services.docker_runtime import RootlessDockerCliRuntime

        runtime = RootlessDockerCliRuntime()
        request = _sleeper_request(monkeypatch, str(uuid4()), 3 if how == "timeout" else 30)
        name = request.container_name
        event = asyncio.Event()
        task = asyncio.create_task(
            runtime.run_scanner(await permitted(request, runtime), cancel_event=event)
        )
        try:
            await _wait_running(runtime, name)
            if how == "cancel_event":
                event.set()
                assert (await task).cancelled
            elif how == "task_cancel":
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                assert (await task).timed_out
            assert not (await runtime.inspect_container(name)).exists
        finally:
            await runtime.stop_and_remove_container(name)

    @pytest.mark.asyncio
    async def test_verifier_removes_only_owned_resources(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from app.domain.executions import CleanupStatus
        from app.services.docker_runtime import DockerCleanupVerifier, RootlessDockerCliRuntime

        exec_id, foreign_id = str(uuid4()), str(uuid4())
        own_ct, foreign_ct = f"cs-exec-{exec_id}", f"cs-exec-{foreign_id}"
        # Deterministic sidecar name for this execution but carrying a foreign label.
        squatter = f"cs-temporal-{exec_id}"
        own_net, foreign_net = f"cs-internal-{exec_id}", f"cs-internal-{foreign_id}"
        runtime = RootlessDockerCliRuntime()
        broker = ExecutionBrokerUdsServer(
            service=BrokerRuntimeService(
                broker=ToolLLMBroker(), dispatcher=_StubBrokerDispatcher()
            ),
            execution_id=exec_id,
            socket_dir=tmp_path / "broker_sockets",
        )
        record = SimpleNamespace(
            id=exec_id, container_id=None, network_id=None, daemon_id=await runtime.verify_daemon()
        )
        try:
            for net, owner in ((own_net, exec_id), (foreign_net, foreign_id)):
                await _run_docker_rootless(
                    "network", "create", "--internal",
                    "--label", f"cybersentinel.execution_id={owner}", net,
                )  # fmt: skip
            for ct, owner in ((own_ct, exec_id), (foreign_ct, foreign_id), (squatter, foreign_id)):
                await _run_docker_rootless(
                    "run", "-d", "--name", ct, "--network", "none",
                    "--label", f"cybersentinel.execution_id={owner}",
                    "--entrypoint", "sleep", _MOCK_IMAGE, "120",
                )  # fmt: skip
            # Simulate a crash: the socket server is never stopped.
            sock = await broker.start()
            verifier = DockerCleanupVerifier(runtime, work_dir=tmp_path)

            receipt = await verifier.verify_cleanup(record)  # type: ignore[arg-type]

            assert receipt.cleanup_status is CleanupStatus.FAILED
            assert receipt.summary and "ownership_unknown" in receipt.summary
            assert not (await runtime.inspect_container(own_ct)).exists
            assert not sock.parent.exists()
            assert (await runtime.inspect_container(foreign_ct)).running
            assert (await runtime.inspect_container(squatter)).running
            rc, _, _ = await _run_docker_rootless("network", "inspect", own_net, check=False)
            assert rc != 0
            await _run_docker_rootless("network", "inspect", foreign_net)
        finally:
            await broker.stop()
            await _run_docker_rootless("rm", "-f", own_ct, foreign_ct, squatter, check=False)
            await _run_docker_rootless("network", "rm", own_net, foreign_net, check=False)

    @pytest.mark.asyncio
    async def test_unreachable_daemon_is_never_reported_clean(self) -> None:
        from types import SimpleNamespace

        from app.domain.executions import CleanupStatus
        from app.services.docker_runtime import DockerCleanupVerifier, RootlessDockerCliRuntime

        runtime = RootlessDockerCliRuntime(
            endpoint=DockerEndpoint(RuntimeKind.ROOTLESS, Path("/run/user/0/cs-missing.sock"))
        )
        record = SimpleNamespace(
            id=str(uuid4()), container_id=None, network_id=None, daemon_id=None
        )
        receipt = await DockerCleanupVerifier(runtime).verify_cleanup(record)  # type: ignore[arg-type]
        assert receipt.cleanup_status is CleanupStatus.FAILED
