"""Explicit TCP and Unix transport modes, and systemd socket activation (ADR-015).

Uses real sockets and real server subprocesses. No Docker daemon or systemd unit
is needed: the parent test process plays systemd's part.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.api.transport_guard import TransportGuard
from app.core.config import Settings
from app.core.transport import (
    TransportConfigError,
    TransportMode,
    take_activation_socket,
)
from app.main import create_app
from tests.conftest import AUTH_HEADERS, BACKEND_ROOT, TEST_API_TOKEN

PROBES = ("/api/v1/health", "/api/v1/ready")


def _settings(**overrides: object) -> Settings:
    values: dict[str, Any] = {"env": "testing", "api_token": TEST_API_TOKEN} | overrides
    return Settings(_env_file=None, **values)


@pytest.fixture
def sock_dir() -> Iterator[Path]:
    """A short private directory: AF_UNIX paths are limited to about 107 bytes."""
    with tempfile.TemporaryDirectory(prefix="cs-t-") as name:
        yield Path(name)


def _listener(path: Path, mode: int = 0o600) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(path))
    os.chmod(path, mode)
    sock.listen(8)
    return sock


def _activation_env(**overrides: str) -> dict[str, str]:
    return {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1", "LISTEN_FDNAMES": "x"} | overrides


# --- Mode selection ------------------------------------------------------------


def test_transport_defaults_to_tcp_and_rejects_unknown_values() -> None:
    assert Settings(_env_file=None).transport is TransportMode.DEVELOPMENT_TCP
    assert (
        Settings(_env_file=None, transport=" SYSTEM_UNIX ").transport is TransportMode.SYSTEM_UNIX
    )
    for bad in ("auto", "none", "tcp,unix"):
        with pytest.raises(ValueError):
            Settings(_env_file=None, transport=bad)


@pytest.mark.parametrize(
    "token",
    [
        None,
        "",
        "   ",
        "short-token",
        "a" * 31,
        "has a space in the middle of this long token",
        "non-ascii-token-é-0123456789abcdef0123",
        "replace-with-local-random-session-token",
    ],
)
def test_tcp_mode_refuses_to_start_without_a_valid_token(token: str | None) -> None:
    with pytest.raises(TransportConfigError) as excinfo:
        create_app(settings=_settings(api_token=token))
    if token and token.strip():
        assert token not in str(excinfo.value)


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "::", "example.com"])  # noqa: S104
def test_tcp_mode_refuses_a_non_loopback_host(host: str) -> None:
    with pytest.raises(TransportConfigError, match="loopback"):
        create_app(settings=_settings(backend_host=host))


def test_tcp_mode_refuses_a_systemd_socket(monkeypatch: pytest.MonkeyPatch, sock_dir: Path) -> None:
    with _listener(sock_dir / "a.sock") as sock:
        with pytest.raises(TransportConfigError):
            create_app(settings=_settings(), activated_socket=sock)
    monkeypatch.setenv("LISTEN_PID", str(os.getpid()))
    with pytest.raises(TransportConfigError, match="systemd socket"):
        create_app(settings=_settings())


def test_unix_mode_needs_a_validated_socket_and_no_token(sock_dir: Path) -> None:
    with pytest.raises(TransportConfigError, match="systemd-provided socket"):
        create_app(settings=_settings(transport="system_unix", api_token=None))
    with _listener(sock_dir / "a.sock") as sock:
        with pytest.raises(TransportConfigError, match="must not be set"):
            create_app(settings=_settings(transport="system_unix"), activated_socket=sock)
        create_app(
            settings=_settings(transport="system_unix", api_token=None), activated_socket=sock
        )


# --- Request guard -------------------------------------------------------------


def _client(app: object, **kwargs: object) -> AsyncClient:
    transport = ASGITransport(app=app, **kwargs)  # type: ignore[arg-type]
    return AsyncClient(transport=transport, base_url="http://127.0.0.1:8000")


async def test_tcp_mode_requires_the_token_on_every_route() -> None:
    app = create_app(settings=_settings())
    schema_paths = app.openapi()["paths"]
    requests = [
        (method.upper(), path.replace("{", "").replace("}", ""))
        for path, operations in schema_paths.items()
        for method in operations
    ]
    assert len(requests) > 30
    requests += [("GET", "/docs"), ("GET", "/openapi.json"), ("GET", "/nope")]
    requests += [("POST", "/api/v1/health"), ("GET", "/api/v1/health/"), ("OPTIONS", PROBES[0])]

    async with _client(app) as client:
        for method, path in requests:
            response = await client.request(method, path)
            assert response.status_code == 401, (method, path)
            assert response.json()["error"]["code"] == "unauthorized"
            assert response.json()["error"]["request_id"] == response.headers["x-request-id"]
        for probe in PROBES:
            assert (await client.get(probe, headers=AUTH_HEADERS)).status_code == 200


@pytest.mark.parametrize(
    "header",
    [b"Bearer wrong-token", b"Basic abc", b"Bearer ", b"Bearer \xe9\xe9\xe9", b""],
)
async def test_tcp_mode_rejects_bad_credentials(header: bytes) -> None:
    async with _client(create_app(settings=_settings())) as client:
        response = await client.get("/api/v1/audit/events", headers=[(b"authorization", header)])
    assert response.status_code == 401
    assert TEST_API_TOKEN not in response.text


async def test_tcp_mode_rejects_non_loopback_peers_even_with_the_token() -> None:
    app = create_app(settings=_settings())
    async with _client(app, client=("10.0.0.5", 40000)) as client:
        for path in (*PROBES, "/api/v1/audit/events"):
            assert (await client.get(path, headers=AUTH_HEADERS)).status_code == 403


async def test_unix_mode_rejects_anything_that_arrived_over_tcp(sock_dir: Path) -> None:
    with _listener(sock_dir / "a.sock") as sock:
        app = create_app(
            settings=_settings(transport="system_unix", api_token=None), activated_socket=sock
        )
    async with _client(app) as client:  # ASGITransport reports a TCP server address
        for path in (*PROBES, "/api/v1/audit/events", "/docs"):
            response = await client.get(path, headers=AUTH_HEADERS)
            assert response.status_code == 403, path


async def test_websocket_scopes_are_refused() -> None:
    sent: list[dict[str, object]] = []

    async def unreachable(*_: object) -> None:
        raise AssertionError("must not reach the application")

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    guard = TransportGuard(
        unreachable, mode=TransportMode.DEVELOPMENT_TCP, api_token=TEST_API_TOKEN
    )
    await guard({"type": "websocket"}, unreachable, send)  # type: ignore[arg-type]
    assert sent == [{"type": "websocket.close", "code": 1008}]


# --- Socket activation ---------------------------------------------------------


def test_activation_accepts_one_listening_unix_socket(sock_dir: Path) -> None:
    source = _listener(sock_dir / "a.sock")
    fd = source.detach()
    os.set_inheritable(fd, True)
    env = _activation_env()
    with take_activation_socket(env, fd=fd) as taken:
        assert taken.fileno() == fd
        assert not taken.get_inheritable()
    assert env == {}


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"LISTEN_FDS": "1"},
        {"LISTEN_PID": "1", "LISTEN_FDS": "1"},
        _activation_env(LISTEN_PID="abc"),
        _activation_env(LISTEN_FDS="0"),
        _activation_env(LISTEN_FDS="2"),
        _activation_env(LISTEN_FDS=""),
    ],
)
def test_activation_rejects_invalid_environment(env: dict[str, str], sock_dir: Path) -> None:
    with _listener(sock_dir / "a.sock") as sock:
        with pytest.raises(TransportConfigError):
            take_activation_socket(env, fd=sock.fileno())
        assert sock.getsockname()  # untouched


def _bad_descriptor(case: str, directory: Path) -> tuple[int, list[object]]:
    path = directory / "s"
    if case == "regular_file":
        handle = open(directory / "f", "w")
        return handle.fileno(), [handle]
    if case == "closed":
        return 1000, []
    if case in ("tcp", "udp"):
        kind = socket.SOCK_STREAM if case == "tcp" else socket.SOCK_DGRAM
        sock = socket.socket(socket.AF_INET, kind)
        sock.bind(("127.0.0.1", 0))
        if case == "tcp":
            sock.listen()
    elif case == "datagram":
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.bind(str(path))
    elif case in ("not_listening", "unbound"):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if case == "not_listening":
            sock.bind(str(path))
    elif case == "abstract":
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(f"\0cs-test-{os.getpid()}")
        sock.listen()
    else:
        sock = _listener(path, 0o666 if case == "world_accessible" else 0o600)
        if case == "path_removed":
            path.unlink()
    return sock.fileno(), [sock]


@pytest.mark.parametrize(
    "case",
    [
        "regular_file",
        "closed",
        "tcp",
        "udp",
        "datagram",
        "not_listening",
        "unbound",
        "abstract",
        "world_accessible",
        "path_removed",
    ],
)
def test_activation_rejects_unexpected_descriptors(case: str, sock_dir: Path) -> None:
    fd, owners = _bad_descriptor(case, sock_dir)
    try:
        with pytest.raises(TransportConfigError):
            take_activation_socket(_activation_env(), fd=fd)
    finally:
        for owner in owners:
            owner.close()  # type: ignore[attr-defined]


# --- Real server processes -----------------------------------------------------

# Plays systemd: moves the listener to fd 3 and names this PID, then execs.
_ACTIVATOR = (
    "import os,sys; os.dup2(int(sys.argv[1]), 3); "
    "os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS='1'); "
    "os.execv(sys.executable, [sys.executable, '-m', 'app.serve'])"
)


def _process_env(directory: Path, **extra: str) -> dict[str, str]:
    """A clean environment whose `docker` always fails, so no daemon is contacted."""
    bin_dir = directory / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker = bin_dir / "docker"
    docker.write_text("#!/bin/sh\nexit 1\n")
    docker.chmod(0o700)
    return {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "PYTHONPATH": str(BACKEND_ROOT),
        "CYBERSENTINEL_DATABASE_URL": f"sqlite+aiosqlite:///{directory / 'db.sqlite'}",
        "CYBERSENTINEL_WORK_DIR": str(directory / "work"),
    } | extra


def _peer_pid(sock: socket.socket) -> tuple[int, int]:
    pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return pid, uid


def _request(path: Path, target: str) -> tuple[int, str, int]:
    """Return (status, body, peer PID as seen by the client) for one request."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(20)
        client.connect(str(path))
        client.sendall(f"GET {target} HTTP/1.1\r\nHost: cs\r\nConnection: close\r\n\r\n".encode())
        response = b""
        while chunk := client.recv(65536):
            response += chunk
        peer = _peer_pid(client)[0]
    head, _, body = response.decode().partition("\r\n\r\n")
    return int(head.split()[1]), body, peer


def _tcp_listeners(pid: int) -> set[str]:
    listening = {
        line.split()[9]
        for table in ("/proc/net/tcp", "/proc/net/tcp6")
        for line in Path(table).read_text().splitlines()[1:]
        if line.split()[3] == "0A"
    }
    held = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            link = os.readlink(fd)
        except OSError:
            continue
        if link.startswith("socket:["):
            held.add(link[8:-1])
    return held & listening


async def test_activated_server_serves_only_the_unix_socket(sock_dir: Path) -> None:
    env = _process_env(
        sock_dir,
        CYBERSENTINEL_TRANSPORT="system_unix",
        CYBERSENTINEL_ENV="production",  # runs the execution worker
        CYBERSENTINEL_CONTAINER_RUNTIME="rootless",
    )
    path = sock_dir / "api.sock"
    listener = _listener(path)
    log = (sock_dir / "server.log").open("w+")
    server = subprocess.Popen(  # noqa: S603, ASYNC220
        [sys.executable, "-c", _ACTIVATOR, str(listener.fileno())],
        pass_fds=(listener.fileno(),),
        env=env,
        cwd=sock_dir,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        listener.close()  # as far as this test goes, the server now owns it
        # The first request queues on the socket until the server accepts it.
        status, body, peer = _request(path, "/api/v1/ready")
        # Ready although every `docker` call fails.
        assert (status, json.loads(body)["status"]) == (200, "ready")
        # Protected routes need no bearer token here.
        assert _request(path, "/api/v1/audit/events")[0] == 200
        assert _request(path, "/api/v1/health")[0] == 200
        assert _tcp_listeners(server.pid) == set()
        # uvicorn calls listen() again, so clients see the backend, not the creator.
        deadline = time.monotonic() + 5
        while peer != server.pid and time.monotonic() < deadline:
            peer = _request(path, "/api/v1/health")[2]
        assert peer == server.pid
    finally:
        server.terminate()
        server.wait(timeout=20)
        log.seek(0)
        output = log.read()
        log.close()
    assert "Application startup complete" in output, output
    assert stat.S_ISSOCK(path.stat().st_mode), "systemd's socket path must survive shutdown"


@pytest.mark.parametrize(
    ("command", "extra", "message"),
    [
        (["-m", "app.serve"], {"CYBERSENTINEL_TRANSPORT": "system_unix"}, "LISTEN_PID"),
        (["-m", "app.serve"], {"CYBERSENTINEL_TRANSPORT": "unix"}, "invalid settings: transport"),
        (["-m", "app.serve"], {}, "no unauthenticated mode"),
        (
            ["-m", "app.serve"],
            {"CYBERSENTINEL_API_TOKEN": TEST_API_TOKEN, "CYBERSENTINEL_BACKEND_HOST": "0.0.0.0"},  # noqa: S104 - must be refused
            "loopback",
        ),
        (["-m", "uvicorn", "app.main:app"], {}, 'Attribute "app" not found'),
    ],
)
def test_server_process_refuses_to_start(
    command: list[str], extra: dict[str, str], message: str, sock_dir: Path
) -> None:
    if "uvicorn" in command:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        command = [*command, "--host", "127.0.0.1", "--port", str(port)]
    result = subprocess.run(  # noqa: S603
        [sys.executable, *command],
        env=_process_env(sock_dir, **extra),
        cwd=sock_dir,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode != 0
    assert message in result.stderr
    assert "Uvicorn running" not in result.stderr


# --- Peer credentials prototype ------------------------------------------------


def test_peer_credentials_come_from_listen_and_connect_not_accept(sock_dir: Path) -> None:
    """Which process each side sees. A second process stands in for the service."""
    path = sock_dir / "p.sock"
    listener = _listener(path)
    service = (
        "import os,socket,struct,sys\n"
        "s = socket.socket(fileno=int(sys.argv[1]))\n"
        "def serve():\n"
        "    c, _ = s.accept()\n"
        "    cred = c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)\n"
        "    pid = struct.unpack('3i', cred)[0]\n"
        "    print(pid, flush=True)\n"
        "    sys.stdin.readline()\n"
        "serve()\n"
        "s.listen(8); print('relisten', flush=True)\n"
        "serve()\n"
    )

    def connect() -> socket.socket:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(str(path))
        return client

    first = connect()  # before the service process even exists
    child = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", service, str(listener.fileno())],
        pass_fds=(listener.fileno(),),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert child.stdin and child.stdout
    try:
        # Server side: the client at connect(). Client side: whoever called listen().
        assert int(child.stdout.readline()) == os.getpid()
        assert _peer_pid(first) == (os.getpid(), os.getuid())
        child.stdin.write("\n")
        child.stdin.flush()
        assert child.stdout.readline().strip() == "relisten"
        with connect() as second:
            # Calling listen() again replaces what later clients see.
            assert _peer_pid(second)[0] == child.pid
            child.stdout.readline()
            child.stdin.write("\n")
            child.stdin.flush()
        # An earlier connection keeps the credentials from when it was made.
        assert _peer_pid(first)[0] == os.getpid()
    finally:
        child.wait(timeout=20)
        first.close()
        listener.close()
