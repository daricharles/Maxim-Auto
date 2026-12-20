"""`python -m app.serve` under systemd-socket-activate, as the current user (ADR-015/016).

No unit is installed and nothing privileged runs: the activator, the backend, the
socket and the database all live in temporary directories.
"""

from __future__ import annotations

import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
ACTIVATOR = shutil.which("systemd-socket-activate")

pytestmark = pytest.mark.skipif(ACTIVATOR is None, reason="systemd-socket-activate not installed")


class Service:
    def __init__(self, root: Path) -> None:
        self.socket = root / "api.sock"
        self.database = root / "app.db"
        self.log = root / "backend.log"
        self._env = {
            "PATH": os.environ["PATH"],
            "HOME": str(root),
            "CYBERSENTINEL_TRANSPORT": "system_unix",
            "CYBERSENTINEL_DATABASE_URL": f"sqlite+aiosqlite:///{self.database}",
            "CYBERSENTINEL_WORK_DIR": str(root / "work"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.process: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        self.socket.unlink(missing_ok=True)
        assert ACTIVATOR is not None
        setenv = [f"--setenv={name}={value}" for name, value in self._env.items()]
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(  # noqa: S603
                [ACTIVATOR, f"--listen={self.socket}", *setenv, sys.executable, "-m", "app.serve"],
                cwd=BACKEND_DIR,
                env=self._env,
                stdout=log,
                stderr=log,
            )
        deadline = time.monotonic() + 10
        while not self.socket.exists():
            assert time.monotonic() < deadline, self.log.read_text()
            time.sleep(0.02)
        self.socket.chmod(0o600)  # the activator ignores the umask; SocketMode= does this

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=20)
            self.process = None

    def client(self) -> httpx.Client:
        return httpx.Client(
            transport=httpx.HTTPTransport(uds=str(self.socket)),
            base_url="http://localhost",
            timeout=30,
        )


@pytest.fixture
def service() -> Iterator[Service]:
    # A short path: AF_UNIX socket paths are limited to about 100 bytes.
    with tempfile.TemporaryDirectory(prefix="cs-") as root:
        running = Service(Path(root))
        try:
            yield running
        finally:
            running.stop()


def _meta(*, seconds: float = 30) -> dict[str, str]:
    return {
        "Idempotency-Key": str(uuid4()),
        "X-Request-Expires-At": str(int((time.time() + seconds) * 1000)),
    }


def _session(client: httpx.Client) -> dict[str, str]:
    acquired = client.post("/api/v1/control/session")
    assert acquired.status_code == 201, acquired.text
    body = acquired.json()
    return {
        "X-CS-Session-Id": body["session_id"],
        "X-CS-Session-Epoch": str(body["epoch"]),
        "X-CS-Session-Secret": body["secret"],
    }


def _tcp_listeners(pid: int) -> list[str]:
    inodes = set()
    for name in ("tcp", "tcp6"):
        for line in Path(f"/proc/net/{name}").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] == "0A":
                inodes.add(f"socket:[{fields[9]}]")
    return [link for fd in Path(f"/proc/{pid}/fd").iterdir() if (link := os.readlink(fd)) in inodes]


def test_socket_activation_serves_without_tcp(service: Service) -> None:
    service.start()
    with service.client() as client:
        health = client.get("/api/v1/health")

    assert health.status_code == 200, service.log.read_text()
    assert health.json()["transport"] == "system_unix"
    assert service.process is not None
    assert _tcp_listeners(service.process.pid) == []


def test_restart_keeps_the_controlling_session(service: Service) -> None:
    service.start()
    with service.client() as client:
        session = _session(client)
    service.stop()
    service.start()

    with service.client() as client:
        assert client.post("/api/v1/control/session").status_code == 409
        assert client.put("/api/v1/control/session", headers=session).status_code == 204


def test_abandoned_change_expires_and_a_queued_stop_still_applies(service: Service) -> None:
    service.start()
    with service.client() as client:
        session = _session(client)
    service.stop()

    # The activator accepts connections into the backlog before any backend runs.
    service.start()
    change = _meta(seconds=0.05)
    body = b'{"name": "abandoned"}'
    requests = [
        ("/api/v1/engagements", session | change, body),
        ("/api/v1/control/emergency-stop", {}, b'{"reason": "queued"}'),
    ]
    for path, headers, content in requests:
        with socket.socket(socket.AF_UNIX) as raw:
            raw.connect(str(service.socket))
            lines = [f"POST {path} HTTP/1.1", "Host: localhost", "Content-Type: application/json"]
            lines += [f"{name}: {value}" for name, value in headers.items()]
            lines.append(f"Content-Length: {len(content)}")
            raw.sendall("\r\n".join(lines).encode() + b"\r\n\r\n" + content)

    with service.client() as client:
        deadline = time.monotonic() + 15
        while client.get("/api/v1/control/status").json()["latched"] is not True:
            assert time.monotonic() < deadline, service.log.read_text()
            time.sleep(0.1)
        time.sleep(0.5)
        assert client.get("/api/v1/engagements").json()["total"] == 0

    connection = sqlite3.connect(service.database)
    try:
        assert connection.execute("SELECT count(*) FROM engagements").fetchone() == (0,)
    finally:
        connection.close()
