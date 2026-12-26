"""``UdsDaemonClient``: the forwarder's only way to the daemon (spec §9, C-4).

HTTP/1.1 over the rootless daemon's Unix socket, one request per connection, with hard limits:
connect and read timeouts, a head limit, and a body cap of ``max_body`` (plus one byte, so the core
can see that a response was too large and refuse it). It sends only what the core built; it never
follows redirects, never reuses a connection and never logs a body.
"""

from __future__ import annotations

import socket
import time
from pathlib import Path

from app.forwarder.models import DaemonResponse, DaemonUnavailable

CONNECT_TIMEOUT_S = 2.0
TOTAL_TIMEOUT_S = 10.0
MAX_HEAD = 16 * 1024


class UdsDaemonClient:
    def __init__(self, socket_path: Path, *, total_timeout_s: float = TOTAL_TIMEOUT_S) -> None:
        self._path = str(socket_path)
        self._total = total_timeout_s

    def request(self, method: str, target: str, *, max_body: int) -> DaemonResponse:
        if method not in ("GET", "POST", "DELETE") or not target.startswith("/v"):
            raise DaemonUnavailable("the core built a request the client will not send")
        deadline = time.monotonic() + self._total
        raw = f"{method} {target} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n"
        if method != "GET":
            raw += "Content-Length: 0\r\n"
        raw += "\r\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(CONNECT_TIMEOUT_S)
                s.connect(self._path)
                s.sendall(raw.encode("ascii"))
                return _read_response(s, deadline, max_body)
        except (OSError, TimeoutError) as exc:
            raise DaemonUnavailable("the daemon socket is unreachable") from exc


def _recv(s: socket.socket, deadline: float, n: int = 65536) -> bytes:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("daemon response too slow")
    s.settimeout(left)
    return s.recv(n)


def _read_response(s: socket.socket, deadline: float, max_body: int) -> DaemonResponse:
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > MAX_HEAD:
            raise DaemonUnavailable("daemon response head too large")
        chunk = _recv(s, deadline)
        if not chunk:
            raise DaemonUnavailable("daemon closed before a response head")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    if len(head) > MAX_HEAD:
        raise DaemonUnavailable("daemon response head too large")
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ", 2)
    if len(parts) < 2 or parts[0] not in (b"HTTP/1.1", b"HTTP/1.0") or not parts[1].isdigit():
        raise DaemonUnavailable("daemon status line is malformed")
    status = int(parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, sep, v = line.partition(b":")
        if sep:
            headers[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")
    limit = max_body + 1
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _read_chunked(s, deadline, rest, limit)
    elif "content-length" in headers:
        if not headers["content-length"].isdigit():
            raise DaemonUnavailable("daemon content-length is malformed")
        want = min(int(headers["content-length"]), limit)
        body = rest
        while len(body) < want:
            chunk = _recv(s, deadline)
            if not chunk:
                break
            body += chunk
        body = body[:limit]
    else:
        body = rest
        while len(body) < limit:
            chunk = _recv(s, deadline)
            if not chunk:
                break
            body += chunk
        body = body[:limit]
    return DaemonResponse(status, body)


def _read_chunked(s: socket.socket, deadline: float, buf: bytes, limit: int) -> bytes:
    out = b""
    while True:
        while b"\r\n" not in buf:
            chunk = _recv(s, deadline)
            if not chunk:
                raise DaemonUnavailable("daemon closed inside a chunked body")
            buf += chunk
            if len(buf) > MAX_HEAD + limit:
                raise DaemonUnavailable("chunk framing too large")
        line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(line.split(b";", 1)[0], 16)
        except ValueError as exc:
            raise DaemonUnavailable("chunk size is malformed") from exc
        if size == 0:
            return out[:limit]
        while len(buf) < size + 2:
            chunk = _recv(s, deadline)
            if not chunk:
                raise DaemonUnavailable("daemon closed inside a chunk")
            buf += chunk
        out += buf[:size]
        buf = buf[size + 2 :]
        if len(out) >= limit:
            return out[:limit]
