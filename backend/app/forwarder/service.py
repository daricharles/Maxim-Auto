"""The forwarder's socket server (C-4). Transport only: every decision is the core's.

* Peer identity comes from ``SO_PEERCRED`` on the accepted socket, never from the request.
* Spec §10 limits: global 8 and per-peer 4 connections (excess closed with no work done), head
  within 2 s, body within 5 s, head <= 8 KiB, body <= 64 KiB, one request per connection.
* The core is not thread-safe, so calls into it are serialised. That also bounds daemon in-flight
  calls to one (the spec allows two); a slow daemon delays other requests by at most the daemon
  client's total timeout.
* An unexpected error closes the connection. It never produces an action.
"""

from __future__ import annotations

import re
import socket
import struct
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from app.forwarder.core import Forwarder
from app.forwarder.models import MAX_HEAD, MAX_SNAPSHOT_BODY, Response

GLOBAL_CAP = 8
PEER_CAP = 4
HEAD_TIMEOUT_S = 2.0
BODY_TIMEOUT_S = 5.0
WRITE_TIMEOUT_S = 2.0
COUNTERS_EVERY_S = 60.0
_CL = re.compile(rb"(?im)^content-length:[ \t]*([0-9]{1,9})[ \t]*\r?$")
_REASONS = {
    200: "OK",
    204: "No Content",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    500: "Internal Server Error",
    503: "Service Unavailable",
}


def peer_uid(conn: socket.socket) -> int:
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return int(uid)


def read_request(conn: socket.socket) -> bytes:
    """Read one request within the §10 limits. A short or oversized read is passed on as is, and the
    core refuses it as bad framing; this function never decides anything."""
    conn.settimeout(HEAD_TIMEOUT_S)
    deadline = time.monotonic() + HEAD_TIMEOUT_S
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) <= MAX_HEAD:
        left = deadline - time.monotonic()
        if left <= 0:
            return buf
        conn.settimeout(left)
        try:
            chunk = conn.recv(4096)
        except (TimeoutError, OSError):
            return buf
        if not chunk:
            return buf
        buf += chunk
    head, sep, rest = buf.partition(b"\r\n\r\n")
    if not sep or len(head) > MAX_HEAD:
        return buf
    m = _CL.search(head)
    if m is None:
        return buf
    want = int(m.group(1))
    if want > MAX_SNAPSHOT_BODY:
        return buf  # the core refuses the declared size without reading more
    deadline = time.monotonic() + BODY_TIMEOUT_S
    while len(rest) < want:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        conn.settimeout(left)
        try:
            chunk = conn.recv(min(65536, want - len(rest)))
        except (TimeoutError, OSError):
            break
        if not chunk:
            break
        rest += chunk
    return head + sep + rest


def _linger(conn: socket.socket) -> None:
    """Half-close, then drain a little, so unread request bytes do not reset the connection and
    destroy the reply. Bounded in bytes and time; the data is discarded unread."""
    try:
        conn.shutdown(socket.SHUT_WR)
        conn.settimeout(0.2)
        for _ in range(16):
            if not conn.recv(4096):
                break
    except OSError:
        pass


def format_response(resp: Response) -> bytes:
    phrase = _REASONS.get(resp.status, "Error")
    head = f"HTTP/1.1 {resp.status} {phrase}\r\nConnection: close\r\n"
    if resp.status != 204:
        head += f"Content-Type: {resp.content_type}\r\nContent-Length: {len(resp.body)}\r\n"
    return head.encode("ascii") + b"\r\n" + (b"" if resp.status == 204 else resp.body)


@dataclass
class ServerStats:
    accepted: int = 0
    refused_caps: int = 0
    errors: int = 0


class ForwarderServer:
    def __init__(
        self,
        forwarder: Forwarder,
        listener: socket.socket,
        *,
        note: Callable[[str, dict[str, object]], None] | None = None,
        global_cap: int = GLOBAL_CAP,
        peer_cap: int = PEER_CAP,
    ) -> None:
        self._fw = forwarder
        self._listener = listener
        self._note = note
        self._global_cap, self._peer_cap = global_cap, peer_cap
        self._lock = threading.Lock()  # serialises the core
        self._state = threading.Lock()
        self._active: dict[int, int] = {}
        self.stats = ServerStats()
        self._next_counters = time.monotonic() + COUNTERS_EVERY_S

    def serve_forever(self, stop: threading.Event) -> None:
        self._listener.settimeout(0.5)
        while not stop.is_set():
            self._maybe_counters()
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                if stop.is_set():
                    return
                raise
            self._dispatch(conn)

    def _maybe_counters(self) -> None:
        if self._note is not None and time.monotonic() >= self._next_counters:
            self._next_counters = time.monotonic() + COUNTERS_EVERY_S
            self._note("counters", {"by_reason": dict(self._fw.counters.by_reason)})

    def _dispatch(self, conn: socket.socket) -> None:
        try:
            uid = peer_uid(conn)
        except OSError:
            conn.close()
            return
        with self._state:
            total = sum(self._active.values())
            if total >= self._global_cap or self._active.get(uid, 0) >= self._peer_cap:
                self.stats.refused_caps += 1
                conn.close()
                return
            self._active[uid] = self._active.get(uid, 0) + 1
            self.stats.accepted += 1
        threading.Thread(target=self._serve_one, args=(conn, uid), daemon=True).start()

    def _serve_one(self, conn: socket.socket, uid: int) -> None:
        try:
            raw = read_request(conn)
            with self._lock:
                resp = self._fw.handle(raw, uid)
            conn.settimeout(WRITE_TIMEOUT_S)
            conn.sendall(format_response(resp))
            _linger(conn)
        except Exception:  # transport trouble ends the connection; it never acts
            self.stats.errors += 1
        finally:
            try:
                conn.close()
            finally:
                with self._state:
                    self._active[uid] -= 1
                    if self._active[uid] <= 0:
                        del self._active[uid]
