"""The phase-switch socket server. Transport only: every decision is the state machine's.

One peer at a time: the socket is reachable by the broker account only (``.socket`` unit), the core
is single-threaded, and each connection has a 2 s head and 2 s body timeout. Between connections the
loop calls ``tick()`` about once a second, so a relaxed state ends on its own even with no traffic.
Any error in the loop restores deny-all before it continues.
"""

from __future__ import annotations

import logging
import socket
import struct
import threading
import time

from app.phase_switch.core import PhaseSwitch
from app.phase_switch.models import MAX_FRAME

log = logging.getLogger("cybersentinel.phase_switch")
HEAD_TIMEOUT_S = 2.0
BODY_TIMEOUT_S = 2.0
TICK_EVERY_S = 1.0


def peer_uid(conn: socket.socket) -> int:
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return int(struct.unpack("3i", creds)[1])


def _read_exact(conn: socket.socket, n: int, timeout: float) -> bytes | None:
    deadline = time.monotonic() + timeout
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        conn.settimeout(left)
        try:
            chunk = conn.recv(n - len(buf))
        except (TimeoutError, OSError):
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def read_frame(conn: socket.socket) -> bytes | None:
    """The 4-byte length plus the body, or ``None`` if the peer is too slow or short. A declared
    length above the cap is passed on as just the prefix so the core refuses it as a bad frame."""
    head = _read_exact(conn, 4, HEAD_TIMEOUT_S)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if n > MAX_FRAME:
        return head
    body = _read_exact(conn, n, BODY_TIMEOUT_S)
    return None if body is None else head + body


def _linger(conn: socket.socket) -> None:
    """Half-close and drain a little so unread request bytes do not reset the connection and
    destroy the reply. Bounded in bytes and time; the data is discarded unread."""
    try:
        conn.shutdown(socket.SHUT_WR)
        conn.settimeout(0.2)
        for _ in range(16):
            if not conn.recv(4096):
                break
    except OSError:
        pass


class PhaseSwitchServer:
    def __init__(self, ps: PhaseSwitch, listener: socket.socket) -> None:
        self._ps, self._listener = ps, listener

    def serve_forever(self, stop: threading.Event) -> None:
        self._listener.settimeout(TICK_EVERY_S)
        while not stop.is_set():
            try:
                self._ps.tick()
            except Exception:  # never continue on an unknown footing
                self._deny_all_now()
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                if stop.is_set():
                    return
                raise
            with conn:
                self._serve_one(conn)

    def _serve_one(self, conn: socket.socket) -> None:
        try:
            uid = peer_uid(conn)
            frame = read_frame(conn)
            if frame is None:
                return
            reply = self._ps.handle_frame(frame, uid)
            conn.settimeout(2.0)
            conn.sendall(reply)
        except Exception:
            self._deny_all_now()
        finally:
            _linger(conn)

    def _deny_all_now(self) -> None:
        try:
            self._ps.nft.apply_deny_all()
        except Exception as exc:  # nothing more can be done here; the next tick re-checks
            log.error("deny-all could not be applied: %s", type(exc).__name__)
