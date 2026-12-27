"""The reaper's real transport to the forwarder: one HTTP-shaped request per connection."""

from __future__ import annotations

import socket
import time
from pathlib import Path

from app.forwarder.daemon_client import CONNECT_TIMEOUT_S, read_response
from app.forwarder.models import DaemonUnavailable
from app.reaper.forwarder_port import TransportReply

MAX_BODY = 4 * 1024 * 1024
TOTAL_TIMEOUT_S = 30.0


class UdsForwarderTransport:
    def __init__(self, path: Path, *, total_timeout_s: float = TOTAL_TIMEOUT_S) -> None:
        self._path, self._total = str(path), total_timeout_s

    def exchange(self, raw: bytes) -> TransportReply:
        deadline = time.monotonic() + self._total
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(CONNECT_TIMEOUT_S)
                s.connect(self._path)
                s.sendall(raw)
                resp = read_response(s, deadline, MAX_BODY)
        except DaemonUnavailable as exc:
            raise OSError("forwarder reply unreadable") from exc
        if len(resp.body) > MAX_BODY:
            raise OSError("forwarder reply too large")
        return TransportReply(resp.status, resp.body)
