"""The reaper's client wire: one framed JSON request and one framed reply per connection.

Shared by the broker-side and backend-side clients. It carries no authority: the reaper decides by
which socket the peer connected to and by its uid. Bounded in time and size; any irregularity
raises ``WireError`` and the caller treats the reaper as unavailable.
"""

from __future__ import annotations

import json
import socket
import struct
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

MAX_REPLY = 512 * 1024
_REPLY_KEYS = {"ok", "reason", "state", "ack", "attestation", "data"}


class WireError(Exception):
    pass


class Rpc(Protocol):
    def call(self, doc: dict[str, Any]) -> dict[str, Any]: ...


class UdsRpc:
    def __init__(
        self,
        path: Path,
        *,
        timeout_s: float = 10.0,
        parse: Callable[[bytes], dict[str, Any]] | None = None,
    ) -> None:
        """``parse`` defaults to the reaper's closed reply shape; another peer passes its own."""
        self._path, self._timeout = str(path), timeout_s
        self._parse = parse or parse_reply

    @staticmethod
    def _recv(s: socket.socket, n: int, deadline: float) -> bytes:
        buf = b""
        while len(buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise WireError("the reaper did not answer in time")
            s.settimeout(left)
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise WireError("the reaper closed the connection")
            buf += chunk
        return buf

    def call(self, doc: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(doc, separators=(",", ":")).encode()
        deadline = time.monotonic() + self._timeout
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(self._timeout)
                s.connect(self._path)
                s.sendall(struct.pack(">I", len(body)) + body)
                (n,) = struct.unpack(">I", self._recv(s, 4, deadline))
                if n == 0 or n > MAX_REPLY:
                    raise WireError("the reaper's reply has an invalid size")
                raw = self._recv(s, n, deadline)
        except (OSError, TimeoutError) as exc:
            raise WireError("the reaper is unreachable") from exc
        return self._parse(raw)


def parse_reply(raw: bytes) -> dict[str, Any]:
    try:
        out = json.loads(raw)
    except ValueError as exc:
        raise WireError("the reaper's reply is not JSON") from exc
    if not isinstance(out, dict) or set(out) != _REPLY_KEYS or not isinstance(out["ok"], bool):
        raise WireError("the reaper's reply has an unexpected shape")
    return out
