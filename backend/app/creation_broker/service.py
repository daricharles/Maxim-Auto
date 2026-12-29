"""The creation broker's socket server (transport only; every decision is ``CreationBroker``'s).

One peer at a time over the socket-activated Unix socket (mode 0600, the backend's account only;
the core checks ``SO_PEERCRED`` as well). A frame is a 4-byte big-endian length and a closed JSON
object:

    {"verb": "prepare", "record": <SignedRecord>, "request": "<ProvisionRequest JSON>"}
    {"verb": "start",   "record": <SignedRecord>, "final_spec": "<FinalLaunchSpec JSON>"}
    {"verb": "hello"}
    {"verb": "daemon_identity", "nonce": "<64 hex>"}

and the reply is ``{"status", "reason", "receipt", "started", "hello", "identity"}``.
Timeouts bound reading,
not the broker's own work. Any unexpected error refuses; nothing is retried by the server.
"""

from __future__ import annotations

import json
import logging
import socket
import struct
import threading
import time
from typing import Any

from pydantic import ValidationError

from app.creation_broker.broker import CreationBroker, Reply
from app.creation_broker.signing import SignedRecord
from app.phase_switch.service import peer_uid

log = logging.getLogger("cybersentinel.creation_broker")
MAX_FRAME = 512 * 1024
HEAD_TIMEOUT_S = 2.0
BODY_TIMEOUT_S = 5.0
SEND_TIMEOUT_S = 5.0
_VERBS = {"prepare": "request", "start": "final_spec"}


def _read_exact(conn: socket.socket, n: int, timeout: float) -> bytes | None:
    deadline = time.monotonic() + timeout
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        conn.settimeout(left)
        try:
            chunk = conn.recv(min(65536, n - len(buf)))
        except (TimeoutError, OSError):
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def read_frame(conn: socket.socket) -> bytes | None:
    """The body of one frame, ``b""`` if the declared length is over the cap, ``None`` if short."""
    head = _read_exact(conn, 4, HEAD_TIMEOUT_S)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if n == 0 or n > MAX_FRAME:
        return b""
    return _read_exact(conn, n, BODY_TIMEOUT_S)


def encode_reply(reply: Reply) -> bytes:
    body = json.dumps(
        {
            "status": reply.status,
            "reason": reply.reason,
            "receipt": reply.receipt.model_dump() if reply.receipt else None,
            "started": list(reply.started) if reply.started is not None else None,
            "hello": dict(reply.hello) if reply.hello is not None else None,
            "identity": reply.identity.model_dump() if reply.identity else None,
        },
        separators=(",", ":"),
    ).encode("ascii")
    return struct.pack(">I", len(body)) + body


def decode_request(body: bytes) -> tuple[str, SignedRecord | None, str] | None:
    try:
        doc: Any = json.loads(body)
        if isinstance(doc, dict) and doc == {"verb": "hello"}:
            return "hello", None, ""
        if (
            isinstance(doc, dict)
            and set(doc) == {"verb", "nonce"}
            and doc["verb"] == "daemon_identity"
            and isinstance(doc["nonce"], str)
        ):
            return "daemon_identity", None, doc["nonce"]
        verb = doc["verb"]
        if (
            not isinstance(doc, dict)
            or verb not in _VERBS
            or set(doc) != {"verb", "record", _VERBS[verb]}
            or not isinstance(doc[_VERBS[verb]], str)
        ):
            return None
        return str(verb), SignedRecord.model_validate(doc["record"]), str(doc[_VERBS[verb]])
    except (ValueError, KeyError, TypeError, ValidationError):
        return None


def _linger(conn: socket.socket) -> None:
    try:
        conn.shutdown(socket.SHUT_WR)
        conn.settimeout(0.2)
        for _ in range(16):
            if not conn.recv(4096):
                break
    except OSError:
        pass


class BrokerServer:
    def __init__(self, broker: CreationBroker, listener: socket.socket) -> None:
        self._broker, self._listener = broker, listener

    def serve_forever(self, stop: threading.Event) -> None:
        self._listener.settimeout(1.0)
        while not stop.is_set():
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
            body = read_frame(conn)
            if body is None:
                return
            parsed = decode_request(body) if body else None
            if parsed is None:
                reply = Reply("refused", "bad_request")
            elif parsed[0] == "hello":
                reply = self._broker.hello(uid)
            elif parsed[0] == "daemon_identity":
                reply = self._broker.daemon_identity(parsed[2], uid)
            elif parsed[1] is None:
                reply = Reply("refused", "bad_request")
            elif parsed[0] == "prepare":
                reply = self._broker.prepare(parsed[1], parsed[2], uid)
            else:
                reply = self._broker.start(parsed[1], parsed[2], uid)
            conn.settimeout(SEND_TIMEOUT_S)
            conn.sendall(encode_reply(reply))
        except Exception:
            log.exception("broker connection failed")
        finally:
            _linger(conn)
