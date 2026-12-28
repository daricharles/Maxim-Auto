"""The reaper's request handling, background work and socket loop.

Two sockets, one per peer role (``backend`` and ``broker``); the role is the socket, and the
peer's ``SO_PEERCRED`` uid must also equal that role's configured uid. A frame is a 4-byte
big-endian length and a closed JSON object ``{"verb": ..., ...}``; the reply is
``{"ok", "reason", "state", "ack", "attestation"}``. One connection at a time; background work runs
between connections, one unit per turn, so a slow cleanup never starves a heartbeat for long.
"""

from __future__ import annotations

import json
import logging
import selectors
import socket
import struct
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.phase_switch.service import peer_uid
from app.reaper.engine import Reaper, Reply, Role
from app.reaper.forwarder_port import ForwarderDaemonPort
from app.reaper.ledger import LedgerError, LedgerUnavailable
from app.reaper.models import UUID_RE, Checkpoint
from app.reaper.ports import PortUnavailable

log = logging.getLogger("cybersentinel.reaper")
MAX_FRAME = 512 * 1024
HEAD_TIMEOUT_S = 2.0
BODY_TIMEOUT_S = 5.0
SEND_TIMEOUT_S = 5.0
RETRY_PAUSE_NS = 10_000_000_000
SNAPSHOT_RETRY_NS = 5_000_000_000
ORPHAN_SWEEP_NS = 60_000_000_000
_MS = 1_000_000


class Clock(Protocol):
    boot_id: str

    def boot_ns(self) -> int: ...


def _int(v: Any, lo: int = 0, hi: int = 2**62) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError("bad integer")
    return v


def _eid(v: Any) -> str:
    if not isinstance(v, str) or not UUID_RE.match(v):
        raise ValueError("bad execution id")
    return v


def _checkpoint(v: Any) -> Checkpoint | None:
    if v is None:
        return None
    if not isinstance(v, dict) or set(v) != {"epoch", "seq", "head_hash"}:
        raise ValueError("bad checkpoint")
    return Checkpoint(str(v["epoch"]), _int(v["seq"]), str(v["head_hash"]))


@dataclass(frozen=True)
class DescribeInfo:
    """What the backend's readiness check needs that the engine does not own."""

    engine_id: Callable[[], str]
    deployment_fingerprint: str
    accepted_classes: frozenset[str] = frozenset()


class Dispatcher:
    """Maps one decoded request to one engine call. Pure: no sockets, no clock of its own."""

    def __init__(self, reaper: Reaper, clock: Clock, describe: DescribeInfo | None = None) -> None:
        self._r, self._clock, self._info = reaper, clock, describe
        self._table: dict[str, tuple[Role, set[str], Callable[[Mapping[str, Any]], Reply]]] = {
            "hello": (Role.BACKEND, {"generation", "last_checkpoint"}, self._hello),
            "liveness": (Role.BACKEND, {"generation", "counter"}, self._liveness),
            "execution_finished": (Role.BACKEND, {"execution_id"}, self._finished),
            "credentials_revoked": (Role.BACKEND, {"execution_id"}, self._revoked),
            "stop": (Role.BACKEND, {"generation", "reason"}, self._stop),
            "reset_latch": (Role.BACKEND, {"backend_stopped"}, self._reset),
            "status": (Role.BACKEND, set(), lambda a: self._r.status(Role.BACKEND)),
            "get_attestation": (Role.BACKEND, {"execution_id"}, self._get_att),
            "register_intent": (Role.BROKER, {"request"}, self._register),
            "broker_status": (Role.BROKER, set(), lambda a: self._r.broker_status(Role.BROKER)),
            "attest_no_assessment": (Role.BROKER, set(), self._attest),
            "describe": (Role.BACKEND, set(), self._describe),
            "record_creation_intent": (
                Role.BROKER,
                {"execution_id", "slot_id", "kind", "name"},
                self._creation_intent,
            ),
            "report_created": (Role.BROKER, {"execution_id", "objects"}, self._created),
            "observe_entries": (Role.BACKEND, {"execution_id"}, self._observe_backend),
            "verify_entries": (Role.BROKER, {"execution_id"}, self._observe_broker),
            "harvest_list": (Role.BACKEND, {"execution_id"}, self._harvest_list),
            "scan_state": (Role.BACKEND, {"execution_id"}, self._scan_state),
            "harvest_read": (
                Role.BACKEND,
                {"execution_id", "path", "offset", "length"},
                self._harvest_read,
            ),
        }

    def handle(self, role: Role, body: bytes) -> Reply:
        try:
            doc = json.loads(body)
            verb = doc["verb"]
            entry = self._table.get(verb) if isinstance(verb, str) else None
            if entry is None or not isinstance(doc, dict):
                return Reply(False, "bad_request")
            owner, keys, fn = entry
            if set(doc) != {"verb", *keys}:
                return Reply(False, "bad_request")
            if role is not owner:
                return Reply(False, "method_not_permitted")
            return fn(doc)
        except (ValueError, KeyError, TypeError):
            return Reply(False, "bad_request")
        except (LedgerError, LedgerUnavailable):
            return Reply(False, "ledger_unavailable")
        except PortUnavailable:
            return Reply(False, "port_unavailable")

    def _now_ns(self) -> int:
        return self._clock.boot_ns()

    def _hello(self, a: Mapping[str, Any]) -> Reply:
        return self._r.hello(Role.BACKEND, _int(a["generation"]), _checkpoint(a["last_checkpoint"]))

    def _liveness(self, a: Mapping[str, Any]) -> Reply:
        return self._r.liveness(
            Role.BACKEND, _int(a["generation"]), _int(a["counter"]), self._now_ns() // _MS
        )

    def _finished(self, a: Mapping[str, Any]) -> Reply:
        return self._r.execution_finished(Role.BACKEND, _eid(a["execution_id"]))

    def _revoked(self, a: Mapping[str, Any]) -> Reply:
        return self._r.credentials_revoked(Role.BACKEND, _eid(a["execution_id"]))

    def _stop(self, a: Mapping[str, Any]) -> Reply:
        reason = a["reason"]
        if not isinstance(reason, str) or not 0 < len(reason) <= 128:
            raise ValueError("bad reason")
        return self._r.stop(Role.BACKEND, _int(a["generation"]), reason)

    def _reset(self, a: Mapping[str, Any]) -> Reply:
        if not isinstance(a["backend_stopped"], bool):
            raise ValueError("bad flag")
        return self._r.reset_latch(Role.BACKEND, backend_stopped=a["backend_stopped"])

    def _get_att(self, a: Mapping[str, Any]) -> Reply:
        return self._r.get_attestation(Role.BACKEND, _eid(a["execution_id"]))

    def _register(self, a: Mapping[str, Any]) -> Reply:
        if not isinstance(a["request"], str) or len(a["request"]) > 64 * 1024:
            raise ValueError("bad request")
        return self._r.register_intent(Role.BROKER, a["request"], now_boot_ns=self._now_ns())

    def _creation_intent(self, a: Mapping[str, Any]) -> Reply:
        slot, kind, name = a["slot_id"], a["kind"], a["name"]
        if not all(isinstance(x, str) for x in (slot, kind, name)):
            raise ValueError("bad creation intent")
        return self._r.record_creation_intent(
            Role.BROKER, _eid(a["execution_id"]), slot, kind, name
        )

    def _created(self, a: Mapping[str, Any]) -> Reply:
        objs = a["objects"]
        if not isinstance(objs, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in objs.items()
        ):
            raise ValueError("bad objects")
        return self._r.report_created(Role.BROKER, _eid(a["execution_id"]), objs)

    def _scan_state(self, a: Mapping[str, Any]) -> Reply:
        return self._r.scan_state(Role.BACKEND, _eid(a["execution_id"]))

    def _harvest_list(self, a: Mapping[str, Any]) -> Reply:
        return self._r.harvest_list(Role.BACKEND, _eid(a["execution_id"]))

    def _harvest_read(self, a: Mapping[str, Any]) -> Reply:
        path = a["path"]
        if not isinstance(path, str) or not 0 < len(path) <= 600:
            raise ValueError("bad path")
        return self._r.harvest_read(
            Role.BACKEND, _eid(a["execution_id"]), path, _int(a["offset"]), _int(a["length"])
        )

    def _observe_backend(self, a: Mapping[str, Any]) -> Reply:
        return self._r.observe_entries(Role.BACKEND, _eid(a["execution_id"]))

    def _observe_broker(self, a: Mapping[str, Any]) -> Reply:
        return self._r.observe_entries(Role.BROKER, _eid(a["execution_id"]))

    def _describe(self, a: Mapping[str, Any]) -> Reply:
        """A fresh readiness view for the backend, stamped with this process's boot clock."""
        if self._info is None:
            return Reply(False, "describe_unavailable")
        ledger = self._r.ledger
        return Reply(
            True,
            data={
                "boot_id": self._clock.boot_id,
                "observed_at_ms": self._clock.boot_ns() // _MS,
                "daemon_id": self._info.engine_id(),
                "deployment_fingerprint": self._info.deployment_fingerprint,
                "ledger_epoch": ledger.epoch,
                "ready": self._r.status_name() == "ready",
                "stop_latched": ledger.latch_set(),
                "attestation_ok": ledger.ready(),
                "accepted_classes": sorted(self._info.accepted_classes),
            },
        )

    def _attest(self, a: Mapping[str, Any]) -> Reply:
        return self._r.attest_no_assessment(Role.BROKER, now_boot_ns=self._now_ns())


def encode_reply(reply: Reply) -> bytes:
    body = json.dumps(
        {
            "ok": reply.ok,
            "reason": reply.reason,
            "state": reply.state,
            "ack": reply.ack.model_dump() if reply.ack else None,
            "attestation": reply.attestation.model_dump() if reply.attestation else None,
            "data": reply.data,
        },
        separators=(",", ":"),
    ).encode("ascii")
    return struct.pack(">I", len(body)) + body


# -- background work ---------------------------------------------------------------------------


class Notes(Protocol):
    def note(self, event: str, fields: dict[str, Any]) -> None: ...


@dataclass
class Background:
    """Deadline and heartbeat sweeps, paced cleanup passes, snapshots, orphan sweeps."""

    reaper: Reaper
    port: ForwarderDaemonPort
    clock: Clock
    notes: Notes
    _started: bool = False
    _next_try: dict[str, int] = field(default_factory=dict)
    _snap_next: int = 0
    _snap_ok: int = 0
    _orphans_next: int = 0

    def step(self) -> None:
        now = self.clock.boot_ns()
        try:
            if not self._started:
                self.reaper.startup_reconcile(now)
                self._started = True
            self.reaper.sweep_deadlines(now)
            self.reaper.check_liveness(now // _MS)
            self._cleanup(now)
            self._snapshot(now)
            self._orphans(now)
        except (LedgerError, LedgerUnavailable) as exc:
            self.notes.note("ledger_error", {"reason": getattr(exc, "reason", type(exc).__name__)})

    def _cleanup(self, now: int) -> None:
        for row in self.reaper.ledger.intents_in("pending", "ownership_unknown"):
            eid = row["execution_id"]
            if row["state"] == "ownership_unknown" or self._next_try.get(eid, 0) > now:
                continue  # an operator records evidence before an unknown row is retried
            out = self.reaper.run_cleanup_pass(eid, now_ns=now)
            self._next_try[eid] = now + RETRY_PAUSE_NS
            self.notes.note("cleanup_pass", {"execution_id": eid, "state": out.state,
                                             "reason": out.reason})  # fmt: skip
            return  # one pass per turn

    def _snapshot(self, now: int) -> None:
        if now < self._snap_next:
            return
        try:
            self.port.publish_snapshot()
            self._snap_ok = now
            self._snap_next = now + _MS * 1000  # the port decides whether anything is due
        except PortUnavailable as exc:
            self._snap_next = now + SNAPSHOT_RETRY_NS
            self.notes.note("snapshot_failed", {"reason": str(exc)[:80]})

    def _orphans(self, now: int) -> None:
        if now < self._orphans_next:
            return
        self._orphans_next = now + ORPHAN_SWEEP_NS
        try:
            found = self.reaper.sweep_orphans() + self.reaper.sweep_staging_orphans()
        except PortUnavailable:
            return
        if found:
            self.notes.note("orphans_recorded", {"count": len(found)})


# -- socket loop -------------------------------------------------------------------------------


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
    head = _read_exact(conn, 4, HEAD_TIMEOUT_S)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if n == 0 or n > MAX_FRAME:
        return b""
    return _read_exact(conn, n, BODY_TIMEOUT_S)


class ReaperServer:
    def __init__(
        self,
        dispatcher: Dispatcher,
        listeners: Mapping[str, socket.socket],
        uids: Mapping[str, int],
        background: Background,
    ) -> None:
        if set(listeners) != {"backend", "broker"} or set(uids) != {"backend", "broker"}:
            raise ValueError("a backend and a broker listener are required")
        self._d, self._listeners, self._uids, self._bg = dispatcher, listeners, uids, background

    def serve_forever(self, stop: threading.Event) -> None:
        sel = selectors.DefaultSelector()
        for name, lst in self._listeners.items():
            lst.setblocking(False)
            sel.register(lst, selectors.EVENT_READ, name)
        try:
            self._bg.step()  # reconcile unsettled rows before the first connection is served
            while not stop.is_set():
                for key, _ in sel.select(timeout=1.0):
                    try:
                        conn, _ = key.fileobj.accept()  # type: ignore[union-attr]
                    except (BlockingIOError, InterruptedError):
                        continue
                    with conn:
                        self.serve_one(str(key.data), conn)
                self._bg.step()
        finally:
            sel.close()

    def serve_one(self, name: str, conn: socket.socket) -> None:
        try:
            uid = peer_uid(conn)
            if uid != self._uids[name]:
                reply = Reply(False, "peer_denied")  # nothing is read from a wrong peer
            else:
                body = read_frame(conn)
                if body is None:
                    return
                role = Role.BACKEND if name == "backend" else Role.BROKER
                reply = self._d.handle(role, body) if body else Reply(False, "bad_request")
            conn.settimeout(SEND_TIMEOUT_S)
            conn.sendall(encode_reply(reply))
        except Exception:
            log.exception("reaper connection failed")
        finally:
            try:
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(0.2)
                for _ in range(16):
                    if not conn.recv(4096):
                        break
            except OSError:
                pass
