"""``ForwarderDaemonPort``: the reaper's ``DaemonPort`` over the forwarder protocol (spec §9).

Host-free. The port speaks the forwarder's HTTP-shaped wire protocol through a
``ForwarderTransport`` (C-4 supplies the real socket; tests use the in-process core) and never
touches a daemon or a socket itself. Every destructive request carries its own authorization: a
fresh nonce, at most 30 s of life, signed under the authorization domain. A nonce is never reused:
a retry signs a new one.

The forwarder returns an empty body on refusal, so the port sees only a status. It maps:
unreachable transport, 503 and unreadable bodies to ``PortUnavailable``; any other refusal to
``ForwarderRefused`` (a ``PortUnavailable``, so the engine stays "pending" and fails closed).
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import quote

from app.reaper.forwarder_messages import ReaperForwarderSigner
from app.reaper.models import LABEL_EXECUTION, LABEL_INSTALLATION, Resource
from app.reaper.ports import PortUnavailable

SNAPSHOT_REPUBLISH_NS = 30_000_000_000  # at least every 30 s while any execution is active
_ID = re.compile(r"^[0-9a-f]{64}$")
_ENGINE_MAX = 256


def _stopped_or_unknown(status: Any) -> bool | None:
    """``False`` only for a daemon status that means the process ended; anything else is unknown.

    ``paused`` (frozen, still alive), ``restarting``, ``removing``, ``created`` (never started),
    a missing or unrecognised status must never read as "stopped": the stop of a scan is confirmed
    only by an explicit ``exited``/``dead`` (ADR-020 §22.16; AGENTS.md stop semantics).
    """
    return False if status in ("exited", "dead") else None


class ForwarderRefused(PortUnavailable):
    """The forwarder answered with a refusal; ``status`` is all the wire protocol reveals."""

    def __init__(self, status: int, what: str) -> None:
        super().__init__(f"forwarder refused {what} (status {status})")
        self.status = status


@dataclass(frozen=True)
class TransportReply:
    status: int
    body: bytes = b""


class ForwarderTransport(Protocol):
    """One request, one reply. Raises ``OSError`` or ``TimeoutError`` when unreachable."""

    def exchange(self, raw: bytes) -> TransportReply: ...


class ReaperClock(Protocol):
    boot_id: str

    def boot_ns(self) -> int: ...


class SnapshotSource(Protocol):
    """What the ledger must provide for snapshots. The durable counter lives behind this.

    ``next_snapshot_seq`` must be strictly increasing within the ledger epoch **across reaper
    restarts**: the value is persisted before it is signed (spec §8A rule 6). Implementing that
    needs a ledger change and is out of C-3's scope; ``VolatileSnapshotSeq`` is a test-only stub.
    """

    def active_execution_ids(self) -> Sequence[str]: ...

    def next_snapshot_seq(self) -> int: ...


class VolatileSnapshotSeq:
    """NOT durable. A restart resets it, and the forwarder would then refuse as regressed."""

    def __init__(self, active: Sequence[str] = ()) -> None:
        self.active = list(active)
        self._seq = 0

    def active_execution_ids(self) -> Sequence[str]:
        return list(self.active)

    def next_snapshot_seq(self) -> int:
        self._seq += 1
        return self._seq


def _request(
    method: str, target: str, headers: dict[str, str] | None = None, body: bytes = b""
) -> bytes:
    hdrs = {"Host": "forwarder", "Connection": "close", **(headers or {})}
    head = f"{method} {target} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
    return head.encode("ascii") + b"\r\n" + body


def _filters(labels: list[str]) -> str:
    return quote(json.dumps({"label": labels}, separators=(",", ":")), safe="")


class ForwarderDaemonPort:
    def __init__(
        self,
        *,
        transport: ForwarderTransport,
        signer: ReaperForwarderSigner,
        clock: ReaperClock,
        source: SnapshotSource,
        installation_id: str,
        ledger_epoch: str,
    ) -> None:
        self._t = transport
        self._signer = signer
        self._clock = clock
        self._source = source
        self._install = installation_id
        self._epoch = ledger_epoch
        self._published: tuple[tuple[str, ...], str, int] | None = None  # ids, daemon, at

    # -- wire ------------------------------------------------------------------------------------

    def _call(self, raw: bytes) -> TransportReply:
        try:
            reply = self._t.exchange(raw)
        except (OSError, TimeoutError) as exc:
            raise PortUnavailable("forwarder unreachable") from exc
        if reply.status == 503:
            raise PortUnavailable("forwarder reports the daemon unavailable")
        return reply

    @staticmethod
    def _json(reply: TransportReply, what: str) -> Any:
        try:
            return json.loads(reply.body)
        except ValueError as exc:
            raise PortUnavailable(f"unreadable {what} reply") from exc

    def _read(self, target: str, what: str) -> TransportReply:
        reply = self._call(_request("GET", target))
        if reply.status not in (200, 404):
            raise ForwarderRefused(reply.status, what)
        return reply

    # -- DaemonPort ------------------------------------------------------------------------------

    def engine_id(self) -> str:
        reply = self._read("/info", "info")
        doc = self._json(reply, "info") if reply.status == 200 else None
        eid = doc.get("ID") if isinstance(doc, dict) else None
        if not isinstance(eid, str) or not eid or len(eid) > _ENGINE_MAX:
            raise PortUnavailable("the daemon reported no usable engine id")
        return eid

    def list_by_execution(self, execution_id: str) -> list[Resource]:
        return self._list(
            [f"{LABEL_INSTALLATION}={self._install}", f"{LABEL_EXECUTION}={execution_id}"]
        )

    def list_all_labeled(self) -> list[Resource]:
        """Every resource of this installation. The forwarder never lists beyond its own label."""
        return self._list([f"{LABEL_INSTALLATION}={self._install}"])

    def _list(self, labels: list[str]) -> list[Resource]:
        out: list[Resource] = []
        for kind, path in (("container", "/containers/json?all=1&"), ("network", "/networks?")):
            reply = self._read(f"{path}filters={_filters(labels)}", f"{kind} list")
            if reply.status != 200:
                raise ForwarderRefused(reply.status, f"{kind} list")
            items = self._json(reply, f"{kind} list")
            if not isinstance(items, list):
                raise PortUnavailable(f"unreadable {kind} list")
            for item in items:
                res = self._resource(kind, item)
                if res is not None:
                    out.append(res)
        return out

    @staticmethod
    def _resource(kind: str, doc: Any) -> Resource | None:
        if not isinstance(doc, dict) or kind not in ("container", "network"):
            return None
        rid = doc.get("Id")
        if not isinstance(rid, str) or not _ID.match(rid):
            return None
        if kind == "container":
            names = doc.get("Names")
            name = names[0] if isinstance(names, list) and names else doc.get("Name", "")
            labels = doc.get("Labels")
            if labels is None and isinstance(doc.get("Config"), dict):
                labels = doc["Config"].get("Labels")
        else:
            name, labels = doc.get("Name", ""), doc.get("Labels")
        if not isinstance(name, str) or not isinstance(labels, dict):
            return None
        running: bool | None = None
        if kind == "container":
            state = doc.get("State")
            if isinstance(state, dict) and isinstance(state.get("Running"), bool):
                # inspect form; a paused container reports Running=true (it is alive: never a stop)
                running = True if state["Running"] else _stopped_or_unknown(state.get("Status"))
            elif isinstance(state, str):
                # list form: "running", "exited", "paused", "created", ...
                running = True if state == "running" else _stopped_or_unknown(state)
        return Resource(
            id=rid,
            kind="container" if kind == "container" else "network",
            name=name.lstrip("/"),
            labels={k: v for k, v in labels.items() if isinstance(k, str) and isinstance(v, str)},
            running=running,
        )

    def _inspect(self, resource_id: str) -> tuple[Resource, dict[str, Any]] | None:
        if not _ID.match(resource_id):
            return None
        for kind, path in (
            ("container", f"/containers/{resource_id}/json"),
            ("network", f"/networks/{resource_id}"),
        ):
            reply = self._read(path, f"{kind} inspect")
            if reply.status == 404:
                continue
            doc = self._json(reply, f"{kind} inspect")
            res = self._resource(kind, doc)
            if res is None or res.id != resource_id:
                raise PortUnavailable(f"unreadable {kind} inspect")
            return res, doc
        return None

    def inspect(self, resource_id: str) -> Resource | None:
        found = self._inspect(resource_id)
        return None if found is None else found[0]

    def remove(self, resource: Resource) -> None:
        execution_id = resource.labels.get(LABEL_EXECUTION)
        if execution_id is None:
            raise ForwarderRefused(0, "remove without an execution label")
        found = self._inspect(resource.id)
        if found is None:
            return  # already gone
        current, doc = found
        if current.kind != resource.kind:
            raise ForwarderRefused(0, "remove with a kind that differs from the daemon's")
        if current.kind == "network":
            self._destructive(
                "DELETE", f"/networks/{resource.id}", execution_id, "remove", "network", resource.id
            )
            return
        state = doc.get("State")
        if isinstance(state, dict) and state.get("Running") is True:
            self._destructive(
                "POST",
                f"/containers/{resource.id}/kill?signal=SIGKILL",
                execution_id,
                "kill",
                "container",
                resource.id,
            )
        self._destructive(
            "DELETE",
            f"/containers/{resource.id}?force=1",
            execution_id,
            "remove",
            "container",
            resource.id,
        )

    # -- authorized requests and snapshots ---------------------------------------------------------

    def publish_snapshot(self, *, force: bool = False) -> None:
        """Publish when the active set or engine changed, or 30 s passed. A timer may call this."""
        now = self._clock.boot_ns()
        ids = tuple(sorted(set(self._source.active_execution_ids())))
        daemon = self.engine_id()
        last = self._published
        stale = (
            last is None
            or last[0] != ids
            or last[1] != daemon
            or now - last[2] >= SNAPSHOT_REPUBLISH_NS
        )
        if not (force or stale):
            return
        signed = self._signer.issue_snapshot(
            ledger_epoch=self._epoch,
            seq=self._source.next_snapshot_seq(),
            installation_id=self._install,
            daemon_id=daemon,
            active_execution_ids=ids,
            issued_boot_id=self._clock.boot_id,
            now_boot_ns=now,
        )
        body = signed.model_dump_json().encode()
        headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
        reply = self._call(_request("POST", "/_cs/snapshot", headers, body))
        if reply.status != 204:
            self._published = None
            raise ForwarderRefused(reply.status, "snapshot")
        self._published = (ids, daemon, now)

    def _destructive(
        self, method: str, target: str, execution_id: str, action: str, kind: str, object_id: str
    ) -> None:
        daemon = self.engine_id()
        self.publish_snapshot()
        for attempt in (1, 2):
            auth = self._signer.issue_authorization(
                installation_id=self._install,
                ledger_epoch=self._epoch,
                execution_id=execution_id,
                daemon_id=daemon,
                action=action,  # type: ignore[arg-type]
                object_kind=kind,  # type: ignore[arg-type]
                object_id=object_id,
                issued_boot_id=self._clock.boot_id,
                now_boot_ns=self._clock.boot_ns(),
            )
            header = base64.b64encode(auth.model_dump_json().encode()).decode()
            reply = self._call(_request(method, target, {"X-CS-Authorization": header}))
            if reply.status in (200, 204):
                return
            if reply.status == 404:
                return  # the object was already gone; the engine re-lists to confirm
            if attempt == 1:
                # A refusal reveals no reason. One retry with a republished snapshot and a *new*
                # nonce covers a forwarder restart; the forwarder re-checks everything again.
                self.publish_snapshot(force=True)
                continue
            raise ForwarderRefused(reply.status, f"{action} {kind}")
