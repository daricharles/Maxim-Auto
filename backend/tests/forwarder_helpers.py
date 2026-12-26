"""Fakes and builders for forwarder-core tests. No socket, Docker or host path is touched."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any

from app.forwarder.core import Forwarder
from app.forwarder.models import (
    AuditEntry,
    DaemonResponse,
    DaemonUnavailable,
    ForwarderConfig,
    Response,
)
from app.reaper.forwarder_messages import ForwarderVerifier, ReaperForwarderSigner
from app.reaper.models import (
    FORWARDER_AUTHZ_DOMAIN,
    INTENT_SNAPSHOT_DOMAIN,
    LABEL_EXECUTION,
    LABEL_INSTALLATION,
)
from tests.reaper_helpers import EXEC, EXEC2, INSTALL

EPOCH = "0123456789abcdef0123456789abcdef"
OTHER_EPOCH = "fedcba9876543210fedcba9876543210"
CID = "b" * 64
NID = "d" * 64
ENGINE = "daemon-1"
REAPER_UID = 4242
T0 = 1_000_000_000_000
SECRET = "SUPERSECRET-TOOL-TOKEN"
PREFIX = "/v1.57"


class FakeClock:
    def __init__(self, boot_id: str = "boot-1", ns: int = T0) -> None:
        self.boot_id = boot_id
        self.ns = ns

    def boot_ns(self) -> int:
        return self.ns

    def advance(self, ns: int) -> None:
        self.ns += ns


def container_doc(
    cid: str = CID,
    *,
    install: str | None = INSTALL,
    execution: str | None = EXEC,
    extra_labels: dict[str, str] | None = None,
) -> dict[str, Any]:
    labels: dict[str, str] = dict(extra_labels or {})
    if install is not None:
        labels[LABEL_INSTALLATION] = install
    if execution is not None:
        labels[LABEL_EXECUTION] = execution
    return {
        "Id": cid,
        "Name": "/cs-test",
        "Created": "2026-12-26T00:00:00Z",
        "Image": "sha256:" + "e" * 64,
        "AppArmorProfile": "",
        "LogPath": "/var/lib/docker/containers/x/x-json.log",
        "Path": "/bin/tool",
        "Args": ["--token", SECRET],
        "State": {"Status": "running", "Running": True, "Pid": 123, "Env": [SECRET]},
        "Config": {
            "Env": [f"API_KEY={SECRET}"],
            "Cmd": ["run", SECRET],
            "Entrypoint": ["/entry", SECRET],
            "User": "65532",
            "Labels": labels,
        },
        "HostConfig": {
            "NetworkMode": "none",
            "Runtime": "cs-runc",
            "Binds": [f"/host/secret-{SECRET}:/in:ro"],
            "Annotations": {"io.cybersentinel.apparmor-profile": "cs-tool-v1", "other": SECRET},
        },
        "Mounts": [{"Source": f"/host/{SECRET}", "Destination": "/in"}],
    }


def network_doc(
    nid: str = NID, *, install: str | None = INSTALL, execution: str | None = EXEC
) -> dict[str, Any]:
    labels: dict[str, str] = {"unrelated": SECRET}
    if install is not None:
        labels[LABEL_INSTALLATION] = install
    if execution is not None:
        labels[LABEL_EXECUTION] = execution
    return {
        "Id": nid,
        "Name": "cs-internal-1",
        "Created": "2026-12-26T00:00:00Z",
        "Driver": "bridge",
        "Internal": True,
        "Labels": labels,
        "IPAM": {"Config": [{"Subnet": "10.9.0.0/24"}]},
        "Containers": {CID: {"Name": SECRET}},
    }


class FakeDaemon:
    def __init__(self) -> None:
        self.engine = ENGINE
        self.objects: dict[str, tuple[str, dict[str, Any]]] = {}
        self.calls: list[tuple[str, str]] = []
        self.unavailable = False
        self.unavailable_on: set[str] = set()
        self.info_override: bytes | None = None
        self.act_status = 204
        self.list_body: bytes = b"[]"
        self.big = False
        self.add(CID, "container", container_doc())
        self.add(NID, "network", network_doc())

    def add(self, oid: str, kind: str, doc: dict[str, Any]) -> None:
        self.objects[oid] = (kind, doc)

    def request(self, method: str, target: str, *, max_body: int) -> DaemonResponse:
        self.calls.append((method, target))
        path = target.split("?", 1)[0]
        if self.unavailable or any(path.endswith(s) for s in self.unavailable_on):
            raise DaemonUnavailable("down")
        assert path.startswith(PREFIX), path
        path = path[len(PREFIX) :]
        if self.big:
            return DaemonResponse(200, b"x" * (max_body + 1))
        if method == "GET" and path == "/info":
            return DaemonResponse(
                200, self.info_override or json.dumps({"ID": self.engine}).encode()
            )
        if method == "GET" and path in ("/containers/json", "/networks"):
            return DaemonResponse(200, self.list_body)
        parts = path.split("/")
        if method == "GET" and len(parts) == 4 and parts[1] == "containers" and parts[3] == "json":
            return self._get(parts[2], "container")
        if method == "GET" and len(parts) == 3 and parts[1] == "networks":
            return self._get(parts[2], "network")
        return DaemonResponse(self.act_status)

    def _get(self, oid: str, kind: str) -> DaemonResponse:
        found = self.objects.get(oid)
        if found is None or found[0] != kind:
            return DaemonResponse(404)
        return DaemonResponse(200, json.dumps(found[1]).encode())

    def acts(self) -> list[tuple[str, str]]:
        return [c for c in self.calls if c[0] in ("POST", "DELETE")]


@dataclass
class MemorySink:
    entries: list[AuditEntry] = field(default_factory=list)

    def record(self, entry: AuditEntry) -> None:
        self.entries.append(entry)


def http(
    method: str,
    target: str,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    *,
    base: bool = True,
) -> bytes:
    hdrs: dict[str, str] = {"Host": "forwarder", "Connection": "close"} if base else {}
    hdrs.update(headers or {})
    head = f"{method} {target} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
    return head.encode("ascii") + b"\r\n" + body


def b64(signed: Any) -> str:
    return base64.b64encode(signed.model_dump_json().encode()).decode()


class Rig:
    """One forwarder with a reaper signer, a fake daemon, a fake clock and a memory audit sink."""

    def __init__(self, *, accepted_epoch: str | None = EPOCH, **cfg: Any) -> None:
        self.signer = ReaperForwarderSigner.generate()
        self.verifier = ForwarderVerifier.from_pin(
            self.signer.public_key, [FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN]
        )
        self.daemon = FakeDaemon()
        self.clock = FakeClock()
        self.sink = MemorySink()
        self.config = ForwarderConfig(
            installation_id=INSTALL, reaper_uid=REAPER_UID, accepted_epoch=accepted_epoch, **cfg
        )
        self.fw = Forwarder(self.config, self.verifier, self.daemon, self.clock, self.sink)

    def restart(self, **cfg: Any) -> None:
        """A new process: empty snapshot, empty replay cache, a fresh hold-off."""
        merged = {**self.config.__dict__, **cfg}
        self.config = ForwarderConfig(**merged)
        self.fw = Forwarder(self.config, self.verifier, self.daemon, self.clock, self.sink)

    def send(self, raw: bytes, uid: int = REAPER_UID) -> Response:
        return self.fw.handle(raw, uid)

    def past_holdoff(self) -> None:
        self.clock.advance(self.config.holdoff_ns + 1)

    def snapshot_request(self, **over: Any) -> bytes:
        fields: dict[str, Any] = {
            "ledger_epoch": EPOCH,
            "seq": 1,
            "installation_id": INSTALL,
            "daemon_id": ENGINE,
            "active_execution_ids": [EXEC],
            "issued_boot_id": self.clock.boot_id,
            "now_boot_ns": self.clock.boot_ns(),
        }
        fields.update(over)
        body = self.signer.issue_snapshot(**fields).model_dump_json().encode()
        return http(
            "POST",
            "/_cs/snapshot",
            {"Content-Type": "application/json", "Content-Length": str(len(body))},
            body,
        )

    def publish(self, **over: Any) -> Response:
        return self.send(self.snapshot_request(**over))

    def auth(self, **over: Any) -> str:
        fields: dict[str, Any] = {
            "installation_id": INSTALL,
            "ledger_epoch": EPOCH,
            "execution_id": EXEC,
            "daemon_id": ENGINE,
            "action": "remove",
            "object_kind": "container",
            "object_id": CID,
            "issued_boot_id": self.clock.boot_id,
            "now_boot_ns": self.clock.boot_ns(),
        }
        fields.update(over)
        return b64(self.signer.issue_authorization(**fields))

    def destructive(
        self,
        method: str = "DELETE",
        target: str | None = None,
        *,
        auth: str | None = None,
        **over: Any,
    ) -> Response:
        if target is None:
            target = f"/containers/{CID}?force=1"
        headers = {} if auth == "" else {"X-CS-Authorization": auth or self.auth(**over)}
        return self.send(http(method, target, headers))

    def ready(self) -> None:
        """Past the hold-off with a live snapshot: a destructive call can now pass."""
        self.past_holdoff()
        assert self.publish(active_execution_ids=[EXEC, EXEC2]).status == 204

    def reasons(self) -> list[str | None]:
        return [e.reason for e in self.sink.entries]
