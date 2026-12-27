"""The broker's closed set of daemon operations (ADR-017 §2A, ADR-020 §7.2.3).

The broker creates and inspects; it never removes, kills, execs or pulls (the reaper removes). Each
operation here maps to exactly one allow-listed request shape; ``UdsBrokerDaemon`` refuses to send
anything else. The daemon socket is the rootless runtime's, reached through the one-account ACL.
"""

from __future__ import annotations

import json
import re
import socket
import time
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote

from app.forwarder.daemon_client import CONNECT_TIMEOUT_S, read_response
from app.forwarder.models import DaemonUnavailable

MAX_BODY = 4 * 1024 * 1024
TOTAL_TIMEOUT_S = 30.0
_HEX64 = r"[0-9a-f]{64}"
_ALLOWED = (
    ("GET", re.compile(r"^/info$")),
    ("GET", re.compile(rf"^/images/(sha256:{_HEX64})/json$")),
    ("GET", re.compile(r"^/containers/json\?all=1&filters=[A-Za-z0-9%._-]{1,512}$")),
    ("GET", re.compile(r"^/networks\?filters=[A-Za-z0-9%._-]{1,512}$")),
    ("GET", re.compile(rf"^/containers/{_HEX64}/json$")),
    ("GET", re.compile(rf"^/networks/{_HEX64}$")),
    ("POST", re.compile(r"^/networks/create$")),
    ("POST", re.compile(r"^/containers/create\?name=cs-[a-z0-9-]{1,100}$")),
    ("POST", re.compile(rf"^/containers/{_HEX64}/start$")),
)


class DaemonError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class BrokerDaemon(Protocol):
    def info(self) -> dict[str, Any]: ...
    def inspect_image(self, image_id: str) -> dict[str, Any] | None: ...
    def create_network(self, body: dict[str, Any]) -> str: ...
    def create_container(self, name: str, body: dict[str, Any]) -> str: ...
    def inspect_container(self, object_id: str) -> dict[str, Any] | None: ...
    def inspect_network(self, object_id: str) -> dict[str, Any] | None: ...
    def list_containers(self, label: str) -> list[str]: ...
    def list_networks(self, label: str) -> list[str]: ...
    def start_container(self, object_id: str) -> None: ...


def _filters(label: str) -> str:
    return quote(json.dumps({"label": [label]}, separators=(",", ":")), safe="")


class UdsBrokerDaemon:
    def __init__(
        self, socket_path: Path, api_version: str, *, total_timeout_s: float = TOTAL_TIMEOUT_S
    ) -> None:
        if not re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,3}", api_version):
            raise ValueError("api_version must look like 1.57")
        self._path, self._prefix, self._total = (
            str(socket_path),
            f"/v{api_version}",
            total_timeout_s,
        )

    def _call(
        self, method: str, target: str, body: dict[str, Any] | None = None
    ) -> tuple[int, bytes]:
        if not any(m == method and rx.match(target) for m, rx in _ALLOWED):
            raise DaemonError("request_not_allowed")
        payload = json.dumps(body, separators=(",", ":")).encode() if body is not None else b""
        head = f"{method} {self._prefix}{target} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n"
        if method == "POST":
            head += f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
        deadline = time.monotonic() + self._total
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(CONNECT_TIMEOUT_S)
                s.connect(self._path)
                s.sendall(head.encode("ascii") + b"\r\n" + payload)
                resp = read_response(s, deadline, MAX_BODY)
        except (OSError, TimeoutError, DaemonUnavailable) as exc:
            raise DaemonError("daemon_unavailable") from exc
        if len(resp.body) > MAX_BODY:
            raise DaemonError("daemon_response_too_large")
        return resp.status, resp.body

    def _json(self, status: int, raw: bytes, ok: tuple[int, ...]) -> dict[str, Any]:
        if status not in ok:
            raise DaemonError(f"daemon_status_{status}")
        try:
            doc = json.loads(raw) if raw else {}
        except ValueError as exc:
            raise DaemonError("daemon_response_invalid") from exc
        if not isinstance(doc, dict):
            raise DaemonError("daemon_response_invalid")
        return doc

    def info(self) -> dict[str, Any]:
        return self._json(*self._call("GET", "/info"), ok=(200,))

    def inspect_image(self, image_id: str) -> dict[str, Any] | None:
        status, raw = self._call("GET", f"/images/{image_id}/json")
        return None if status == 404 else self._json(status, raw, ok=(200,))

    def _created_id(self, status: int, raw: bytes) -> str:
        doc = self._json(status, raw, ok=(201,))
        oid = doc.get("Id")
        if not isinstance(oid, str) or not re.fullmatch(_HEX64, oid):
            raise DaemonError("daemon_response_invalid")
        return oid

    def create_network(self, body: dict[str, Any]) -> str:
        return self._created_id(*self._call("POST", "/networks/create", body))

    def create_container(self, name: str, body: dict[str, Any]) -> str:
        return self._created_id(*self._call("POST", f"/containers/create?name={name}", body))

    def inspect_container(self, object_id: str) -> dict[str, Any] | None:
        status, raw = self._call("GET", f"/containers/{object_id}/json")
        return None if status == 404 else self._json(status, raw, ok=(200,))

    def inspect_network(self, object_id: str) -> dict[str, Any] | None:
        status, raw = self._call("GET", f"/networks/{object_id}")
        return None if status == 404 else self._json(status, raw, ok=(200,))

    def _list(self, target: str) -> list[str]:
        status, raw = self._call("GET", target)
        if status != 200:
            raise DaemonError(f"daemon_status_{status}")
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise DaemonError("daemon_response_invalid") from exc
        ids = [d.get("Id") for d in doc] if isinstance(doc, list) else None
        if ids is None or any(not isinstance(i, str) or not re.fullmatch(_HEX64, i) for i in ids):
            raise DaemonError("daemon_response_invalid")
        return [str(i) for i in ids]

    def list_containers(self, label: str) -> list[str]:
        return self._list(f"/containers/json?all=1&filters={_filters(label)}")

    def list_networks(self, label: str) -> list[str]:
        return self._list(f"/networks?filters={_filters(label)}")

    def start_container(self, object_id: str) -> None:
        status, _ = self._call("POST", f"/containers/{object_id}/start")
        if status != 204:
            raise DaemonError(f"daemon_status_{status}")
