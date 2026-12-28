"""Host-free fixtures for the Nuclei adapter tests.

Nothing here runs Nuclei or touches a network beyond ``127.0.0.1``. The argument registry holds
*placeholder* flag spellings (``-fx-...``): they are not Nuclei flags and say nothing about the real
binary, which is still unverified. The sample JSONL is synthesized to the parser's candidate field
list, not captured from a real run.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from app.services.real_launch.nuclei import (
    REQUIRED_UMASK,
    ApprovedNucleiImage,
)

DIGEST = "sha256:" + "a" * 64
TEMPLATE_HASH = "b" * 64
PINNED_SET = "c" * 64

FIXTURE_REGISTRY: dict[str, tuple[str, ...]] = {
    "jsonl": ("-fx-jsonl",),
    "no_update_check": ("-fx-no-update-check",),
    "no_template_update": ("-fx-no-template-update",),
    "no_interactsh": ("-fx-no-interactsh",),
    "no_config": ("-fx-no-config",),
    "protocol_http": ("-fx-protocol", "http"),
    "templates": ("-fx-templates", "/opt/templates"),
    "rate_limit": ("-fx-rate", "5"),
    "concurrency": ("-fx-conc", "2"),
    "timeout": ("-fx-timeout", "10"),
    "target": ("-fx-target",),
    "output": ("-fx-output",),
}


def image(**over: Any) -> ApprovedNucleiImage:
    base: dict[str, Any] = {
        "image_digest": DIGEST,
        "binary_version": "fixture",
        "template_set_hash": TEMPLATE_HASH,
        "entrypoint_umask": REQUIRED_UMASK,
        "arg_registry": dict(FIXTURE_REGISTRY),
    }
    base.update(over)
    return ApprovedNucleiImage(**base)


def record(target: str, **over: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "template-id": "fixture-banner",
        "info": {"name": "Fixture banner", "severity": "info", "tags": ["fixture"]},
        "type": "http",
        "host": target.removeprefix("http://"),
        "matched-at": target,
        "ip": "127.0.0.1",
        "timestamp": "2026-12-28T00:00:00Z",
    }
    doc.update(over)
    return doc


def jsonl(*docs: dict[str, Any]) -> bytes:
    return b"".join(json.dumps(d).encode() + b"\n" for d in docs)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"cybersentinel loopback fixture\n"
        self.send_response(200)
        self.send_header("Server", "fixture/1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


@contextmanager
def loopback_server() -> Iterator[str]:
    """A plain-HTTP server bound to 127.0.0.1 on a free port; yields its origin URL."""
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
