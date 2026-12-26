"""Entry point for ``cybersentinel-forwarder.service``: ``python -m app.forwarder.main --config F``.

Refuses to start on any configuration, pin or activation doubt. It never creates a socket: the
listener is the one systemd passes in (``cybersentinel-forwarder.socket``).
"""

from __future__ import annotations

import argparse
import signal
import sys
import threading
import time
from pathlib import Path

from app.core.audit_journal import RateLimitedJournalSink
from app.core.boot_clock import BootClock
from app.core.socket_activation import ActivationError, inherited_listener
from app.forwarder.config import ConfigError, load_config
from app.forwarder.core import Forwarder
from app.forwarder.daemon_client import UdsDaemonClient
from app.forwarder.service import ForwarderServer
from app.keytool.pins import PinError, load_pin
from app.reaper.forwarder_messages import ForwarderVerifier
from app.reaper.models import FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN

EX_CONFIG = 78
DOMAINS = (FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN)


def _emit(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cybersentinel-forwarder")
    p.add_argument("--config", type=Path, required=True)
    args = p.parse_args(argv)
    try:
        cfg = load_config(args.config)
        pub = load_pin(cfg.pin_path, required_domains=[d.rstrip(b"\x00").decode() for d in DOMAINS])
        verifier = ForwarderVerifier.from_pin(pub, DOMAINS)
        listener = inherited_listener()
        clock = BootClock()
    except (ConfigError, PinError, ActivationError, ValueError, OSError) as exc:
        sys.stderr.write(f"cybersentinel-forwarder: refusing to start: {exc}\n")
        return EX_CONFIG
    sink = RateLimitedJournalSink(_emit, time.monotonic_ns, service="forwarder")
    fw = Forwarder(cfg.core, verifier, UdsDaemonClient(cfg.daemon_socket), clock, sink)
    sink.note("started", {"installation_id": cfg.core.installation_id, "boot_id": clock.boot_id})
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    ForwarderServer(fw, listener, note=sink.note).serve_forever(stop)
    sink.note("stopped", {})
    return 0


if __name__ == "__main__":
    sys.exit(main())
