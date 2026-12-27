"""Entry point for ``cybersentinel-phase-switch.service``.

``--config F`` runs the service. ``--deny-all-and-exit --config F`` is for ``ExecStopPost=``: it
restores deny-all after any stop or crash and needs no keys. Refuses to start on any doubt, and
refuses to start if deny-all cannot be established and confirmed.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.audit_journal import RateLimitedJournalSink
from app.core.boot_clock import BootClock
from app.core.sd_notify import notify_ready
from app.core.socket_activation import ActivationError, inherited_listener
from app.creation_broker.signing import RecordSigner, RecordVerifier
from app.keytool.pins import PinError, load_pin
from app.phase_switch.config import ConfigError, ServiceConfig, load_config
from app.phase_switch.core import PhaseSwitch
from app.phase_switch.models import ATTESTATION_DOMAIN, PHASE_ACK_DOMAIN, PHASE_REQUEST_DOMAIN
from app.phase_switch.nft import NftError
from app.phase_switch.nft_real import SystemNftDriver
from app.phase_switch.service import PhaseSwitchServer

EX_CONFIG = 78


def _emit(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _dom(d: bytes) -> str:
    return d.rstrip(b"\x00").decode()


def load_k4(name: str, env: dict[str, str] | None = None) -> Ed25519PrivateKey:
    """K4 arrives only through systemd's credential directory (``LoadCredentialEncrypted=``)."""
    env = dict(os.environ) if env is None else env
    base = env.get("CREDENTIALS_DIRECTORY")
    if not base:
        raise ConfigError("no credential directory: K4 must be delivered by systemd")
    path = Path(base) / name
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ConfigError("the K4 credential is missing") from exc
    try:
        raw = os.read(fd, 65)
    finally:
        os.close(fd)
    if len(raw) != 32:
        raise ConfigError("the K4 credential is not a raw 32-byte Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def build(cfg: ServiceConfig, env: dict[str, str] | None = None) -> PhaseSwitch:
    k2 = load_pin(cfg.k2_pin, required_domains=[_dom(PHASE_REQUEST_DOMAIN)])
    k3 = load_pin(cfg.k3_pin, required_domains=[_dom(ATTESTATION_DOMAIN)])
    k4 = load_k4(cfg.k4_credential, env)
    return PhaseSwitch(
        cfg.core,
        RecordVerifier(k2, PHASE_REQUEST_DOMAIN),
        RecordVerifier(k3, ATTESTATION_DOMAIN),
        RecordSigner(k4, PHASE_ACK_DOMAIN),
        SystemNftDriver(cfg.core.match),
        BootClock(),
        RateLimitedJournalSink(_emit, time.monotonic_ns, service="phase-switch"),
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cybersentinel-phase-switch")
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--deny-all-and-exit", action="store_true")
    args = p.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        sys.stderr.write(f"cybersentinel-phase-switch: refusing to start: {exc}\n")
        return EX_CONFIG
    if args.deny_all_and_exit:
        try:
            driver = SystemNftDriver(cfg.core.match)
            driver.apply_deny_all()
            return 0 if driver.read_state().mode == "deny_all" else 1
        except NftError:
            return 1
    try:
        ps = build(cfg)
        listener = inherited_listener()
        ps.start()
    except (ConfigError, PinError, ActivationError, ValueError, OSError) as exc:
        sys.stderr.write(f"cybersentinel-phase-switch: refusing to start: {exc}\n")
        return EX_CONFIG
    except (RuntimeError, NftError) as exc:
        sys.stderr.write(f"cybersentinel-phase-switch: refusing to start: {exc}\n")
        return 1
    if not notify_ready() and os.environ.get("NOTIFY_SOCKET"):
        sys.stderr.write("cybersentinel-phase-switch: could not notify systemd\n")
        ps.nft.apply_deny_all()
        return 1
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    PhaseSwitchServer(ps, listener).serve_forever(stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
