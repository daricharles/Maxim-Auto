"""Entry point for ``cybersentinel-creation-broker.service``.

Run as ``python -m app.creation_broker.main --config F``.

Refuses to start on any configuration, pin, key, store or activation doubt. It never creates a
socket: the listener is the one systemd passes in. Without ``reaper_socket`` and ``k3_pin`` the
reaper port is the fail-closed ``UnavailableReaper``, so every ``prepare`` refuses with
``reaper_not_ready``. That is deliberate; ``real`` stays unavailable either way.
"""

from __future__ import annotations

import argparse
import os
import signal
import stat
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.audit_journal import RateLimitedJournalSink
from app.core.boot_clock import BootClock
from app.core.sd_notify import notify_ready
from app.core.socket_activation import ActivationError, inherited_listener
from app.creation_broker.broker import CreationBroker
from app.creation_broker.config import ConfigError, K2Source, ServiceConfig, load_config
from app.creation_broker.daemon import UdsBrokerDaemon
from app.creation_broker.entries import ReaperEntryVerifier
from app.creation_broker.host_class import HostClassFile, NoHostClass
from app.creation_broker.phase_gate import PhaseGate, UdsPhaseTransport
from app.creation_broker.ports import EntryVerifier, NoEntryVerifier, ReaperPort, UnavailableReaper
from app.creation_broker.replay_store import ReplayStore, ReplayStoreUnavailable
from app.creation_broker.service import BrokerServer
from app.creation_broker.signing import DOMAIN, RecordSigner, RecordVerifier
from app.creation_broker.slots import (
    AckOutputCustody,
    NoOutputCustody,
    OutputCustody,
    RuntimeSlotProvider,
)
from app.keytool.pins import PinError, load_pin
from app.phase_switch.models import ATTESTATION_DOMAIN, PHASE_ACK_DOMAIN, PHASE_REQUEST_DOMAIN
from app.phase_switch.nft import digest, render_ruleset
from app.reaper.models import SIGNING_DOMAIN as REAPER_SIGNING_DOMAIN
from app.reaper_service.broker_client import ReaperBrokerClient
from app.reaper_service.wire import UdsRpc

EX_CONFIG = 78


def _emit(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _dom(d: bytes) -> str:
    return d.rstrip(b"\x00").decode()


def load_k2(src: K2Source, env: dict[str, str] | None = None) -> Ed25519PrivateKey:
    """K2 arrives as a systemd credential (A2) or an owner-only ``0600`` file (A1). No fallback."""
    env = dict(os.environ) if env is None else env
    if src.kind == "credential":
        base = env.get("CREDENTIALS_DIRECTORY")
        if not base:
            raise ConfigError("no credential directory: K2 must be delivered by systemd")
        path = Path(base) / src.value
    else:
        path = Path(src.value)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ConfigError("the K2 key is missing") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ConfigError("the K2 key is not a single-link regular file")
        if src.kind == "file" and (st.st_uid != os.geteuid() or st.st_mode & 0o077):
            raise ConfigError("the K2 key file must be owned by this account and mode 0600")
        raw = os.read(fd, 65)
    finally:
        os.close(fd)
    if len(raw) != 32:
        raise ConfigError("the K2 key is not a raw 32-byte Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def build(
    cfg: ServiceConfig, clock: BootClock, env: dict[str, str] | None = None
) -> CreationBroker:
    k1 = load_pin(cfg.k1_pin, required_domains=[_dom(DOMAIN)])
    k4 = load_pin(cfg.k4_pin, required_domains=[_dom(PHASE_ACK_DOMAIN)])
    k2 = load_k2(cfg.k2, env)
    reaper: ReaperPort = UnavailableReaper()  # no reaper configured: every prepare refuses
    entries: EntryVerifier = NoEntryVerifier()  # likewise: entries cannot be verified
    custody: OutputCustody = NoOutputCustody()  # likewise: no reaper, no staging directory
    if cfg.reaper_socket is not None and cfg.k3_pin is not None:
        k3 = load_pin(
            cfg.k3_pin, required_domains=[_dom(REAPER_SIGNING_DOMAIN), _dom(ATTESTATION_DOMAIN)]
        )
        client = ReaperBrokerClient(
            UdsRpc(cfg.reaper_socket),
            installation_id=cfg.core.installation_id,
            ack_verifier=RecordVerifier(k3, REAPER_SIGNING_DOMAIN),
            attestation_verifier=RecordVerifier(k3, ATTESTATION_DOMAIN),
            clock=clock,
        )
        reaper, entries = client, ReaperEntryVerifier(client.observe_entries)
        custody = AckOutputCustody()
    store = ReplayStore.open(cfg.state_dir)
    store.prune_other_boots(clock.boot_id)
    sink = RateLimitedJournalSink(_emit, time.monotonic_ns, service="creation-broker")
    gate = PhaseGate(
        installation_id=cfg.core.installation_id,
        request_signer=RecordSigner(k2, PHASE_REQUEST_DOMAIN),
        ack_verifier=RecordVerifier(k4, PHASE_ACK_DOMAIN),
        transport=UdsPhaseTransport(str(cfg.phase_socket)),
        clock=clock,
        expected_deny_digest=digest(render_ruleset(cfg.nft_match, "deny_all")),
    )
    return CreationBroker(
        cfg.core,
        backend_verifier=RecordVerifier(k1, DOMAIN),
        receipt_signer=RecordSigner(k2, DOMAIN),
        daemon=UdsBrokerDaemon(cfg.daemon_socket, cfg.api_version),
        reaper=reaper,
        gate=gate,
        store=store,
        clock=clock,
        slots=RuntimeSlotProvider(cfg.core.installation_id, custody),
        entries=entries,
        sink=sink,
        host_class=(
            HostClassFile(cfg.host_class_path, clock=time.time)
            if cfg.host_class_path is not None
            else NoHostClass()
        ),
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cybersentinel-creation-broker")
    p.add_argument("--config", type=Path, required=True)
    args = p.parse_args(argv)
    try:
        cfg = load_config(args.config)
        clock = BootClock()
        broker = build(cfg, clock)
        listener = inherited_listener()
    except (
        ConfigError,
        PinError,
        ActivationError,
        ReplayStoreUnavailable,
        ValueError,
        OSError,
    ) as exc:
        sys.stderr.write(f"cybersentinel-creation-broker: refusing to start: {exc}\n")
        return EX_CONFIG
    if not notify_ready() and os.environ.get("NOTIFY_SOCKET"):
        sys.stderr.write("cybersentinel-creation-broker: could not notify systemd\n")
        return 1
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    BrokerServer(broker, listener).serve_forever(stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
