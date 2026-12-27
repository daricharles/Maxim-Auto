"""Entry point for ``cybersentinel-reaper.service``: ``python -m app.reaper_service.main``.

Refuses to start on any configuration, key, ledger or activation doubt. It never creates a socket:
the two listeners (``backend`` and ``broker``) are the ones systemd passes in. K3 signs the ack and
attestation records, the forwarder authorizations and snapshots and the phase-switch
no-assessment attestation, each in its own domain.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from app.core.audit_journal import RateLimitedJournalSink
from app.core.boot_clock import BootClock
from app.core.sd_notify import notify_ready
from app.core.socket_activation import ActivationError, inherited_named_listeners
from app.creation_broker.acl_apply import resolve_subjects
from app.creation_broker.posix_acl import AclSubjects
from app.creation_broker.signing import RecordSigner
from app.phase_switch.models import ATTESTATION_DOMAIN
from app.reaper.engine import Reaper
from app.reaper.forwarder_messages import ReaperForwarderSigner
from app.reaper.forwarder_port import ForwarderDaemonPort
from app.reaper.ledger import Ledger, LedgerUnavailable
from app.reaper.models import SIGNING_DOMAIN
from app.reaper.ports import PortUnavailable
from app.reaper_service.config import ConfigError, ServiceConfig, load_config
from app.reaper_service.dirs import FsRuntimeDirs
from app.reaper_service.keys import KeyLoadError, load_signing_key
from app.reaper_service.phase import phase_issuer
from app.reaper_service.server import Background, DescribeInfo, Dispatcher, ReaperServer
from app.reaper_service.staging import FsStaging
from app.reaper_service.transport import UdsForwarderTransport

EX_CONFIG = 78


def _emit(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _acl_subjects(cfg: ServiceConfig) -> Callable[[], AclSubjects] | None:
    """Resolve the symbolic ACL subjects afresh on every use (``/etc/subuid`` may change).

    ``None`` without the three optional keys: no ACL is granted then, and the independent
    verifiers refuse the (unprepared) directory.
    """
    if cfg.runtime_account is None or cfg.container_uid is None or cfg.daemon_uid is None:
        return None
    account, container_uid, daemon_uid = cfg.runtime_account, cfg.container_uid, cfg.daemon_uid

    def subjects() -> AclSubjects:
        return resolve_subjects(
            backend_uid=cfg.backend_uid,
            daemon_uid=daemon_uid,
            account=account,
            container_uid=container_uid,
            subuid_path=cfg.subuid_path,
        )

    return subjects


def build(
    cfg: ServiceConfig, clock: BootClock, sink: RateLimitedJournalSink,
    env: dict[str, str] | None = None,
) -> tuple[Dispatcher, Background]:  # fmt: skip
    k3 = load_signing_key(cfg.k3_source, cfg.k3_value, env)
    ledger = Ledger.open(cfg.state_dir)

    def identity(eid: str) -> tuple[int, int] | None:
        row = ledger.get_intent(eid)
        if row is None:
            return None
        grant = json.loads(row["ack_json"])
        ack = json.loads(grant["record_json"])["runtime_dir"]
        return int(ack["st_dev"]), int(ack["st_ino"])

    def staging_identity(eid: str) -> tuple[int, int] | None:
        row = ledger.get_intent(eid)
        if row is None:
            return None
        grant = json.loads(json.loads(row["ack_json"])["record_json"]).get("output_staging")
        if not isinstance(grant, dict):
            return None
        return int(grant["st_dev"]), int(grant["st_ino"])

    port = ForwarderDaemonPort(
        transport=UdsForwarderTransport(cfg.forwarder_socket),
        signer=ReaperForwarderSigner(k3),
        clock=clock,
        source=ledger,
        installation_id=cfg.installation_id,
        ledger_epoch=ledger.epoch,
    )
    dirs = FsRuntimeDirs(
        cfg.runtime_root,
        identity,
        backend_uid=cfg.backend_uid,
        acl_subjects=_acl_subjects(cfg),
    )
    try:
        dirs.prepare_root()  # the closed ACL of the parent directory (tmpfs: every start)
    except PortUnavailable:
        # Keep serving (cleanup of existing state must not stop); entry verification will deny.
        sink.note("runtime_root_acl_unavailable", {})
    staging = (
        None
        if cfg.staging_root is None
        else FsStaging(cfg.staging_root, staging_identity, acl_subjects=_acl_subjects(cfg))
    )
    if staging is not None:
        try:
            staging.prepare_root()  # the closed ACL of the staging root (every start)
        except PortUnavailable:
            sink.note("staging_root_acl_unavailable", {})  # new staging is then refused
    reaper = Reaper(
        ledger=ledger,
        signer=RecordSigner(k3, SIGNING_DOMAIN),
        installation_id=cfg.installation_id,
        boot_id=clock.boot_id,
        daemon=port,
        dirs=dirs,
        phase_issuer=phase_issuer(RecordSigner(k3, ATTESTATION_DOMAIN)),
        accepted_classes=cfg.accepted_classes,
        staging=staging,
    )
    info = DescribeInfo(port.engine_id, cfg.deployment_fingerprint, cfg.accepted_classes)
    return Dispatcher(reaper, clock, info), Background(reaper, port, clock, sink)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cybersentinel-reaper")
    p.add_argument("--config", type=Path, required=True)
    args = p.parse_args(argv)
    sink = RateLimitedJournalSink(_emit, time.monotonic_ns, service="reaper")
    try:
        cfg = load_config(args.config)
        clock = BootClock()
        dispatcher, background = build(cfg, clock, sink)
        listeners = inherited_named_listeners(("backend", "broker"))
    except (
        ConfigError,
        KeyLoadError,
        ActivationError,
        LedgerUnavailable,
        ValueError,
        OSError,
    ) as exc:
        sys.stderr.write(f"cybersentinel-reaper: refusing to start: {exc}\n")
        return EX_CONFIG
    server = ReaperServer(
        dispatcher, listeners, {"backend": cfg.backend_uid, "broker": cfg.broker_uid}, background
    )
    if not notify_ready() and os.environ.get("NOTIFY_SOCKET"):
        sys.stderr.write("cybersentinel-reaper: could not notify systemd\n")
        return 1
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    sink.note("started", {"installation_id": cfg.installation_id, "boot_id": clock.boot_id})
    server.serve_forever(stop)
    sink.note("stopped", {})
    return 0


if __name__ == "__main__":
    sys.exit(main())
