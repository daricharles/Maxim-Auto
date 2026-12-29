"""The production dependency factory for the fenced launch pipeline (ADR-020 §6, §7, §20).

One place that turns a validated ``RealLaunchConfig`` into the pipeline's collaborators: the broker
and reaper clients, the backend record signer (K1), the K2 receipt pin, the readiness clamp and
live readiness, the entry-evidence source, the durable fence recorder, the lab-flag reader and the
boot clock. It **wires; it never grants**:

* the startup clamp is built from the real controls manifest (all 23 flags are ``True`` since
  ADR-020 §31), which is necessary but not sufficient;
* the class gate (``is_launch_eligible``: ``real`` only for the probe adapter pair, ADR-020 §33)
  and the real-specific layers decide in the prelaunch and fence evaluators; nothing here widens
  them, and the shipped reaper ``accepted_classes`` is still empty;
* nothing here sets ``accepted_classes`` (the reaper owns that) and nothing here touches the
  simulation path or ``MockExecutionAdapter``.

Any missing, unreadable, unsafe or inconsistent input raises ``RealLaunchConfigError`` and no
service is built: there is no partial or fallback construction. The module is imported by no
request path yet (a boundary test keeps it so).
"""

from __future__ import annotations

import inspect
import logging
import os
import stat
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.boot_clock import BootClock
from app.core.transport import TransportMode
from app.creation_broker.acl_apply import resolve_subjects
from app.creation_broker.host_class import HostClassFile, HostClassPort, NoHostClass
from app.creation_broker.signing import DOMAIN, RecordSigner, RecordVerifier, SignedRecord
from app.domain.controls_manifest import controls_manifest_hash, real_controls_satisfied
from app.domain.hostname_attestation import AttestationExpectation, AttestationFact
from app.domain.launch_decision import FenceFacts, HostnameScopeBasis
from app.keytool.pins import PinError, load_pin
from app.reaper.models import SIGNING_DOMAIN
from app.reaper_service.wire import UdsRpc
from app.repositories.hostname_attestation_repository import read_attestation
from app.services.real_launch.attestation_fetch import CleanupAttester, sql_projector
from app.services.real_launch.broker_client import BrokerBackendClient, parse_broker_reply
from app.services.real_launch.builder import EGRESS_AUTH, LLM_AUTH, RealRequestBundle
from app.services.real_launch.checkpoint_store import SqlCheckpointStore
from app.services.real_launch.content_source import ContentUnavailable, FileContentSource
from app.services.real_launch.coordinator import RealLaunchCoordinator
from app.services.real_launch.daemon_identity import PinnedDaemonIdentity
from app.services.real_launch.egress import EgressLifecycle, db_allow_private
from app.services.real_launch.entry_evidence import ReaperEntryEvidence
from app.services.real_launch.entry_provisioner import RuntimeEntryProvisioner
from app.services.real_launch.fence import RealFenceFacts
from app.services.real_launch.fence_recorder import SqlFenceRecorder, SqlLabFlagReader
from app.services.real_launch.final_spec import EntryEvidence
from app.services.real_launch.llm_broker import LlmBrokerLifecycle
from app.services.real_launch.pipeline import (
    EntryProvisioner,
    FenceFactsFor,
    FinishOutcome,
    NoEntryProvisioner,
    PipelineClock,
    PipelineInputs,
    PipelineOutcome,
    RealLaunchPipeline,
)
from app.services.real_launch.readiness import LiveReadiness, StartupClamp, StartupInputs
from app.services.real_launch.reaper_client import ReaperBackendClient
from app.services.real_launch.runtime import CreationBrokerRuntime

BaseFenceFacts = Callable[[RealRequestBundle], FenceFacts | Awaitable[FenceFacts]]


class RealLaunchConfigError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class KeySource:
    kind: Literal["credential", "file"]  # a systemd credential name, or an owner-only file path
    value: str


@dataclass(frozen=True, slots=True)
class EntryGrantConfig:
    """How the backend creates its runtime-directory entries (ADR-020 §22.2).

    The same account facts the reaper is configured with; the reaper's independent observation
    still decides whether the result is the closed profile.
    """

    runtime_root: Path  # the reaper's runtime root (one directory per execution below it)
    reaper_uid: int
    daemon_uid: int
    runtime_account: str
    container_uid: int
    subuid_path: Path = Path("/etc/subuid")
    # Where the bytes of a protected file come from (one private file per execution and entry
    # name, see ``content_source``). ``None``: protected-file entries are refused.
    content_dir: Path | None = None


@dataclass(frozen=True, slots=True)
class HttpProbeConfig:
    """Opt-in wiring of the first real tool (``cs-http-probe``). Absent: no planner, no supervisor.

    ``image_digest`` is the reviewed image's digest (also listed in the broker's approved images);
    ``harvest_dir`` is where each run's output is copied, one new directory per execution;
    ``entrypoint`` must equal the argv of the broker's ``http-probe-v1`` entry, so a drift between
    the two configurations is caught at startup rather than at launch.
    """

    image_digest: str
    harvest_dir: Path
    entrypoint: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AttestationConfig:
    """Where the backend learns a run's cleanup verdict (ADR-017 §7). Absent: cleanup stays pending.

    ``k3_pin`` is the reaper's attestation public key (root-owned pin); ``installation_id`` is the
    installation the reaper's attestations must name. The ledger epoch is ``expected_epoch``.
    """

    k3_pin: Path
    installation_id: str


@dataclass(frozen=True, slots=True)
class CheckpointConfig:
    """Persist and echo the reaper ledger position (ADR-020 §22.18). Absent: no rollback check.

    The ledger epoch is ``expected_epoch``. When ``attestation`` is also configured its
    installation id must be the same one.
    """

    installation_id: str


@dataclass(frozen=True, slots=True)
class RealLaunchConfig:
    broker_socket: Path
    reaper_socket: Path  # the reaper's *backend* socket
    k1: KeySource  # the backend's record-signing key
    k2_pin: Path  # the broker's receipt-signing public key (root-owned pin)
    daemon_id: str
    deployment_fingerprint: str
    expected_epoch: str
    transport: TransportMode
    host_class_path: Path | None = None
    entry_grants: EntryGrantConfig | None = None  # None: create no entries (real stays refused)
    http_probe: HttpProbeConfig | None = None  # None: the first tool is not wired (fail closed)
    attestation: AttestationConfig | None = None  # None: no attestation fetch (stays pending)
    checkpoint: CheckpointConfig | None = None  # None: no persisted checkpoint (no rollback check)


def _provisioner(
    grants: EntryGrantConfig | None,
    egress: EgressLifecycle | None = None,
    llm: LlmBrokerLifecycle | None = None,
) -> EntryProvisioner:
    if grants is None:
        return NoEntryProvisioner()
    files = None if grants.content_dir is None else FileContentSource(grants.content_dir)

    def content(execution_id: str, name: str) -> bytes:
        if egress is not None and name == EGRESS_AUTH:  # the proxy credential, never a file
            return egress.content(execution_id, name)
        if llm is not None and name == LLM_AUTH:  # the broker lease, never a file
            return llm.content(execution_id, name)
        if files is None:
            raise ContentUnavailable("content_store_unavailable")
        return files(execution_id, name)

    provisioner = RuntimeEntryProvisioner(
        runtime_root=grants.runtime_root,
        reaper_uid=grants.reaper_uid,
        subjects=lambda: resolve_subjects(
            backend_uid=os.geteuid(),
            daemon_uid=grants.daemon_uid,
            account=grants.runtime_account,
            container_uid=grants.container_uid,
            subuid_path=grants.subuid_path,
        ),
        content=content,
    )
    if egress is not None:
        egress.attach(take_socket=provisioner.take_socket, release=provisioner.close)
    if llm is not None:
        llm.attach(take_socket=provisioner.take_socket, release=provisioner.close)
    return provisioner


log = logging.getLogger(__name__)
AttestationReader = Callable[[str, str], Awaitable[AttestationFact | None]]


async def _read_attestation(
    session_factory: async_sessionmaker[AsyncSession], engagement_id: str, pinned_ip: str
) -> AttestationFact | None:
    """A fresh read for the fence: a failed read is None, which denies."""
    try:
        async with session_factory() as session:
            return await read_attestation(session, engagement_id, pinned_ip)
    except Exception:
        log.exception("real_attestation_read_failed")
        return None


def _need(ok: bool, why: str) -> None:
    if not ok:
        raise RealLaunchConfigError(why)


def load_k1(src: KeySource, env: Mapping[str, str] | None = None) -> Ed25519PrivateKey:
    """K1 arrives as a systemd credential or an owner-only ``0600`` file. No fallback."""
    env = os.environ if env is None else env
    if src.kind == "credential":
        base = env.get("CREDENTIALS_DIRECTORY")
        _need(bool(base), "no credential directory: K1 must be delivered by systemd")
        path = Path(str(base)) / src.value
    else:
        path = Path(src.value)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise RealLaunchConfigError("the K1 key is missing") from exc
    try:
        st = os.fstat(fd)
        _need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "the K1 key is not a regular file")
        if src.kind == "file":
            _need(
                st.st_uid == os.geteuid() and not st.st_mode & 0o077,
                "the K1 key file must be owned by this account and mode 0600",
            )
        raw = os.read(fd, 65)
    finally:
        os.close(fd)
    _need(len(raw) == 32, "the K1 key is not a raw 32-byte Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def _validate(cfg: RealLaunchConfig) -> None:
    for name, path in (("broker_socket", cfg.broker_socket), ("reaper_socket", cfg.reaper_socket)):
        _need(path.is_absolute(), f"{name} must be an absolute path")
    _need(cfg.broker_socket != cfg.reaper_socket, "the broker and reaper sockets must differ")
    _need(bool(cfg.daemon_id) and bool(cfg.deployment_fingerprint), "daemon identity is required")
    _need(bool(cfg.expected_epoch), "the pinned ledger epoch is required")
    if cfg.checkpoint is not None:
        _need(bool(cfg.checkpoint.installation_id), "checkpoint.installation_id is required")
        _need(
            cfg.attestation is None
            or cfg.attestation.installation_id == cfg.checkpoint.installation_id,
            "checkpoint and attestation must name the same installation",
        )
    if cfg.host_class_path is not None:
        _need(cfg.host_class_path.is_absolute(), "host_class_path must be an absolute path")
    g = cfg.entry_grants
    if g is not None:
        _need(g.runtime_root.is_absolute() and g.subuid_path.is_absolute(), "entry grant paths")
        _need(g.reaper_uid > 0 and g.daemon_uid > 0 and g.container_uid > 0, "entry grant ids")
        _need(g.content_dir is None or g.content_dir.is_absolute(), "content_dir must be absolute")


class FencedLaunchService:
    """The pipeline's collaborators plus the per-pass facts the pipeline cannot gather itself.

    ``launch`` reads the owner-set lab flag and the host class *for this pass* (never cached) and
    builds a pipeline around them; ``finish`` harvests and then requests cleanup.
    """

    def __init__(
        self,
        *,
        coordinator: RealLaunchCoordinator,
        runtime: CreationBrokerRuntime,
        signer: RecordSigner,
        receipt_verifier: RecordVerifier,
        evidence: ReaperEntryEvidence,
        entries: EntryProvisioner,
        recorder: SqlFenceRecorder,
        lab_flags: SqlLabFlagReader,
        host: HostClassPort,
        reaper: ReaperBackendClient,
        clock: PipelineClock,
        egress: EgressLifecycle | None = None,
        llm: LlmBrokerLifecycle | None = None,
        attester: CleanupAttester | None = None,
        checkpoints: SqlCheckpointStore | None = None,
        attestations: AttestationReader | None = None,
        daemon_identity: PinnedDaemonIdentity | None = None,
        wall: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._egress, self._attester, self._checkpoints = egress, attester, checkpoints
        self._llm, self._daemon_identity = llm, daemon_identity
        self._attestations, self._wall = attestations, wall
        self._c, self._runtime, self._signer = coordinator, runtime, signer
        self._receipts, self._evidence, self._recorder = receipt_verifier, evidence, recorder
        self._entries = entries
        self._flags, self._host, self._reaper, self._clock = lab_flags, host, reaper, clock

    @property
    def reaper(self) -> ReaperBackendClient:
        return self._reaper

    @property
    def daemon_identity(self) -> PinnedDaemonIdentity | None:
        return self._daemon_identity

    @property
    def egress(self) -> EgressLifecycle | None:
        return self._egress

    @property
    def llm(self) -> LlmBrokerLifecycle | None:
        return self._llm

    @property
    def attester(self) -> CleanupAttester | None:
        return self._attester

    @property
    def checkpoints(self) -> SqlCheckpointStore | None:
        return self._checkpoints

    def _pipeline(self, fence_facts: FenceFactsFor) -> RealLaunchPipeline:
        return RealLaunchPipeline(
            assess_prelaunch=self._c.assess_prelaunch,
            runtime=self._runtime,
            signer=self._signer,
            receipt_verifier=self._receipts,
            fence_facts=fence_facts,
            clock=self._clock,
            recorder=self._recorder,
            evidence=self._evidence,
            entries=self._entries,
            harvest_source=self._reaper,
            egress=self._egress,
            llm=self._llm,
        )

    async def launch(
        self, inputs: PipelineInputs, *, engagement_id: str, base_facts: BaseFenceFacts
    ) -> PipelineOutcome:
        lab_flag = await self._flags.read(engagement_id)  # None (unreadable/unset) denies
        host = self._host.current()

        async def fence_facts(
            bundle: RealRequestBundle, _receipt: SignedRecord, evidence: tuple[EntryEvidence, ...]
        ) -> RealFenceFacts:
            base = base_facts(bundle)
            if inspect.isawaitable(base):
                base = await base
            attested = (
                inputs.ctx.hostname_scope_basis is HostnameScopeBasis.ATTESTED_DEDICATED_IP
                and inputs.ctx.egress is not None
            )
            fact = None
            expect = None
            if attested and inputs.ctx.egress is not None:
                if self._attestations is not None:  # re-read now: revoked, expired, replaced
                    fact = await self._attestations(engagement_id, inputs.ctx.egress.ip)
                expect = AttestationExpectation(
                    engagement_id,
                    (inputs.ctx.egress.ip,),
                    inputs.ctx.hostnames,
                    bound_hash=(
                        None
                        if inputs.ctx.attestation is None
                        else inputs.ctx.attestation.content_hash
                    ),
                )
            return RealFenceFacts(
                base=base,
                bundle=bundle,
                signed_receipt=_receipt,
                receipt_verifier=self._receipts,
                entry_evidence=evidence,
                now_ms=self._clock.now_ms(),
                host=host,
                engagement_lab_flag=lab_flag,
                attestation=fact,
                attestation_expect=expect,
                now_wall=self._wall().astimezone(UTC),
            )

        return await self._pipeline(fence_facts).run(inputs)

    async def finish(
        self, execution_id: str, *, scan_stopped: bool, destination: Path | None
    ) -> FinishOutcome:
        def no_facts(*_: object) -> RealFenceFacts:  # finish never assesses a fence
            raise RealLaunchConfigError("finish does not assess a fence")

        return await self._pipeline(no_facts).finish(
            execution_id, scan_stopped=scan_stopped, destination=destination
        )


def build_real_launch_service(
    cfg: RealLaunchConfig,
    *,
    session_factory: async_sessionmaker[AsyncSession],
    clock: BootClock | None = None,
    env: Mapping[str, str] | None = None,
    pin_root_uid: int = 0,
    llm: LlmBrokerLifecycle | None = None,
) -> FencedLaunchService:
    """Build the service or raise ``RealLaunchConfigError``. Contacts no peer.

    ``llm`` is the production LLM lifecycle from ``build_llm_lifecycle`` (``None`` when no
    claude-proxy is configured: a run that needs a model is then refused, never given another).
    """
    _validate(cfg)
    try:
        k2 = load_pin(
            cfg.k2_pin, required_domains=[DOMAIN.rstrip(b"\x00").decode()], root_uid=pin_root_uid
        )
    except PinError as exc:
        raise RealLaunchConfigError(f"the K2 pin is not usable: {exc}") from exc
    signer = RecordSigner(load_k1(cfg.k1, env))
    receipts = RecordVerifier(k2)
    boot = clock or BootClock()

    broker = BrokerBackendClient(
        UdsRpc(cfg.broker_socket, parse=parse_broker_reply), receipt_verifier=receipts
    )
    reaper = ReaperBackendClient(UdsRpc(cfg.reaper_socket), expected_epoch=cfg.expected_epoch)
    clamp = StartupClamp(
        StartupInputs(
            controls_satisfied=real_controls_satisfied(),  # code-owned; other gates still deny
            transport=cfg.transport,
            broker_configured=True,
            reaper_configured=True,
            pinned_keys_valid=True,
        )
    )
    readiness = LiveReadiness(
        clamp,
        broker,
        reaper,
        expected_controls_hash=controls_manifest_hash(),
        now_boot_ms=lambda: boot.boot_ns() // 1_000_000,
    )
    runtime = CreationBrokerRuntime(
        readiness,
        broker,
        reaper,
        expected_daemon_id=cfg.daemon_id,
        expected_fingerprint=cfg.deployment_fingerprint,
    )
    host: HostClassPort = (
        HostClassFile(cfg.host_class_path, clock=time.time)
        if cfg.host_class_path is not None
        else NoHostClass()
    )
    egress = (
        None
        if cfg.entry_grants is None
        else EgressLifecycle(allow_private=db_allow_private(session_factory))
    )
    attester: CleanupAttester | None = None
    if cfg.attestation is not None:
        try:
            k3 = load_pin(
                cfg.attestation.k3_pin,
                required_domains=[SIGNING_DOMAIN.rstrip(b"\x00").decode()],
                root_uid=pin_root_uid,
            )
        except PinError as exc:
            raise RealLaunchConfigError(f"the K3 pin is not usable: {exc}") from exc
        attester = CleanupAttester(
            source=reaper,
            projector=sql_projector(
                session_factory,
                verifier=RecordVerifier(k3, SIGNING_DOMAIN),
                installation_id=cfg.attestation.installation_id,
                ledger_epoch=cfg.expected_epoch,
            ),
        )
    checkpoints = (
        None
        if cfg.checkpoint is None
        else SqlCheckpointStore(
            session_factory,
            installation_id=cfg.checkpoint.installation_id,
            epoch=cfg.expected_epoch,
        )
    )
    return FencedLaunchService(
        coordinator=RealLaunchCoordinator(readiness),
        runtime=runtime,
        signer=signer,
        receipt_verifier=receipts,
        evidence=ReaperEntryEvidence(reaper.observe_entries),
        entries=_provisioner(cfg.entry_grants, egress, llm),
        egress=egress,
        llm=llm,
        attestations=lambda eid, ip: _read_attestation(session_factory, eid, ip),
        daemon_identity=PinnedDaemonIdentity(
            broker,
            expected_daemon_id=cfg.daemon_id,
            expected_fingerprint=cfg.deployment_fingerprint,
        ),
        attester=attester,
        checkpoints=checkpoints,
        recorder=SqlFenceRecorder(session_factory),
        lab_flags=SqlLabFlagReader(session_factory),
        host=host,
        reaper=reaper,
        clock=PipelineClock(now_ms=lambda: boot.boot_ns() // 1_000_000, now_boot_ns=boot.boot_ns),
    )
