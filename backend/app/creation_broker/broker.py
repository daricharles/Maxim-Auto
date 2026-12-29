"""The creation broker (ADR-017 §2A; ADR-020 §6.5, §7.2.3, §7.4). Transport-free decisions.

``prepare`` accepts one signed provision record and, only after the policy checks, the durable
nonce consumption and a fresh deny-all acknowledgement from the phase switch, registers intent with
the reaper, creates the declared network and containers **not started** with fixed flags
(``--runtime cs-runc`` plus the AppArmor annotation from the closed registry), reads every object
back, lists everything carrying the execution's label and returns one signed receipt.

``start`` accepts one signed launch record, binds it to the stored request and receipt, re-inspects
every created object against the receipt, asks for another deny-all acknowledgement, and starts
exactly the containers the receipt names. Any mismatch refuses. The broker never removes, kills,
execs or pulls; cleanup is the reaper's (ADR-017).

The request and receipt are kept in memory for this boot only. After a broker restart ``start``
refuses (``execution_state_unknown``) and the reaper cleans up: the safe direction.
"""

from __future__ import annotations

import json
import logging
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any, Literal, Protocol

from app.creation_broker.build import (
    LABEL_EXECUTION,
    BuildConfig,
    container_body,
    container_findings,
    container_name,
    labels_digest,
    labels_for,
    network_body,
    network_findings,
)
from app.creation_broker.daemon import BrokerDaemon, DaemonError
from app.creation_broker.host_class import (
    BOUNDARY_ATTESTED,
    HostClassPort,
    NoHostClass,
)
from app.creation_broker.phase_gate import PhaseError, PhaseGate
from app.creation_broker.policy import BrokerPolicy
from app.creation_broker.ports import (
    EntryVerifier,
    PortError,
    ReaperPort,
    SlotProvider,
)
from app.creation_broker.receipt import bound_slots, expected_binding_digest, issue_receipt
from app.creation_broker.records import (
    HEX64,
    IDENTITY_TTL_MS,
    ContainerSlot,
    DaemonIdentityRecord,
    NetworkSlot,
    ProvisionReceipt,
    ProvisionRequest,
    SlotBinding,
)
from app.creation_broker.replay_store import ReplayStore, ReplayStoreUnavailable
from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord
from app.creation_broker.validator import BrokerFacts, accept_launch_binding, accept_provision

log = logging.getLogger("cybersentinel.creation_broker")
FINAL_SPEC_SCHEMA = "real-final-spec-v1"
_MS = 1_000_000


class Clock(Protocol):
    boot_id: str

    def boot_ns(self) -> int: ...


class AuditSink(Protocol):
    def record(self, entry: Any) -> None: ...


@dataclass(frozen=True)
class BrokerConfig:
    installation_id: str
    backend_uid: int
    daemon_id: str  # the pinned engine id
    runtime_path: str  # where the daemon must have cs-runc registered
    build: BuildConfig
    policy: BrokerPolicy
    deployment_fingerprint: str = ""  # reported by ``hello``; empty means hello refuses


@dataclass(frozen=True)
class Reply:
    status: Literal["ok", "refused"]
    reason: str | None = None
    receipt: SignedRecord | None = None
    started: tuple[str, ...] | None = None
    hello: Mapping[str, Any] | None = None
    identity: SignedRecord | None = None


@dataclass(frozen=True)
class BrokerAudit:
    event: Literal["prepare", "start"]
    outcome: Literal["accepted", "refused"]
    execution_id: str
    peer_uid: int
    reason: str | None
    detail: str
    now_boot_ns: int


class _Abort(Exception):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason, self.detail = reason, detail


@dataclass
class _Provisioned:
    request: ProvisionRequest
    receipt: ProvisionReceipt
    object_ids: dict[str, str] = field(default_factory=dict)  # slot id -> docker id


class CreationBroker:
    def __init__(
        self,
        cfg: BrokerConfig,
        *,
        backend_verifier: RecordVerifier,
        receipt_signer: RecordSigner,
        daemon: BrokerDaemon,
        reaper: ReaperPort,
        gate: PhaseGate,
        store: ReplayStore,
        clock: Clock,
        slots: SlotProvider,
        entries: EntryVerifier,
        sink: AuditSink | None = None,
        host_class: HostClassPort | None = None,
    ) -> None:
        self._host: HostClassPort = host_class or NoHostClass()
        self._cfg, self._verifier, self._signer = cfg, backend_verifier, receipt_signer
        self._daemon, self._reaper, self._gate, self._store = daemon, reaper, gate, store
        self._clock, self._slots, self._entries, self._sink = clock, slots, entries, sink
        self._prov: dict[str, _Provisioned] = {}

    # -- shared -----------------------------------------------------------------------------------

    def _now_ms(self) -> int:
        return self._clock.boot_ns() // _MS

    def _facts(self, peer_uid: int) -> BrokerFacts:
        daemon_id, runtime_ok = "", False
        try:
            info = self._daemon.info()
            daemon_id = str(info.get("ID", ""))
            rt = (info.get("Runtimes") or {}).get(self._cfg.build.runtime_name) or {}
            runtime_ok = rt.get("path") == self._cfg.runtime_path
        except DaemonError:
            pass
        try:
            ready, latch = self._reaper.ready(), self._reaper.stop_latch_clear()
        except PortError:
            ready = latch = False
        host = self._host.current()
        return BrokerFacts(
            host_boundary=host.boundary,
            host_class_digest=host.digest,
            boot_id=self._clock.boot_id,
            now_ms=self._now_ms(),
            peer_is_backend=peer_uid == self._cfg.backend_uid,
            reaper_ready=ready,
            stop_latch_clear=latch,
            daemon_id=daemon_id,
            attestation_ok=runtime_ok,
        )

    def _audit(
        self,
        event: Literal["prepare", "start"],
        execution_id: str,
        peer_uid: int,
        reason: str | None,
        detail: str = "",
    ) -> None:
        if self._sink is not None:
            self._sink.record(
                BrokerAudit(
                    event, "refused" if reason else "accepted", execution_id, peer_uid, reason,
                    detail[:200], self._clock.boot_ns(),
                )
            )  # fmt: skip

    def _refuse(
        self,
        event: Literal["prepare", "start"],
        execution_id: str,
        peer_uid: int,
        reason: str,
        detail: str = "",
    ) -> Reply:
        self._audit(event, execution_id, peer_uid, reason, detail)
        return Reply("refused", reason)

    # -- hello ------------------------------------------------------------------------------------

    def hello(self, peer_uid: int) -> Reply:
        """A fresh, read-only snapshot for the backend's readiness view. It decides nothing.

        Only the backend's account may ask. The daemon id is read from the daemon now (never
        remembered); an unreachable daemon or an unset fingerprint refuses, so readiness denies.
        Reporting ``real_enabled`` or ``controls_hash`` grants nothing: ``prepare`` and ``start``
        re-check the policy on every request.
        """
        if peer_uid != self._cfg.backend_uid:
            return Reply("refused", "peer_not_backend")
        fp = self._cfg.deployment_fingerprint
        if not fp:
            return Reply("refused", "deployment_fingerprint_unset")
        try:
            daemon_id = str(self._daemon.info().get("ID", ""))
        except DaemonError:
            return Reply("refused", "daemon_unavailable")
        if not daemon_id:
            return Reply("refused", "daemon_unavailable")
        policy = self._cfg.policy
        return Reply(
            "ok",
            None,
            hello={
                "boot_id": self._clock.boot_id,
                "observed_at_ms": self._now_ms(),
                "daemon_id": daemon_id,
                "deployment_fingerprint": fp,
                "controls_hash": policy.controls_hash,
                "replay_store_ok": self._store.ready(),
                "real_enabled": policy.real_enabled,
            },
        )

    # -- daemon identity ---------------------------------------------------------------------

    def daemon_identity(self, nonce: str, peer_uid: int) -> Reply:
        """A signed, short-lived statement of the daemon's identity for the backend's claim.

        Only the backend's account may ask, with a fresh nonce of its own. The id is read from the
        daemon now and must equal the pinned one. It decides and grants nothing (ADR-020 §36).
        """
        if peer_uid != self._cfg.backend_uid:
            return Reply("refused", "peer_not_backend")
        if not HEX64.match(nonce):
            return Reply("refused", "bad_nonce")
        fp = self._cfg.deployment_fingerprint
        if not fp:
            return Reply("refused", "deployment_fingerprint_unset")
        try:
            daemon_id = str(self._daemon.info().get("ID", ""))
        except DaemonError:
            return Reply("refused", "daemon_unavailable")
        if not daemon_id:
            return Reply("refused", "daemon_unavailable")
        if daemon_id != self._cfg.daemon_id:
            return Reply("refused", "daemon_mismatch")
        now = self._now_ms()
        record = DaemonIdentityRecord(
            installation_id=self._cfg.installation_id,
            deployment_fingerprint=fp,
            daemon_id=daemon_id,
            runtime_kind="rootless",
            boot_id=self._clock.boot_id,
            nonce=nonce,
            issued_at=now,
            expires_at=now + IDENTITY_TTL_MS,
        )
        return Reply("ok", None, identity=self._signer.sign(record))

    # -- prepare ----------------------------------------------------------------------------------

    def prepare(self, signed: SignedRecord, request_json: str, peer_uid: int) -> Reply:
        facts = self._facts(peer_uid)
        decision = accept_provision(
            signed, request_json, verifier=self._verifier, policy=self._cfg.policy, facts=facts,
            store=self._store,
        )  # fmt: skip
        if not decision.accepted:
            return self._refuse("prepare", "?", peer_uid, decision.reason or "refused")
        request = ProvisionRequest.model_validate_json(request_json)
        try:
            receipt = self._provision(request, facts)
        except _Abort as exc:
            return self._refuse("prepare", request.execution_id, peer_uid, exc.reason, exc.detail)
        except (PhaseError, PortError, DaemonError) as exc:
            return self._refuse("prepare", request.execution_id, peer_uid, exc.reason)
        except ReplayStoreUnavailable:
            return self._refuse(
                "prepare", request.execution_id, peer_uid, "replay_state_unavailable"
            )
        except Exception:
            log.exception("prepare failed unexpectedly")
            return self._refuse("prepare", request.execution_id, peer_uid, "internal_error")
        self._audit("prepare", request.execution_id, peer_uid, None)
        return Reply("ok", None, receipt)

    def _provision(self, request: ProvisionRequest, facts: BrokerFacts) -> SignedRecord:
        cfg = self._cfg
        execution = request.execution_id
        networks = [s for s in request.slots if isinstance(s, NetworkSlot)]
        containers = [s for s in request.slots if isinstance(s, ContainerSlot)]
        net_names = {n.slot_id: n.name for n in networks}
        deadline_ns = request.lifetime_deadline * _MS

        # 1. No assessment-class resource while the network gate is open (K4-acknowledged).
        self._gate.require_deny_all(
            execution_id=execution, daemon_id=cfg.daemon_id, window_end_boot_ns=deadline_ns
        )
        # 2. Intent with the reaper first; nothing is created without its acknowledgement.
        ack = self._reaper.register_intent(request)
        if ack.boot_id != facts.boot_id or ack.expires_at_ms <= self._now_ms():
            raise _Abort("reaper_ack_invalid")
        # Slots the broker does not create (runtime directory, output staging) are bound by the
        # provider; if it cannot, nothing has been created yet.
        provided = self._slots.bind(request, ack)
        images: dict[str, Mapping[str, Any]] = {}
        for c in containers:
            image = self._daemon.inspect_image(c.image_digest)
            if image is None:
                raise _Abort("image_absent", c.slot_id)
            images[c.slot_id] = image

        # 3. Create in dependency order, an intent before each creation, nothing started.
        created: dict[str, str] = {}
        for net in networks:
            self._reaper.record_creation_intent(execution, net.slot_id, "network", net.name)
            created[net.slot_id] = self._daemon.create_network(
                network_body(cfg.build, request, net)
            )
        for c in containers:
            name = container_name(request, c)
            self._reaper.record_creation_intent(execution, c.slot_id, "container", name)
            created[c.slot_id] = self._daemon.create_container(
                name, container_body(cfg.build, request, c, net_names)
            )
        self._reaper.report_created(execution, created)

        # 4. Read everything back; the set carrying this execution's label must equal the slots.
        self._verify_created(request, created, net_names, images)

        # 5. Bind, record `provisioned` durably, then return the one receipt.
        bindings = (*self._bindings(request, created), *provided)
        receipt, signed = issue_receipt(
            self._signer, request, bindings=bindings, daemon_id=cfg.daemon_id,
            boot_id=facts.boot_id, now_ms=self._now_ms(), nonce=secrets.token_hex(32),
            ack_id=ack.ack_id, ack_hash=ack.ack_hash,
        )  # fmt: skip
        if not receipt.all_slots_bound:
            raise _Abort("not_all_slots_bound")
        self._store.mark_provisioned(
            execution_id=execution, receipt_hash=receipt.receipt_hash(), ack_id=ack.ack_id
        )
        self._prov[execution] = _Provisioned(request, receipt, dict(created))
        return signed

    def _verify_created(
        self,
        request: ProvisionRequest,
        created: Mapping[str, str],
        net_names: Mapping[str, str],
        images: Mapping[str, Mapping[str, Any]],
    ) -> None:
        cfg = self._cfg
        for slot in request.slots:
            oid = created.get(slot.slot_id)
            if isinstance(slot, NetworkSlot) and oid:
                ndoc = self._daemon.inspect_network(oid)
                found = ["network_absent"] if ndoc is None else network_findings(
                    cfg.build, request, slot, ndoc
                )  # fmt: skip
            elif isinstance(slot, ContainerSlot) and oid:
                cdoc = self._daemon.inspect_container(oid)
                found = ["container_absent"] if cdoc is None else container_findings(
                    cfg.build, request, slot, net_names, cdoc, images[slot.slot_id]
                )  # fmt: skip
            else:
                continue
            if found:
                raise _Abort("object_mismatch", f"{slot.slot_id}:{','.join(found[:4])}")
        self._check_exact_set(request.execution_id, created)

    def _check_exact_set(self, execution_id: str, created: Mapping[str, str]) -> None:
        label = f"{LABEL_EXECUTION}={execution_id}"
        want = set(created.values())
        have = set(self._daemon.list_containers(label)) | set(self._daemon.list_networks(label))
        if have != want:
            raise _Abort(
                "unexpected_objects", f"extra={len(have - want)} missing={len(want - have)}"
            )

    def _bindings(
        self, request: ProvisionRequest, created: Mapping[str, str]
    ) -> tuple[SlotBinding, ...]:
        out: list[SlotBinding] = []
        for slot in bound_slots(request):
            if slot.slot_id not in created:
                continue
            kind: Literal["network", "container"]
            if isinstance(slot, NetworkSlot):
                kind, name, label_kind = "network", slot.name, "network"
            elif isinstance(slot, ContainerSlot):
                kind, name, label_kind = "container", container_name(request, slot), slot.kind
            else:
                continue  # runtime-directory and output-staging slots come from the provider
            labels = labels_for(self._cfg.build, request, slot.slot_id, kind=label_kind)
            out.append(
                SlotBinding(
                    slot_id=slot.slot_id,
                    object_kind=kind,
                    object_id=created[slot.slot_id],
                    name=name,
                    labels_digest=labels_digest(labels),
                    config_digest=expected_binding_digest(slot),
                )
            )
        return tuple(out)

    # -- start ------------------------------------------------------------------------------------

    def start(self, signed: SignedRecord, final_spec_json: str, peer_uid: int) -> Reply:
        facts = self._facts(peer_uid)
        decision, record = accept_launch_binding(
            signed, verifier=self._verifier, policy=self._cfg.policy, facts=facts, store=self._store
        )
        if not decision.accepted or record is None:
            return self._refuse("start", "?", peer_uid, decision.reason or "refused")
        execution = record.execution_id
        prov = self._prov.get(execution)
        try:
            if prov is None:
                raise _Abort("execution_state_unknown")
            spec = self._check_spec(record.final_spec_hash, record.provision_receipt_hash,
                                    final_spec_json, prov, facts)  # fmt: skip
            reason = self._entries.verify(prov.request, list(spec.get("entry_bindings", [])))
            if reason:
                raise _Abort(reason)
            self._reinspect(prov)
            self._gate.require_deny_all(
                execution_id=execution, daemon_id=self._cfg.daemon_id,
                window_end_boot_ns=prov.request.lifetime_deadline * _MS,
            )  # fmt: skip
            started = self._start_all(prov)
        except _Abort as exc:
            return self._refuse("start", execution, peer_uid, exc.reason, exc.detail)
        except (PhaseError, PortError, DaemonError) as exc:
            return self._refuse("start", execution, peer_uid, exc.reason)
        except Exception:
            log.exception("start failed unexpectedly")
            return self._refuse("start", execution, peer_uid, "internal_error")
        self._audit("start", execution, peer_uid, None)
        return Reply("ok", None, None, tuple(started))

    def _check_spec(
        self, spec_hash: str, receipt_hash: str, raw: str, prov: _Provisioned, facts: BrokerFacts
    ) -> dict[str, Any]:
        if len(raw) > 512 * 1024 or sha256(raw.encode("utf-8")).hexdigest() != spec_hash:
            raise _Abort("final_spec_hash_mismatch")
        try:
            doc = json.loads(raw)
            req, rec = prov.request, prov.receipt
            ok = (
                isinstance(doc, dict)
                and doc["schema_version"] == FINAL_SPEC_SCHEMA
                and doc["execution_id"] == req.execution_id
                and doc["broker_request_hash"] == req.request_hash()
                and doc["broker_envelope_hash"] == req.envelope_hash()
                and doc["provision_receipt_hash"] == receipt_hash == rec.receipt_hash()
                and doc["daemon_id"] == self._cfg.daemon_id == req.daemon_id
                and doc["boot_id"] == facts.boot_id
                and 0 < int(doc["effective_deadline_boot_ns"]) <= req.lifetime_deadline * _MS
                and int(doc["effective_deadline_boot_ns"]) > self._clock.boot_ns()
                and {tuple(b) for b in doc["slot_bindings"]}
                == {(b.slot_id, b.object_kind, b.object_id, b.config_digest) for b in rec.bindings}
            )
        except (KeyError, ValueError, TypeError):
            ok = False
        if not ok:
            raise _Abort("spec_exceeds_request")
        # ADR-020 §20.2: the spec must carry the host class and lab flag, and they must
        # equal what the broker itself reads now. A mismatch is a denial, never a downgrade.
        if not (
            doc.get("host_boundary_class") == facts.host_boundary == BOUNDARY_ATTESTED
            and doc.get("host_class_digest") == facts.host_class_digest != ""
            and doc.get("engagement_lab_flag") is True
        ):
            raise _Abort("host_boundary_mismatch")
        out: dict[str, Any] = doc
        return out

    def _reinspect(self, prov: _Provisioned) -> None:
        req = prov.request
        net_names = {s.slot_id: s.name for s in req.slots if isinstance(s, NetworkSlot)}
        images: dict[str, Mapping[str, Any]] = {}
        for s in req.slots:
            if isinstance(s, ContainerSlot):
                image = self._daemon.inspect_image(s.image_digest)
                if image is None:
                    raise _Abort("image_absent", s.slot_id)
                images[s.slot_id] = image
        by_slot = {b.slot_id: b for b in prov.receipt.bindings}
        created: dict[str, str] = {}
        for slot_id, binding in by_slot.items():
            if binding.object_kind in ("network", "container"):
                created[slot_id] = binding.object_id
        self._verify_created(req, created, net_names, images)

    def _start_all(self, prov: _Provisioned) -> list[str]:
        order = [s for s in prov.request.slots if isinstance(s, ContainerSlot)]
        order.sort(key=lambda s: s.kind != "sidecar_container")  # sidecars first, scanner last
        started: list[str] = []
        for slot in order:
            oid = prov.object_ids[slot.slot_id]
            try:
                self._daemon.start_container(oid)
            except DaemonError as exc:
                raise _Abort("start_failed", f"{slot.slot_id}:{exc.reason}") from exc
            started.append(oid)
        return started
