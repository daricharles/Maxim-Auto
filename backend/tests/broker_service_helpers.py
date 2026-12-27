"""Fakes for the creation-broker service tests: a faithful fake daemon, a fake reaper and the real
phase switch (behind a fake nft) as the phase transport. Nothing here touches a host."""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from app.creation_broker.broker import BrokerConfig, CreationBroker
from app.creation_broker.build import BuildConfig
from app.creation_broker.daemon import DaemonError
from app.creation_broker.host_class import BOUNDARY_ATTESTED, HostClass
from app.creation_broker.phase_gate import PhaseGate
from app.creation_broker.ports import (
    IntentAck,
    NoEntryVerifier,
    NoSlotProvider,
    PortError,
)
from app.creation_broker.records import (
    LaunchRecord,
    ProvisionReceipt,
    ProvisionRecord,
    ProvisionRequest,
)
from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord
from app.phase_switch.nft import digest, render_ruleset
from tests.creation_broker_helpers import (
    BOOT,
    DEADLINE,
    EXEC,
    IMAGE,
    NOW,
    Env,
    H,
    policy,
    provision_record,
    request,
)
from tests.phase_helpers import BROKER_UID, INSTALL, MATCH, Rig

BACKEND_UID = 1000
RUNTIME_PATH = "/usr/local/sbin/cs-runc"
MOUNTS = {"runtime": "/srv/runtime", "output": "/srv/output"}
BUILD = BuildConfig(
    installation_id=INSTALL,
    runtime_name="cs-runc",
    apparmor_by_profile={"scanner-v1": "cs-tool-v1"},
    entrypoints={"run-scan": ("/opt/scan",)},
    mount_paths=MOUNTS,
)


class Events:
    def __init__(self) -> None:
        self.log: list[tuple[str, ...]] = []


class FakeDaemon:
    def __init__(self, events: Events) -> None:
        self.ev = events
        self.containers: dict[str, dict[str, Any]] = {}
        self.networks: dict[str, dict[str, Any]] = {}
        self.started: list[str] = []
        self.image_present = True
        self.extra_labelled: list[str] = []
        self.fail_start_at: int | None = None
        self.info_doc: dict[str, Any] = {
            "ID": "daemon-1",
            "Runtimes": {"cs-runc": {"path": RUNTIME_PATH}},
        }
        self.tamper_container: Callable[[dict[str, Any]], None] | None = None
        self.tamper_network: Callable[[dict[str, Any]], None] | None = None
        self.mutate_create: Callable[[dict[str, Any]], dict[str, Any]] | None = None

    @staticmethod
    def _id(name: str) -> str:
        return hashlib.sha256(name.encode()).hexdigest()

    def info(self) -> dict[str, Any]:
        return copy.deepcopy(self.info_doc)

    def inspect_image(self, image_id: str) -> dict[str, Any] | None:
        if not self.image_present:
            return None
        return {"Id": image_id, "Config": {"Env": ["PATH=/usr/bin"]}}

    def create_network(self, body: dict[str, Any]) -> str:
        self.ev.log.append(("create", "network", body["Name"]))
        oid = self._id("net:" + body["Name"])
        self.networks[oid] = {
            "Name": body["Name"],
            "Driver": body["Driver"],
            "Internal": body["Internal"],
            "EnableIPv6": body["EnableIPv6"],
            "Attachable": body["Attachable"],
            "Options": dict(body["Options"]),
            "Labels": dict(body["Labels"]),
        }
        return oid

    def create_container(self, name: str, body: dict[str, Any]) -> str:
        self.ev.log.append(("create", "container", name))
        if self.mutate_create:
            body = self.mutate_create(copy.deepcopy(body))
        oid = self._id("ctr:" + name)
        host = copy.deepcopy(body["HostConfig"])
        mounts = [
            {
                "Type": m["Type"],
                "Source": m["Source"],
                "Destination": m["Target"],
                "RW": not m["ReadOnly"],
            }
            for m in host.pop("Mounts", [])
        ]
        mode = host["NetworkMode"]
        self.containers[oid] = {
            "Image": body["Image"],
            "State": {"Status": "created"},
            "Config": {
                "User": body["User"],
                "Entrypoint": body["Entrypoint"],
                "Cmd": body["Cmd"],
                "Env": [*body["Env"], "PATH=/usr/bin"],
                "Labels": dict(body["Labels"]),
            },
            "HostConfig": host,
            "Mounts": mounts,
            "NetworkSettings": {"Networks": {mode: {}}},
        }
        return oid

    def inspect_container(self, object_id: str) -> dict[str, Any] | None:
        doc = self.containers.get(object_id)
        if doc is None:
            return None
        out = copy.deepcopy(doc)
        if self.tamper_container:
            self.tamper_container(out)
        return out

    def inspect_network(self, object_id: str) -> dict[str, Any] | None:
        doc = self.networks.get(object_id)
        if doc is None:
            return None
        out = copy.deepcopy(doc)
        if self.tamper_network:
            self.tamper_network(out)
        return out

    def _labelled(self, docs: Mapping[str, dict[str, Any]], label: str, key: str) -> list[str]:
        k, v = label.split("=", 1)
        return [i for i, d in docs.items() if (d.get(key) or d["Config"]["Labels"]).get(k) == v]

    def list_containers(self, label: str) -> list[str]:
        ids = [i for i, d in self.containers.items() if _label(d["Config"]["Labels"], label)]
        return ids + self.extra_labelled

    def list_networks(self, label: str) -> list[str]:
        return [i for i, d in self.networks.items() if _label(d["Labels"], label)]

    def start_container(self, object_id: str) -> None:
        if self.fail_start_at is not None and len(self.started) == self.fail_start_at:
            raise DaemonError("daemon_status_500")
        self.ev.log.append(("start", object_id))
        self.started.append(object_id)
        self.containers[object_id]["State"]["Status"] = "running"


def _label(labels: Mapping[str, str], label: str) -> bool:
    k, v = label.split("=", 1)
    return labels.get(k) == v


class FakeReaper:
    def __init__(self, events: Events) -> None:
        self.ev = events
        self.is_ready = True
        self.latch_clear = True
        self.fail_register = False
        self.ack_boot = BOOT
        self.ack_expires = NOW + 60_000
        self.intents: list[tuple[str, str]] = []

    def ready(self) -> bool:
        return self.is_ready

    def stop_latch_clear(self) -> bool:
        return self.latch_clear

    def register_intent(self, request_: ProvisionRequest) -> IntentAck:
        self.ev.log.append(("intent", "request"))
        if self.fail_register:
            raise PortError("reaper_refused")
        return IntentAck("ack-1", H, self.ack_boot, self.ack_expires)

    def record_creation_intent(self, execution_id: str, slot_id: str, kind: str, name: str) -> None:
        self.ev.log.append(("intent", kind, name))
        self.intents.append((kind, name))

    def report_created(self, execution_id: str, objects: Mapping[str, str]) -> None:
        self.ev.log.append(("reported", *sorted(objects)))

    def attest_no_assessment(self, daemon_id: str) -> SignedRecord:  # pragma: no cover
        raise PortError("not_needed")


class RigTransport:
    """The real phase switch behind a fake nft, as the broker's phase transport."""

    def __init__(self, rig: Rig, events: Events) -> None:
        self.rig, self.ev = rig, events
        self.frames = 0
        self.override: Callable[[bytes], bytes] | None = None

    def exchange(self, frame: bytes) -> bytes:
        self.frames += 1
        self.ev.log.append(("phase",))
        raw = self.rig.ps.handle_frame(frame, BROKER_UID)
        return self.override(raw) if self.override else raw


class Service:
    """A broker wired to fakes. ``self.env`` holds the backend (K1) signer and the replay store."""

    def __init__(self, tmp: Path, **policy_over: Any) -> None:
        self.ev = Events()
        self.env = Env(tmp / "replay")
        self.rig = Rig()
        self.rig.clock.boot_id = BOOT
        self.daemon = FakeDaemon(self.ev)
        self.reaper = FakeReaper(self.ev)
        self.transport = RigTransport(self.rig, self.ev)
        self.k5 = RecordSigner.generate()  # broker receipt key
        self.audit: list[Any] = []
        self.gate = PhaseGate(
            installation_id=INSTALL,
            request_signer=self.rig.req_signer,
            ack_verifier=RecordVerifier(self.rig.k4_pub, _ack_domain()),
            transport=self.transport,
            clock=self.rig.clock,
            expected_deny_digest=digest(render_ruleset(MATCH, "deny_all")),
        )
        self.cfg = BrokerConfig(
            INSTALL, BACKEND_UID, "daemon-1", RUNTIME_PATH, BUILD, policy(**policy_over)
        )
        self.broker = self.make_broker()

    def make_broker(self, **over: Any) -> CreationBroker:
        kw: dict[str, Any] = {
            "backend_verifier": self.env.verifier,
            "receipt_signer": self.k5,
            "daemon": self.daemon,
            "reaper": self.reaper,
            "gate": self.gate,
            "store": self.env.store,
            "clock": self.rig.clock,
            "slots": NoSlotProvider(),
            "entries": NoEntryVerifier(),
            "sink": self,
            "host_class": FakeHostClass(),
        }
        kw.update(over)
        return CreationBroker(self.cfg, **kw)

    def record(self, entry: Any) -> None:  # AuditSink
        self.audit.append(entry)

    # -- helpers --------------------------------------------------------------------------------

    def prepare(
        self, req: ProvisionRequest | None = None, rec: ProvisionRecord | None = None,
        uid: int = BACKEND_UID, **over: Any,
    ) -> tuple[Any, ProvisionRequest, ProvisionRecord]:  # fmt: skip
        req = req or plain_request()
        rec = rec or provision_record(req, **over)
        return self.broker.prepare(self.env.signer.sign(rec), req.model_dump_json(), uid), req, rec

    def launch(
        self, reply: Any, req: ProvisionRequest, prov: ProvisionRecord, *,
        spec_over: Mapping[str, Any] | None = None, rec_over: Mapping[str, Any] | None = None,
        raw: str | None = None, uid: int = BACKEND_UID, broker: CreationBroker | None = None,
    ) -> Any:  # fmt: skip
        receipt = ProvisionReceipt.model_validate_json(reply.receipt.record_json)
        doc: dict[str, Any] = {
            "schema_version": "real-final-spec-v1",
            "execution_id": req.execution_id,
            "broker_request_hash": req.request_hash(),
            "broker_envelope_hash": req.envelope_hash(),
            "provision_receipt_hash": receipt.receipt_hash(),
            "daemon_id": "daemon-1",
            "boot_id": BOOT,
            "effective_deadline_boot_ns": DEADLINE * 1_000_000,
            "slot_bindings": [
                [b.slot_id, b.object_kind, b.object_id, b.config_digest] for b in receipt.bindings
            ],
            "entry_bindings": [],
            "host_boundary_class": HOST_ATTESTED.boundary,
            "host_class_digest": HOST_ATTESTED.digest,
            "engagement_lab_flag": True,
        }
        doc.update(spec_over or {})
        text = raw if raw is not None else json.dumps(doc, sort_keys=True, separators=(",", ":"))
        fields: dict[str, Any] = {
            "execution_id": req.execution_id,
            "execution_class": "real",
            "deployment_fingerprint": req.deployment_fingerprint,
            "controls_hash": req.controls_hash,
            "lifetime_deadline": DEADLINE,
            "boot_id": BOOT,
            "issued_at": NOW - 100,
            "expires_at": NOW + 20_000,
            "nonce": "f" * 64,
            "fence_decision_id": "66666666-6666-4666-8666-666666666666",
            "fence_decision_hash": H,
            "final_spec_hash": hashlib.sha256(text.encode()).hexdigest(),
            "provision_receipt_hash": receipt.receipt_hash(),
            "provision_record_hash": prov.digest(),
        }
        fields.update(rec_over or {})
        signed = self.env.signer.sign(LaunchRecord(**fields))
        return (broker or self.broker).start(signed, text, uid)


HOST_ATTESTED = HostClass(BOUNDARY_ATTESTED, "ok", "d" * 64, 4_000_000_000, "operator")


class FakeHostClass:
    """A host-class port returning a fixed record (the real file reader has its own tests)."""

    def __init__(self, hc: HostClass = HOST_ATTESTED) -> None:
        self.hc = hc

    def current(self) -> HostClass:
        return self.hc


def _ack_domain() -> bytes:
    from app.phase_switch.models import PHASE_ACK_DOMAIN

    return PHASE_ACK_DOMAIN


def plain_request(mode: str = "internal_only") -> ProvisionRequest:
    """Slots the broker itself creates: (a network and) one scanner container."""
    from app.creation_broker.policy import network_name
    from app.creation_broker.records import NetworkSlot
    from tests.creation_broker_helpers import container

    if mode == "none":
        return request(slots=(container(),), mode="none")
    net = NetworkSlot(slot_id="net", mode="internal_only", name=network_name(EXEC), icc=False)
    return request(slots=(net, container(network_slot_ids=("net",))), mode="internal_only")


__all__ = ["IMAGE", "Service", "plain_request"]
