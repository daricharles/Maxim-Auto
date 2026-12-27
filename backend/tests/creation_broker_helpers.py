"""Builders for creation-broker protocol tests. Test keys are generated per test."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from app.creation_broker.policy import BrokerPolicy, network_name
from app.creation_broker.records import (
    ContainerSlot,
    MountRef,
    NetworkSlot,
    OutputStagingSlot,
    ProvisionRecord,
    ProvisionRequest,
    RuntimeDirSlot,
)
from app.creation_broker.replay_store import ReplayStore
from app.creation_broker.signing import RecordSigner, RecordVerifier
from app.creation_broker.validator import BrokerFacts

EXEC = "11111111-1111-4111-8111-111111111111"
ASSESS = "22222222-2222-4222-8222-222222222222"
ENG = "33333333-3333-4333-8333-333333333333"
TARGET = "44444444-4444-4444-8444-444444444444"
H = "a" * 64
CONTROLS = "c" * 64
IMAGE = "sha256:" + "d" * 64
BOOT = "boot-0001"
NOW = 1_000_000
DEADLINE = NOW + 600_000
PROFILE = {"owner": "backend", "mode": "0600"}


def policy(**over: Any) -> BrokerPolicy:
    base = BrokerPolicy(
        real_enabled=True,
        controls_hash=CONTROLS,
        max_lifetime_ms=3_600_000,
        max_containers=2,
        approved_images=frozenset({IMAGE}),
        security_profiles=frozenset({"scanner-v1"}),
        entrypoints=frozenset({"run-scan"}),
        env_allowlist=frozenset({"SCAN_MODE", "API_TOKEN"}),
        mount_handles={"runtime": "ro", "output": "rw"},
        output_handles=frozenset({"out1"}),
        permission_profiles={"sock-0660": {"owner": "backend", "mode": "0660"}, "file": PROFILE},
        max_cpu_millis=2000,
        max_memory_bytes=1 << 30,
        max_pids=256,
    )
    return replace(base, **over)


def facts(**over: Any) -> BrokerFacts:
    base = BrokerFacts(
        boot_id=BOOT,
        now_ms=NOW,
        peer_is_backend=True,
        reaper_ready=True,
        stop_latch_clear=True,
        daemon_id="daemon-1",
        attestation_ok=True,
        host_boundary="operator_attested_lab",
        host_class_digest="d" * 64,
    )
    return replace(base, **over)


def container(**over: Any) -> ContainerSlot:
    base: dict[str, Any] = {
        "kind": "scanner_container",
        "slot_id": "scan",
        "role": "scanner",
        "image_digest": IMAGE,
        "user": "65532:65532",
        "cpu_millis": 1000,
        "memory_bytes": 512 << 20,
        "pids": 128,
        "security_profile": "scanner-v1",
        "entrypoint_id": "run-scan",
        "args": ("--fast",),
        "env": {"SCAN_MODE": "light"},
        "mounts": (MountRef(handle="runtime", mode="ro"),),
        "network_slot_ids": (),
    }
    base.update(over)
    return ContainerSlot(**base)


def request(
    *, mode: str = "none", slots: tuple[Any, ...] | None = None, **over: Any
) -> ProvisionRequest:
    if slots is None:
        net: tuple[Any, ...] = ()
        refs: tuple[str, ...] = ()
        if mode == "internal_only":
            net = (
                NetworkSlot(
                    slot_id="net", mode="internal_only", name=network_name(EXEC), icc=False
                ),
            )
            refs = ("net",)
        slots = (
            RuntimeDirSlot(slot_id="rtdir"),
            *net,
            container(network_slot_ids=refs),
            OutputStagingSlot(slot_id="outstage", handle_id="out1"),
        )
    base: dict[str, Any] = {
        "execution_id": EXEC,
        "assessment_id": ASSESS,
        "engagement_id": ENG,
        "target_id": TARGET,
        "request_id": "b" * 64,
        "execution_class": "real",
        "adapter_id": "shannon",
        "adapter_version": "1.0.0",
        "runtime_kind": "rootless",
        "daemon_id": "daemon-1",
        "deployment_fingerprint": H,
        "controls_hash": CONTROLS,
        "pinned_target_set_hash": H,
        "lifetime_deadline": DEADLINE,
        "t_prov_max_deadline": NOW + 60_000,
        "network_mode": mode,
        "hostname_scope_basis": "not_applicable_no_network",
        "boot_id": BOOT,
        "slots": slots,
    }
    base.update(over)
    return ProvisionRequest(**base)


def provision_record(req: ProvisionRequest, **over: Any) -> ProvisionRecord:
    base: dict[str, Any] = {
        "execution_id": req.execution_id,
        "execution_class": "real",
        "deployment_fingerprint": req.deployment_fingerprint,
        "controls_hash": req.controls_hash,
        "lifetime_deadline": req.lifetime_deadline,
        "boot_id": BOOT,
        "issued_at": NOW - 1000,
        "expires_at": NOW + 30_000,
        "nonce": "e" * 64,
        "request_hash": req.request_hash(),
        "prelaunch_decision_id": "55555555-5555-4555-8555-555555555555",
        "prelaunch_decision_hash": H,
    }
    base.update(over)
    return ProvisionRecord(**base)


class Env:
    """A signer, its pinned verifier and an open replay store."""

    def __init__(self, directory: Path) -> None:
        self.signer = RecordSigner.generate()
        self.verifier = RecordVerifier(self.signer.public_key)
        self.directory = directory
        self.store = ReplayStore.open(directory)
