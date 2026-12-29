"""Closed, versioned protocol records (ADR-020 §7.2, §6.5).

Every model forbids unknown fields and is frozen. Times are integers on the
issuer's boot clock (milliseconds), never wall-clock, and every record carries
its issuer's ``boot_id`` which is compared before any expiry logic (§6.9).
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator

from app.creation_broker.canonical import ClosedModel, sha256_hex

RECORD_VERSION: Literal[1] = 1
HEX64 = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SLOT_ID = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")

ExecutionClass = Literal["real"]
NetworkMode = Literal["none", "internal_only"]
HostnameScopeBasis = Literal["not_applicable_no_network", "ip_literal_only", "resolved_pins"]


class _Closed(ClosedModel):
    """Alias base kept for the record models below."""


class MountRef(_Closed):
    handle: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")
    mode: Literal["ro", "rw"]


class NetworkSlot(_Closed):
    kind: Literal["network"] = "network"
    slot_id: str = Field(pattern=SLOT_ID.pattern)
    mode: NetworkMode
    name: str = Field(max_length=128)
    icc: bool


class RuntimeDirSlot(_Closed):
    kind: Literal["runtime_dir"] = "runtime_dir"
    slot_id: str = Field(pattern=SLOT_ID.pattern)


class EntrySlot(_Closed):
    kind: Literal["runtime_dir_entry"] = "runtime_dir_entry"
    slot_id: str = Field(pattern=SLOT_ID.pattern)
    name: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,62}$")
    entry_kind: Literal["socket", "file"]
    permission_profile_id: str = Field(max_length=64)
    # The literal resolved policy of the profile; the broker compares it with
    # its own closed table and never trusts the declared profile id alone.
    policy: dict[str, str] = Field(default_factory=dict)


class OutputStagingSlot(_Closed):
    kind: Literal["output_staging"] = "output_staging"
    slot_id: str = Field(pattern=SLOT_ID.pattern)
    handle_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")


class ContainerSlot(_Closed):
    kind: Literal["scanner_container", "sidecar_container"]
    slot_id: str = Field(pattern=SLOT_ID.pattern)
    role: str = Field(max_length=64)
    image_digest: str = Field(pattern=DIGEST.pattern)
    user: str = Field(max_length=32)
    cpu_millis: int = Field(ge=1, le=64_000)
    memory_bytes: int = Field(ge=1, le=1 << 40)
    pids: int = Field(ge=1, le=65_536)
    security_profile: str = Field(max_length=64)
    entrypoint_id: str = Field(max_length=64)
    args: tuple[str, ...] = ()
    env: dict[str, str] = Field(default_factory=dict)
    mounts: tuple[MountRef, ...] = ()
    network_slot_ids: tuple[str, ...] = ()
    cap_add: tuple[str, ...] = ()
    privileged: bool = False
    read_only_root: bool = True


Slot = Annotated[
    NetworkSlot | RuntimeDirSlot | EntrySlot | OutputStagingSlot | ContainerSlot,
    Field(discriminator="kind"),
]

_ENVELOPE_KINDS = frozenset(
    {"network", "runtime_dir", "runtime_dir_entry", "scanner_container", "sidecar_container"}
)


class ProvisionRequest(_Closed):
    """What is known before any resource exists (§7.2.2)."""

    version: Literal[1] = RECORD_VERSION
    execution_id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    run_id: str | None = None
    request_id: str = Field(pattern=HEX64.pattern)
    execution_class: ExecutionClass
    adapter_id: str = Field(max_length=64)
    adapter_version: str = Field(max_length=64)
    runtime_kind: Literal["rootless"]
    daemon_id: str = Field(max_length=128)
    deployment_fingerprint: str = Field(pattern=HEX64.pattern)
    controls_hash: str = Field(pattern=HEX64.pattern)
    pinned_target_set_hash: str = Field(pattern=HEX64.pattern)
    lifetime_deadline: int = Field(ge=0)
    t_prov_max_deadline: int = Field(ge=0)
    network_mode: NetworkMode
    hostname_scope_basis: HostnameScopeBasis
    boot_id: str = Field(max_length=64)
    slots: tuple[Slot, ...] = Field(min_length=1, max_length=32)

    @field_validator("execution_id", "assessment_id", "engagement_id", "target_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("must be a lowercase UUID")
        return v

    @field_validator("slots")
    @classmethod
    def _unique_slot_ids(cls, v: tuple[Any, ...]) -> tuple[Any, ...]:
        ids = [s.slot_id for s in v]
        if len(set(ids)) != len(ids):
            raise ValueError("slot ids must be unique")
        return v

    def envelope_hash(self) -> str:
        """Container-, network- and permission-affecting subset (§7.2.2)."""
        return sha256_hex(
            [s.canonical() for s in self.slots if s.kind in _ENVELOPE_KINDS],
        )

    def resource_requirements_hash(self) -> str:
        return sha256_hex([s.canonical() for s in self.slots])

    def request_hash(self) -> str:
        return self.digest()


class _RecordBase(_Closed):
    version: Literal[1] = RECORD_VERSION
    execution_id: str
    execution_class: ExecutionClass
    deployment_fingerprint: str = Field(pattern=HEX64.pattern)
    controls_hash: str = Field(pattern=HEX64.pattern)
    lifetime_deadline: int = Field(ge=0)
    boot_id: str = Field(max_length=64)
    issued_at: int = Field(ge=0)
    expires_at: int = Field(ge=0)
    nonce: str = Field(pattern=HEX64.pattern)


class ProvisionRecord(_RecordBase):
    """Authorizes ``prepare_execution`` only."""

    kind: Literal["provision"] = "provision"
    request_hash: str = Field(pattern=HEX64.pattern)
    prelaunch_decision_id: str
    prelaunch_decision_hash: str = Field(pattern=HEX64.pattern)


class LaunchRecord(_RecordBase):
    """Authorizes ``start_execution`` only."""

    kind: Literal["launch"] = "launch"
    fence_decision_id: str
    fence_decision_hash: str = Field(pattern=HEX64.pattern)
    final_spec_hash: str = Field(pattern=HEX64.pattern)
    provision_receipt_hash: str = Field(pattern=HEX64.pattern)
    provision_record_hash: str = Field(pattern=HEX64.pattern)


class SlotBinding(_Closed):
    slot_id: str = Field(pattern=SLOT_ID.pattern)
    object_kind: Literal["network", "container", "runtime_dir", "output_staging"]
    object_id: str = Field(pattern=HEX64.pattern)
    name: str = Field(max_length=128)
    labels_digest: str = Field(pattern=HEX64.pattern)
    config_digest: str = Field(pattern=HEX64.pattern)
    state: Literal["created_not_started"] = "created_not_started"


class ProvisionReceipt(_Closed):
    """What the broker observed after creating (not started) the declared slots."""

    version: Literal[1] = RECORD_VERSION
    kind: Literal["receipt"] = "receipt"
    request_hash: str = Field(pattern=HEX64.pattern)
    execution_id: str
    daemon_id: str = Field(max_length=128)
    boot_id: str = Field(max_length=64)
    issued_at: int = Field(ge=0)
    expires_at: int = Field(ge=0)
    nonce: str = Field(pattern=HEX64.pattern)
    reaper_intent_ack_id: str = Field(min_length=1, max_length=128)
    reaper_intent_ack_hash: str = Field(pattern=HEX64.pattern)
    bindings: tuple[SlotBinding, ...]
    all_slots_bound: bool

    def receipt_hash(self) -> str:
        return self.digest()


IDENTITY_TTL_MS = 10_000


class DaemonIdentityRecord(_Closed):
    """What the broker observed of its rootless daemon, for the backend's claim (ADR-020 §36).

    A statement of fact: it grants nothing and is bound to one fresh nonce and a short lifetime.
    """

    version: Literal[1] = RECORD_VERSION
    kind: Literal["daemon_identity"] = "daemon_identity"
    installation_id: str = Field(min_length=1, max_length=128)
    deployment_fingerprint: str = Field(pattern=HEX64.pattern)
    daemon_id: str = Field(min_length=1, max_length=128)
    runtime_kind: Literal["rootless"]
    boot_id: str = Field(max_length=64)
    nonce: str = Field(pattern=HEX64.pattern)
    issued_at: int = Field(ge=0)
    expires_at: int = Field(ge=0)


def expected_config_digest(slot: ContainerSlot) -> str:
    """Digest of the security-relevant configuration a container must realize.

    Computed from the request on the backend and from ``docker inspect`` output
    on the broker, so any widened privilege, mount, capability, attachment or
    environment name changes it (§7.2.4).
    """
    return sha256_hex(
        {
            "image_digest": slot.image_digest,
            "user": slot.user,
            "caps_dropped": "ALL",
            "cap_add": sorted(slot.cap_add),
            "read_only_root": slot.read_only_root,
            "privileged": slot.privileged,
            "security_profile": slot.security_profile,
            "mounts": sorted((m.handle, m.mode) for m in slot.mounts),
            "networks": sorted(slot.network_slot_ids),
            "env_names": sorted(slot.env),
            "limits": [slot.cpu_millis, slot.memory_bytes, slot.pids],
        }
    )
