"""Records, enums and observations for the reaper protocol."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from pydantic import Field, field_validator

from app.creation_broker.canonical import ClosedModel

SIGNING_DOMAIN = b"cybersentinel.reaper.v1\x00"
# Further K3 signing domains (ADR-020 §20.5, forwarder spec §4.1). One key, distinct domains: a
# signature under one never verifies under another. SIGNING_DOMAIN stays the attestation domain.
FORWARDER_AUTHZ_DOMAIN = b"cybersentinel.reaper-forwarder-authz.v1\x00"
INTENT_SNAPSHOT_DOMAIN = b"cybersentinel.reaper-intent-snapshot.v1\x00"
# Reserved for the phase switch; nothing uses it yet.
NO_ASSESSMENT_DOMAIN = b"cybersentinel.reaper-no-assessment.v1\x00"
VERSION: Literal[1] = 1

HEARTBEAT_MS = 5_000
LAPSE_MS = 15_000
RETRY_BUDGET = 5
LEASE_TTL_NS = 30_000_000_000

LABEL_EXECUTION = "cybersentinel.execution_id"
LABEL_INSTALLATION = "cybersentinel.installation_id"
LABEL_OWNER = "cybersentinel.owner"
LABEL_RUNTIME = "cybersentinel.runtime_kind"
OWNER_BROKER = "creation-broker"

HEX64 = re.compile(r"^[0-9a-f]{64}$")
# secrets.token_hex(16), see app.reaper.ledger
EPOCH_RE = re.compile(r"^[0-9a-f]{32}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,126}$")

LedgerState = Literal["registered", "pending", "failed", "ownership_unknown", "verified"]
StopState = Literal["stopping", "stopped", "stop_unconfirmed", "stop_failed"]
WitnessKind = Literal["daemon_reported", "reaper", "backend", "none"]
ResourceClass = Literal["containers", "networks", "runtime_files", "credentials"]
RuntimeKind = Literal["rootless"]


class EntryDecl(ClosedModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,62}$")
    profile_id: str = Field(max_length=64)


class IntentRequest(ClosedModel):
    """What the creation broker registers before it creates anything (ADR-017 §4)."""

    version: Literal[1] = VERSION
    execution_id: str
    installation_id: str
    runtime_kind: RuntimeKind
    daemon_id: str = Field(min_length=1, max_length=128)
    engagement_id: str
    request_hash: str = Field(pattern=HEX64.pattern)
    slot_ids: tuple[str, ...] = Field(max_length=32)
    entries: tuple[EntryDecl, ...] = Field(default=(), max_length=16)
    boot_id: str = Field(min_length=1, max_length=64)
    started_boot_ns: int = Field(ge=0)
    deadline_boot_ns: int = Field(ge=0)
    expected_names: tuple[str, ...] = Field(max_length=32)
    # One reaper-owned output-staging directory for this execution (ADR-020 §7.8.2, U-1).
    output_staging: bool = False

    @field_validator("execution_id", "installation_id", "engagement_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("must be a lowercase UUID")
        return v

    @field_validator("expected_names")
    @classmethod
    def _names(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if any(not NAME_RE.match(n) for n in v) or len(set(v)) != len(v):
            raise ValueError("expected names must be unique and well formed")
        return v


class RuntimeDirGrant(ClosedModel):
    """Identity of the reaper-created runtime directory (device and inode)."""

    st_dev: int = Field(ge=0)
    st_ino: int = Field(ge=0)


class StagingGrant(ClosedModel):
    """Identity of the reaper-created output-staging directory and the closed ACL text the reaper
    read back from it and from its parent (``None``: no ACL grant is configured, so the daemon
    cannot mount it and the broker refuses it)."""

    st_dev: int = Field(ge=0)
    st_ino: int = Field(ge=0)
    dir_acl: str | None = Field(default=None, max_length=256)
    parent_acl: str | None = Field(default=None, max_length=256)


class IntentAck(ClosedModel):
    kind: Literal["ack"] = "ack"
    version: Literal[1] = VERSION
    ack_id: str = Field(pattern=HEX64.pattern)
    intent_hash: str = Field(pattern=HEX64.pattern)
    execution_id: str
    installation_id: str
    daemon_id: str
    reaper_boot_id: str
    ledger_epoch: str
    ledger_seq: int = Field(ge=1)
    issued_boot_ns: int = Field(ge=0)
    runtime_dir: RuntimeDirGrant
    output_staging: StagingGrant | None = None


class ClassWitness(ClosedModel):
    resource_class: ResourceClass
    witness: WitnessKind
    clean: bool
    evidence: str = Field(max_length=128)


class Attestation(ClosedModel):
    """Signed verdict the backend projects into its own cleanup table (§6.1, §7)."""

    kind: Literal["attestation"] = "attestation"
    version: Literal[1] = VERSION
    installation_id: str
    ledger_epoch: str
    execution_id: str
    state: LedgerState
    reason: str = Field(max_length=128)
    witnesses: tuple[ClassWitness, ...]
    attestation_seq: int = Field(ge=1)
    ledger_head_hash: str = Field(pattern=HEX64.pattern)
    key_id: str = Field(pattern=HEX64.pattern)
    issued_boot_id: str = Field(max_length=64)


@dataclass(frozen=True)
class Resource:
    id: str
    kind: Literal["container", "network"]
    name: str
    labels: dict[str, str] = field(default_factory=dict)
    running: bool | None = None  # containers only; None means the daemon did not say


@dataclass(frozen=True)
class DirObservation:
    exists: bool
    identity_matches: bool = True
    entries: tuple[tuple[str, str], ...] = ()  # (name, socket|file|dir|symlink|other)
    sockets_bound: bool = False


@dataclass(frozen=True)
class ObservedEntry:
    """What the reaper saw (``lstat``, never following links) for one runtime-directory entry."""

    name: str
    kind: str  # socket | file | dir | symlink | other
    owner: str  # "reaper" | "backend" | "uid:<n>"
    mode: int  # permission bits only (0o7777)
    nlink: int
    size: int
    has_acl: bool
    acl: str = ""  # canonical closed-ACL text (ADR-020 §22); "" none, "unparseable" otherwise


@dataclass(frozen=True)
class StagingObservation:
    exists: bool
    identity_matches: bool = True
    # Canonical ACL text of the directory (a default ACL is made visible) and of the staging root;
    # ``None`` when the reaper has no ACL grant configured.
    dir_acl: str | None = None
    parent_acl: str | None = None


@dataclass(frozen=True)
class StagedFile:
    path: str  # relative, validated components joined by "/"
    size: int
    sha256: str


@dataclass(frozen=True)
class StagedRejection:
    path: str
    reason: str  # symlink | hard_link | special_file | acl | bad_name | too_deep


@dataclass(frozen=True)
class StagingManifest:
    files: tuple[StagedFile, ...] = ()
    rejected: tuple[StagedRejection, ...] = ()


@dataclass(frozen=True)
class EntryObservation:
    identity_matches: bool
    entries: tuple[ObservedEntry, ...] = ()
    dir_acl: str = ""  # the runtime directory's access ACL (plus any default ACL), canonical
    parent_acl: str = ""  # the same for the directory that holds every execution's directory


@dataclass(frozen=True)
class Checkpoint:
    epoch: str
    seq: int
    head_hash: str
