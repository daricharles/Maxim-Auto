"""Shared types, limits and the closed reason-code set (spec §5, §10, §11)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal, Protocol

HEX64 = re.compile(r"^[0-9a-f]{64}$")

# Limits (spec §4.4, §5, §10; provisional, to be tuned on a disposable host).
MAX_REQUEST_LINE = 2 * 1024
MAX_HEAD = 8 * 1024
MAX_AUTH_HEADER = 4 * 1024
MAX_SNAPSHOT_BODY = 64 * 1024
MAX_FILTERS_JSON = 2 * 1024
MAX_INFO_RESPONSE = 256 * 1024
MAX_LIST_RESPONSE = 4 * 1024 * 1024
MAX_INSPECT_RESPONSE = 1024 * 1024
HOLDOFF_NS = 30_000_000_000  # ADR-017 §2.3: no destructive call within 30 s of our own start
DEFAULT_REPLAY_CAPACITY = 4096
DEFAULT_REPLAY_MARGIN_NS = 5_000_000_000

# Closed reason set. Recorded in ADR-017 §2.6, plus the additions of the forwarder specification
# (§11) and the 2026-12-26 amendment (``epoch_mismatch``), plus ``internal_error`` (a bug is a
# refusal, never an action).
REASONS: frozenset[str] = frozenset(
    {
        "peer_uid_denied",
        "not_allow_listed",
        "bad_object_id",
        "size_exceeded",
        "no_authorization",
        "auth_signature_invalid",
        "auth_expired",
        "auth_replayed",
        "auth_object_mismatch",
        "snapshot_missing_or_expired",
        "snapshot_regressed",
        "engine_id_mismatch",
        "installation_label_missing",
        "execution_not_active",
        "kind_mismatch",
        "daemon_unavailable",
        "bad_request_framing",
        "holdoff_after_restart",
        "snapshot_signature_invalid",
        "snapshot_expired",
        "object_absent",
        "replay_cache_full",
        "domain_not_accepted",
        "epoch_mismatch",
        "internal_error",
    }
)

_STATUS_400 = frozenset({"bad_request_framing", "size_exceeded"})
_STATUS_503 = frozenset({"daemon_unavailable"})
_STATUS_500 = frozenset({"internal_error"})


def status_for(reason: str) -> int:
    if reason in _STATUS_400:
        return 400
    if reason in _STATUS_503:
        return 503
    if reason in _STATUS_500:
        return 500
    return 403


class Refusal(Exception):
    """A request was refused. ``reason`` is one of ``REASONS``; the daemon was not touched."""

    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            raise ValueError(f"unknown reason {reason!r}")
        super().__init__(reason)
        self.reason = reason


class Clock(Protocol):
    """The forwarder's own clock: boot-relative nanoseconds and the current boot id."""

    boot_id: str

    def boot_ns(self) -> int: ...


@dataclass(frozen=True)
class DaemonResponse:
    status: int
    body: bytes = b""


class DaemonUnavailable(Exception):
    """The daemon could not be reached (transport failure)."""


class DaemonClient(Protocol):
    """The only way the core reaches the daemon. ``target`` already carries the version prefix."""

    def request(self, method: str, target: str, *, max_body: int) -> DaemonResponse: ...


@dataclass(frozen=True)
class ForwarderConfig:
    installation_id: str
    reaper_uid: int
    accepted_epoch: (
        str | None
    )  # operator-pinned (ADR-017 amendment); None refuses destructive calls
    api_version: str = "1.57"  # the daemon API version the forwarder speaks (root-owned config)
    holdoff_ns: int = HOLDOFF_NS
    replay_capacity: int = DEFAULT_REPLAY_CAPACITY
    replay_margin_ns: int = DEFAULT_REPLAY_MARGIN_NS

    def __post_init__(self) -> None:
        if not re.fullmatch(r"\d{1,2}\.\d{1,3}", self.api_version):
            raise ValueError("api_version must look like 1.57")
        if self.replay_capacity < 1:
            raise ValueError("the replay cache needs at least one slot")

    @property
    def prefix(self) -> str:
        return f"/v{self.api_version}"


RowId = Literal["R1", "R2", "R3", "R4", "R5", "K1", "D1", "D2", "S1"]
Kind = Literal["read", "destructive", "snapshot"]


@dataclass(frozen=True)
class ParsedRequest:
    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]  # lower-case names
    body: bytes


@dataclass(frozen=True)
class Route:
    row: RowId
    kind: Kind
    template: str
    object_id: str | None = None
    action: Literal["kill", "remove"] | None = None
    object_kind: Literal["container", "network"] | None = None
    max_response: int = 0


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = b""
    reason: str | None = None
    content_type: str = "application/json"


@dataclass(frozen=True)
class AuditEntry:
    """One audited decision. Never carries bodies, headers, authorization bytes or secrets."""

    request_id: int
    now_boot_ns: int
    peer_uid: int
    method: str
    template: str  # path template, never the raw URL
    reason: str | None
    object_id: str | None
    outcome: str
    status: int


class AuditSink(Protocol):
    def record(self, entry: AuditEntry) -> None: ...


@dataclass
class Counters:
    by_reason: dict[str, int] = field(default_factory=dict)

    def bump(self, reason: str) -> None:
        self.by_reason[reason] = self.by_reason.get(reason, 0) + 1
