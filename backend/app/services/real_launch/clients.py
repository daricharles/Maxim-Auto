"""Backend-side views of the broker and reaper (ADR-020 §6.8).

The backend never trusts a remembered answer: each ``hello`` is a fresh, typed snapshot
stamped with the *peer's* boot-clock reading. Transport is deliberately absent here; a
concrete client is added with the host spike, and must raise ``ClientUnavailable`` on
any transport failure, malformed reply or timeout.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


class ClientUnavailable(Exception):
    """The peer could not be reached or answered unusably."""


@dataclass(frozen=True, slots=True)
class BrokerHello:
    boot_id: str
    observed_at_ms: int
    daemon_id: str
    deployment_fingerprint: str
    controls_hash: str
    replay_store_ok: bool
    real_enabled: bool


@dataclass(frozen=True, slots=True)
class ReaperHello:
    boot_id: str
    observed_at_ms: int
    daemon_id: str
    deployment_fingerprint: str
    ready: bool
    stop_latched: bool
    attestation_ok: bool
    accepted_classes: frozenset[str]


class BrokerClient(Protocol):
    def hello(self) -> BrokerHello: ...


class ReaperClient(Protocol):
    def hello(self) -> ReaperHello: ...
