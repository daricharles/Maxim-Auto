"""The rootless daemon identity the backend may act on, learned from the broker (ADR-020 §36).

The backend never opens the daemon socket for ``real``. The creation broker, which talks to the
daemon, answers a signed, nonce-bound, short-lived statement; this class verifies it and pins it to
the configured daemon id and deployment fingerprint. Any failure raises ``RuntimeUnavailableError``,
which the claim treats as "the daemon is not available": the execution stays queued. The identity
is a fact, not an authority: nothing reads it to decide scope, class or launch permission.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Callable
from typing import Protocol

from app.creation_broker.records import DaemonIdentityRecord
from app.services.docker_endpoint import RuntimeUnavailableError
from app.services.real_launch.clients import ClientUnavailable


class DaemonIdentitySource(Protocol):
    def daemon_identity(self, nonce: str) -> DaemonIdentityRecord: ...


class PinnedDaemonIdentity:
    def __init__(
        self,
        source: DaemonIdentitySource,
        *,
        expected_daemon_id: str,
        expected_fingerprint: str,
        nonce: Callable[[], str] = lambda: secrets.token_hex(32),
    ) -> None:
        self._source, self._nonce = source, nonce
        self._daemon_id, self._fingerprint = expected_daemon_id, expected_fingerprint

    async def verify(self) -> str:
        """The verified daemon id, or ``RuntimeUnavailableError``. Fresh nonce on every call."""
        try:
            record = await asyncio.to_thread(self._source.daemon_identity, self._nonce())
        except ClientUnavailable as exc:
            raise RuntimeUnavailableError(
                "The rootless daemon identity could not be verified through the broker."
            ) from exc
        if record.runtime_kind != "rootless":
            raise RuntimeUnavailableError("The broker reports a daemon that is not rootless.")
        if record.deployment_fingerprint != self._fingerprint:
            raise RuntimeUnavailableError("The broker belongs to another deployment.")
        if record.daemon_id != self._daemon_id:
            raise RuntimeUnavailableError("The broker reports a different daemon than configured.")
        return record.daemon_id
