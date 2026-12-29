"""In-process launch permit (ADR-020 section 6.4): a backend-side guard for the spawn stage.

A permit is minted only after the fence transaction commits, binds one execution, one fence
decision and one final specification, and is verified by the runtime immediately before it
spawns anything. Permits live in memory only (none survive a restart), are single-use, expire
quickly and can be revoked.

This is a guard against buggy or accidental callers. It is **not** a boundary against hostile
code running inside the backend process. There is no environment-conditional bypass: tests
obtain permits from a real authority.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace

from app.domain.execution_classification import ExecutionClass, is_launch_eligible

DEFAULT_PERMIT_TTL_SECONDS = 30.0


class PermitError(Exception):
    """A permit is missing, forged, expired, revoked, replayed or does not match the spawn."""


@dataclass(frozen=True, slots=True)
class LaunchPermit:
    execution_id: str
    fence_decision_id: str
    final_spec_hash: str
    execution_class: str
    adapter_id: str
    adapter_version: str
    runtime_kind: str
    daemon_id: str
    deployment_fingerprint: str
    timeout_seconds: int
    nonce: str
    epoch: int
    expires_monotonic: float
    signature: str

    def _payload(self) -> bytes:
        return "\x1f".join(
            (
                self.execution_id,
                self.fence_decision_id,
                self.final_spec_hash,
                self.execution_class,
                self.adapter_id,
                self.adapter_version,
                self.runtime_kind,
                self.daemon_id,
                self.deployment_fingerprint,
                str(self.timeout_seconds),
                self.nonce,
                str(self.epoch),
                repr(self.expires_monotonic),
            )
        ).encode("utf-8")


class PermitAuthority:
    """Issues, verifies, consumes and revokes permits with a per-process random key."""

    def __init__(
        self,
        *,
        monotonic_fn: Callable[[], float] = time.monotonic,
        ttl_seconds: float = DEFAULT_PERMIT_TTL_SECONDS,
    ) -> None:
        self._key = secrets.token_bytes(32)
        self._monotonic = monotonic_fn
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._consumed: set[str] = set()
        self._revoked_executions: set[str] = set()
        self._epoch = 0

    def _sign(self, permit: LaunchPermit) -> str:
        return hmac.new(self._key, permit._payload(), hashlib.sha256).hexdigest()

    def issue(
        self,
        *,
        execution_id: str,
        fence_decision_id: str,
        final_spec_hash: str,
        execution_class: str,
        adapter_id: str,
        adapter_version: str,
        runtime_kind: str,
        daemon_id: str,
        deployment_fingerprint: str,
        timeout_seconds: int,
    ) -> LaunchPermit:
        with self._lock:
            if execution_id in self._revoked_executions:
                raise PermitError("Permit issuance is revoked.")
            epoch = self._epoch
        unsigned = LaunchPermit(
            execution_id=execution_id,
            fence_decision_id=fence_decision_id,
            final_spec_hash=final_spec_hash,
            execution_class=execution_class,
            adapter_id=adapter_id,
            adapter_version=adapter_version,
            runtime_kind=runtime_kind,
            daemon_id=daemon_id,
            deployment_fingerprint=deployment_fingerprint,
            timeout_seconds=timeout_seconds,
            nonce=secrets.token_hex(16),
            epoch=epoch,
            expires_monotonic=self._monotonic() + self._ttl,
            signature="",
        )
        return replace(unsigned, signature=self._sign(unsigned))

    def revoke_execution(self, execution_id: str) -> None:
        with self._lock:
            self._revoked_executions.add(execution_id)

    def revoke_all(self) -> None:
        """Emergency stop / deployment change: every permit issued so far becomes unusable.

        New permits stay possible afterwards (the fence itself denies while the stop latch is
        set), so a reset does not need a restart.
        """
        with self._lock:
            self._epoch += 1

    def verify_and_consume(
        self,
        permit: LaunchPermit | None,
        *,
        execution_id: str,
        adapter_id: str,
        daemon_id: str,
        timeout_seconds: int,
    ) -> None:
        """Raise `PermitError` unless this permit authorizes exactly this spawn, once."""
        if permit is None:
            raise PermitError("A launch permit is required to start a container.")
        if not hmac.compare_digest(permit.signature, self._sign(permit)):
            raise PermitError("Launch permit signature is invalid.")
        try:
            execution_class = ExecutionClass(permit.execution_class)
        except ValueError as exc:
            raise PermitError("Launch permit class is invalid.") from exc
        # The adapter pair is inside the signed payload, so it cannot be swapped after issue.
        if not is_launch_eligible(execution_class, (permit.adapter_id, permit.adapter_version)):
            raise PermitError("Launch permit class is not eligible.")
        if (
            permit.execution_id != execution_id
            or permit.adapter_id != adapter_id
            or permit.daemon_id != daemon_id
            or timeout_seconds > permit.timeout_seconds
        ):
            raise PermitError("Launch permit does not match this spawn.")
        if self._monotonic() >= permit.expires_monotonic:
            raise PermitError("Launch permit has expired.")
        with self._lock:
            if permit.epoch != self._epoch or execution_id in self._revoked_executions:
                raise PermitError("Launch permit was revoked.")
            if permit.nonce in self._consumed:
                raise PermitError("Launch permit was already used.")
            self._consumed.add(permit.nonce)


_PROCESS_AUTHORITY = PermitAuthority()


def process_permit_authority() -> PermitAuthority:
    """The single authority of this process (its key never leaves memory)."""
    return _PROCESS_AUTHORITY
