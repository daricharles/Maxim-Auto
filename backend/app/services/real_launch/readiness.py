"""Readiness for ``real`` (ADR-020 §6.8).

Two parts with different lifetimes:

* ``startup_clamp``: evaluated once at boot. If anything is missing, ``real`` is clamped
  off for the life of the process. It is sticky: nothing lifts it but a restart.
* ``LiveReadiness.check``: evaluated at every stage, from a fresh hello of both peers.
  Nothing is cached, so a broker or reaper that has since failed is never trusted.

Both only ever say *no* or *not yet*. Neither grants ``real``: the launch evaluator and
the controls manifest remain the deciders, and both still deny it.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from app.core.transport import TransportMode
from app.services.real_launch.clients import (
    BrokerClient,
    BrokerHello,
    ClientUnavailable,
    ReaperClient,
    ReaperHello,
)

log = logging.getLogger(__name__)

MAX_HELLO_AGE_MS = 5_000  # matches the reaper heartbeat period


@dataclass(frozen=True, slots=True)
class Verdict:
    ready: bool
    reasons: tuple[str, ...]

    @classmethod
    def deny(cls, *reasons: str) -> Verdict:
        return cls(False, tuple(dict.fromkeys(reasons)))


READY = Verdict(True, ())


@dataclass(frozen=True, slots=True)
class StartupInputs:
    controls_satisfied: bool
    transport: TransportMode
    broker_configured: bool
    reaper_configured: bool
    pinned_keys_valid: bool


class StartupClamp:
    """Decides once whether ``real`` may ever be considered by this process."""

    def __init__(self, inputs: StartupInputs) -> None:
        reasons: list[str] = []
        if not inputs.controls_satisfied:
            reasons.append("controls_unmet")
        if inputs.transport is not TransportMode.SYSTEM_UNIX:
            reasons.append("mode_not_system")
        if not (inputs.broker_configured and inputs.reaper_configured):
            reasons.append("client_config_missing")
        if not inputs.pinned_keys_valid:
            reasons.append("pinned_keys_invalid")
        self._verdict = Verdict.deny(*reasons) if reasons else READY

    @property
    def verdict(self) -> Verdict:
        return self._verdict


class LiveReadiness:
    def __init__(
        self,
        clamp: StartupClamp,
        broker: BrokerClient,
        reaper: ReaperClient,
        *,
        expected_controls_hash: str,
        now_boot_ms: Callable[[], int],
    ) -> None:
        self._clamp = clamp
        self._broker = broker
        self._reaper = reaper
        self._controls = expected_controls_hash
        self._now = now_boot_ms

    def check(
        self,
        *,
        execution_class: str,
        expected_daemon_id: str,
        expected_fingerprint: str,
    ) -> Verdict:
        if not self._clamp.verdict.ready:
            return self._clamp.verdict
        try:
            broker = self._broker.hello()
            reaper = self._reaper.hello()
        except ClientUnavailable:
            return Verdict.deny("peer_unavailable")
        except Exception:  # unknown failure must deny, never pass
            log.exception("real_readiness_client_error")
            return Verdict.deny("peer_error")
        return self._judge(
            broker, reaper, execution_class, expected_daemon_id, expected_fingerprint
        )

    def _judge(
        self,
        broker: BrokerHello,
        reaper: ReaperHello,
        execution_class: str,
        daemon_id: str,
        fingerprint: str,
    ) -> Verdict:
        now = self._now()
        r: list[str] = []
        if broker.boot_id != reaper.boot_id:
            r.append("boot_id_mismatch")
        if not 0 <= now - broker.observed_at_ms <= MAX_HELLO_AGE_MS:
            r.append("broker_hello_stale")
        if not 0 <= now - reaper.observed_at_ms <= MAX_HELLO_AGE_MS:
            r.append("reaper_hello_stale")
        if not broker.real_enabled:
            r.append("broker_real_disabled")
        if not broker.replay_store_ok:
            r.append("replay_state_unavailable")
        if broker.controls_hash != self._controls:
            r.append("controls_hash_mismatch")
        if not reaper.ready:
            r.append("reaper_not_ready")
        if reaper.stop_latched:
            r.append("reaper_latched")
        if not reaper.attestation_ok:
            r.append("attestation_not_ok")
        if execution_class not in reaper.accepted_classes:
            r.append("class_not_accepted")
        if daemon_id not in (broker.daemon_id, reaper.daemon_id) or (
            broker.daemon_id != reaper.daemon_id
        ):
            r.append("daemon_mismatch")
        if fingerprint not in (broker.deployment_fingerprint, reaper.deployment_fingerprint) or (
            broker.deployment_fingerprint != reaper.deployment_fingerprint
        ):
            r.append("deployment_fingerprint_changed")
        return Verdict.deny(*r) if r else READY
