"""In-memory forwarder state: the snapshot store and the replay cache (spec §7, §8, §10).

Nothing here is persisted. A restart empties both, which is the intended behaviour: destructive
calls then wait for the reaper to republish and for the 30 s hold-off.
"""

from __future__ import annotations

from app.forwarder.models import Refusal
from app.reaper.forwarder_messages import IntentSnapshot


class SnapshotStore:
    """Only the highest-``seq`` verified snapshot for the accepted epoch is kept."""

    def __init__(self) -> None:
        self._current: IntentSnapshot | None = None

    @property
    def current(self) -> IntentSnapshot | None:
        return self._current

    def offer(self, snap: IntentSnapshot) -> None:
        held = self._current
        if held is not None:
            if snap.ledger_epoch != held.ledger_epoch:
                raise Refusal("epoch_mismatch")
            if snap.seq <= held.seq:
                raise Refusal("snapshot_regressed")
        self._current = snap


class ReplayCache:
    """A nonce is remembered until its authorization expired plus a margin. When full, refuse."""

    def __init__(self, capacity: int, margin_ns: int) -> None:
        self._capacity = capacity
        self._margin = margin_ns
        self._seen: dict[str, int] = {}

    def __len__(self) -> int:
        return len(self._seen)

    def _purge(self, now_ns: int) -> None:
        for nonce in [n for n, until in self._seen.items() if until <= now_ns]:
            del self._seen[nonce]

    def consume(self, nonce: str, expires_boot_ns: int, now_ns: int) -> None:
        """Insert the nonce or refuse with ``auth_replayed`` or ``replay_cache_full``."""
        self._purge(now_ns)
        if nonce in self._seen:
            raise Refusal("auth_replayed")
        if len(self._seen) >= self._capacity:
            raise Refusal("replay_cache_full")
        self._seen[nonce] = expires_boot_ns + self._margin
