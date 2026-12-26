"""A journald-friendly, rate-limited audit sink (forwarder spec §10, §11).

The services write one JSON object per line to stdout; systemd's ``StandardOutput=journal``
stores it. Rejections are rate-limited **per reason** with a token bucket so a flood cannot
fill the journal; a later line reports how many were suppressed. Successful actions (no reason)
are never suppressed.
The exact per-reason counters live in the service (``Counters``), not here: limiting what is
*logged* never changes what is *counted*.

Entries are plain dataclasses of ids, codes and numbers; this module serialises them as given and
never adds bodies, headers, signatures or key material.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

DEFAULT_BURST = 10
DEFAULT_PER_SECOND = 1.0


@dataclass
class _Bucket:
    tokens: float
    last_ns: int
    suppressed: int = 0


class RateLimitedJournalSink:
    def __init__(
        self,
        emit: Callable[[str], None],
        now_ns: Callable[[], int],
        *,
        service: str,
        burst: int = DEFAULT_BURST,
        per_second: float = DEFAULT_PER_SECOND,
    ) -> None:
        if burst < 1 or per_second <= 0:
            raise ValueError("burst and rate must be positive")
        self._emit, self._now, self._service = emit, now_ns, service
        self._burst, self._rate = burst, per_second
        self._buckets: dict[str, _Bucket] = {}

    def record(self, entry: Any) -> None:
        if not dataclasses.is_dataclass(entry) or isinstance(entry, type):
            raise TypeError("audit entries are dataclasses")
        fields = dataclasses.asdict(entry)
        reason = fields.get("reason")
        now = self._now()
        if reason is not None:
            bucket = self._buckets.setdefault(str(reason), _Bucket(float(self._burst), now))
            bucket.tokens = min(
                float(self._burst), bucket.tokens + (now - bucket.last_ns) / 1e9 * self._rate
            )
            bucket.last_ns = now
            if bucket.tokens < 1.0:
                bucket.suppressed += 1
                return
            bucket.tokens -= 1.0
            if bucket.suppressed:
                self._line("audit_suppressed", {"reason": reason, "count": bucket.suppressed})
                bucket.suppressed = 0
        self._line("audit", fields)

    def _line(self, kind: str, fields: dict[str, Any]) -> None:
        self._emit(
            json.dumps(
                {"service": self._service, "kind": kind, **fields},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
        )

    def note(self, kind: str, fields: dict[str, Any]) -> None:
        """A service-level line (start, counters). Never rate-limited, never an audit entry."""
        self._line(kind, fields)
