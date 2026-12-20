"""How long an engagement's authorisation still permits execution.

The testing window is the authorisation's `valid_from`..`valid_until`. Remaining
validity is converted, once per (authorisation, `valid_until`), into a deadline on
`CLOCK_BOOTTIME`, which counts suspended time and ignores wall-clock changes. A
deadline only ever moves earlier, so rolling the clock back cannot extend authority.
The cache lives in the process: a rollback made while the backend is stopped is not
detectable.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.engagements import AuthorizationRecord, EngagementStatus
from app.domain.policy import PolicyReasonCode
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.services.engagement_policy.evaluator import evaluate_single_authorization

EXPIRED = "authorization_expired"
REVOKED = "authorization_revoked"
INACTIVE = "engagement_inactive"
INSUFFICIENT = "authorization_insufficient"
UNVERIFIABLE = "authorization_unverifiable"


def boottime() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


@dataclass(frozen=True, slots=True)
class Authority:
    """`deadline` is a boottime value; None means execution is not permitted now."""

    deadline: float | None
    reason: str | None = None


class AuthorityClock:
    def __init__(self, *, boot_fn: Callable[[], float] = boottime) -> None:
        self.now = boot_fn
        self._deadlines: dict[tuple[str, datetime], float] = {}

    def evaluate(
        self, records: list[AuthorizationRecord], *, engagement_active: bool, wall: datetime
    ) -> Authority:
        if not engagement_active:
            return Authority(None, INACTIVE)
        boot = self.now()  # read before using `wall`, erring towards an earlier deadline
        deadlines: list[float] = []
        reasons: set[PolicyReasonCode] = set()
        for record in records:
            reason = evaluate_single_authorization(record, wall)
            if reason is not None:
                reasons.add(reason)
                continue
            assert record.valid_until is not None  # noqa: S101 - guaranteed by the evaluator
            until = record.valid_until.astimezone(UTC)
            key = (record.id, until)
            candidate = boot + (until - wall).total_seconds()
            self._deadlines[key] = min(candidate, self._deadlines.get(key, candidate))
            deadlines.append(self._deadlines[key])
        if deadlines:
            latest = max(deadlines)
            return Authority(latest) if latest > boot else Authority(None, EXPIRED)
        if PolicyReasonCode.AUTHORIZATION_EXPIRED in reasons:
            return Authority(None, EXPIRED)
        if PolicyReasonCode.AUTHORIZATION_REVOKED in reasons:
            return Authority(None, REVOKED)
        return Authority(None, INSUFFICIENT)

    async def for_engagement(
        self, session: AsyncSession, engagement_id: str, *, wall: datetime
    ) -> Authority:
        engagement = await SQLAlchemyEngagementRepository(session).get_by_id(engagement_id)
        records = await SQLAlchemyAuthorizationRepository(session).list_all_for_engagement(
            engagement_id
        )
        return self.evaluate(
            list(records),
            engagement_active=engagement is not None
            and engagement.status is EngagementStatus.ACTIVE,
            wall=wall,
        )
