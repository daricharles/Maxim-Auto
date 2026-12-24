"""Creation-time eligibility inputs (ADR-020 D2/D10): the engagement's permitted classes.

Read-only. Nothing here grants anything: eligibility is `creation_denial_reasons` in the
domain, which requires the class to be eligible at all *and* permitted by the engagement.
"""

from __future__ import annotations

import logging

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ValidationAppError
from app.db.models.engagement import EngagementModel
from app.domain.execution_classification import (
    DEFAULT_PERMITTED_EXECUTION_CLASSES,
    ExecutionClass,
    parse_permitted_classes,
)

logger = logging.getLogger(__name__)


async def load_engagement_permitted_classes(
    session: AsyncSession | None, engagement_id: str
) -> tuple[ExecutionClass, ...] | None:
    """The engagement's permitted classes, or None when missing or invalid (denies).

    With no database session (in-memory test doubles) the default `('simulation',)` applies.
    """
    if session is None:
        return DEFAULT_PERMITTED_EXECUTION_CLASSES
    engagement = await session.get(EngagementModel, engagement_id)
    if engagement is None:
        return None
    raw = engagement.permitted_execution_classes_json
    if not isinstance(raw, list):
        logger.warning("Engagement %s has malformed permitted execution classes", engagement_id)
        return None
    try:
        return parse_permitted_classes(raw)
    except ValidationAppError:
        logger.warning("Engagement %s has invalid permitted execution classes", engagement_id)
        return None
