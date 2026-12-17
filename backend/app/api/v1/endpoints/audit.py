"""Read-only API endpoints for querying append-only audit events.

Intentionally exposes no POST, PUT, PATCH, or DELETE operations so external
API callers cannot forge, alter, or remove security audit records.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.api.deps import get_audit_service, require_api_token
from app.core.exceptions import NotFoundError
from app.schemas.audit import AuditEventListResponse, AuditEventRead
from app.services.audit_service import MAX_LIST_LIMIT, AuditService

router = APIRouter(
    prefix="/audit",
    tags=["audit"],
    dependencies=[Depends(require_api_token)],
)


@router.get(
    "/events",
    response_model=AuditEventListResponse,
    summary="List append-only audit events (read-only)",
)
async def list_audit_events(
    limit: int = Query(default=50, ge=1, le=MAX_LIST_LIMIT),
    offset: int = Query(default=0, ge=0),
    event_type: str | None = Query(default=None, max_length=128),
    audit_service: AuditService = Depends(get_audit_service),
) -> AuditEventListResponse:
    """Return paginated audit events ordered newest-first."""
    records, total = await audit_service.list_events(
        limit=limit,
        offset=offset,
        event_type=event_type,
    )
    return AuditEventListResponse(
        items=[AuditEventRead.from_domain(record) for record in records],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/events/{event_id}",
    response_model=AuditEventRead,
    summary="Get a single audit event by ID (read-only)",
)
async def get_audit_event(
    event_id: str,
    audit_service: AuditService = Depends(get_audit_service),
) -> AuditEventRead:
    """Return a single audit event or 404 if not found."""
    record = await audit_service.get_event(event_id)
    if record is None:
        raise NotFoundError("Audit event not found.")
    return AuditEventRead.from_domain(record)
