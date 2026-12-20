"""Emergency stop, controlling session and request outcome routes."""

from __future__ import annotations

from dataclasses import asdict
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_control_plane, get_db_session, require_api_token
from app.api.request_guard import session_credentials
from app.core.exceptions import NotFoundError
from app.db.models.control import RequestLedgerModel
from app.schemas.control import (
    EmergencyStopRequest,
    RequestRead,
    SessionRead,
    StopStatusRead,
)
from app.services.control_service import (
    ControlPlane,
    SessionCredentials,
    SessionInvalidError,
    StopStatus,
)

router = APIRouter(prefix="/control", tags=["control"], dependencies=[Depends(require_api_token)])


def _read(value: StopStatus) -> StopStatusRead:
    return StopStatusRead.model_validate(
        {
            "state": value.state,
            "latched": value.latched,
            "items": [asdict(i) for i in value.items],
            "active_work": value.active_work,
        }
    )


def _credentials(request: Request) -> SessionCredentials:
    credentials = session_credentials(request.headers)
    if credentials is None:
        raise SessionInvalidError("Session ID, epoch and secret are all required.")
    return credentials


@router.get("/status", response_model=StopStatusRead)
async def get_stop_status(control: ControlPlane = Depends(get_control_plane)) -> StopStatusRead:
    return _read(await control.status())


@router.post("/emergency-stop", response_model=StopStatusRead)
async def emergency_stop(
    payload: EmergencyStopRequest, control: ControlPlane = Depends(get_control_plane)
) -> StopStatusRead:
    return _read(await control.emergency_stop(payload.reason))


@router.post("/emergency-stop/reset", response_model=StopStatusRead)
async def reset_emergency_stop(
    control: ControlPlane = Depends(get_control_plane),
) -> StopStatusRead:
    return _read(await control.reset())


@router.post("/session", response_model=SessionRead, status_code=status.HTTP_201_CREATED)
async def acquire_session(control: ControlPlane = Depends(get_control_plane)) -> SessionRead:
    credentials = await control.acquire()
    return SessionRead(
        session_id=credentials.session_id,
        epoch=credentials.epoch,
        secret=credentials.secret,
        ttl_seconds=control.session_ttl,
    )


@router.put("/session", status_code=status.HTTP_204_NO_CONTENT)
async def renew_session(
    request: Request, control: ControlPlane = Depends(get_control_plane)
) -> Response:
    await control.renew(_credentials(request))
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete("/session", status_code=status.HTTP_204_NO_CONTENT)
async def release_session(
    request: Request, control: ControlPlane = Depends(get_control_plane)
) -> Response:
    await control.release(_credentials(request))
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/requests/{key}", response_model=RequestRead)
async def get_request_outcome(
    key: UUID, session: AsyncSession = Depends(get_db_session)
) -> RequestRead:
    row = await session.get(RequestLedgerModel, str(key))
    if row is None:
        raise NotFoundError("No request with this ID has been accepted.")
    return RequestRead(
        key=row.key,
        state=row.state,
        status_code=row.status_code,
        resource_id=row.resource_id,
        created_at=row.created_at,
    )
