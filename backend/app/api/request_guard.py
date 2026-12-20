"""Session, expiry and idempotency checks for every state-changing request (ADR-016).

Runs inside `TransportGuard`. A request the client abandoned is still delivered to
the application, so expiry is enforced here and again inside the transaction that
starts work. Emergency stop and the session routes are exempt: a late stop is safe.
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.exc import IntegrityError
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.exceptions import AppError, _error_payload
from app.db.models.control import RequestLedgerModel
from app.db.session import DatabaseManager
from app.services.control_service import ControlPlane, SessionCredentials
from app.services.work_guard import request_not_after

MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
EXEMPT_PATHS = frozenset({"/api/v1/control/emergency-stop", "/api/v1/control/session"})
MAX_HORIZON_SECONDS = 65.0
MAX_BODY_BYTES = 2 * 1024 * 1024
_MAX_CAPTURE_BYTES = 64 * 1024


def session_credentials(headers: Headers) -> SessionCredentials | None:
    session_id = headers.get("x-cs-session-id")
    epoch = headers.get("x-cs-session-epoch", "")
    secret = headers.get("x-cs-session-secret")
    if not session_id or not secret or not epoch.isdigit() or len(epoch) > 12:
        return None
    return SessionCredentials(session_id, int(epoch), secret)


class RequestGuard:
    def __init__(self, app: ASGIApp, *, control: ControlPlane, db_manager: DatabaseManager) -> None:
        self._app = app
        self._control = control
        self._db = db_manager

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or scope["method"] not in MUTATING_METHODS
            or scope["path"] in EXEMPT_PATHS
        ):
            await self._app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        key = headers.get("idempotency-key")
        raw_expiry = headers.get("x-request-expires-at")
        required = self._control.session_required

        async def reject(status: int, code: str, message: str, details: object = None) -> None:
            request_id = scope.get("state", {}).get("request_id")
            payload = _error_payload(
                code=code, message=message, request_id=request_id, details=details
            )
            await JSONResponse(status_code=status, content=payload)(scope, receive, send)

        if required:
            try:
                await self._control.require_session(session_credentials(headers))
            except AppError as exc:
                await reject(exc.status_code, exc.code, exc.message)
                return
            if key is None or raw_expiry is None:
                await reject(400, "request_metadata_required", "Missing request ID or expiry.")
                return

        not_after: float | None = None
        if raw_expiry is not None:
            # Milliseconds since the epoch; client and server share this host's clock.
            if not raw_expiry.isdigit() or len(raw_expiry) > 16:
                await reject(400, "request_metadata_invalid", "Invalid request expiry.")
                return
            not_after = int(raw_expiry) / 1000.0
            now = time.time()
            if now > not_after:
                await reject(409, "request_expired", "The request expired and was not performed.")
                return
            if not_after > now + MAX_HORIZON_SECONDS:
                await reject(400, "request_metadata_invalid", "Request expiry is too far ahead.")
                return

        token = request_not_after.set(not_after)
        try:
            if key is None:
                await self._app(scope, receive, send)
            else:
                await self._once(scope, receive, send, key, reject)
        finally:
            request_not_after.reset(token)

    async def _once(self, scope, receive: Receive, send: Send, key: str, reject) -> None:  # type: ignore[no-untyped-def]
        try:
            key = str(UUID(key))
        except ValueError:
            await reject(400, "request_metadata_invalid", "Idempotency-Key must be a UUID.")
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return  # disconnected before the request was complete: nothing happens
            body += message.get("body", b"")
            if len(body) > MAX_BODY_BYTES:
                await reject(413, "request_too_large", "Request body is too large.")
                return
            if not message.get("more_body", False):
                break

        digest = hashlib.sha256(
            b"\0".join(
                (
                    scope["method"].encode(),
                    scope["path"].encode(),
                    scope["query_string"],
                    bytes(body),
                )
            )
        ).hexdigest()

        # Committed before any side effect, so a duplicate can never run twice.
        try:
            async with self._db.session_factory() as session:
                session.add(
                    RequestLedgerModel(
                        key=key,
                        method=scope["method"],
                        path=scope["path"][:512],
                        fingerprint=digest,
                        state="in_progress",
                        created_at=datetime.now(UTC),
                    )
                )
                await session.commit()
        except IntegrityError:
            async with self._db.session_factory() as session:
                row = await session.get(RequestLedgerModel, key)
            if row is None:
                await reject(500, "internal_error", "The request could not be recorded.")
            elif row.fingerprint != digest:
                await reject(422, "idempotency_key_reused", "This ID belongs to another request.")
            elif row.state == "in_progress":
                await reject(409, "request_in_progress", "This request is still being performed.")
            else:
                await reject(
                    409,
                    "duplicate_request",
                    "This request was already handled and was not repeated.",
                    {"state": row.state, "resource_id": row.resource_id},
                )
            return

        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        status = 500
        captured = bytearray()

        async def record(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            elif message["type"] == "http.response.body" and len(captured) < _MAX_CAPTURE_BYTES:
                captured.extend(message.get("body", b""))
            await send(message)

        finished = False
        try:
            await self._app(scope, replay, record)
            finished = True
        finally:
            if not finished or status >= 500:
                state = "outcome_unknown"
            else:
                state = "completed" if status < 400 else "rejected"
            async with self._db.session_factory() as session:
                row = await session.get(RequestLedgerModel, key)
                if row is not None:
                    row.state = state
                    row.status_code = status
                    row.resource_id = _resource_id(bytes(captured))
                    row.completed_at = datetime.now(UTC)
                    await session.commit()


def _resource_id(body: bytes) -> str | None:
    try:
        value = json.loads(body)
    except ValueError:
        return None
    if isinstance(value, dict):
        for candidate in (
            value.get("id"),
            (value.get("execution") or {}).get("id")
            if isinstance(value.get("execution"), dict)
            else None,
            (value.get("run") or {}).get("id") if isinstance(value.get("run"), dict) else None,
        ):
            if isinstance(candidate, str):
                return candidate[:64]
    return None
