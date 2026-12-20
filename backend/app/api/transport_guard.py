"""Access control applied to every request before routing (ADR-015).

A single ASGI layer, so a route cannot be added without it: unknown paths, the
schema and docs pages, and future endpoints are all covered.
"""

from __future__ import annotations

import hmac
import ipaddress

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.exceptions import _error_payload
from app.core.transport import TransportMode


def _ip_is_loopback(host: str) -> bool | None:
    """None when `host` is not an IP address."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return None


class TransportGuard:
    def __init__(self, app: ASGIApp, *, mode: TransportMode, api_token: str | None) -> None:
        self._app = app
        self._mode = mode
        self._token = api_token.encode("utf-8") if api_token is not None else None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._app(scope, receive, send)
            return
        if scope["type"] != "http":
            # No WebSocket routes exist; refuse rather than leave an unguarded path.
            await send({"type": "websocket.close", "code": 1008})
            return

        rejection = (
            self._check_unix(scope)
            if self._mode is TransportMode.SYSTEM_UNIX
            else self._check_tcp(scope)
        )
        if rejection is None:
            await self._app(scope, receive, send)
            return
        status, code, message = rejection
        request_id = scope.get("state", {}).get("request_id")
        response = JSONResponse(
            status_code=status,
            content=_error_payload(code=code, message=message, request_id=request_id),
        )
        await response(scope, receive, send)

    def _check_unix(self, scope: Scope) -> tuple[int, str, str] | None:
        # A TCP connection always reports a server port; a Unix socket has none.
        server = scope.get("server")
        if server is not None and server[1] is not None:
            return 403, "forbidden_transport", "This backend only serves its Unix socket."
        return None

    def _check_tcp(self, scope: Scope) -> tuple[int, str, str] | None:
        # The bind address is chosen on the uvicorn command line, so check each connection.
        client, server = scope.get("client"), scope.get("server")
        if not client or _ip_is_loopback(client[0]) is not True:
            return 403, "forbidden_transport", "Only loopback connections are accepted."
        if server and _ip_is_loopback(server[0]) is False:
            return 403, "forbidden_transport", "Only loopback connections are accepted."

        header = Headers(scope=scope).get("authorization", "")
        if not header.startswith("Bearer "):
            return 401, "unauthorized", "Missing or malformed Bearer authorization header."
        provided = header.removeprefix("Bearer ").strip().encode("utf-8")
        if self._token is None or not hmac.compare_digest(provided, self._token):
            return 401, "unauthorized", "Invalid authentication token."
        return None
