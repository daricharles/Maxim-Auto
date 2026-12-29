"""Tool LLM Broker HTTP runtime server for isolated tool containers (ADR-009).

Security invariants:
- Never exposes real LLM provider API keys to tool containers.
- Authenticates every request with an execution-scoped, short-lived bearer token
  `<token_id>.<token_secret>` (accepted via `Authorization: Bearer ...` or
  `x-api-key: ...` for Anthropic-compatible tool clients such as Shannon).
- Strictly allowlists ONLY:
  - `POST /v1/chat/completions` (OpenAI-compatible dialect)
  - `POST /v1/messages` (Anthropic Messages dialect)
  All other paths, HTTP methods, absolute-URI proxy targets, and `CONNECT` tunnels
  are rejected with 403/404 (no open proxy or arbitrary URL forwarding).
- Enforces payload size limit, model allowlist matching the execution's lease,
  request/token budgets, external cloud consent, outbound secret redaction before
  upstream dispatch, bounded upstream timeouts, and immediate revocation.
- Binds strictly to `127.0.0.1` (or a single explicitly specified non-wildcard
  bridge address); refuses `0.0.0.0` / `::` unrestricted host interfaces.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from app.core.exceptions import ConflictError, UnauthorizedError, ValidationAppError
from app.domain.llm import BrokerTokenLease
from app.services.llm_manager.secret_store import redact_secrets
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.uds_common import ConnectionTracker, ensure_private_dir

logger = logging.getLogger(__name__)

MAX_BROKER_REQUEST_BYTES = 128 * 1024  # 128 KiB
MAX_BROKER_TIMEOUT_SECONDS = 60.0
ALLOWED_BROKER_PATHS: frozenset[str] = frozenset({"/v1/chat/completions", "/v1/messages"})


@dataclass(frozen=True, slots=True)
class BrokerUpstreamRequest:
    """Validated, redacted request passed to the backend-owned upstream LLM dispatcher."""

    execution_id: str
    tool_id: str
    provider_id: str
    model: str
    dialect: str
    messages: tuple[dict[str, str], ...]
    max_tokens: int


@dataclass(frozen=True, slots=True)
class BrokerUpstreamResponse:
    """Bounded upstream LLM response returned by the provider dispatcher."""

    content: str
    prompt_tokens: int
    completion_tokens: int
    provider_model: str


@dataclass(frozen=True, slots=True)
class BrokerAuditRecord:
    """Redacted audit metadata recorded for every brokered LLM request."""

    timestamp: datetime
    execution_id: str
    tool_id: str
    provider_id: str
    model: str
    dialect: str
    outcome: str
    prompt_tokens: int
    completion_tokens: int
    error_code: str | None = None


class BrokerUpstreamDispatcher(Protocol):
    """Protocol for forwarding redacted broker requests to the configured LLMProvider."""

    async def complete(self, request: BrokerUpstreamRequest) -> BrokerUpstreamResponse: ...


def format_broker_bearer_token(lease: BrokerTokenLease) -> str:
    """Encode a lease into the opaque `<token_id>.<token_secret>` container credential."""
    return f"{lease.token_id}.{lease.token_secret}"


def parse_broker_bearer_token(raw_header: str | None) -> tuple[str, str]:
    """Extract `(token_id, token_secret)` from `Authorization: Bearer ...` or `x-api-key`."""
    if not raw_header or not raw_header.strip():
        raise UnauthorizedError("Missing Tool LLM Broker credential.")
    value = raw_header.strip()
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
    if "." not in value:
        raise UnauthorizedError("Malformed Tool LLM Broker credential.")
    token_id, token_secret = value.split(".", 1)
    if not token_id or not token_secret:
        raise UnauthorizedError("Malformed Tool LLM Broker credential.")
    return token_id, token_secret


def _extract_and_validate_messages(
    body: dict[str, Any],
    *,
    dialect: str,
) -> tuple[list[dict[str, str]], int]:
    """Validate message list structure and compute bounded prompt token estimate."""
    raw_messages = body.get("messages")
    if not isinstance(raw_messages, list) or not raw_messages or len(raw_messages) > 64:
        raise ValidationAppError("Broker request requires a non-empty 'messages' list (max 64).")

    normalized: list[dict[str, str]] = []
    if dialect == "anthropic" and isinstance(body.get("system"), str) and body["system"].strip():
        normalized.append({"role": "system", "content": body["system"]})

    total_chars = sum(len(m["content"]) for m in normalized)
    for item in raw_messages:
        if not isinstance(item, dict):
            raise ValidationAppError("Each message entry must be a JSON object.")
        role = item.get("role")
        if role not in ("system", "user", "assistant"):
            raise ValidationAppError(f"Unsupported message role: {role!r}.")
        content = item.get("content")
        if isinstance(content, list):
            # Anthropic content-block array: extract text blocks only.
            parts = [
                str(block.get("text", ""))
                for block in content
                if isinstance(block, dict) and block.get("type") == "text"
            ]
            content_str = "\n".join(parts)
        elif isinstance(content, str):
            content_str = content
        else:
            raise ValidationAppError("Message content must be a string or text block list.")
        normalized.append({"role": role, "content": content_str})
        total_chars += len(content_str)

    # Conservative estimate: ~4 chars per token, minimum 64 tokens.
    estimated_tokens = max(64, (total_chars // 4) + 64)
    return normalized, estimated_tokens


class BrokerRuntimeService:
    """Mediates container LLM requests through `ToolLLMBroker` with strict policy controls."""

    def __init__(
        self,
        *,
        broker: ToolLLMBroker,
        dispatcher: BrokerUpstreamDispatcher,
        timeout_seconds: float = 30.0,
        max_request_bytes: int = MAX_BROKER_REQUEST_BYTES,
        audit_callback: Callable[[BrokerAuditRecord], Awaitable[None]] | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        if timeout_seconds <= 0 or timeout_seconds > MAX_BROKER_TIMEOUT_SECONDS:
            raise ValidationAppError(
                f"Broker timeout_seconds must be within (0, {MAX_BROKER_TIMEOUT_SECONDS}]."
            )
        self._broker = broker
        self._dispatcher = dispatcher
        self._timeout_seconds = timeout_seconds
        self._max_request_bytes = max_request_bytes
        self._audit_callback = audit_callback
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._audit_log: list[BrokerAuditRecord] = []
        self._extra_secrets_by_execution: dict[str, tuple[str, ...]] = {}

    @property
    def audit_records(self) -> tuple[BrokerAuditRecord, ...]:
        return tuple(self._audit_log)

    def register_execution_redaction_secrets(
        self, execution_id: str, secrets_to_redact: tuple[str, ...]
    ) -> None:
        self._extra_secrets_by_execution[execution_id] = secrets_to_redact

    def revoke_execution(self, execution_id: str) -> int:
        self._extra_secrets_by_execution.pop(execution_id, None)
        revoked = self._broker.revoke_execution_tokens(execution_id)
        # A dispatcher that tracks in-flight upstream calls cancels this execution's calls and
        # refuses later ones, so a revoked run cannot finish a call it already started.
        revoke_upstream = getattr(self._dispatcher, "revoke_execution", None)
        if callable(revoke_upstream):
            revoke_upstream(execution_id)
        return revoked

    async def handle_request(
        self,
        *,
        method: str,
        path: str,
        headers: dict[str, str],
        raw_body: bytes,
        bound_execution_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Process one broker HTTP request; returns `(http_status, json_body)`."""
        # 1. Strict method & endpoint allowlist (no open proxy, no arbitrary forwarding)
        if method.upper() != "POST":
            return 405, {"error": "method_not_allowed", "detail": "Only POST is permitted."}
        if (
            path.startswith(("http://", "https://"))
            or ".." in path
            or path not in ALLOWED_BROKER_PATHS
        ):
            return 404, {"error": "endpoint_not_allowed", "detail": "Broker endpoint not allowed."}
        if len(raw_body) > self._max_request_bytes:
            return 413, {
                "error": "payload_too_large",
                "detail": f"Broker request exceeds {self._max_request_bytes} bytes.",
            }

        lower_headers = {k.lower(): v for k, v in headers.items()}
        if "x-forwarded-host" in lower_headers or "proxy-authorization" in lower_headers:
            return 403, {
                "error": "proxy_headers_forbidden",
                "detail": "Proxy forwarding headers are prohibited.",
            }

        # 2. Authenticate execution-scoped credential
        raw_cred = lower_headers.get("authorization") or lower_headers.get("x-api-key")
        try:
            token_id, token_secret = parse_broker_bearer_token(raw_cred)
        except UnauthorizedError as exc:
            return 401, {"error": "unauthorized", "detail": str(exc)}

        # 3. Parse JSON payload strictly
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return 400, {
                "error": "invalid_json",
                "detail": "Request body must be valid UTF-8 JSON.",
            }
        if not isinstance(payload, dict):
            return 400, {"error": "invalid_json", "detail": "Request body must be a JSON object."}

        dialect = "anthropic" if path == "/v1/messages" else "openai"
        try:
            messages, estimated_tokens = _extract_and_validate_messages(payload, dialect=dialect)
        except ValidationAppError as exc:
            return 400, {"error": "validation_error", "detail": str(exc)}

        requested_model = payload.get("model")
        if not isinstance(requested_model, str) or not requested_model.strip():
            return 400, {"error": "model_required", "detail": "Field 'model' is required."}
        requested_model = requested_model.strip()

        raw_max_tokens = payload.get("max_tokens", 1024)
        if (
            isinstance(raw_max_tokens, bool)
            or not isinstance(raw_max_tokens, int)
            or raw_max_tokens < 1
        ):
            return 400, {
                "error": "invalid_max_tokens",
                "detail": "max_tokens must be a positive integer.",
            }
        bounded_max_tokens = min(raw_max_tokens, 4096)

        # 4. Verify lease identity, execution binding, expiry, revocation, AND model allowlist
        #    BEFORE deducting request/token budgets so denied models never consume budget.
        try:
            verified_lease = self._broker.verify_lease(
                token_id=token_id,
                token_secret=token_secret,
                expected_execution_id=bound_execution_id,
            )
        except UnauthorizedError as exc:
            return 401, {"error": "unauthorized", "detail": str(exc)}

        normalized_req_model = (
            requested_model.split(":", 1)[1] if ":" in requested_model else requested_model
        )
        normalized_lease_model = (
            verified_lease.model.split(":", 1)[1]
            if ":" in verified_lease.model
            else verified_lease.model
        )
        if (
            requested_model != verified_lease.model
            and normalized_req_model != normalized_lease_model
        ):
            await self._record_audit(
                BrokerAuditRecord(
                    timestamp=self._now_fn().astimezone(UTC),
                    execution_id=verified_lease.execution_id,
                    tool_id=verified_lease.tool_id,
                    provider_id=verified_lease.provider_id,
                    model=requested_model,
                    dialect=dialect,
                    outcome="denied_model_mismatch",
                    prompt_tokens=0,
                    completion_tokens=0,
                    error_code="MODEL_NOT_AUTHORIZED",
                )
            )
            return 403, {
                "error": "model_not_authorized",
                "detail": (
                    f"Requested model '{requested_model}' is not authorized for this execution."
                ),
            }

        # 5. Consume request and token budget only after model authorization passes
        joined_prompt = "\n".join(f"{m['role']}: {m['content']}" for m in messages)
        try:
            lease, _ = self._broker.authorize_and_consume(
                token_id=token_id,
                token_secret=token_secret,
                prompt_text=joined_prompt,
                estimated_tokens=estimated_tokens,
                expected_execution_id=bound_execution_id,
            )
        except UnauthorizedError as exc:
            return 401, {"error": "unauthorized", "detail": str(exc)}
        except ConflictError as exc:
            return 429, {"error": "budget_or_policy_exceeded", "detail": str(exc)}

        # 6. Redact every message individually before forwarding to upstream provider
        extra_secrets = (
            *self._extra_secrets_by_execution.get(lease.execution_id, ()),
            lease.token_secret,
        )
        redacted_messages = tuple(
            {
                "role": m["role"],
                "content": redact_secrets(m["content"], extra_secrets=extra_secrets),
            }
            for m in messages
        )

        upstream_req = BrokerUpstreamRequest(
            execution_id=lease.execution_id,
            tool_id=lease.tool_id,
            provider_id=lease.provider_id,
            model=lease.model,
            dialect=dialect,
            messages=redacted_messages,
            max_tokens=bounded_max_tokens,
        )

        try:
            upstream_resp = await asyncio.wait_for(
                self._dispatcher.complete(upstream_req),
                timeout=self._timeout_seconds,
            )
        except TimeoutError:
            await self._record_audit(
                BrokerAuditRecord(
                    timestamp=self._now_fn().astimezone(UTC),
                    execution_id=lease.execution_id,
                    tool_id=lease.tool_id,
                    provider_id=lease.provider_id,
                    model=lease.model,
                    dialect=dialect,
                    outcome="timeout",
                    prompt_tokens=estimated_tokens,
                    completion_tokens=0,
                    error_code="UPSTREAM_TIMEOUT",
                )
            )
            return 504, {"error": "upstream_timeout", "detail": "LLM provider request timed out."}
        except Exception:
            await self._record_audit(
                BrokerAuditRecord(
                    timestamp=self._now_fn().astimezone(UTC),
                    execution_id=lease.execution_id,
                    tool_id=lease.tool_id,
                    provider_id=lease.provider_id,
                    model=lease.model,
                    dialect=dialect,
                    outcome="upstream_error",
                    prompt_tokens=estimated_tokens,
                    completion_tokens=0,
                    error_code="UPSTREAM_FAILURE",
                )
            )
            return 502, {"error": "upstream_error", "detail": "LLM provider request failed."}

        await self._record_audit(
            BrokerAuditRecord(
                timestamp=self._now_fn().astimezone(UTC),
                execution_id=lease.execution_id,
                tool_id=lease.tool_id,
                provider_id=lease.provider_id,
                model=upstream_resp.provider_model,
                dialect=dialect,
                outcome="success",
                prompt_tokens=upstream_resp.prompt_tokens,
                completion_tokens=upstream_resp.completion_tokens,
            )
        )

        if dialect == "anthropic":
            return 200, {
                "id": f"msg_{lease.token_id[:12]}",
                "type": "message",
                "role": "assistant",
                "model": upstream_resp.provider_model,
                "content": [{"type": "text", "text": upstream_resp.content}],
                "usage": {
                    "input_tokens": upstream_resp.prompt_tokens,
                    "output_tokens": upstream_resp.completion_tokens,
                },
            }
        return 200, {
            "id": f"chatcmpl_{lease.token_id[:12]}",
            "object": "chat.completion",
            "model": upstream_resp.provider_model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": upstream_resp.content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": upstream_resp.prompt_tokens,
                "completion_tokens": upstream_resp.completion_tokens,
                "total_tokens": upstream_resp.prompt_tokens + upstream_resp.completion_tokens,
            },
        }

    async def _record_audit(self, record: BrokerAuditRecord) -> None:
        self._audit_log.append(record)
        if self._audit_callback is not None:
            await self._audit_callback(record)


class BrokerHttpServer:
    """Loopback/single-interface asyncio HTTP server hosting `BrokerRuntimeService`."""

    def __init__(
        self,
        service: BrokerRuntimeService,
        *,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
    ) -> None:
        if bind_host.strip() in ("0.0.0.0", "::", "", "*"):  # noqa: S104 - explicit wildcard rejection
            raise ValidationAppError(
                "Tool LLM Broker refuses to bind on an unrestricted wildcard host interface."
            )
        self._service = service
        self._bind_host = bind_host.strip()
        self._bind_port = bind_port
        self._server: asyncio.Server | None = None
        self._bound_port: int | None = None

    @property
    def base_url(self) -> str:
        if self._bound_port is None:
            raise RuntimeError("BrokerHttpServer is not running.")
        return f"http://{self._bind_host}:{self._bound_port}"

    async def start(self) -> str:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self._bind_host,
            port=self._bind_port,
        )
        sockets = self._server.sockets
        if not sockets:
            raise RuntimeError("BrokerHttpServer failed to bind socket.")
        self._bound_port = int(sockets[0].getsockname()[1])
        return self.base_url

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
            self._bound_port = None

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            req_line_b = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not req_line_b:
                return
            req_line = req_line_b.decode("latin-1").strip()
            parts = req_line.split(" ", 2)
            if len(parts) != 3:
                await self._write_json(writer, 400, {"error": "bad_request"})
                return
            method, path, _ = parts

            headers: dict[str, str] = {}
            for _ in range(64):
                line_b = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not line_b or line_b in (b"\r\n", b"\n"):
                    break
                line = line_b.decode("latin-1").strip()
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            content_length = int(headers.get("Content-Length", headers.get("content-length", "0")))
            if content_length < 0 or content_length > MAX_BROKER_REQUEST_BYTES + 1024:
                await self._write_json(
                    writer,
                    413,
                    {"error": "payload_too_large", "detail": "Request exceeds broker size limit."},
                )
                return
            raw_body = (
                await asyncio.wait_for(reader.readexactly(content_length), timeout=10.0)
                if content_length > 0
                else b""
            )

            status_code, resp_body = await self._service.handle_request(
                method=method,
                path=path,
                headers=headers,
                raw_body=raw_body,
            )
            await self._write_json(writer, status_code, resp_body)
        except Exception:
            logger.debug("Broker HTTP client connection closed or errored", exc_info=True)
        finally:
            writer.close()
            await writer.wait_closed()

    @staticmethod
    async def _write_json(
        writer: asyncio.StreamWriter,
        status_code: int,
        body: dict[str, Any],
    ) -> None:
        payload = json.dumps(body).encode("utf-8")
        reason = {
            200: "OK",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            413: "Payload Too Large",
            429: "Too Many Requests",
            502: "Bad Gateway",
            504: "Gateway Timeout",
        }.get(status_code, "Error")
        head = (
            f"HTTP/1.1 {status_code} {reason}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        writer.write(head + payload)
        await writer.drain()


class ExecutionBrokerUdsServer:
    """Per-execution Unix-domain-socket HTTP server for isolated container-to-broker transport.

    Security properties:
    - Zero host TCP listener and zero LAN exposure.
    - Socket lives strictly at `<socket_dir>/<execution_id>/broker.sock` (`0660`), mounted
      only into that single execution's container (works inside `--internal` containers
      without `--network=host` or Docker socket).
    - Every HTTP request is bound to `execution_id`, rejecting credentials minted for any
      other execution even if leaked.
    """

    def __init__(
        self,
        *,
        service: BrokerRuntimeService,
        execution_id: str,
        socket_dir: Path,
    ) -> None:
        try:
            parsed = UUID(execution_id)
        except ValueError as exc:
            raise ValidationAppError("Broker UDS execution_id must be canonical UUID.") from exc
        if str(parsed) != execution_id:
            raise ValidationAppError("Broker UDS execution_id must be lowercase UUID.")
        self._service = service
        self._execution_id = execution_id
        candidate = socket_dir.resolve() / execution_id / "broker.sock"
        if len(str(candidate).encode("utf-8")) > 96:
            runtime_root = Path(tempfile.gettempdir()) / f"cs-{os.getuid()}" / "bk"
            ensure_private_dir(runtime_root.parent)
            ensure_private_dir(runtime_root)
            candidate = runtime_root / execution_id[:16] / "b.sock"
        self._socket_path = candidate
        self._server: asyncio.Server | None = None
        self._prebound = False
        self._connections = ConnectionTracker()

    @property
    def socket_path(self) -> Path:
        return self._socket_path

    async def start(self) -> Path:
        ensure_private_dir(self._socket_path.parent)
        if self._socket_path.exists():
            self._socket_path.unlink()
        self._server = await asyncio.start_unix_server(
            self._handle_client,
            path=str(self._socket_path),
        )
        os.chmod(self._socket_path, 0o660)
        return self._socket_path

    async def serve_on(self, sock: socket.socket) -> None:
        """Listen on a socket someone else bound (the runtime-directory entry, ADR-020 §24.2).

        The caller owns the path and its ownership; this server never unlinks it itself, and the
        reaper removes whatever is left (the event loop may already have removed a closed socket).
        """
        if self._server is not None:
            raise ValidationAppError("Broker UDS server is already serving.")
        self._prebound = True
        self._server = await asyncio.start_unix_server(self._handle_client, sock=sock)

    def revoke(self) -> None:
        """Revoke leases and abort in-flight requests (including upstream calls)."""
        self._service.revoke_execution(self._execution_id)
        self._connections.abort_all()

    async def stop(self) -> None:
        self.revoke()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._prebound:
            return
        if self._socket_path.exists():
            self._socket_path.unlink(missing_ok=True)
        parent = self._socket_path.parent
        if parent.exists() and not any(parent.iterdir()):
            parent.rmdir()

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._connections.register(writer)
        try:
            req_line_b = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not req_line_b:
                return
            req_line = req_line_b.decode("latin-1").strip()
            parts = req_line.split(" ", 2)
            if len(parts) != 3:
                await BrokerHttpServer._write_json(writer, 400, {"error": "bad_request"})
                return
            method, path, _ = parts

            headers: dict[str, str] = {}
            for _ in range(64):
                line_b = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not line_b or line_b in (b"\r\n", b"\n"):
                    break
                line = line_b.decode("latin-1").strip()
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            content_length = int(headers.get("Content-Length", headers.get("content-length", "0")))
            if content_length < 0 or content_length > MAX_BROKER_REQUEST_BYTES + 1024:
                await BrokerHttpServer._write_json(
                    writer,
                    413,
                    {"error": "payload_too_large", "detail": "Request exceeds broker size limit."},
                )
                return
            raw_body = (
                await asyncio.wait_for(reader.readexactly(content_length), timeout=10.0)
                if content_length > 0
                else b""
            )

            status_code, resp_body = await self._service.handle_request(
                method=method,
                path=path,
                headers=headers,
                raw_body=raw_body,
                bound_execution_id=self._execution_id,
            )
            await BrokerHttpServer._write_json(writer, status_code, resp_body)
        except Exception:
            logger.debug("Broker UDS client connection closed or errored", exc_info=True)
        finally:
            writer.close()
            await writer.wait_closed()
