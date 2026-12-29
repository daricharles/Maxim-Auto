"""Backend-owned upstream dispatcher for the ``claude-proxy`` service (ADR-020 §24, Item 1).

The proxy is the repository's ``claude_proxy.py``. What it documents, and all this module relies on:

- ``POST /complete`` with a JSON body ``{"system_prompt", "user_prompt", "model"}``;
- success: HTTP 200 and ``{"message": <text>, "latency": <seconds>}``; failure: HTTP 500 and
  ``{"error": <text>}``;
- no authentication, no model discovery, no streaming, no token counts, and it retries a failed
  CLI call once after 20 s on its own (so this client never retries a request that reached it).

Rules this dispatcher enforces itself (deterministic code, not the model):

- configuration comes from the backend only (``ClaudeProxyConfig``); nothing here reads a tool,
  an engagement, an LLM answer or the sandbox;
- the proxy has no authentication, so a non-loopback URL is refused unless the operator sets
  ``allow_non_loopback`` explicitly; URLs with credentials, a query, a fragment or a path other
  than empty or ``/`` are refused; redirects are never followed and environment proxies are
  ignored;
- the outgoing text is redacted again here (the broker already redacts; redaction is idempotent)
  and the response is redacted before it goes back to the tool;
- every limit is bounded: total deadline, outgoing prompt size, response size, and at most
  ``max_retries`` retries, only for a failed connect (nothing was sent, so nothing is repeated);
- fail closed: any other status, a non-JSON or oversize body, a missing or empty ``message``, or an
  unexpected shape is an error; there is no second provider or model, and a request for another
  provider id than the configured one is refused;
- the proxy returns no model name, so the recorded ``provider_model`` is the model that was asked
  for; token counts are estimates (4 characters per token), not provider figures;
- ``revoke_execution`` cancels the execution's in-flight requests and refuses later ones, so the
  teardown that revokes the lease also ends the upstream call.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from app.core.config import Settings
from app.services.llm_manager.broker_runtime import BrokerUpstreamRequest, BrokerUpstreamResponse
from app.services.llm_manager.secret_store import redact_secrets

logger = logging.getLogger(__name__)

COMPLETE_PATH = "/complete"
CHARS_PER_TOKEN = 4
MAX_TIMEOUT_SECONDS = 55.0  # below the broker's own 60 s ceiling
MAX_RETRIES = 2
MAX_PROMPT_CHARS = 128 * 1024
MAX_RESPONSE_BYTES_CEILING = 1024 * 1024


class DispatcherConfigError(ValueError):
    """The proxy configuration is not acceptable; nothing is dispatched."""


class DispatcherError(Exception):
    """A dispatch failed; ``code`` is a fixed, secret-free reason."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class DispatchTimeout(DispatcherError, TimeoutError):
    """The deadline passed; a ``TimeoutError`` so the broker answers 504."""

    def __init__(self) -> None:
        super().__init__("upstream_timeout")


class DispatchRevoked(DispatcherError):
    """The execution was revoked before or during the call."""

    def __init__(self) -> None:
        super().__init__("execution_revoked")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class ClaudeProxyConfig:
    """Backend configuration for the claude-proxy dispatcher (never frontend, never a tool)."""

    base_url: str
    provider_id: str
    timeout_seconds: float = 45.0
    max_response_bytes: int = 256 * 1024
    max_retries: int = 1
    retry_backoff_seconds: float = 0.5
    allow_non_loopback: bool = False

    def __post_init__(self) -> None:
        if not self.provider_id.strip():
            raise DispatcherConfigError("provider_id_required")
        if not 0 < self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise DispatcherConfigError("timeout_out_of_range")
        if not 0 < self.max_response_bytes <= MAX_RESPONSE_BYTES_CEILING:
            raise DispatcherConfigError("response_limit_out_of_range")
        if not 0 <= self.max_retries <= MAX_RETRIES:
            raise DispatcherConfigError("retries_out_of_range")
        if not 0 <= self.retry_backoff_seconds <= 5.0:
            raise DispatcherConfigError("backoff_out_of_range")
        parts = urlsplit(self.base_url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise DispatcherConfigError("url_scheme_or_host_invalid")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise DispatcherConfigError("url_must_not_carry_credentials_query_or_fragment")
        if parts.path not in {"", "/"}:
            raise DispatcherConfigError("url_path_must_be_empty")
        try:
            _ = parts.port
        except ValueError as exc:
            raise DispatcherConfigError("url_port_invalid") from exc
        if not self.allow_non_loopback and not _is_loopback(parts.hostname):
            raise DispatcherConfigError("non_loopback_proxy_not_allowed")

    @property
    def endpoint(self) -> str:
        return self.base_url.rstrip("/") + COMPLETE_PATH


def _render(messages: tuple[dict[str, str], ...], extra: tuple[str, ...]) -> tuple[str, str]:
    """Fold chat messages into the proxy's single system and user prompt (redacted)."""
    system: list[str] = []
    turns: list[str] = []
    for m in messages:
        text = redact_secrets(m["content"], extra_secrets=extra)
        if m["role"] == "system":
            system.append(text)
        else:
            turns.append(f"{m['role']}: {text}")
    return "\n\n".join(system), "\n\n".join(turns)


class ClaudeProxyDispatcher:
    """Implements ``BrokerUpstreamDispatcher`` against the claude-proxy ``/complete`` route."""

    def __init__(
        self,
        config: ClaudeProxyConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self._config = config
        self._transport = transport
        self._sleep: Callable[[float], Awaitable[None]] = sleep or asyncio.sleep
        self._revoked: set[str] = set()
        self._inflight: dict[str, set[asyncio.Task[BrokerUpstreamResponse]]] = {}

    @property
    def config(self) -> ClaudeProxyConfig:
        return self._config

    def revoke_execution(self, execution_id: str) -> int:
        """Refuse this execution from now on and cancel its calls; returns how many."""
        self._revoked.add(execution_id)
        tasks = self._inflight.pop(execution_id, set())
        for task in tasks:
            task.cancel()
        return len(tasks)

    async def complete(self, request: BrokerUpstreamRequest) -> BrokerUpstreamResponse:
        if request.execution_id in self._revoked:
            raise DispatchRevoked
        if request.provider_id != self._config.provider_id:
            raise DispatcherError("provider_mismatch")  # no silent provider switch
        task = asyncio.ensure_future(self._call(request))
        self._inflight.setdefault(request.execution_id, set()).add(task)
        try:
            return await task
        except asyncio.CancelledError:
            if request.execution_id in self._revoked and not _caller_cancelled():
                raise DispatchRevoked from None
            raise
        finally:
            self._inflight.get(request.execution_id, set()).discard(task)

    async def _call(self, request: BrokerUpstreamRequest) -> BrokerUpstreamResponse:
        system_prompt, user_prompt = _render(request.messages, ())
        if len(system_prompt) + len(user_prompt) > MAX_PROMPT_CHARS:
            raise DispatcherError("prompt_too_large")
        body = {"system_prompt": system_prompt, "user_prompt": user_prompt, "model": request.model}
        deadline = time.monotonic() + self._config.timeout_seconds
        attempt = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DispatchTimeout
            try:
                async with asyncio.timeout(remaining):
                    payload = await self._post(body, remaining)
                break
            except httpx.ConnectError:
                attempt += 1
                if attempt > self._config.max_retries:
                    raise DispatcherError("upstream_unreachable") from None
                await self._sleep(min(self._config.retry_backoff_seconds * attempt, 5.0))
            except (httpx.TimeoutException, TimeoutError):
                raise DispatchTimeout from None
            except httpx.HTTPError:
                raise DispatcherError("upstream_transport_error") from None
        content = redact_secrets(payload, extra_secrets=())
        return BrokerUpstreamResponse(
            content=content,
            prompt_tokens=max(1, (len(system_prompt) + len(user_prompt)) // CHARS_PER_TOKEN),
            completion_tokens=max(1, len(content) // CHARS_PER_TOKEN),
            provider_model=request.model,
        )

    async def _post(self, body: dict[str, str], budget_seconds: float) -> str:
        limit = self._config.max_response_bytes
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(budget_seconds),
            follow_redirects=False,
            trust_env=False,
        ) as client:
            async with client.stream("POST", self._config.endpoint, json=body) as resp:
                if resp.status_code != 200:
                    raise DispatcherError(f"upstream_status_{resp.status_code}")
                declared = resp.headers.get("content-length")
                if declared is not None and (not declared.isdigit() or int(declared) > limit):
                    raise DispatcherError("response_too_large")
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > limit:
                        raise DispatcherError("response_too_large")
                    chunks.append(chunk)
        try:
            data = json.loads(b"".join(chunks))
        except (ValueError, UnicodeDecodeError):
            raise DispatcherError("response_malformed") from None
        if not isinstance(data, dict) or "error" in data:
            raise DispatcherError("response_malformed")
        message = data.get("message")
        if not isinstance(message, str) or not message.strip():
            raise DispatcherError("response_malformed")
        return message.strip()


def _caller_cancelled() -> bool:
    task = asyncio.current_task()
    return bool(task is not None and task.cancelling() > 0)


def dispatcher_from_settings(settings: Settings) -> ClaudeProxyDispatcher | None:
    """Build the dispatcher from backend settings; ``None`` when no proxy is configured."""
    if settings.llm_proxy_url is None:
        return None
    return ClaudeProxyDispatcher(
        ClaudeProxyConfig(
            base_url=settings.llm_proxy_url,
            provider_id=settings.llm_proxy_provider_id or "",
            timeout_seconds=settings.llm_proxy_timeout_seconds,
            max_response_bytes=settings.llm_proxy_max_response_bytes,
            max_retries=settings.llm_proxy_max_retries,
            allow_non_loopback=settings.llm_proxy_allow_non_loopback,
        )
    )
