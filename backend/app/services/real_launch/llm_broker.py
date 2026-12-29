"""The Tool LLM Broker's lifecycle for a ``real`` run (ADR-020 §24.2, ADR-009).

An adapter that declares ``requires_llm_broker`` reaches its model only through a backend-hosted,
per-execution broker server. This module owns that server's life around one execution, mirroring
the egress lifecycle (``egress.py``):

    reserve   before provisioning: resolve the provider, refuse an external provider without the
              engagement's data-sharing consent, prove the lease can be issued and revoked, then
              issue the one lease the run will hold (nothing listens yet)
    content   the protected ``llm.auth`` entry: the bearer token, written by the entry provisioner
    activate  just before the container starts: listen on the socket entry the provisioner bound
    teardown  revoke the lease, sever every connection, stop, close any socket that never listened

``teardown`` is idempotent and runs on every exit (a refused launch, a failed start, the end of the
run, a cancelled supervisor, process shutdown), and ``finish`` runs it before the credentials are
reported revoked. The provider and model come from the engagement and planner via ``LlmGrant``,
never from the tool or a model. Leases live in this process: a backend restart voids every one,
which is the intended fail-closed direction. This module decides no authorization.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.exceptions import AppError
from app.domain.llm import BrokerTokenLease, LLMProviderLocality, LLMProviderRecord
from app.repositories.environment_repository import SQLAlchemyLLMProviderRepository
from app.services.llm_manager.broker_runtime import (
    BrokerRuntimeService,
    ExecutionBrokerUdsServer,
    format_broker_bearer_token,
)
from app.services.llm_manager.claude_proxy_dispatcher import dispatcher_from_settings
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.real_launch.builder import LLM_AUTH, LLM_SOCKET, LlmGrant
from app.services.real_launch.content_source import ContentUnavailable
from app.services.real_launch.pipeline import LlmUnavailable

log = logging.getLogger(__name__)

ProviderLookup = Callable[[str], Awaitable[LLMProviderRecord | None]]
ConsentLookup = Callable[[str], Awaitable[bool]]


class SocketServer(Protocol):
    async def serve_on(self, sock: socket.socket) -> None: ...
    async def stop(self) -> None: ...
    def revoke(self) -> None: ...


ServerFactory = Callable[[str], SocketServer]


def _default_server(service: BrokerRuntimeService) -> ServerFactory:
    def make(execution_id: str) -> SocketServer:
        # ``socket_dir`` is only used to compute a path the pre-bound server never creates.
        return ExecutionBrokerUdsServer(
            service=service, execution_id=execution_id, socket_dir=Path("/nonexistent")
        )

    return make


@dataclass(slots=True)
class _Held:
    lease: BrokerTokenLease
    server: SocketServer


@dataclass(slots=True)
class LlmBrokerLifecycle:
    broker: ToolLLMBroker
    service: BrokerRuntimeService
    provider: ProviderLookup
    consent: ConsentLookup  # the engagement's ADR-005 data-sharing consent; unreadable means no
    tool_id: str = "real-tool"
    server_factory: ServerFactory | None = None
    _held: dict[str, _Held] = field(default_factory=dict)
    _take: Callable[[str, str], socket.socket | None] | None = None
    _release: Callable[[str], None] | None = None

    def attach(
        self,
        *,
        take_socket: Callable[[str, str], socket.socket | None],
        release: Callable[[str], None],
    ) -> None:
        """Connect the entry provisioner (it creates the sockets this lifecycle serves)."""
        self._take, self._release = take_socket, release

    @property
    def active(self) -> tuple[str, ...]:
        return tuple(self._held)

    async def reserve(self, execution_id: str, grant: LlmGrant) -> None:
        if execution_id in self._held:
            raise LlmUnavailable("llm_already_reserved")
        try:
            provider = await self.provider(grant.provider_id)
        except Exception as exc:
            log.exception("real_llm_provider_error")
            raise LlmUnavailable("llm_provider_error") from exc
        if provider is None or not provider.is_enabled:
            raise LlmUnavailable("llm_provider_unavailable")
        external = provider.locality is LLMProviderLocality.EXTERNAL_CLOUD
        try:
            consent = bool(await self.consent(execution_id)) if external else False
        except Exception as exc:
            log.exception("real_llm_consent_error")
            raise LlmUnavailable("llm_consent_error") from exc
        if external and not consent:
            raise LlmUnavailable("llm_external_consent_required")
        try:
            self._probe(
                execution_id, provider, grant, consent
            )  # issuable and revocable (live fact)
            lease = self.broker.issue_execution_token(
                execution_id=execution_id,
                tool_id=self.tool_id,
                provider=provider,
                model=grant.model,
                external_consent_granted=consent,
                ttl_seconds=grant.ttl_seconds,
                max_requests=grant.max_requests,
                max_tokens=grant.max_tokens,
            )
        except AppError as exc:
            log.warning("real_llm_lease_refused", extra={"reason": str(exc)[:120]})
            raise LlmUnavailable("llm_lease_refused") from exc
        factory = self.server_factory or _default_server(self.service)
        self._held[execution_id] = _Held(lease, factory(execution_id))

    def _probe(
        self, execution_id: str, provider: LLMProviderRecord, grant: LlmGrant, consent: bool
    ) -> None:
        """Issue, verify, revoke, verify the refusal: a broken revoke path denies the launch."""
        lease = self.broker.issue_execution_token(
            execution_id=execution_id,
            tool_id=self.tool_id,
            provider=provider,
            model=grant.model,
            external_consent_granted=consent,
            ttl_seconds=grant.ttl_seconds,
            max_requests=grant.max_requests,
            max_tokens=grant.max_tokens,
        )
        self.broker.verify_lease(
            token_id=lease.token_id,
            token_secret=lease.token_secret,
            expected_execution_id=execution_id,
        )
        self.broker.revoke_execution_tokens(execution_id)
        try:
            self.broker.verify_lease(
                token_id=lease.token_id,
                token_secret=lease.token_secret,
                expected_execution_id=execution_id,
            )
        except AppError:
            return
        raise LlmUnavailable("llm_revoke_not_effective")

    def content(self, execution_id: str, name: str) -> bytes:
        """The bytes of the ``llm.auth`` entry: the bearer token and a newline, nothing else."""
        held = self._held.get(execution_id)
        if held is None or name != LLM_AUTH:
            raise ContentUnavailable("content_absent")
        return format_broker_bearer_token(held.lease).encode("ascii") + b"\n"

    async def activate(self, execution_id: str) -> None:
        held = self._held.get(execution_id)
        if held is None or self._take is None:
            raise LlmUnavailable("llm_not_reserved")
        sock = self._take(execution_id, LLM_SOCKET)
        if sock is None:
            raise LlmUnavailable("llm_socket_missing")
        try:
            await held.server.serve_on(sock)
        except Exception as exc:
            sock.close()
            log.exception("real_llm_activation_failed")
            raise LlmUnavailable("llm_activation_failed") from exc

    async def teardown(self, execution_id: str) -> None:
        held = self._held.pop(execution_id, None)
        if self._release is not None:
            self._release(execution_id)  # a bound socket that never listened
        self.service.revoke_execution(execution_id)  # leases, then the upstream dispatcher's calls
        if held is None:
            return
        held.server.revoke()
        try:
            await asyncio.shield(held.server.stop())
        except Exception:
            log.exception("real_llm_stop_error")

    async def close_all(self) -> None:
        for execution_id in tuple(self._held):
            await self.teardown(execution_id)


def build_llm_lifecycle(
    settings: Settings,
    broker: ToolLLMBroker,
    session_factory: async_sessionmaker[AsyncSession],
) -> LlmBrokerLifecycle | None:
    """The production lifecycle, or ``None`` when no claude-proxy is configured (fail closed).

    ``None`` leaves the pipeline on its ``llm_not_configured`` refusal: a run that needs a model
    is denied, and nothing falls back to another provider. The engagement has no persisted
    data-sharing consent yet, so the consent lookup answers ``no`` and an external provider is
    refused; only a provider recorded as local can be served. A misconfigured proxy raises
    ``DispatcherConfigError`` and stops startup.
    """
    dispatcher = dispatcher_from_settings(settings)
    if dispatcher is None:
        return None

    async def provider(provider_id: str) -> LLMProviderRecord | None:
        async with session_factory() as session:
            return await SQLAlchemyLLMProviderRepository(session).get_by_id(provider_id)

    async def no_consent(_execution_id: str) -> bool:
        return False

    service = BrokerRuntimeService(broker=broker, dispatcher=dispatcher)
    return LlmBrokerLifecycle(broker=broker, service=service, provider=provider, consent=no_consent)
