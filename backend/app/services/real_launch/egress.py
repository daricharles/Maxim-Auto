"""The backend egress proxy's lifecycle for a ``real`` run (ADR-020 §7.3, §22.12).

An ``internal_only`` run reaches its one pinned target only through the backend-hosted egress proxy
(``services/egress_proxy.py``). This module owns that proxy's life around one execution:

    reserve   before provisioning: build the target scope from the plan's pinned destination, check
              it against the address policy and the engagement's private-target opt-in, and create
              the proxy object (it holds the per-execution credential, nothing listens yet)
    content   the protected ``egress.auth`` entry: the credential, written by the entry provisioner
    activate  just before the container starts: listen on the socket entry the provisioner bound
    teardown  revoke, sever every connection, stop, and close any socket that never listened

``teardown`` is idempotent and runs on every exit: a refused launch, a failed start, the end of the
run, a cancelled supervisor and process shutdown. The destination is the pinned ``ip:port`` of the
plan and nothing else; the scope's address policy refuses loopback, link-local, metadata and (unless
the engagement allows private targets) private addresses. This module decides no authorization: the
engagement policy and the fence decided before it ran, and it never widens a scope.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.exceptions import ValidationAppError
from app.db.models.engagement import EngagementModel
from app.db.models.execution import AssessmentExecutionModel
from app.services.egress_proxy import ExecutionEgressProxy, TargetEgressScope
from app.services.real_launch.builder import EGRESS_AUTH, EGRESS_SOCKET, EgressPins
from app.services.real_launch.content_source import ContentUnavailable
from app.services.real_launch.pipeline import EgressUnavailable

log = logging.getLogger(__name__)

AllowPrivate = Callable[[str], Awaitable[bool]]
ProxyFactory = Callable[[TargetEgressScope], ExecutionEgressProxy]


def db_allow_private(sessions: async_sessionmaker[AsyncSession]) -> AllowPrivate:
    """The engagement's own ``allow_private_targets`` for this execution; unreadable means no."""

    async def allow(execution_id: str) -> bool:
        async with sessions() as session:
            execution = await session.get(AssessmentExecutionModel, execution_id)
            if execution is None:
                return False
            engagement = await session.get(EngagementModel, execution.engagement_id)
        return bool(engagement is not None and engagement.allow_private_targets is True)

    return allow


def _prebound_proxy(scope: TargetEgressScope) -> ExecutionEgressProxy:
    return ExecutionEgressProxy(scope=scope, socket_dir=None)


@dataclass(slots=True)
class EgressLifecycle:
    allow_private: AllowPrivate
    proxy_factory: ProxyFactory = _prebound_proxy
    _proxies: dict[str, ExecutionEgressProxy] = field(default_factory=dict)
    _take: Callable[[str], dict[str, socket.socket]] | None = None
    _release: Callable[[str], None] | None = None

    def attach(
        self,
        *,
        take_sockets: Callable[[str], dict[str, socket.socket]],
        release: Callable[[str], None],
    ) -> None:
        """Connect the entry provisioner (it creates the sockets this lifecycle serves)."""
        self._take, self._release = take_sockets, release

    @property
    def active(self) -> tuple[str, ...]:
        return tuple(self._proxies)

    async def reserve(self, execution_id: str, pins: EgressPins) -> None:
        if execution_id in self._proxies:
            raise EgressUnavailable("egress_already_reserved")
        try:
            scope = TargetEgressScope(
                execution_id=execution_id,
                allowed_hostnames=(),
                pinned_ips=(pins.ip,),
                allowed_ports=(pins.port,),
                allow_private_targets=await self.allow_private(execution_id),
            )
        except ValidationAppError as exc:
            log.warning("real_egress_scope_refused", extra={"reason": str(exc)[:120]})
            raise EgressUnavailable("egress_scope_refused") from exc
        except Exception as exc:
            log.exception("real_egress_scope_error")
            raise EgressUnavailable("egress_scope_error") from exc
        if scope.pinned_ips != (pins.ip,):  # the address policy normalised it to something else
            raise EgressUnavailable("egress_scope_refused")
        self._proxies[execution_id] = self.proxy_factory(scope)

    def content(self, execution_id: str, name: str) -> bytes:
        """The bytes of the ``egress.auth`` entry: the credential and a newline, nothing else."""
        proxy = self._proxies.get(execution_id)
        if proxy is None or name != EGRESS_AUTH:
            raise ContentUnavailable("content_absent")
        return proxy.proxy_auth_token.encode("ascii") + b"\n"

    async def activate(self, execution_id: str) -> None:
        proxy = self._proxies.get(execution_id)
        if proxy is None or self._take is None:
            raise EgressUnavailable("egress_not_reserved")
        sock = self._take(execution_id).get(EGRESS_SOCKET)
        if sock is None:
            raise EgressUnavailable("egress_socket_missing")
        try:
            await proxy.serve_on(sock)
        except Exception as exc:
            sock.close()
            log.exception("real_egress_activation_failed")
            raise EgressUnavailable("egress_activation_failed") from exc

    async def teardown(self, execution_id: str) -> None:
        proxy = self._proxies.pop(execution_id, None)
        if self._release is not None:
            self._release(execution_id)  # a bound socket that never listened
        if proxy is None:
            return
        proxy.revoke()
        try:
            await asyncio.shield(proxy.stop())
        except Exception:
            log.exception("real_egress_stop_error")

    async def close_all(self) -> None:
        for execution_id in tuple(self._proxies):
            await self.teardown(execution_id)
