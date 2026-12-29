"""FastAPI application factory and lifespan management."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import socket
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.request_guard import RequestGuard
from app.api.transport_guard import TransportGuard
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.database_guard import (
    DatabaseGuardError,
    require_prepared,
    sqlite_database_path,
)
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.transport import TransportConfigError, TransportMode, validate_tcp_mode
from app.db.session import DatabaseManager
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.services.control_service import ControlPlane
from app.services.engagement_policy.dns_resolver import DnspythonResolver, DNSResolverConfig
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_worker import LocalExecutionWorker
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.real_launch.config_file import load_real_launch_config
from app.services.real_launch.factory import FencedLaunchService, build_real_launch_service
from app.services.real_launch.gateway import GatewayRecord, RealLaunchGateway
from app.services.real_launch.handoff import NoPlanner, NoSupervisor, RealLaunchHandoff
from app.services.real_launch.heartbeat import GenerationSource, ReaperHeartbeat
from app.services.real_launch.llm_broker import build_llm_lifecycle
from app.services.real_launch.probe_install import install_http_probe
from app.services.real_launch.reconcile import RealRunReconciler
from app.services.real_launch.stop_port import RealPathRevoker, ReaperStopPort
from app.services.repository_analyzer.workspace import RepositoryWorkspaceManager
from app.services.runtime_factory import ContainerRuntimeFactory
from app.services.tool_library_service import ToolImportCoordinator
from app.services.work_guard import WorkRegistry

logger = logging.getLogger(__name__)

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9\-_]{1,64}$")


def create_app(
    *,
    settings: Settings | None = None,
    db_manager: DatabaseManager | None = None,
    enable_execution_worker: bool | None = None,
    activated_socket: socket.socket | None = None,
) -> FastAPI:
    """Create and configure a CyberSentinelAI FastAPI application instance.

    Raises `TransportConfigError` unless the selected transport can be secured.
    `activated_socket` is the validated listener that `app.serve` will serve on.
    """
    resolved_settings = settings if settings is not None else get_settings()
    configure_logging(resolved_settings.log_level)

    api_token = (
        resolved_settings.api_token.get_secret_value()
        if resolved_settings.api_token is not None
        else None
    )
    if resolved_settings.transport is TransportMode.SYSTEM_UNIX:
        if activated_socket is None:
            raise TransportConfigError(
                "Unix transport requires a systemd-provided socket; start with "
                "`python -m app.serve`."
            )
        if api_token is not None:
            raise TransportConfigError(
                "CYBERSENTINEL_API_TOKEN must not be set with the Unix transport."
            )
    else:
        if activated_socket is not None:
            raise TransportConfigError("A systemd socket cannot be used with the TCP transport.")
        validate_tcp_mode(
            api_token=api_token,
            backend_host=resolved_settings.backend_host,
            environ=os.environ,
        )

    # `env=testing` is restricted to temporary files by the settings themselves.
    # Anything else must have been locked and migrated by `app.serve`.
    if resolved_settings.env != "testing":
        require_prepared(resolved_settings.database_url)
    if db_manager is not None and sqlite_database_path(
        db_manager.database_url
    ) != sqlite_database_path(resolved_settings.database_url):
        raise DatabaseGuardError("The database manager and the settings name different databases.")

    owns_db_manager = db_manager is None
    resolved_db_manager = (
        db_manager if db_manager is not None else DatabaseManager.from_settings(resolved_settings)
    )
    should_run_worker = (
        enable_execution_worker
        if enable_execution_worker is not None
        else (resolved_settings.env != "testing")
    )

    tool_llm_broker = ToolLLMBroker()
    real_service: FencedLaunchService | None = None
    real_cfg = None
    if resolved_settings.real_launch_config is not None:
        # A configured but unusable file stops startup: a half-wired stop path must not run.
        real_cfg = load_real_launch_config(
            resolved_settings.real_launch_config, transport=resolved_settings.transport
        )
        real_service = build_real_launch_service(
            real_cfg,
            session_factory=resolved_db_manager.session_factory,
            llm=build_llm_lifecycle(
                resolved_settings, tool_llm_broker, resolved_db_manager.session_factory
            ),
        )

    async def _lookup_execution(execution_id: str) -> GatewayRecord | None:
        async with resolved_db_manager.session() as session:
            record = await SQLAlchemyExecutionRepository(session).get_visible_by_id(execution_id)
        if record is None:
            return None
        return GatewayRecord(execution_id, record.execution_class, record.status)

    generation = GenerationSource()
    heartbeat = (
        None
        if real_service is None
        else ReaperHeartbeat(real_service.reaper, generation, checkpoints=real_service.checkpoints)
    )
    control = ControlPlane(
        real_stop=(
            None
            if real_service is None
            else ReaperStopPort(real_service.reaper, generation=generation)
        ),
        real_paths=(
            None if real_service is None else RealPathRevoker(real_service.egress, real_service.llm)
        ),
        db_manager=resolved_db_manager,
        registry=WorkRegistry(),
        coordinator=ToolImportCoordinator(),
        broker=tool_llm_broker,
        session_required=resolved_settings.session_enforced,
        session_ttl_seconds=resolved_settings.session_ttl_seconds,
    )
    # ADR-020 §36: with a real-launch configuration the rootless daemon identity comes from the
    # broker (signed), never from the backend's own socket.
    real_identity = (
        None
        if real_service is None or real_service.daemon_identity is None
        else real_service.daemon_identity.verify
    )
    runtime_factory = ContainerRuntimeFactory(
        resolved_settings.container_runtime, rootless_identity=real_identity
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting CyberSentinelAI backend",
            extra={"config": resolved_settings.safe_summary()},
        )
        db_ok = False
        try:
            await resolved_db_manager.check_connection()
            db_ok = True
            logger.info("Database connection verified on startup")
        except Exception:
            # Do not destroy/recreate DB or crash startup if migrations have not
            # been applied yet; readiness endpoint reports live DB status.
            logger.warning(
                "Database connection check failed during startup",
                exc_info=True,
            )

        control_stop = asyncio.Event()
        control_task: asyncio.Task[None] | None = None
        if db_ok:
            try:
                await control.startup(
                    RepositoryWorkspaceManager(resolved_settings.work_dir / "tool_repos")
                    if should_run_worker
                    else None
                )
            except Exception:
                logger.warning(
                    "Control plane startup skipped (migrations may be pending)", exc_info=True
                )
        worker: LocalExecutionWorker | None = None
        worker_task: asyncio.Task[None] | None = None
        if should_run_worker and db_ok:
            worker = LocalExecutionWorker(
                db_manager=resolved_db_manager,
                runtime=runtime_factory.runtime(),
                runtime_kind=runtime_factory.selected,
                recovery_runtime_for=runtime_factory.runtime,
                evidence_store=LocalEvidenceStore(resolved_settings.work_dir / "evidence"),
                dns_client=DnspythonResolver(
                    config=DNSResolverConfig.from_settings(resolved_settings)
                ),
                broker=tool_llm_broker,
                work_dir=resolved_settings.work_dir,
                claim_gate=control.claim_allowed,
                real_daemon_identity=real_identity,
                authority=control.authority,
            )
            control_task = asyncio.create_task(
                control.run(control_stop), name="cybersentinel-control-plane"
            )
            try:
                reconciled = await worker.reconcile_interrupted_on_startup()
                if reconciled:
                    logger.info("Reconciled %d interrupted execution(s) on startup", reconciled)
            except Exception:
                logger.warning(
                    "Startup execution reconciliation skipped (migrations may be pending)",
                    exc_info=True,
                )
            worker_task = asyncio.create_task(
                worker.run_forever(),
                name="cybersentinel-execution-worker",
            )
            application.state.execution_worker = worker
            logger.info("Local execution worker started (concurrency=1)")

        heartbeat_stop = asyncio.Event()
        heartbeat_task: asyncio.Task[None] | None = None
        if heartbeat is not None:
            heartbeat_task = asyncio.create_task(
                heartbeat.run(heartbeat_stop), name="cybersentinel-reaper-heartbeat"
            )

        reconcile_stop = asyncio.Event()
        reconcile_task: asyncio.Task[None] | None = None
        if real_service is not None and real_service.attester is not None:
            reconciler = RealRunReconciler(
                resolved_db_manager.session_factory, real_service.reaper, real_service.attester
            )
            reconcile_task = asyncio.create_task(
                reconciler.run(reconcile_stop, lambda: heartbeat is not None and heartbeat.healthy),
                name="cybersentinel-real-reconcile",
            )

        yield

        reconcile_stop.set()
        if reconcile_task is not None:
            await reconcile_task
        # No goodbye is sent: a reaper that stops hearing from the backend cleans up on its own.
        supervisor = getattr(application.state, "real_run_supervisor", None)
        if supervisor is not None:
            supervisor.cancel_all()  # a stopped backend watches nothing; the lapse cleans up
        egress = None if real_service is None else real_service.egress
        if egress is not None:
            await egress.close_all()  # nothing may keep listening for a stopped backend
        llm_path = None if real_service is None else real_service.llm
        if llm_path is not None:
            await llm_path.close_all()  # every lease revoked, every broker socket stopped
        heartbeat_stop.set()
        if heartbeat_task is not None:
            await heartbeat_task
        control_stop.set()
        if control_task is not None:
            await control_task
        control.registry.cancel_all()
        control.coordinator.cancel_all()
        await control.registry.drain(5.0)

        if worker is not None and worker_task is not None:
            worker.stop()
            try:
                await asyncio.wait_for(worker_task, timeout=5.0)
            except TimeoutError:
                worker_task.cancel()
                with suppress(asyncio.CancelledError):
                    await worker_task
            logger.info("Local execution worker stopped")

        if owns_db_manager:
            await resolved_db_manager.dispose()
        logger.info("CyberSentinelAI backend stopped")

    enable_docs = resolved_settings.env != "production"
    app = FastAPI(
        title=f"{resolved_settings.app_name} API",
        version=__version__,
        docs_url="/docs" if enable_docs else None,
        redoc_url="/redoc" if enable_docs else None,
        openapi_url="/openapi.json" if enable_docs else None,
        lifespan=lifespan,
    )

    app.state.settings = resolved_settings
    app.state.db_manager = resolved_db_manager
    app.state.control = control
    handoffs: list[RealLaunchHandoff] = []

    def _handoff() -> RealLaunchHandoff | None:
        """Built on first use from the running worker; the planner and supervisor are seams that
        reviewed adapter code sets on ``app.state`` (default: none, so nothing is launched)."""
        worker = getattr(app.state, "execution_worker", None)
        if real_service is None or worker is None:
            return None
        if not handoffs:
            handoffs.append(
                RealLaunchHandoff(
                    steps=worker,
                    service=real_service,
                    planner=getattr(app.state, "real_launch_planner", NoPlanner()),
                    supervisor=getattr(app.state, "real_run_supervisor", NoSupervisor()),
                    session_factory=resolved_db_manager.session_factory,
                    adapter_registry=ExecutionAdapterRegistry.default(),
                    authority=control.authority,
                )
            )
        return handoffs[0]

    # Opt-in: only with an ``http_probe`` section. Otherwise neither seam is set and the hand-off
    # refuses with real_adapter_planner_missing / real_supervisor_missing.
    install_http_probe(
        app.state,
        None if real_cfg is None else real_cfg.http_probe,
        service=real_service,
        sessions=resolved_db_manager.session_factory,
        worker=lambda: app.state.execution_worker,
    )
    app.state.real_launch_heartbeat = heartbeat
    app.state.real_launch_gateway = RealLaunchGateway(
        real_service is not None,
        _lookup_execution,
        handoff=_handoff,
        heartbeat_healthy=lambda: heartbeat is not None and heartbeat.healthy,
    )
    app.state.work_registry = control.registry
    app.state.tool_import_coordinator = control.coordinator
    app.state.tool_llm_broker = tool_llm_broker
    app.state.runtime_factory = runtime_factory

    # Innermost: runs only for requests the transport guard has accepted.
    app.add_middleware(RequestGuard, control=control, db_manager=resolved_db_manager)
    # Added first so it runs inside CORS (preflights) and the request-ID middleware.
    app.add_middleware(TransportGuard, mode=resolved_settings.transport, api_token=api_token)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Request-ID",
            "Idempotency-Key",
            "X-Request-Expires-At",
        ],
    )

    @app.middleware("http")
    async def attach_request_id(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        incoming = request.headers.get("X-Request-ID", "").strip()
        request_id = incoming if _SAFE_REQUEST_ID_RE.match(incoming) else str(uuid4())
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    register_exception_handlers(app)
    app.include_router(api_v1_router)

    return app
