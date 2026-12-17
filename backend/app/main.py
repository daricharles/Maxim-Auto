"""FastAPI application factory and lifespan management."""

from __future__ import annotations

import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.db.session import DatabaseManager

logger = logging.getLogger(__name__)

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9\-_]{1,64}$")


def create_app(
    *,
    settings: Settings | None = None,
    db_manager: DatabaseManager | None = None,
) -> FastAPI:
    """Create and configure a CyberSentinelAI FastAPI application instance."""
    resolved_settings = settings if settings is not None else get_settings()
    configure_logging(resolved_settings.log_level)

    owns_db_manager = db_manager is None
    resolved_db_manager = (
        db_manager if db_manager is not None else DatabaseManager.from_settings(resolved_settings)
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting CyberSentinelAI backend",
            extra={"config": resolved_settings.safe_summary()},
        )
        try:
            await resolved_db_manager.check_connection()
            logger.info("Database connection verified on startup")
        except Exception:
            # Do not destroy/recreate DB or crash startup if migrations have not
            # been applied yet; readiness endpoint reports live DB status.
            logger.warning(
                "Database connection check failed during startup",
                exc_info=True,
            )

        yield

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

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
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


app = create_app()
