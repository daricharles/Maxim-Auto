"""The only server entry point, for both transports (ADR-015, ADR-016).

    python -m app.serve

`development_tcp` binds a loopback listener itself. `system_unix` takes the socket
passed by systemd and never binds one. In both, the database is locked, backed up
and migrated before anything is served. Docker daemon availability is not checked
here: it is reported separately and does not block readiness.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

import uvicorn
from alembic import command
from alembic.config import Config
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.database_guard import (
    DatabaseGuardError,
    DatabaseInUseError,
    acquire_database_lock,
    mark_prepared,
    require_no_foreign_holders,
)
from app.core.logging import configure_logging
from app.core.transport import (
    TransportConfigError,
    TransportMode,
    bind_loopback,
    take_activation_socket,
    validate_tcp_mode,
)
from app.main import create_app

logger = logging.getLogger(__name__)

BACKEND_ROOT = Path(__file__).resolve().parent.parent

# sysexits.h values, so a supervisor can tell the causes apart.
EXIT_DATABASE_IN_USE = 75
EXIT_DATABASE_UNSAFE = 76
EXIT_CONFIGURATION = 78
GRACEFUL_SHUTDOWN_SECONDS = 10


def prepare_database(settings: Settings) -> None:
    """Own the database for the life of the process, then migrate it."""
    path = acquire_database_lock(settings.database_url)
    if path is not None:
        require_no_foreign_holders(path)
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "migrations"))
    config.attributes["database_url"] = settings.database_url
    config.attributes["skip_logging_config"] = True
    command.upgrade(config, "head")
    mark_prepared(settings.database_url)


def _describe(error: ValidationError) -> str:
    """Field names only, because rejected values may be secrets; paths are explained."""
    described = {}
    for item in error.errors():
        field = str(item["loc"][0]) if item["loc"] else "settings"
        explain = field in ("database_url", "work_dir")
        described[field] = f"{field} ({item['msg']})" if explain else field
    return ", ".join(described[field] for field in sorted(described))


def _fail(code: int, reason: object) -> None:
    print(f"CyberSentinelAI backend refused to start: {reason}", file=sys.stderr)
    sys.exit(code)


def main() -> None:
    try:
        settings = get_settings()
        configure_logging(settings.log_level)
        if settings.transport is TransportMode.SYSTEM_UNIX:
            listener = take_activation_socket(os.environ)
            activated = listener
        else:
            token = settings.api_token.get_secret_value() if settings.api_token else None
            validate_tcp_mode(
                api_token=token, backend_host=settings.backend_host, environ=os.environ
            )
            listener = bind_loopback(settings.backend_host, settings.backend_port)
            activated = None
        prepare_database(settings)
        app = create_app(settings=settings, activated_socket=activated)
    except TransportConfigError as exc:
        _fail(EXIT_CONFIGURATION, exc)
    except ValidationError as exc:
        _fail(EXIT_CONFIGURATION, f"invalid settings: {_describe(exc)}")
    except DatabaseInUseError as exc:
        _fail(EXIT_DATABASE_IN_USE, exc)
    except DatabaseGuardError as exc:
        _fail(EXIT_DATABASE_UNSAFE, exc)
    except Exception as exc:
        logger.exception("Database migration failed")
        _fail(EXIT_DATABASE_UNSAFE, f"database migration failed ({type(exc).__name__})")
    # asyncio loop: passing an inherited AF_UNIX socket is verified with it.
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            loop="asyncio",
            proxy_headers=False,
            server_header=False,
            timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_SECONDS,
        )
    )
    server.run(sockets=[listener])


if __name__ == "__main__":
    main()
