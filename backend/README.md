# CyberSentinelAI Backend (Phase 1 Foundation)

Local-first FastAPI backend foundation using Python 3.14.4, Pydantic v2, SQLAlchemy 2.x, SQLite (WAL mode), and Alembic migrations.

---

## Prerequisites

- **Python 3.14.4** (`python3 --version` must report `Python 3.14.4`; `pyproject.toml` sets `requires-python = ">=3.13"`).
- Dedicated virtual environment at `backend/.venv/` (never install backend dependencies globally).

---

## 1. Create and Activate the Virtual Environment

From the repository root (`/home/destiny/Maxim-Auto`):

```bash
cd /home/destiny/Maxim-Auto

python3 --version
# Expected: Python 3.14.4

python3 -m venv backend/.venv
source backend/.venv/bin/activate
```

---

## 2. Install Backend and Development Dependencies

With `backend/.venv` activated:

```bash
pip install -e "./backend[dev]"
```

---

## 3. Configure Local Environment (Optional)

Copy `.env.example` to `.env` in the repository root if you want to override defaults. Missing optional external services (Docker, LLM providers) do **not** prevent the backend from starting.

```bash
cp .env.example .env
```

Key environment variables:
- `CYBERSENTINEL_ENV` (`development` | `testing` | `production`, default `development`)
- `CYBERSENTINEL_LOG_LEVEL` (`DEBUG` | `INFO` | `WARNING` | `ERROR` | `CRITICAL`, default `INFO`)
- `CYBERSENTINEL_BACKEND_HOST` (default `127.0.0.1` — loopback only)
- `CYBERSENTINEL_BACKEND_PORT` (default `8000`)
- `CYBERSENTINEL_DATABASE_URL` (**required**; a SQLite path must be absolute, without `file:` or query options)
- `CYBERSENTINEL_WORK_DIR` (**required**; absolute path)
- `CYBERSENTINEL_API_TOKEN` (required Bearer token with the TCP transport)
- `CYBERSENTINEL_CORS_ORIGINS` (explicit local origins; wildcard `*` is rejected)

---

## 4. Database Migrations (Alembic)

The backend does **not** call `Base.metadata.create_all()` on startup and never deletes or resets existing databases. Always manage schema changes with Alembic.

The commands below, and `python -m app.serve`, need both storage variables. For example:

```bash
export CYBERSENTINEL_DATABASE_URL="sqlite+aiosqlite:////home/destiny/Maxim-Auto/backend/data/cybersentinel.db"
export CYBERSENTINEL_WORK_DIR="/home/destiny/Maxim-Auto/backend/data/work"
```

`alembic current` only reads. Any command that changes a database holding data first writes a
verified backup to `backups/` beside it. A downgrade is refused while the emergency stop is latched
or executions, cleanup or interrupted work are unresolved; there is no way to force it (ADR-016).

### Apply all migrations

```bash
cd /home/destiny/Maxim-Auto/backend
alembic upgrade head
```

### Check current migration revision

```bash
cd /home/destiny/Maxim-Auto/backend
alembic current
```

### Create a new migration (future phases)

```bash
cd /home/destiny/Maxim-Auto/backend
alembic revision --autogenerate -m "describe_change"
```

Review every generated migration file before applying it.

Alembic takes the same lock as the backend, so these commands are refused while a backend is using
the database (ADR-016).

### Roll back one migration

```bash
cd /home/destiny/Maxim-Auto/backend
alembic downgrade -1
```

---

## 5. Start the FastAPI Development Server

Bind strictly to loopback (`127.0.0.1`):

```bash
cd /home/destiny/Maxim-Auto/backend
# Refuses to start without a token; send it as `Authorization: Bearer <token>`.
export CYBERSENTINEL_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python -m app.serve   # locks the database, backs up if needed, migrates, then serves
```

Available Phase 1 endpoints:
- `GET /api/v1/health` — Liveness check
- `GET /api/v1/ready` — Readiness check (verifies live database connectivity)
- `GET /api/v1/audit/events` — Read-only paginated audit-event query
- `GET /api/v1/audit/events/{event_id}` — Read-only single audit-event lookup
- `GET /docs` — Swagger UI (enabled in `development` / `testing`, disabled in `production`)

---

## 6. Run Automated Tests

`scripts/run_tests.sh` is the **required** entry point for running project tests. Run both the
backend pytest suite and the Rust/Cargo tests through it, never directly. It needs `bwrap`. The
tests use temporary SQLite databases, and the wrapper hides the real ones:

```bash
cd /home/destiny/Maxim-Auto
scripts/run_tests.sh --chdir backend .venv/bin/python -m pytest -v
scripts/run_tests.sh --chdir src-tauri cargo test   # starts a real backend on temporary data
```

- Direct `pytest` is refused by the guard in `backend/tests/conftest.py`, but
  `pytest --noconftest` bypasses it.
- Direct `cargo test` bypasses the wrapper and nothing refuses it.
- The wrapper protects only its listed data directories (`backend/data`, `data`, the desktop
  application data directory and `/var/lib/cybersentinel`), and only those that exist when it
  starts. It is not a general filesystem or network sandbox.
- `CYBERSENTINEL_TEST_NO_DOCKER=1` hides the rootful (`/run/docker.sock`) and per-user rootless
  Docker sockets behind `/dev/null`. The paths still exist, so a check for path existence alone
  stays true; test for an actual Unix socket.

---

## 7. Run Linting and Type Checking

### Ruff (lint + format check)

```bash
cd /home/destiny/Maxim-Auto/backend
ruff check .
ruff format --check .
```

### Mypy (strict static type checking)

```bash
cd /home/destiny/Maxim-Auto/backend
mypy app tests
```
