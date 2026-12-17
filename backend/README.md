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
- `CYBERSENTINEL_DATABASE_URL` (default `sqlite+aiosqlite:///./data/cybersentinel.db`)
- `CYBERSENTINEL_API_TOKEN` (optional Bearer token; unset by default in local dev)
- `CYBERSENTINEL_CORS_ORIGINS` (explicit local origins; wildcard `*` is rejected)

---

## 4. Database Migrations (Alembic)

The backend does **not** call `Base.metadata.create_all()` on startup and never deletes or resets existing databases. Always manage schema changes with Alembic.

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
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Available Phase 1 endpoints:
- `GET /api/v1/health` — Liveness check
- `GET /api/v1/ready` — Readiness check (verifies live database connectivity)
- `GET /api/v1/audit/events` — Read-only paginated audit-event query
- `GET /api/v1/audit/events/{event_id}` — Read-only single audit-event lookup
- `GET /docs` — Swagger UI (enabled in `development` / `testing`, disabled in `production`)

---

## 6. Run Automated Tests

All tests use isolated temporary SQLite databases and never touch development data:

```bash
cd /home/destiny/Maxim-Auto/backend
pytest -v
```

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
