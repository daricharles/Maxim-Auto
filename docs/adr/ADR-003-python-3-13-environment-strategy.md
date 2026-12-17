# ADR-003: Python 3.13 Environment Strategy

**Status:** Accepted (with Phase 0 Host Compatibility Addendum)  
**Date:** 2026-12-17  

## Context

The initial architectural baseline selected **Python 3.13** in a dedicated virtual environment to balance modern Python features with mature prebuilt native wheel availability for FastAPI, Pydantic v2, SQLAlchemy, Alembic, and tooling.

During Phase 0 host verification on **Ubuntu 26.04.1 LTS (Resolute Raccoon)**, we established three verified facts:

1. `python3.13` is **not installed** on the host (`python3.13: command not found`) and is **not available** in Ubuntu 26.04 default `apt` repositories (`Unable to locate package python3.13`). Neither `pyenv` nor `uv` is currently installed.
2. The host ships **Python 3.14.4** natively with `python3-venv`, `python3-pip` (`25.1.1`), `python3-dev`, and stdlib `sqlite3` (`3.46.1`) already installed and working.
3. Live PyPI release metadata verification confirmed that **all 11 intended backend packages and key native extensions** (`fastapi 0.168.2`, `uvicorn 0.58.0`, `pydantic 2.14.4`, `pydantic-core 2.50.5`, `sqlalchemy 2.1.10`, `greenlet 3.5.6`, `alembic 1.20.1`, `aiosqlite 0.22.1`, `httpx 0.29.0`, `pytest 9.2.0`, `pytest-asyncio 1.5.0`, `ruff 0.17.8`, `mypy 2.5.0`, plus `cryptography 51.0.1`) support `>=3.11` and publish pure-Python or prebuilt Linux `x86_64` `manylinux` wheels for **both Python 3.13 (`cp313`) and Python 3.14 (`cp314`)**.

## Decision

1. **Support `requires-python = ">=3.13"`** in `backend/pyproject.toml` so Python 3.13 remains the documented minimum baseline while natively supporting Python 3.14.
2. **Always isolate backend dependencies in a dedicated virtual environment** (`backend/.venv/`, excluded by `.gitignore`) — never install project packages into the global system Python.
3. **Recommended Local Runtime on This Host (Ubuntu 26.04.1 LTS):** Because `python3.13` is absent from Ubuntu 26.04 apt repositories and all core backend dependencies already ship official `cp314` / pure-Python Linux `x86_64` wheels, use the host-installed **Python 3.14.4** (`python3 -m venv backend/.venv`) unless the operator specifically installs `uv` (or `pyenv`) to provision a standalone Python 3.13 interpreter.
4. **Verify Full Resolution in Phase 1:** Before locking dependencies in Phase 1, run a dry-run/isolated install inside `backend/.venv` to verify transitive packages (such as `docker` SDK or OS keyring bindings) resolve cleanly on the chosen interpreter without compiling unsupported C extensions.

## Alternatives Considered

- **Force Python 3.13 via Third-Party PPA (`ppa:deadsnakes/ppa`) or Source Build:** Adds external apt repository risk or manual CPython compilation overhead on a constrained workstation when native Python 3.14.4 already has full wheel coverage for the verified backend stack.
- **Install Python 3.13 via `uv` (`uv venv --python 3.13`):** Viable and clean alternative if strict parity with Python 3.13 is preferred; documented in `docs/DEVELOPMENT_ENVIRONMENT.md` as an optional path requiring one manual user-space tool install (`uv`).
- **Use Global System Python Without a Virtual Environment:** Rejected; breaks reproducibility, risks Ubuntu PEP 668 (`EXTERNALLY-MANAGED`) conflicts, and violates `AGENTS.md` dependency hygiene.

## Consequences

- **Positive:** Zero extra system PPAs or source builds needed on Ubuntu 26.04.1 LTS; clean `backend/.venv` isolation; full forward compatibility with both Python 3.13 and 3.14 across CI and developer machines.
- **Negative:** Requires validating any newly added native Python dependency (e.g., `keyring`, `secretstorage`, `docker`) for Python 3.14 compatibility before adoption in Phase 1/Phase 4, or switching `backend/.venv` to Python 3.13 via `uv` if a required niche dependency lags behind 3.14.
