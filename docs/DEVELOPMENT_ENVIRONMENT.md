# CyberSentinelAI — Development Environment Guide

**Last Verified:** 2026-12-17  
**Host OS:** Ubuntu 26.04.1 LTS (`resolute`, Linux kernel `7.0.0-48-generic`, `x86_64`)  
**Hardware:** Intel Core i7-8565U (4 cores / 8 threads @ 1.80 GHz), 22 GiB RAM (~5.7–6.4 GiB available, 4 GiB swap), 468 GiB NVMe (192 GiB available)

---

## 1. Verified Host Prerequisites

Status definitions:
- **Installed and working:** Binary/library present and verified functional on host.
- **Installed (shell init required):** Installed on host under a version manager; requires shell initialization (e.g., NVM) in non-interactive shells.
- **Installed but not functioning:** Present, but service or permissions failed.
- **Missing:** Confirmed absent from host PATH, user directories, and `dpkg` database.
- **Unable to verify:** Could not be confirmed without elevated/unavailable access.

| Prerequisite | Status | Observed Version / Details |
|---|---|---|
| **Git** | Installed and working | `git 2.53.0` (`/usr/bin/git`) |
| **Python 3 (System)** | Installed and working | `Python 3.14.4` (`/usr/bin/python3`), `pip 25.1.1`, `python3-venv`, `python3-dev` |
| **Python 3.13** | **Missing** | Not installed; not available in Ubuntu 26.04 default `apt` repos (`Unable to locate package python3.13`) |
| **SQLite (Python stdlib)** | Installed and working | Python `sqlite3` module linked to SQLite `3.46.1` |
| **SQLite CLI (`sqlite3`)** | **Missing** | Optional CLI inspection tool not installed (apt candidate: `3.46.1-9ubuntu0.5`) |
| **Node.js** | Installed (NVM) | `v26.13.1` (`lts/lithium`) via `~/.nvm/versions/node/v26.13.1` (source `~/.nvm/nvm.sh` in non-interactive shells) |
| **npm** | Installed (NVM) | `11.20.0` via NVM |
| **Rust (`rustc`)** | Installed and working | `rustc 1.100.1` (`~/.cargo/bin/rustc`, stable toolchain via `rustup 1.29.4`) |
| **Cargo (`cargo`)** | Installed and working | `cargo 1.100.1` (`~/.cargo/bin/cargo`) |
| **Docker CLI** | Installed and working | Docker Engine Community `29.10.2`, Buildx `v0.39.1`, Compose plugin `v5.8.1` |
| **Docker Daemon** | Installed and working | Connected to Docker Engine `29.10.2` (AppArmor `default`, seccomp `builtin`, `cgroupns`) |
| **Docker User Permissions** | Installed and working | User `destiny` is in group `docker` (`gid=973`); non-root `docker info` succeeds |
| **pkg-config** | Installed and working | `pkg-config` (`pkgconf`) `2.5.1` |
| **GTK 3 dev (`gtk+-3.0`)** | Installed and working | `libgtk-3-dev` `3.24.52` |
| **WebKitGTK 4.1 dev (`webkit2gtk-4.1`)** | Installed and working | `libwebkit2gtk-4.1-dev` `2.52.6` |
| **Tauri 2 Linux Dev Libs** | Installed and working | `ayatana-appindicator3-0.1` (`0.5.94`), `librsvg-2.0` (`2.61.3`), `openssl` (`3.5.5`) |
| **Build Toolchain** | Installed and working | `build-essential` `12.12ubuntu2.26.04.2` |
| **Claude CLI** | Installed and working | `/home/destiny/.local/bin/claude` (`2.1.351 (Claude Code)`) |
| **Memory** | Verified (constrained) | 22 GiB total, ~5.7–6.4 GiB currently available, 4.0 GiB swap |
| **Disk Space** | Verified | 192 GiB available on `/home/destiny/Maxim-Auto` (`57%` used) |

---

## 2. Python Environment & Dependency Compatibility

### Verification Summary

All 11 target backend packages and key native C/Rust dependencies were checked against live PyPI release metadata (read-only, zero packages installed):

| Package | Latest PyPI Version | `requires_python` | Pure Python Wheel | Linux `x86_64` `cp313` Wheel | Linux `x86_64` `cp314` Wheel |
|---|---|---|---|---|---|
| `fastapi` | `0.168.2` | `>=3.11` | Yes | N/A (pure) | N/A (pure) |
| `uvicorn` | `0.58.0` | `>=3.11` | Yes | N/A (pure) | N/A (pure) |
| `pydantic` | `2.14.4` | `>=3.10` | Yes | N/A (pure) | N/A (pure) |
| `pydantic-core` *(native dep)* | `2.50.5` | `>=3.10` | No | **Yes** | **Yes** |
| `sqlalchemy` | `2.1.10` | `>=3.11` | Yes + native | **Yes** | **Yes** |
| `greenlet` *(async SQLAlchemy dep)* | `3.5.6` | `>=3.10` | No | **Yes** | **Yes** |
| `alembic` | `1.20.1` | `>=3.10` | Yes | N/A (pure) | N/A (pure) |
| `aiosqlite` | `0.22.1` | `>=3.9` | Yes | N/A (pure) | N/A (pure) |
| `httpx` | `0.29.0` | `>=3.10` | Yes | N/A (pure) | N/A (pure) |
| `pytest` | `9.2.0` | `>=3.10` | Yes | N/A (pure) | N/A (pure) |
| `pytest-asyncio` | `1.5.0` | `>=3.10` | Yes | N/A (pure) | N/A (pure) |
| `ruff` | `0.17.8` | `>=3.7` | Platform binary | Prebuilt Rust binary | Prebuilt Rust binary |
| `mypy` | `2.5.0` | `>=3.10` | Yes + native | **Yes** | **Yes** |
| `cryptography` *(future keyring fallback)* | `51.0.1` | `>=3.9` | No | **Yes** | **Yes** |

### Recommendation (See ADR-003)

- **Recommended safest path on Ubuntu 26.04.1 LTS:** Use the host-native **Python 3.14.4** in a dedicated virtual environment (`backend/.venv`) with `requires-python = ">=3.13"` in `backend/pyproject.toml`. Every verified backend dependency already ships official Python 3.14 / pure-Python Linux `x86_64` wheels, avoiding third-party PPAs or manual CPython builds.
- **Optional strict Python 3.13 path:** If you prefer strictly running Python 3.13 locally, install `uv` (user-space) and create a standalone managed Python 3.13 environment (`uv venv --python 3.13 backend/.venv`).

---

## 3. Required Manual Installation Steps (Ubuntu 26.04 LTS)

Do **not** install these automatically inside Phase 0. Run the following commands manually before **Phase 2 (Tauri 2 Desktop Shell)**:

### A. Tauri 2 Linux Native Libraries & Optional SQLite CLI (Required for Phase 2)

```bash
sudo apt update
sudo apt install -y \
  libwebkit2gtk-4.1-dev \
  libayatana-appindicator3-dev \
  librsvg2-dev \
  libssl-dev \
  sqlite3
```

**Why each package is needed:**
- `libwebkit2gtk-4.1-dev`: Provides the WebKitGTK 4.1 WebView engine headers and `.pc` metadata required by Tauri 2 on Linux (`webkit2gtk-4.1`).
- `libayatana-appindicator3-dev`: Required by Tauri 2 Linux system-tray / app-indicator integration (`tray-icon` / `libappindicator`).
- `librsvg2-dev`: Required by Tauri 2 / GTK for SVG icon rendering and bundling.
- `libssl-dev`: Provides OpenSSL development headers required when compiling Rust crates (`openssl-sys` / native TLS) during Tauri builds.
- `sqlite3`: Optional CLI tool for inspecting local SQLite databases during development and debugging (Python's `sqlite3` module already works without it).

### B. Rust & Cargo Toolchain (Required for Phase 2 — Tauri 2)

Install via `rustup` (recommended by Tauri 2 for current stable Rust, rather than potentially lagging distro packages):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustc --version
cargo --version
```

*(Alternatively, Ubuntu 26.04 apt provides `rustc 1.93.1` and `cargo 1.93.1` via `sudo apt install -y rustc cargo`, though `rustup` is recommended for managing toolchains and targets.)*

### C. Optional: Standalone Python 3.13 via `uv` (Only if strict 3.13 is preferred over host Python 3.14.4)

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

---

## 4. Docker Status & Isolation Notes

- **Engine:** Docker Engine Community `29.10.2` running natively with AppArmor (`profile=default`), seccomp (`profile=builtin`), and `cgroupns`.
- **Permissions:** Current user `destiny` is a member of the `docker` group (`gid=973`) and can run Docker commands without `sudo`.
- **Compose & Buildx:** `docker compose` (`v5.8.1`) and `docker buildx` (`v0.39.1`) plugins are installed.
- **Security Reminder:** Never mount `/var/run/docker.sock` into any untrusted build or assessment container. Run all tool containers with non-root UID, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, strict `--memory`/`--cpus`/`--pids-limit`, and isolated `--internal` Docker networks (see `AGENTS.md`).

---

## 5. Development, Build & Desktop Launch Commands

### Shell Environment Setup

Ensure NVM (Node 26 LTS) and Cargo (Rust) are on `PATH`, and cap Cargo build jobs to 2 on this workstation:

```bash
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
source "$HOME/.cargo/env"
export CARGO_BUILD_JOBS=2
```

### Running Tests (required entry point)

`scripts/run_tests.sh` is the **required** entry point for running project tests. Run both the
backend pytest suite and the Rust/Cargo tests through it, never directly:

```bash
cd /home/destiny/Maxim-Auto
scripts/run_tests.sh --chdir backend .venv/bin/python -m pytest
CARGO_BUILD_JOBS=2 scripts/run_tests.sh --chdir src-tauri cargo test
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

### Backend (FastAPI — Phase 1)

See `backend/README.md` for complete backend instructions:

```bash
cd /home/destiny/Maxim-Auto
source backend/.venv/bin/activate
cd backend
# Refuses to start without a token; send it as `Authorization: Bearer <token>`.
export CYBERSENTINEL_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
# Required, absolute paths (ADR-016).
export CYBERSENTINEL_DATABASE_URL="sqlite+aiosqlite:///$PWD/data/cybersentinel.db"
export CYBERSENTINEL_WORK_DIR="$PWD/data/work"
python -m app.serve   # migrates under its instance lock, then serves
```

### Frontend (React 19 + TypeScript 5.9 + Vite 7 + MUI 7 — Phase 2B)

See `frontend/README.md` for full frontend rules:

```bash
cd /home/destiny/Maxim-Auto/frontend
npm install

# Development server (loopback only: http://127.0.0.1:5173)
npm run dev

# Verification checks
npm run typecheck
npm run lint
npm test

# Production frontend bundle (outputs to frontend/dist/)
npm run build
```

### Tauri 2 Desktop Application

Run with `CARGO_BUILD_JOBS=2` to prevent RAM/CPU saturation during Rust compilation:

```bash
cd /home/destiny/Maxim-Auto/frontend

# Launch Tauri 2 desktop window in development mode (starts Vite automatically)
CARGO_BUILD_JOBS=2 npm run tauri -- dev

# Build debug desktop binary without packaging installers
CARGO_BUILD_JOBS=2 npm run tauri -- build --debug --no-bundle

# Build production desktop bundles (.deb / .AppImage)
CARGO_BUILD_JOBS=2 npm run tauri -- build
```

### Design-System Verification (Read-Only)

```bash
cd /home/destiny/Maxim-Auto
python3 bv-redesign/scripts/contrast_check.py bv-redesign/assets/tokens.css --root .
```

---

## 6. Known Limitations & Resource Guardrails

1. **Constrained Available RAM (~5.7–6.4 GiB free):**
   - Limit active Docker assessments to **1 concurrent job** (`CYBERSENTINEL_MAX_CONCURRENT_ASSESSMENTS=1`).
   - Cap default tool containers to `512m` RAM and `1.0` CPU (`CYBERSENTINEL_DEFAULT_CONTAINER_MEMORY_LIMIT=512m`).
   - Cap Rust builds with `CARGO_BUILD_JOBS=2` and avoid running heavy Docker builds concurrently with Tauri/Cargo compilation.
2. **NVM Shell Initialization:** Node `v26.13.1` and `npm 11.20.0` live under `~/.nvm/versions/node/v26.13.1`; scripts or subshells must source `~/.nvm/nvm.sh` (or add the NVM bin directory to `PATH`).
3. **Node v26 (`lts/lithium`) Verified:** Node `v26.13.1` (`lts/lithium`) and `npm 11.20.0` are verified working with Vite 7.3.8, React 19.3.1, TypeScript 5.9.3, MUI 7.3.11, Vitest 5.1.2, and `@tauri-apps/cli 2.13.1`. Note that `@mui/material` must remain pinned to `^7.3.11` (`<8.0.0`) to stay aligned with `bv-redesign`'s MUI 7 contract.
4. **Sandbox vs Host Execution:** Automated agent commands run inside a restricted sandbox where `/var/run/docker.sock` and `~/.nvm`/`~/.cargo` are not visible by default; host-level checks require explicit unsandboxed execution.
5. **Legacy `claude_proxy.py` Warning:** `claude_proxy.py` in the workspace root is preserved temporarily per ADR-004, but binds `0.0.0.0:8765` with no authentication. Do **not** run it on untrusted networks or expose it to untrusted tool containers.

---

## 7. Tauri-Managed Backend Lifecycle (Phase 2C.1)

The Tauri 2 Rust host (`src-tauri/src/backend/`) owns and manages the FastAPI child process lifecycle without blocking the UI thread and without exposing backend credentials to frontend JavaScript.

### Lifecycle Architecture

- **Modules:** `src-tauri/src/backend/{mod,config,health,process,manager}.rs`, wired in `src-tauri/src/lib.rs`.
- **Non-blocking startup:** Tauri's `setup()` hook resolves `app.path().app_data_dir()`, constructs `BackendManager`, and runs startup on a dedicated `backend-startup` background thread so GTK/WebKitGTK rendering is never blocked.
- **Zero shell execution:** Both Alembic and Uvicorn are invoked directly via `std::process::Command` with explicit argument arrays (`env_clear()` + minimal OS vars + explicit `CYBERSENTINEL_*` env vars) — never `sh -c` or `bash -c`.
- **Loopback-only binding & port allocation:** Hard-coded to `127.0.0.1` (never `0.0.0.0`). An ephemeral port is allocated via `TcpListener::bind("127.0.0.1:0")` with bounded startup retries (`max_port_attempts = 3`) inside a 30-second startup deadline to handle transient port-bind races.
- **Launch token isolation:** Rust generates a fresh 256-bit cryptographically random hex token (`getrandom`) on every launch and passes it exclusively via `CYBERSENTINEL_API_TOKEN` in the child environment — never in CLI arguments, never in logs (`ApiToken` redacts itself in `Debug`/`Display`), and never exposed to React or any Tauri IPC command. Future authenticated frontend calls (Phase 2C.2) will be proxied by Rust IPC commands.

### Executable Resolution (Development vs Packaged)

- **Development (debug builds or `CYBERSENTINEL_DEV_BACKEND=1`):** Resolves `<repo>/backend/.venv/bin/python` (or `$CYBERSENTINEL_BACKEND_DIR/.venv/bin/python`) with working directory `<repo>/backend`, preserving the venv symlink path so Python activates `pyvenv.cfg`. Launches `python -m app.serve` with `CYBERSENTINEL_TRANSPORT=development_tcp` and a new token for each attempt; the backend migrates itself. Release builds default to `system_unix` and start no child (ADR-015).
- **Packaged sidecar (outstanding):** Release builds without `CYBERSENTINEL_DEV_BACKEND=1` route through `BackendExecutableResolver::resolve_packaged_sidecar()` and return an explicit `PackagedSidecarNotImplemented` error until a verified standalone backend sidecar (`externalBin`) strategy is implemented in a later packaging phase.

### Environment Variables Passed to the Backend Child

| Variable | Value / Purpose |
|---|---|
| `PYTHONUNBUFFERED` | `1` (timely diagnostic streaming) |
| `CYBERSENTINEL_ENV` | `development` (debug) / `production` (release) |
| `CYBERSENTINEL_LOG_LEVEL` | `INFO` |
| `CYBERSENTINEL_BACKEND_HOST` | `127.0.0.1` (hard-enforced loopback) |
| `CYBERSENTINEL_BACKEND_PORT` | Allocated ephemeral loopback port |
| `CYBERSENTINEL_API_TOKEN` | Per-launch 256-bit CSPRNG token (passed to Uvicorn only, not Alembic) |
| `CYBERSENTINEL_DATABASE_URL` | `sqlite+aiosqlite:///<abs_app_data_dir>/cybersentinel.db` |
| `CYBERSENTINEL_WORK_DIR` | `<abs_app_data_dir>/work` |
| `CYBERSENTINEL_SQLITE_BUSY_TIMEOUT_MS` | `5000` |
| `CYBERSENTINEL_CORS_ORIGINS` | Restrictive local/Tauri origin list (no `*`) |

### Application Data Directory, SQLite & Migrations

- Resolved via Tauri's `app.path().app_data_dir()` (typically `~/.local/share/ai.cybersentinel.desktop/` on Linux, respecting `XDG_DATA_HOME`).
- Created with `0700` permissions on Unix; existing databases are **never** deleted, truncated, or reset.
- Alembic (`upgrade head`) runs before Uvicorn is spawned using the identical `CYBERSENTINEL_DATABASE_URL`; migration failure aborts startup safely before serving any requests. SQLite WAL mode, `foreign_keys=ON`, and `busy_timeout` remain enforced by the Phase 1 `DatabaseManager`.

### Readiness, Monitoring & Shutdown

- **Readiness:** Polls `GET http://127.0.0.1:<port>/api/v1/ready` directly over loopback and verifies HTTP `200` **and** JSON `{"status":"ready","checks":{"database":"ok"}}` within the 30-second deadline. Startup failures terminate and reap the child process immediately.
- **Unexpected exit monitoring:** A lightweight `backend-monitor` thread detects premature child termination, logs `backend_exited_unexpectedly` with exit code, transitions state to `ExitedUnexpectedly`, and intentionally does **not** auto-restart.
- **Graceful-then-forced shutdown & orphan prevention:** On `RunEvent::Exit` (and `Drop` fallback), `BackendManager::shutdown()` sends `SIGTERM`, waits up to 5 seconds, escalates to `SIGKILL` if exceeded, and calls `wait()` to reap the child. On Linux, `PR_SET_PDEATHSIG(SIGTERM)` is also configured via `pre_exec` so an abrupt crash of Tauri signals the backend immediately.

### Running Lifecycle Tests & Troubleshooting

```bash
# Run Rust backend lifecycle unit + real FastAPI integration tests, with real databases hidden
cd /home/destiny/Maxim-Auto
CARGO_BUILD_JOBS=2 scripts/run_tests.sh --chdir src-tauri cargo test
```

**Troubleshooting startup failures:**
- **`backend_executable_resolution_failed`:** Verify `backend/.venv/bin/python` and `backend/alembic.ini` exist (see `backend/README.md`), or set `CYBERSENTINEL_BACKEND_DIR` in dev mode.
- **`backend_migration_failed`:** Check structured stderr logs for the Alembic exit code and ensure `backend/.venv` has dependencies installed (`pip install -e "./backend[dev]"`).
- **`backend_readiness_failed` / timeout:** Inspect `backend_child_output` stderr lines for Python import or SQLite permission errors inside `~/.local/share/ai.cybersentinel.desktop/`.
- **`PackagedSidecarNotImplemented`:** Release binaries require a packaged sidecar (not yet implemented); during development run debug builds (`tauri dev` / `tauri build --debug --no-bundle`) or set `CYBERSENTINEL_DEV_BACKEND=1`.

---

## 8. Rust-Mediated IPC & Typed Backend Communication (Phase 2C.2)

### Communication Flow & Token Isolation

```text
React Frontend (WebView)
   │  Tauri IPC (`invoke('get_backend_status')` / `invoke('get_backend_info')`)
   │  • Zero API tokens, zero arbitrary URLs/methods/headers
   ▼
Tauri Rust Host (`src-tauri/src/ipc/commands.rs` → `src-tauri/src/backend/client.rs`)
   │  Async `reqwest` HTTP/1.1 strictly to `http://127.0.0.1:<managed_port>`
   │  • `no_proxy()`, `redirect::Policy::none()`, bounded connect/request timeouts (2s / 5s)
   │  • Streaming response size cap (256 KiB default)
   │  • Attaches `BackendManager`'s single per-launch `CYBERSENTINEL_API_TOKEN` internally
   │    only on endpoints that require authentication (never exposed to JS or logs)
   ▼
FastAPI Backend (`127.0.0.1:<ephemeral_port>`)
```

### Available Tauri IPC Commands (Phase 2C.2)

| Command | Backend Endpoint | Auth | Response Contract (`frontend/src/types/ipc.ts`) |
|---|---|---|---|
| `get_backend_status` | `GET /api/v1/ready` | Public loopback | `BackendStatusResponse` (`state`, `ready`, `database`, `checkedAt`, `error`) |
| `get_backend_info` | `GET /api/v1/health` | Public loopback | `BackendInfoResponse` (`service`, `version`, `timestamp`) |

There is **no** generic HTTP proxy command and **no** command returning the API token, backend environment, or arbitrary shell/Docker execution.

### Error-Handling & Lifecycle Awareness

- Before sending any HTTP request, `BackendApiClient` inspects `BackendManager`'s lifecycle state and short-circuits cleanly with typed `IpcErrorCode` values (`backend_starting`, `backend_shutting_down`, `backend_exited_unexpectedly`, `backend_unavailable`) without issuing network calls.
- Transport and parsing failures map to sanitized `IpcError` payloads (`backend_not_ready`, `request_timeout`, `invalid_backend_response`, `response_too_large`, `unauthorized`, `unexpected_status`) without echoing raw response bodies or internal secrets.

### Verification Commands

```bash
# Rust formatting, lint, and full lifecycle + IPC test suites
cd /home/destiny/Maxim-Auto/src-tauri
CARGO_BUILD_JOBS=2 cargo fmt --check
CARGO_BUILD_JOBS=2 cargo clippy --all-targets
CARGO_BUILD_JOBS=2 ../scripts/run_tests.sh cargo test
```
