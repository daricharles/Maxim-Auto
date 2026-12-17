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
| **Node.js** | Installed (NVM) | `v26.13.1` via `~/.nvm/versions/node/v26.13.1` (requires sourcing `~/.nvm/nvm.sh` in non-interactive shells) |
| **npm** | Installed (NVM) | `11.20.0` via NVM |
| **Rust (`rustc`)** | **Missing** | Not in apt or `~/.cargo/bin` (required for Tauri 2) |
| **Cargo (`cargo`)** | **Missing** | Not in apt or `~/.cargo/bin` (required for Tauri 2) |
| **Docker CLI** | Installed and working | Docker Engine Community `29.10.2`, Buildx `v0.39.1`, Compose plugin `v5.8.1` |
| **Docker Daemon** | Installed and working | Connected to Docker Engine `29.10.2` (AppArmor `default`, seccomp `builtin`, `cgroupns`) |
| **Docker User Permissions** | Installed and working | User `destiny` is in group `docker` (`gid=973`); non-root `docker info` succeeds |
| **pkg-config** | Installed and working | `pkg-config` (`pkgconf`) `2.5.1` |
| **GTK 3 dev (`gtk+-3.0`)** | Installed and working | `libgtk-3-dev` `3.24.52` |
| **WebKitGTK 4.1 dev** | **Missing** | `libwebkit2gtk-4.1-dev` not installed (apt candidate: `2.52.6-0ubuntu0.26.04.2`; required for Tauri 2) |
| **Additional Tauri 2 Linux Dev Libs** | **Missing** | `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev` not installed (all available in Ubuntu 26.04 apt) |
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

## 5. Planned Development Commands

*(Commands apply once respective phases are scaffolded; do not run before Phase 1/2.)*

```bash
# Ensure NVM Node/npm is loaded in non-interactive shells
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"

# Resource-conscious Rust/Tauri compilation (prevents RAM/CPU saturation on 4-core host)
export CARGO_BUILD_JOBS=2

# Backend virtual environment creation (Phase 1)
python3 -m venv backend/.venv
source backend/.venv/bin/activate

# Design-system verification scripts (available now, read-only)
python3 bv-redesign/scripts/contrast_check.py bv-redesign/assets/tokens.css --root .
```

---

## 6. Known Limitations & Resource Guardrails

1. **Constrained Available RAM (~5.7–6.4 GiB free):**
   - Limit active Docker assessments to **1 concurrent job** (`CYBERSENTINEL_MAX_CONCURRENT_ASSESSMENTS=1`).
   - Cap default tool containers to `512m` RAM and `1.0` CPU (`CYBERSENTINEL_DEFAULT_CONTAINER_MEMORY_LIMIT=512m`).
   - Cap Rust builds with `CARGO_BUILD_JOBS=2` and avoid running heavy Docker builds concurrently with Tauri/Cargo compilation.
2. **NVM Shell Initialization:** Node `v26.13.1` and `npm 11.20.0` live under `~/.nvm/versions/node/v26.13.1`; scripts or subshells must source `~/.nvm/nvm.sh` (or add the NVM bin directory to `PATH`).
3. **Node v26 Compatibility Watchpoint:** Node `v26.13.1` is a current release line; when scaffolding Vite + React + MUI + Tauri CLI in Phase 2, verify all frontend tooling packages run cleanly on Node 26 (or install Node 22/24 LTS via `nvm install --lts` if any dependency warns on Node 26).
4. **Sandbox vs Host Execution:** Automated agent commands run inside a restricted sandbox where `/var/run/docker.sock` and `~/.nvm`/`~/.cargo` are not visible by default; host-level checks require explicit unsandboxed execution.
5. **Legacy `claude_proxy.py` Warning:** `claude_proxy.py` in the workspace root is preserved temporarily per ADR-004, but binds `0.0.0.0:8765` with no authentication. Do **not** run it on untrusted networks or expose it to untrusted tool containers.
