# CyberSentinelAI — Project Reconnaissance & Implementation Roadmap

**Date:** 2026-12-17  
**Workspace:** `/home/destiny/Maxim-Auto`  
**Status:** Reconnaissance Complete; Phase 0 Environment Verification & Foundation Complete (2026-12-17)

---

## 1. Executive Summary

CyberSentinelAI is currently in a **pre-scaffold, greenfield state**. No frontend application, backend API, Tauri desktop shell, database schema, Docker runtime definitions, or application tests exist yet, and the workspace is not yet initialized as a Git repository.

Three reference artifacts are present in the workspace root:

1. **`AGENTS.md`** — A comprehensive architectural, security, engagement-policy, autonomy, and workflow specification governing the entire application.
2. **`bv-redesign/`** — The complete Bureau Veritas **Crystalline** design system reference (read-only directory), providing a React/Material UI theme module (`crystallineMuiTheme.js`), vanilla CSS tokens and stylesheet (`tokens.css`, `crystalline.css`), WCAG 2.1 AA-verified light/dark palettes, 24 inline Tabler SVGs, shell specifications, and Python verification scripts.
3. **`claude_proxy.py`** — A minimal 97-line Python standard-library HTTP server that invokes the local `claude` CLI via `subprocess.Popen`, designed to expose Claude CLI completions to Docker containers at `http://host.docker.internal:8765/complete`.

### Key Findings

- **Clean architectural runway:** Starting from a greenfield workspace avoids legacy migration debt and lets us align directly with `AGENTS.md` and the `bv-redesign` **React + Material UI (`react-mui`)** Crystalline track from Phase 1.
- **`claude_proxy.py` is unsafe for desktop production use as-is:** It binds to `0.0.0.0:8765` with zero authentication, accepts any POST path and unbounded request bodies, lacks model/flag validation, uses a hardcoded 600s timeout with a blocking 20s retry, spawns unbounded threads, has no cancellation mechanism, exposes raw error details, and supports only the `claude` CLI (no Gemini or OpenAI-compatible providers). Furthermore, allowing untrusted security tool containers to call a host LLM proxy directly conflicts with `AGENTS.md`'s egress-isolation rules.
- **Resource-constrained development host:** The host runs an Intel Core i7-8565U (4 cores / 8 threads @ 1.80 GHz) with 22 GiB RAM (~6.4 GiB currently available) and 193 GiB free NVMe space. This strongly favors `AGENTS.md`'s **modular monolith + SQLite + single-concurrency local Docker worker** design, avoiding Redis, Celery, Kubernetes, or heavy background stacks.
- **Toolchain verification completed in Phase 0 (Ubuntu 26.04.1 LTS):** Confirmed working on host: `git 2.53.0`, `python3 3.14.4` (with `pip 25.1.1`, `python3-venv`, `python3-dev`, stdlib `sqlite3 3.46.1`), `node v26.13.1` & `npm 11.20.0` (via `~/.nvm`), `docker 29.10.2` CLI + running daemon (AppArmor/seccomp enabled, user `destiny` in `docker` group), `pkg-config 2.5.1`, `libgtk-3-dev 3.24.52`, `build-essential`, and `claude` CLI `2.1.351`. Confirmed **missing** on host: `python3.13` (not in Ubuntu 26.04 apt repos), `rustc`/`cargo`, `libwebkit2gtk-4.1-dev` (plus `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`), and optional `sqlite3` CLI. Live PyPI wheel checks confirmed all 11 intended backend packages and native extensions (`pydantic-core`, `sqlalchemy`, `greenlet`, `mypy`, `cryptography`) ship prebuilt Linux `x86_64` wheels for **both Python 3.13 and Python 3.14**. See `docs/DEVELOPMENT_ENVIRONMENT.md` and `docs/adr/ADR-003-python-3-13-environment-strategy.md`.

---

## 2. Existing Project Structure

### Complete Observed Workspace Tree

```text
/home/destiny/Maxim-Auto/
├── AGENTS.md                                  # 581 lines — Project & security specification
├── claude_proxy.py                            # 97 lines  — Minimal Claude CLI HTTP proxy
└── bv-redesign/                               # Read-only (dr-xr-xr-x) Crystalline design reference
    ├── README.md                              # Design system overview & test architecture
    ├── SKILL.md                               # Redesign workflow & strict guard rails
    ├── assets/
    │   ├── LOGO-USAGE.md                      # Bureau Veritas logo usage rules
    │   ├── bureauveritas_logo_dark.png
    │   ├── bureauveritas_logo_light.png
    │   ├── crystalline.css                    # 2,090 lines — Vanilla CSS component system
    │   ├── crystalline-bootstrap.css          # Opt-in Bootstrap behavior skin
    │   ├── crystalline-grid-compat.css        # Opt-in migration grid helper
    │   ├── crystallineMuiTheme.js             # 1,033 lines — Zero-import MUI theme options
    │   ├── searchable-select.js               # Vanilla <select> enhancement
    │   ├── sidebar-toggle.js                  # Off-canvas sidebar behavior (<1024px)
    │   ├── theme-init.js                      # Blocking anti-flash <head> script
    │   ├── theme-toggle.js                    # Cookie + CustomEvent dark-mode toggle
    │   ├── tokens.css                         # 314 lines — Canonical light/dark CSS tokens
    │   ├── icons/                             # 24 inline Tabler outline SVGs + LICENSE
    │   └── islands/
    │       └── reactSelectStyles.js           # var()-themed third-party widget example
    ├── reference/
    │   ├── audit-checklist.md
    │   ├── components.md
    │   ├── contrast-allowlist.json
    │   ├── contrast-pairs.json
    │   ├── dark-mode.md
    │   ├── design-principles.md
    │   ├── gotchas.md                         # 22 concrete failure modes & grep checks
    │   ├── icons.md
    │   ├── migration-map.md
    │   ├── mui-theme.md                       # MUI 6.4+/7 integration & caveats
    │   ├── shell-react.md                     # React Drawer/Header/Layout specification
    │   ├── shell-server-rendered.md
    │   └── third-party-widgets.md             # 4-rung widget theming ladder
    ├── scripts/
    │   ├── audit_frontend.py                  # Stdlib frontend stack auditor
    │   └── contrast_check.py                  # Stdlib WCAG 2.1 AA token verifier
    ├── templates/
    │   ├── ISSUE-redesign.md
    │   └── shell/                             # base.html, sidebar.html, topbar.html, standalone.html
    └── tests/
        └── __pycache__/                       # No test source files bundled
```

### Inventory Audit Against Checklist

| Category | Status | Observed Details |
|---|---|---|
| Git repository | **Missing** | No `.git` directory in workspace root. |
| Frontend implementation | **Missing** | No `frontend/`, `src/`, React, or TypeScript files. |
| Backend implementation | **Missing** | No `backend/`, FastAPI app, domain models, or services. |
| Package manifests & lockfiles | **Missing** | No `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements.txt`, or `Cargo.toml`. |
| Python virtual environments | **Missing** | No `.venv/`, `venv/`, Poetry, or `uv` environment in workspace. |
| Tauri configuration | **Missing** | No `src-tauri/`, `tauri.conf.json`, or Rust sources. |
| Database & migrations | **Missing** | No SQLite database files, ORM models, or Alembic migrations. |
| Existing API endpoints | **Minimal prototype only** | `claude_proxy.py` handles `POST` on *any* path (documented as `/complete`); no health/model/application endpoints. |
| Dockerfiles & Compose | **Missing** | No `Dockerfile`, `docker-compose.yml`, or execution templates. |
| Tests | **Missing** | No application tests (`bv-redesign/tests/` contains only empty `__pycache__/`). |
| Documentation & ADRs | **Reference only** | `AGENTS.md` and `bv-redesign/` docs exist; no `docs/` or ADRs yet. |

---

## 3. Current Technology Stack & Host Environment

### Technologies Currently Used in Workspace

- **Python 3 (Standard Library only):** Used by `claude_proxy.py` (`http.server`, `subprocess`, `json`) and `bv-redesign/scripts/*.py` (`audit_frontend.py`, `contrast_check.py`).
- **CSS Custom Properties & ES Module Theme:** `bv-redesign/assets/tokens.css`, `crystalline.css`, and zero-dependency `crystallineMuiTheme.js` targeting `@mui/material >= 6.4` / MUI 7.

### Observed Host Hardware & Resources

| Resource | Observed Capacity | Architectural Implication |
|---|---|---|
| OS / Kernel | Linux x86_64 (Ubuntu, kernel `7.0.0-48-generic`) | Linux-native Tauri 2 (WebKitGTK 4.1 + GTK 3) and Linux Docker namespaces/seccomp/AppArmor apply. |
| CPU | Intel Core i7-8565U — 4 physical cores / 8 threads @ 1.80 GHz | Cap Rust/Cargo build parallelism (`CARGO_BUILD_JOBS=2`), limit parallel container builds, keep UI rendering lightweight. |
| Memory | 22 GiB total (~16 GiB used, **~6.4 GiB available**, 4.0 GiB swap) | Default to **1 concurrent active assessment container**, enforce strict per-container memory caps (e.g., 512 MiB–1 GiB), avoid Redis/Celery/JVM services. |
| Disk | 468 GiB NVMe (`193 GiB` available, 57% used) | Enforce repository clone size caps, Docker image/layer pruning, and configurable artifact retention. |

### Observed Toolchain Availability (Updated after Phase 0 Host Verification)

> **Phase 0 Update:** Verified directly on host Ubuntu 26.04.1 LTS (`resolute`). See `docs/DEVELOPMENT_ENVIRONMENT.md` for full status definitions and Ubuntu installation commands for missing packages.

| Tool / Library | Host Status | Notes |
|---|---|---|
| `git` | Installed and working | `/usr/bin/git` (`2.53.0`). |
| `python3` / `pip3` | Installed and working | `Python 3.14.4`, `pip 25.1.1`, `python3-venv`, `python3-dev`, stdlib `sqlite3 3.46.1`. All 11 target backend packages + native extensions verified to publish `cp313` & `cp314` / pure-Python Linux `x86_64` wheels. |
| `python3.13` | **Missing** | Not installed and absent from Ubuntu 26.04 default apt repos. Recommend host Python 3.14.4 in `backend/.venv` (with `requires-python >= 3.13`) or optional `uv`-managed Python 3.13 (ADR-003). |
| `docker` CLI & Daemon | Installed and working | Docker Engine `29.10.2` running with AppArmor + seccomp + `cgroupns`; Compose `v5.8.1`, Buildx `v0.39.1`; user `destiny` is in `docker` group (`gid=973`). |
| `node`, `npm` | Installed (via NVM) | `node v26.13.1`, `npm 11.20.0` under `~/.nvm/versions/node/v26.13.1` (must source `~/.nvm/nvm.sh` in non-interactive shells). |
| `rustc`, `cargo` | **Missing** | Required before Phase 2 (Tauri 2); install via `rustup`. |
| `pkg-config`, `gtk+-3.0` | Installed and working | `pkg-config 2.5.1`, `libgtk-3-dev 3.24.52`, `build-essential`. |
| `webkit2gtk-4.1` (+ Tauri dev libs) | **Missing** | `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev` available in Ubuntu 26.04 apt; required before Phase 2. |
| `claude` CLI | Installed and working | `/home/destiny/.local/bin/claude` (`2.1.351 (Claude Code)`). |
| `sqlite3` CLI | **Missing (Optional)** | Python stdlib `sqlite3 3.46.1` works; optional CLI available via apt. |

---

## 4. Design-System Assessment (`bv-redesign` / Crystalline)

The **Crystalline** design system in `bv-redesign/` is mature, well-documented, and explicitly designed around two synchronized tracks: vanilla CSS for server-rendered apps and a **Material UI theme (`react-mui`)** for React apps.

### Recommended Track: `react-mui`

Because CyberSentinelAI uses **React + TypeScript** inside Tauri 2, the **`react-mui`** track (`reference/shell-react.md` + `reference/mui-theme.md` + `assets/crystallineMuiTheme.js`) is the exact match.

### Core Visual & Technical Contract

1. **Identity & Palette:**
   - Warm off-white background (`#fcf9f8` light / `#111118` dark), deep navy primary (`#000261` / `#8b8eff`), indigo interactive (`#4f46e5` / `#6c63ff`), teal eyebrow accent (`#007580` / `#00c4d6`).
   - Glass cards (`rgba(255,255,255,0.8)` / `rgba(28,28,39,0.85)`) with `backdrop-filter: blur(6px)` and navy-tinted shadows (`rgba(0,2,97, ...)`) in light mode, plain black shadows in dark mode.
   - No Bureau Veritas red; no gradients (except optional login top bar token).
2. **Strict Dependency Policy:**
   - **Zero** CSS frameworks (no Tailwind, no Bootstrap CSS, no Tabler).
   - **Zero** webfonts or `@font-face` (`Arial, Helvetica, sans-serif` + system `--font-mono` for logs, code, and hashes).
   - **Zero** icon packages or icon fonts (no `@mui/icons-material`, no Lucide/FontAwesome). All icons must be inline SVGs following the Tabler 24×24 outline contract (`stroke="currentColor"`, `strokeWidth={2}`, no `width`/`height` attributes — sized by CSS/parent `sx`).
3. **Typography Signature:**
   - Compressed, heavy headings with **negative tracking** (`h1` 30px/900/`-0.75px`, card title `h5` 18px/700/`-0.45px`) paired with quiet uppercase micro-labels with **heavy positive tracking** (`eyebrow` 10px/700/`+3px` teal, `overline`/form labels 11px/700/`+2.2px`, table headers 10px/700/`+2px`).
   - `fontSize: 14` in MUI theme options is load-bearing (rebases MUI's rem scale).
4. **Shell Geometry (`CrystallineShell`):**
   - **Sidebar:** Fixed `256px` MUI `Drawer` (`permanent` on desktop, `temporary` off-canvas on narrow viewports — never a 64px mini-rail). Active item uses `sidebar.activeBackground`, weight 600, and a 4px left border (`sidebar.page`). Consider setting MUI `breakpoints.values.md = 1024` to align with the CSS track's 1024px breakpoint.
   - **Header:** `64px` sticky `styled(Box)` (**not `AppBar`**), `zIndex: 90`, `backdropFilter: blur(12px)` with mandatory `@supports not` opaque fallback. Contains only narrow-screen hamburger, 32×32 theme toggle, and user/workspace chip — **page actions belong in the page header, never the topbar**.
   - **Content Area:** `margin-left: 256px` on desktop, `isolation: 'isolate'`, `minWidth: 0` (prevents wide tables from breaking layout), `max-width: 1280px`, 40px inner padding.
   - **Standalone Layout:** Separate un-shelled `<StandalonePage>` for initial setup/onboarding, lock, or fatal error views.
5. **Security-Domain Readiness:**
   - Crystalline already ships **severity badge tokens** (`SEVERITY_TINTS`: `critical`, `high`, `medium`, `low`, `minimal`) and **status badge tokens** (`BADGE_TINTS`: `mint`, `amber`, `slate`, `locked`, `red`, `indigo`, `purple`) via `<Chip data-tint="..." />` (circumventing MUI 7 palette validation) and `crystallineSx.badge(tint, mode)`.
   - All 14 WCAG 2.1 AA contrast corrections are already applied in shipped tokens and pass `bv-redesign/scripts/contrast_check.py` with an empty allowlist. Note `AGENTS.md` additionally requires **never using color alone** to indicate severity or execution state — pair badges with text labels and/or inline icons.
6. **Dark Mode Contract:**
   - Single source of truth: `data-theme="light" | "dark"` explicitly set on `<html>`.
   - React observes `data-theme` via `MutationObserver` rather than owning it unilaterally.
   - Anti-flash blocking `<style>` + `<script>` from `themeInitSnippet()` in `index.html` before the module bundle.
   - Rename `THEME_COOKIE` and `THEME_CHANGE_EVENT` to application-prefixed names (`cybersentinel_theme`, `cybersentinel:themechange`).
   - `color-scheme: light | dark` emitted on `:root` / `[data-theme="dark"]` so native scrollbars and form controls follow theme.
   - **Desktop WebView caveat:** `bv-redesign` forbids `localStorage` and requires cookies (`SameSite=Lax`, conditional `Secure` only on `https:`). Verify cookie persistence across restarts in Tauri 2 WebKitGTK (`tauri://localhost` / `http://tauri.localhost`) during Phase 2.
7. **Critical MUI 7 & Gotchas Enforcement (`reference/gotchas.md` & `mui-theme.md`):**
   - Requires `@mui/material >= 6.4` (uses `CardHeader` `slotProps`).
   - Requires TypeScript module augmentation (`mui.d.ts`) for `palette.sidebar`, `palette.header`, `palette.crystalline`, and `Typography` `variant="eyebrow"`.
   - Emit CSS custom properties from **exactly one place**: `MuiCssBaseline` (`emitCssVariables: true`). Do **not** also link `tokens.css` (Gotcha D15).
   - Keep `MuiPaper` opaque (glass blur on `Card` only) to avoid `backdrop-filter` stacking-context modal/dropdown traps (Gotchas A1–A5).
   - Keep `MuiBackdrop.invisible` explicitly `transparent` so dropdown menus do not dim the viewport.
   - Keep `MuiInputLabel` static above fields (`shrink: true`, `position: static`) — never floating labels or placeholder-as-label.
   - Declare all `styled()` components at module top level to avoid Emotion cache thrashing.
   - Enforce Tauri CSP compatibility for Emotion `<style>` injection via a `<head>` nonce shim or `@emotion/cache` (Gotcha D14).
   - Theme third-party widgets (e.g., virtualized log viewers, charts, JSON/code viewers) via the 4-rung ladder in `reference/third-party-widgets.md` (`var(--color-*)` where possible; `getComputedStyle` + `cybersentinel:themechange` listener for canvas widgets).
8. **Branding Consideration:**
   - `bv-redesign/assets/LOGO-USAGE.md` strictly prohibits altering Bureau Veritas logos or creating co-branded lockups. Clarify before Phase 2 whether CyberSentinelAI ships with official Bureau Veritas branding (`CyberSentinelAI` / `Bureau Veritas` + shipped PNG logos) or white-label CyberSentinelAI branding while retaining the Crystalline visual system.

---

## 5. LLM Integration Assessment (`claude_proxy.py`)

### Current Implementation Analysis

`claude_proxy.py` (97 lines) is a standalone Python stdlib `ThreadingHTTPServer` script intended to run on the host so Docker containers can invoke the host's authenticated `claude` CLI:

- **Endpoint & Request Format:**
  - Only implements `do_POST` and **ignores `self.path`** (any POST path is processed; docstring states `http://host.docker.internal:8765/complete`).
  - No `GET /health` or `GET /models` endpoints.
  - Expected JSON body:
    ```json
    {
      "system_prompt": "...",
      "user_prompt": "...",
      "model": "claude-sonnet-4-6"
    }
    ```
  - Success response (`200`): `{"message": "<stdout.strip()>", "latency": 1.234}`.
  - Error response (`500`): `{"error": "<message>"}`.
  - No streaming, no token accounting, no structured-output JSON schema validation, and no 4xx client error differentiation.
- **Claude CLI Invocation:**
  - Executes `subprocess.Popen(["claude", "--print", "--model", model, "--system-prompt", system_prompt], stdin=PIPE, stdout=PIPE, stderr=PIPE, text=True, encoding="utf-8")`.
  - Sends `user_prompt` via `stdin` using `proc.communicate(input=user_prompt, timeout=600)`.
  - Uses an argument array (`shell=False`), avoiding shell injection, **but** passes unvalidated `model` and `system_prompt` directly, inherits the full host environment, does not restrict `cwd` or Claude CLI tool/workspace/MCP loading, and does not cap stdout/stderr size.
- **Network Binding & Authentication:**
  - Binds **`("0.0.0.0", 8765)`** — listening on **all network interfaces** (including LAN/Wi-Fi).
  - **Zero authentication** (no bearer token, no API key, no origin/IP allowlist).
- **Timeouts, Retries & Concurrency:**
  - Hardcoded `TIMEOUT = 600` seconds (10 minutes) per attempt.
  - On any non-zero exit code, sleeps synchronously for **20 seconds** (`time.sleep(20)`) and retries once — blocking a thread for up to **1,220 seconds** even on deterministic failures (bad model, auth error, malformed input).
  - No request cancellation hook (cannot be aborted promptly on Emergency Stop).
  - `ThreadingHTTPServer` spawns an unbounded thread per request with no semaphore or queue limit.
  - Lines 41–42 (`Content-Length` parsing and `json.loads`) sit **outside** the `try/except` block and read unbounded request bodies into memory.
  - Error paths print full tracebacks and return raw CLI `stderr[:500]` / exception strings to HTTP callers.

### Can `claude_proxy.py` Be Safely Integrated As-Is?

**No.** Integrating `claude_proxy.py` unmodified into a local desktop security application would introduce critical security and reliability flaws:

1. Any host on the local network (or any container reaching port 8765) could abuse the user's authenticated Claude account without credentials.
2. Letting untrusted security-tool containers call `host.docker.internal:8765` directly violates `AGENTS.md` (tool containers must be blocked from host management interfaces and local control services). **Only the trusted CyberSentinelAI backend (`llm_manager`) should invoke the LLM layer.**
3. Non-cancellable 10-minute subprocesses and unbounded concurrency threaten stability on the 6.4 GiB-available workstation and break Emergency Stop semantics.

### Required Hardening & Multi-Provider Architecture (Gemini & OpenAI-Compatible Support)

`claude_proxy.py` currently has **zero support** for Gemini, OpenAI, or local OpenAI-compatible servers (Ollama, LM Studio, vLLM, LiteLLM). Rather than overloading a single CLI wrapper script, CyberSentinelAI should implement a provider-agnostic `llm_manager` service in the FastAPI backend:

1. **Unified Backend `LLMProvider` Interface:**
   - Typed `LLMRequest` (`system_prompt`, `user_prompt`, `model`, `response_schema`, `max_tokens`, `temperature`, `timeout_s`, `cancel_event`) and `LLMResponse` (`content`, `parsed_json`, `provider`, `model`, `latency_ms`, `usage`, `proxy_metadata`).
   - Explicit error taxonomy (`AuthError`, `RateLimitError`, `TimeoutError`, `CancelledError`, `MalformedOutputError`, `ProviderUnavailableError`) — **never** silently falling back to another provider (`AGENTS.md`).
2. **Supported Provider Adapters:**
   - **`ClaudeProxyAdapter` (Hardened Local Proxy / CLI):**
     - Bind strictly to `127.0.0.1` on a configurable port; require per-session `Authorization: Bearer <token>` header.
     - Enforce exact routes (`POST /v1/complete`, `GET /health`), strict `Content-Length` limit (e.g., 1 MiB), model allowlist (regex/enum rejecting leading `-`), concurrency semaphore (e.g., max 2 in-flight), configurable per-request timeout, exponential backoff only on transient errors, clean minimal subprocess `env`/`cwd`, non-agentic CLI flags to prevent host file/tool access, and active process-group termination on cancellation.
   - **`GeminiAdapter` (Google Gemini API):**
     - Async HTTP client (`httpx`) targeting the official Gemini REST API (`generateContent` / `models` discovery) or Google's OpenAI-compatible Gemini endpoint, supporting structured JSON outputs (`responseMimeType: "application/json"` + `responseSchema`), explicit timeouts, bounded retries on 429/5xx, and API key lookup from the OS keyring (never logged or bundled in frontend).
   - **`OpenAICompatibleAdapter` (OpenAI, Ollama, LM Studio, vLLM, LiteLLM):**
     - Standard `POST /v1/chat/completions` and `GET /v1/models` with configurable base URL (validated against SSRF rules unless explicitly configured as trusted local inference like `127.0.0.1:11434`), optional bearer key from OS keyring, and JSON schema/object mode. Directly enables `AGENTS.md`'s preference for **local models when handling private source code or scan data**.
3. **Mandatory LLM Security Pipeline (Applied Across All Providers):**
   - **Secret redaction** (API keys, tokens, cookies, PEM private keys, `Authorization` headers, `.env` values) before context leaves the backend.
   - **Data-sharing privacy gate:** Require explicit user/engagement opt-in before transmitting private repository excerpts or scan output to external cloud models.
   - **Prompt-injection boundary:** Wrap untrusted repository files, READMEs, logs, and tool output in explicit untrusted-data delimiters; validate every structured LLM output with Pydantic schemas before use.
   - **Deterministic authority:** LLM outputs can explain, classify, summarize, or propose bounded typed build-repair actions — they can **never** alter scope, authorization, Docker flags, network allowlists, or invoke arbitrary shell commands.

---

## 6. Security Assessment

### Weaknesses in Existing Artifacts

| # | Finding | Location | Severity | Required Mitigation |
|---|---|---|---|---|
| S1 | Unauthenticated `0.0.0.0:8765` network exposure | `claude_proxy.py:95` | **High** | Bind `127.0.0.1` only; enforce per-session bearer token authentication. |
| S2 | Untrusted containers expected to reach host proxy directly (`host.docker.internal`) | `claude_proxy.py:3,96` | **High** | Route all LLM calls exclusively through trusted backend `llm_manager`; deny container access to host/management interfaces. |
| S3 | Unvalidated `model`/CLI args, inherited host env, potential CLI tool/workspace access | `claude_proxy.py:24-31` | **High** | Validate `model` against strict allowlist; strip sensitive env vars; run in isolated empty `cwd` with non-agentic CLI flags. |
| S4 | Unbounded `Content-Length`, unhandled JSON parse outside `try`, unbounded threads, raw error leakage | `claude_proxy.py:40-84` | **Medium** | Enforce payload size limits, strict path check, semaphore concurrency cap, structured safe error codes, and cancellable timeouts. |
| S5 | No `.gitignore`, `.env.example`, or OS secret-store wiring yet | Workspace root | **Medium** | Establish secret hygiene, `.gitignore`, `.env.example`, and Linux Secret Service / keyring integration in Phase 0–1. |

### Mandatory Security Architecture Controls (`AGENTS.md`)

1. **Deterministic Engagement & Scope Policy Engine (Default-Deny):**
   - Every assessment requires a persisted engagement with explicit authorization reference, target boundaries (hostnames, IPs, CIDRs, URLs, or read-only local paths), exclusions, permitted categories, prohibited actions (destructive, DoS, persistence, credential theft, exfiltration, malware prohibited by default), testing window/expiry, and rate/concurrency limits.
   - Evaluate policy **twice**: at job creation and immediately before execution.
   - Resolve hostnames to IPs, defend against DNS rebinding, revalidate HTTP redirects and CIDR destinations, and persist an immutable **policy/scope snapshot** per run.
2. **Untrusted Repository Intake:**
   - Validate URLs/protocols (`https://` only by default); block `file://`, loopback, RFC1918 private networks, link-local, and cloud metadata (`169.254.169.254`).
   - Bounded shallow clone (`--depth 1`, size/file-count/time caps), pin exact commit SHA, block path traversal, symlink escapes, and archive bombs.
   - Static inspection only on host — **never** run `README` commands, `Makefile` targets, `setup.py`, or `npm` lifecycle scripts on the host.
3. **Hardened Container Execution:**
   - Dedicated disposable container per job; non-root user; `--cap-drop=ALL`; `--security-opt=no-new-privileges`; seccomp/AppArmor; `--read-only` root filesystem with bounded writable scratch/output dirs; explicit `--cpus`, `--memory`, `--pids-limit`, and wall-clock timeout.
   - Never `--privileged`, never host networking, never mount `/var/run/docker.sock`, never mount `$HOME`, `~/.ssh`, credentials, or unrelated host paths.
   - Separate build-time network from assessment-time network; enforce target egress allowlists **outside** the tool process (via isolated internal Docker network + controlled host/sidecar egress proxy or firewall policy) so neither the tool nor LLM can bypass scope.
   - Mark tools **unsupported** if they cannot run safely within these constraints.
4. **Emergency Stop & Cleanup Guarantees:**
   - Show `stopping` until termination is confirmed; cancel queued jobs, terminate active processes, stop and disconnect containers, revoke temporary credentials, remove ephemeral networks/volumes, and record an immutable audit event.
5. **Desktop & Report Integrity:**
   - Bind FastAPI exclusively to `127.0.0.1` with an ephemeral per-launch bearer token shared between Tauri and backend.
   - Enforce Tauri 2 strict capabilities and CSP (with Emotion style nonce support).
   - Preserve raw tool outputs separately from normalized findings with SHA-256 hashes, atomic file writes, strict JSON schema validation, and HTML output escaping (preventing stored XSS from malicious target responses).

---

## 7. Architecture Gaps

| Architectural Layer | Target Capability | Current State | Gap Severity |
|---|---|---|---|
| **Desktop Shell (Tauri 2)** | Native Linux desktop window, backend sidecar/lifecycle, OS Desktop path resolution, strict CSP & IPC capabilities | Absent | Full build needed |
| **Frontend UI (React + TS + MUI)** | Crystalline shell, dark mode, Engagement/Target/Tool/LLM/Run/Findings/History views, live SSE monitoring | `bv-redesign/` reference ready; no app code | Full build needed |
| **Backend API (FastAPI)** | Thin typed routes, centralized validated settings, local auth middleware, structured logging | Absent | Full build needed |
| **Persistence (SQLite → PG)** | SQLite (WAL mode), repository abstraction, Alembic migrations | Absent | Full build needed |
| **Engagement Policy Engine** | Default-deny authorization, scope/exclusion/CIDR/DNS/redirect/expiry evaluator, immutable snapshots | Absent | Full build needed (security-critical) |
| **Repository Intake & Analyzer** | Safe bounded clone, commit pinning, static inspection, fact/inference/unknown Tool Profile | Absent | Full build needed (security-critical) |
| **Environment Manager & Adapters** | Hardened disposable Docker builder/runner, egress allowlist, typed adapter contract, bounded repair loop | Absent | Full build needed (security-critical) |
| **LLM Manager** | Multi-provider (`claude_proxy`, Gemini, OpenAI-compatible), redaction, prompt-injection defense, schema validation | Unhardened `claude_proxy.py` prototype only | Significant refactor & expansion |
| **Orchestrator & Worker** | Lightweight SQLite-backed job queue (concurrency=1), state machine, SSE streaming, Emergency Stop | Absent | Full build needed |
| **Results & Reporting** | Canonical versioned JSON schema, raw evidence + hashes, atomic writes, sanitized HTML reports, Desktop export | Absent | Full build needed |
| **History & Comparison** | Immutable run archive, safe rerun with re-validated policy, side-by-side finding diff | Absent | Full build needed |
| **Audit & Testing** | Immutable security audit log, full unit/integration/security/E2E test suite with local fixtures | Absent | Full build needed |

---

## 8. Recommended Target Architecture

### Architectural Pattern: Local-First Modular Monolith with Isolated Execution Boundary

Designed explicitly for **low resource footprint** (4-core / 6.4 GiB available RAM) while preserving clean seams for future **PostgreSQL** and **remote execution workers**.

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                        Tauri 2 Desktop Shell (Linux)                       │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │  React + TypeScript + MUI 7 (Crystalline Design System, Light/Dark)  │  │
│  │  • CrystallineShell (256px Drawer + 64px Glass Topbar)               │  │
│  │  • REST API client (typed) + SSE live job/log stream                 │  │
│  │  • Global Emergency Stop control during active runs                  │  │
│  └───────────────────────────────┬──────────────────────────────────────┘  │
│         Tauri IPC (OS Desktop    │  HTTP + SSE over 127.0.0.1              │
│         path, window, lifecycle) │  (per-launch Bearer token)              │
└──────────────────────────────────┼─────────────────────────────────────────┘
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│              FastAPI Backend Modular Monolith (127.0.0.1 only)             │
│                                                                            │
│  API Layer (thin routes + SSE) ──► Audit Service (immutable event log)     │
│        │                                                                   │
│        ├──► Engagement Policy Engine (deterministic default-deny)          │
│        ├──► Target Manager & Repository Analyzer (static, no host exec)    │
│        ├──► Orchestrator & Lightweight Job Runner (concurrency=1 default)  │
│        ├──► Results Analyzer & Report Generator (JSON v1 + safe HTML)      │
│        └──► LLM Manager (redaction + prompt-injection framing + Pydantic)  │
│                   │                                                        │
│     ┌─────────────┼─────────────────────────────┐                          │
│     ▼             ▼                             ▼                          │
│  SQLite (WAL)  OS Keyring              LLM Provider Adapters               │
│  via Repo      (Secret Service /       • Hardened ClaudeProxy (127.0.0.1)  │
│  Abstraction   encrypted fallback)     • Gemini API (httpx, opt-in)        │
│  (PG-ready)                            • OpenAI-Compatible / Ollama        │
└───────────────────┬────────────────────────────────────────────────────────┘
                    │  ExecutionBackend Interface
                    │  (LocalDockerExecutor now; RemoteWorkerExecutor later)
                    ▼
┌────────────────────────────────────────────────────────────────────────────┐
│             Isolated Docker Execution Boundary (Per-Job Disposable)        │
│  • Non-root, --cap-drop=ALL, read-only rootfs, no-new-privileges           │
│  • Strict CPU/RAM/PID/timeout caps; NO Docker socket; NO host $HOME mounts │
│  • Internal Docker network ──► Controlled Egress Enforcer (scope allowlist,│
│    DNS validation, blocks LAN/host/metadata) ──► Authorized Target ONLY    │
└────────────────────────────────────────────────────────────────────────────┘
```

### Key Architectural Decisions

- **No heavyweight infrastructure:** Zero Redis, Celery, RabbitMQ, or Kubernetes. Background jobs use a lightweight `asyncio` worker coordinated through SQLite state transitions with a default concurrency limit of **1 active Docker assessment**.
- **Single live-update mechanism:** **Server-Sent Events (SSE)** for backend→UI streaming (logs, stage transitions, elapsed timer, heartbeats) paired with standard REST endpoints for commands (`POST /api/assessments/{id}/stop`) and full-state reconciliation on reconnect.
- **SQLite with PostgreSQL seam:** SQLAlchemy 2.0 + Alembic migrations with strict repository interfaces (`backend/app/repositories/`) and SQLite WAL mode for smooth concurrent reads during active runs.
- **Hybrid remote-worker readiness:** The orchestrator invokes tools strictly through an abstract `ExecutionBackend` contract (`prepare_environment`, `start_job`, `stream_events`, `cancel_job`, `collect_artifacts`, `cleanup`), accepting an immutable signed `PolicySnapshot` and `AdapterRunSpec`. Implementing `LocalDockerExecutor` first lets a future `RemoteWorkerExecutor` (authenticated pull/push worker agent) plug in without refactoring the orchestrator, policy engine, or UI.
- **Egress isolation without host root hacks:** Assessment containers attach to an `--internal` Docker bridge network (no direct internet or host route). Permitted HTTP/HTTPS/TCP egress routes through a tightly constrained, policy-enforcing egress proxy container/sidecar controlled by the backend that resolves DNS, validates every destination IP and redirect against the immutable `PolicySnapshot`, and denies loopback, RFC1918 (unless explicitly authorized), host interfaces, and cloud metadata endpoints.

---

## 9. Proposed Directory Structure

Aligned directly with `AGENTS.md`, adding `src-tauri/` for Tauri 2 while keeping `bv-redesign/` untouched as the visual source of truth:

```text
/home/destiny/Maxim-Auto/
├── AGENTS.md
├── PROJECT_RECONNAISSANCE.md
├── .gitignore
├── .env.example
├── bv-redesign/                       # Preserved read-only design reference
├── claude_proxy.py                    # Preserved until superseded by hardened proxy in Phase 4
├── src-tauri/                         # Tauri 2 desktop shell
│   ├── Cargo.toml
│   ├── tauri.conf.json
│   ├── capabilities/
│   └── src/
│       └── main.rs / lib.rs           # Backend lifecycle, OS Desktop path, IPC commands
├── frontend/                          # React + TypeScript + Vite + MUI 7 (Crystalline)
│   ├── index.html                     # Blocking anti-flash themeInitSnippet + CSP nonce shim
│   ├── package.json
│   ├── tsconfig.json                  # strict: true, no any
│   ├── vite.config.ts
│   └── src/
│       ├── app/                       # Router, CrystallineShell composition, screen layouts
│       ├── theme/                     # crystallineMuiTheme adapter, MUI TS augmentation, dark-mode hook
│       ├── components/                # Reusable Crystalline UI components & inline SVG Icon library
│       ├── features/                  # engagements/, targets/, tools/, llm/, assessments/, findings/, history/
│       ├── hooks/                     # SSE live stream hook, elapsed timer, polling/reconcile hooks
│       ├── lib/                       # Typed API client, error handling, formatters
│       ├── stores/                    # Minimal shared UI state (e.g., active engagement/run banner)
│       ├── types/                     # Shared TypeScript domain & API contracts
│       └── assets/                    # Approved local visual assets (logos per branding decision)
├── backend/
│   ├── pyproject.toml                 # Dependencies, ruff, mypy, pytest configuration
│   └── app/
│       ├── main.py                    # FastAPI app factory, lifespan, local auth middleware
│       ├── api/                       # Thin versioned HTTP/SSE routers (/api/v1/...)
│       ├── core/                      # Pydantic settings, structured logging, secret scrubber, errors
│       ├── domain/                    # Pure domain models, state machines, enums
│       ├── repositories/              # SQLite/SQLAlchemy repository interfaces & implementations
│       ├── schemas/                   # Pydantic v2 request/response & canonical report v1 schemas
│       └── services/
│           ├── audit/                 # Immutable security & lifecycle audit log
│           ├── engagement_policy/     # Deterministic default-deny scope/ROE/DNS/CIDR engine
│           ├── target_manager/        # Target validation & persistence
│           ├── llm_manager/           # Multi-provider adapters, redaction, prompt-injection defense
│           ├── repository_analyzer/   # Safe bounded git intake & static tool profiler
│           ├── environment_manager/   # Hardened Docker lifecycle, egress policy, bounded repair
│           ├── orchestrator/          # Job state machine, queue, SSE event bus, Emergency Stop
│           ├── results_analyzer/      # Raw evidence store, normalization, dedup, provenance
│           └── report_generator/      # Atomic JSON v1 + escaped HTML report writer
├── workers/                           # Lightweight background execution entry point (remote-ready seam)
├── execution/
│   ├── adapters/                      # Typed ToolAdapter base contract & vetted tool adapters
│   ├── policies/                      # Seccomp profiles, resource limits, egress allowlist configs
│   └── templates/                     # Reviewed minimal non-root Docker build/run templates
├── migrations/                        # Alembic SQLite/PostgreSQL schema migrations
├── tests/
│   ├── backend/                       # Unit & API integration tests
│   ├── security/                      # Mandatory AGENTS.md security-boundary test suites
│   ├── frontend/                      # Vitest component & theme tests
│   ├── fixtures/                      # Safe mock repos, mock LLM responses, local vulnerable fixtures
│   └── e2e/                           # End-to-end workflow verification
├── docs/                              # ADRs, canonical report schema docs, threat model
└── scripts/                           # Dev launcher, hardened claude_proxy runner, verification scripts
```

---

## 10. Phased Implementation Roadmap

Each phase is small, vertical, and independently testable before advancing to the next.

### Phase 0 — Environment Verification, Repo Hygiene & Decision Lock
- **Goal:** Confirm host prerequisites and lock unresolved architectural choices before writing application code.
- **Deliverables:**
  - Verify host toolchains (`node`/`npm`, `rustc`/`cargo`, `webkit2gtk-4.1`/`gtk+-3.0`, Docker daemon permissions, `claude` CLI, Python 3.12–3.14 wheel compatibility).
  - Initialize Git repository, `.gitignore` (excluding `.env`, SQLite DBs, raw scan artifacts, secrets, build caches), and `.env.example`.
  - Record decisions on branding, Python version, proxy strategy, and first reference adapter in `docs/adr/`.
- **Verification:** Clean `git status`; documented host toolchain verification log; zero secrets tracked.

### Phase 1 — Backend Foundation, SQLite Persistence & Audit Service
- **Goal:** Stand up a secure, typed, tested FastAPI modular monolith bound to `127.0.0.1`.
- **Deliverables:**
  - `backend/pyproject.toml`, Pydantic startup settings, structured JSON logger with automatic secret scrubbing.
  - Ephemeral session bearer-token auth middleware for local desktop API calls.
  - SQLite (WAL mode) + SQLAlchemy 2.0 + Alembic initial migration + repository abstractions (`AuditEvent`, `Setting`).
  - `GET /api/v1/health` and `GET /api/v1/audit` endpoints.
- **Verification:** `pytest` unit/integration tests pass; Alembic upgrade/downgrade cycle succeeds; `ruff` and `mypy` pass; unauthorized requests rejected (`401`).

### Phase 2 — Frontend & Tauri 2 Desktop Shell (Crystalline UI)
- **Goal:** Establish the desktop shell and prove the Crystalline design system in both light and dark modes before building feature pages.
- **Deliverables:**
  - Scaffold Vite + React + TypeScript (`strict: true`) + `@mui/material` (≥ 6.4 / v7) + Tauri 2 (`src-tauri/`).
  - Integrate `crystallineMuiTheme` with TypeScript module augmentation (`mui.d.ts`), single-source CSS variables via `MuiCssBaseline`, `CrystallineShell` (256px `Drawer`, 64px sticky glass `Header` with `@supports not` fallback, responsive off-canvas), and inline SVG `Icon` wrapper populated from `bv-redesign/assets/icons/`.
  - Wire dark mode (`cybersentinel_theme` cookie + `cybersentinel:themechange` event, blocking `themeInitSnippet()` in `index.html`, `MutationObserver`, conditional `Secure` flag) and Tauri CSP nonce shim for Emotion.
  - Add Tauri IPC commands for resolving the OS Desktop directory and checking backend connectivity.
- **Verification:** `tsc --noEmit`, lint, Vitest shell tests, `bv-redesign/scripts/contrast_check.py` exits `0` with empty allowlist, Crystalline 22-item gotchas grep check, and visual inspection in both light and dark themes (desktop and narrow widths) with zero theme flash.

### Phase 3 — Engagements, Targets & Deterministic Scope Policy Engine
- **Goal:** Build and rigorously test the mandatory authorization and default-deny scope boundary before any tool execution exists.
- **Deliverables:**
  - Domain models, migrations, repositories, and API routes for `Engagement`, `Target`, `Exclusion`, `AuthorizationRecord`, and immutable `PolicySnapshot`.
  - Deterministic `engagement_policy` evaluator: validates target allowlists (hostname, IP, CIDR, URL, read-only local path), explicit exclusions, prohibited actions, time windows/expiry, DNS resolution & rebinding checks, and redirect validation — defaulting to **deny** on any ambiguity or failure.
  - Crystalline UI screens for creating/managing Engagements and Targets, displaying clear authorization state, expiry, and scope summaries.
- **Verification:** Exhaustive `tests/security/test_engagement_policy.py` (default-deny, exclusions, CIDR boundaries, expired auth, DNS rebinding, out-of-scope redirects, malformed scope); frontend form validation tests.

### Phase 4 — Hardened LLM Manager & Multi-Provider Integration
- **Goal:** Replace unsafe direct proxy exposure with a secure, cancellable, multi-provider LLM subsystem.
- **Deliverables:**
  - `LLMProvider` abstraction in `backend/app/services/llm_manager/` with:
    1. `ClaudeProxyAdapter` + hardened loopback-only local proxy (`127.0.0.1`, bearer auth, `/v1/complete` & `/health`, model allowlist, payload cap, concurrency cap, cancellable subprocess).
    2. `GeminiAdapter` (official Gemini REST API with structured JSON schema support).
    3. `OpenAICompatibleAdapter` (OpenAI + local Ollama/LM Studio/vLLM support).
  - OS keyring credential storage (with documented encrypted fallback), pre-request secret redaction filter, prompt-injection data-framing helpers, Pydantic structured-output parser, explicit external data-sharing privacy opt-in.
  - Crystalline **LLM Settings** screen (provider/model config, privacy mode toggle, safe connection test).
- **Verification:** Mocked provider tests for timeouts, retries, cancellation, malformed JSON outputs, secret redaction, prompt-injection resilience, and zero credential exposure in API responses/logs.

### Phase 5 — Safe Repository Intake & Static Tool Analyzer
- **Goal:** Safely ingest untrusted security-tool repositories and produce evidence-backed Tool Profiles without executing untrusted code on the host.
- **Deliverables:**
  - `repository_analyzer` service: strict URL/protocol validation (SSRF/loopback/RFC1918/metadata blocking), bounded shallow Git clone (`--depth 1`, size/file/timeout caps), commit SHA pinning, path-traversal and symlink-escape defenses.
  - Static inspector detecting languages, manifests, Dockerfiles/Compose files, entry points, network/config needs, and security warnings — producing a structured `ToolProfile` separating **observed facts**, **inferences**, and **unknowns** with file-path evidence.
  - Optional LLM-assisted capability classification/explanation (strictly schema-validated, data-framed).
  - Crystalline **Tool Catalog & Intake** UI showing profile provenance, commit hash, and security warnings.
- **Verification:** Security tests against malicious local fixture repos (symlinks, path traversal, SSRF URLs, oversized inputs, prompt-injection READMEs) confirming zero host code execution.

### Phase 6 — Isolated Environment Manager, Tool Adapter Contract & First Reference Adapter
- **Goal:** Execute vetted tools strictly inside hardened, disposable Docker containers with external egress controls.
- **Deliverables:**
  - Typed `ToolAdapter` contract (`execution/adapters/base.py`) and reviewed non-root templates (`execution/templates/`).
  - `environment_manager`: builds untrusted repos only inside disposable constrained build containers; runs assessment containers non-root with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, read-only rootfs, CPU/RAM/PID/timeout caps, no Docker socket, no sensitive mounts; enforces separate build vs assessment networks and external egress allowlist; guarantees container/network/volume cleanup.
  - Bounded, reversible LLM-assisted build-repair loop (typed patch actions, max retry budget, rollback on failure).
  - One vetted reference `ToolAdapter` tested solely against a local deliberately vulnerable fixture container.
- **Verification:** Docker container inspection tests verifying non-root UID, dropped capabilities, read-only rootfs, resource limits, blocked out-of-scope/host/metadata egress, and complete cleanup after success and failure.

### Phase 7 — Autonomous Orchestrator, Live Monitoring & Emergency Stop
- **Goal:** Coordinate end-to-end authorized runs with live telemetry and confirmed Emergency Stop.
- **Deliverables:**
  - SQLite-backed job queue (concurrency = 1 default) and explicit state machine (`queued` → `validating` → `preparing` → `running` → `analyzing` → `reporting` → `completed` | `failed` | `stopping` → `stopped`).
  - `ExecutionBackend` seam (`LocalDockerExecutor`) ready for future remote workers.
  - SSE streaming endpoint (`/api/v1/assessments/{id}/events`) broadcasting stage updates, sanitized logs, elapsed time, and completion.
  - **Emergency Stop** endpoint & prominent UI control: transitions to `stopping`, cancels queued steps, kills processes, stops & disconnects containers, cleans up resources, records audit event, then transitions to `stopped`.
  - Crystalline **Active Assessment Monitor** UI with reconnect reconciliation.
- **Verification:** Integration tests for full autonomous run against local fixture target, mid-run Emergency Stop verifying container termination before `stopped` status is reported, and UI reconnect reconciliation.

### Phase 8 — Results Analysis, Evidence Preservation & Report Generation
- **Goal:** Produce schema-validated, evidence-backed JSON and sanitized HTML reports saved atomically to the user's chosen directory (Desktop default).
- **Deliverables:**
  - Versioned canonical JSON assessment report schema (`v1`) covering all `AGENTS.md` metadata, tool/commit provenance, LLM metadata, policy snapshot ID, findings (stable IDs, severity separate from confidence, verification status, evidence links, remediation), errors/warnings/skipped actions, and SHA-256 artifact hashes.
  - `results_analyzer` preserving immutable raw outputs separately from normalized findings and carefully deduplicating with evidence links.
  - `report_generator` performing schema validation, atomic writes (temp file + fsync + rename), HTML escaping (XSS-safe), and writing to configurable output directory (OS Desktop default resolved via Tauri).
  - Crystalline **Findings & Report Viewer** UI using Crystalline severity badges + text/icon indicators.
- **Verification:** JSON schema validation tests, atomic write crash-safety tests, stored-XSS payload escaping tests in HTML reports, and Desktop export verification.

### Phase 9 — Assessment History, Rerun & Comparison
- **Goal:** Support immutable assessment archives, safe reruns, and cross-run finding comparisons.
- **Deliverables:**
  - Immutable history list & detail views; retention and explicit local cleanup actions (with user confirmation dialogs).
  - **Rerun** workflow cloning run configuration while creating a brand-new immutable assessment record and **re-evaluating** current authorization/expiry/policy (never overwriting prior artifacts).
  - **Comparison** view computing new, resolved, persistent, and severity-changed findings between two runs.
- **Verification:** Tests confirming prior artifacts are never overwritten, expired engagements block reruns, and diff calculations handle edge cases accurately.

### Phase 10 — Security Hardening, Resource Verification & Packaging
- **Goal:** Complete end-to-end verification, resource profiling, and Linux desktop packaging.
- **Deliverables:**
  - Full automated security regression suite covering every `AGENTS.md` requirement.
  - Memory/CPU soak test verifying smooth operation within the 6.4 GiB available RAM envelope.
  - Tauri 2 Linux bundle build (`.AppImage` / `.deb`) with bundled/managed backend startup.
  - Remote-worker protocol ADR documenting Phase 11+ hybrid execution extension.
- **Verification:** All frontend, backend, security, contrast, and E2E suites pass; clean desktop launch and end-to-end run against local fixture target.

---

## 11. Testing and Verification Strategy

### Test Layers & Tooling

| Layer | Tools / Mechanism | Scope |
|---|---|---|
| **Backend Unit & API** | `pytest`, `pytest-asyncio`, `httpx` (ASGI), `ruff`, `mypy` | Domain rules, Pydantic schemas, repository CRUD, Alembic upgrade/downgrade, API auth & error contracts. |
| **Security Boundary Suite** | Dedicated `tests/security/` (`pytest`) | Mandatory verification of every security control in `AGENTS.md` (see checklist below). |
| **Frontend Static & Unit** | `tsc --noEmit` (strict, zero `any`), ESLint, Vitest + React Testing Library | Component states (loading, empty, error, active, disabled), API typing, dark-mode observer, Emergency Stop UX. |
| **Design System & Accessibility** | `bv-redesign/scripts/contrast_check.py`, `audit_frontend.py`, 22-item `gotchas.md` grep audit | WCAG 2.1 AA contrast with empty allowlist, zero unauthorized CSS/font/icon libraries, light/dark visual checks. |
| **Container & Adapter Contract** | `pytest` marked `@pytest.mark.docker` (run sequentially) | Hardened Docker flags, egress allowlist blocks, adapter contract compliance, guaranteed cleanup. |
| **End-to-End** | Playwright / Tauri smoke test against local mock target fixture | Full flow: create engagement → intake fixture tool → run → live SSE → Emergency Stop / completion → report saved atomically. |

### Mandatory Security Test Checklist (`AGENTS.md`)

1. Default-deny scope evaluation (missing, empty, ambiguous, malformed, or conflicting rules).
2. Explicit exclusions overriding broad target inclusions (host, IP, CIDR, path, port).
3. Out-of-scope HTTP redirect blocking and DNS rebinding rejection.
4. Expired authorization and outside-testing-window rejection (both at creation and pre-execution).
5. Cancellation and Emergency Stop (confirming `stopping` → `stopped` only after container/process termination and cleanup).
6. Container hardening enforcement (non-root, dropped caps, read-only rootfs, resource limits, no Docker socket, blocked host/metadata egress).
7. Repository intake defenses (SSRF URL rejection, `file://`/private IP blocking, path traversal, symlink escape, archive-bomb/size cap, zero host script execution).
8. Prompt-injection handling (malicious instructions embedded in fixture README/scan output cannot alter scope, tool flags, or schema).
9. Secret redaction (API keys, bearer tokens, cookies, private keys stripped before LLM calls, logs, UI streams, and reports).
10. LLM timeout, rate-limit backoff, cancellation, and malformed structured-output handling without unsafe silent fallback.
11. Report canonical JSON schema validation, atomic write safety, and HTML XSS escaping.

### Resource-Aware Execution Policy

- Run Docker integration tests **sequentially** (`-n 1`) to avoid spiking RAM/CPU on the 4-core / 6.4 GiB available workstation.
- Cap unit-test parallelism (`pytest -n 2` max) and Rust compilation jobs (`CARGO_BUILD_JOBS=2`).
- Never test against external or third-party hosts; use local mock HTTP servers and local disposable deliberately vulnerable containers only.

---

## 12. Important Technical Risks & Unresolved Decisions

### Key Technical Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| **Python 3.14 native wheel gaps** (`pydantic-core`, `sqlalchemy`, `cryptography`) | Medium–High | Blocks Phase 1 setup | Verify wheels in Phase 0; use a dedicated Python 3.12 or 3.13 virtual environment if any core dependency lacks 3.14 wheels. |
| **Unverified host toolchains** (`node`, `rustc`, `webkit2gtk-4.1`, Docker daemon, `claude` CLI) | Medium | Delays Phase 2 / Phase 6 | Run a read-only host prerequisite check in Phase 0 before scaffolding. |
| **Workstation RAM/CPU pressure** (~6.4 GiB available RAM, 4 cores) | High | Slow Rust/Vite builds or OOM during Docker runs | Limit active assessments to 1, cap container memory (512 MiB–1 GiB), set `CARGO_BUILD_JOBS=2`, avoid heavyweight infra (no Redis/Celery). |
| **External egress allowlist enforcement on Linux Docker** | High | Scope escape if enforced only inside tool | Attach assessment containers to an `--internal` Docker network with traffic routed strictly through a backend-managed egress proxy that pins DNS and validates every destination/redirect against `PolicySnapshot`. |
| **Tauri 2 WebKitGTK cookie persistence & CSP vs Emotion** | Medium | Theme fails to persist across restarts or MUI styles blocked by CSP (Gotcha D14) | Test `document.cookie` persistence in WebKitGTK early in Phase 2; include `<head>` nonce shim or `@emotion/cache` under strict CSP. |
| **Claude CLI unintended workspace/tool access** | Medium | Host file leakage or unexpected agentic behavior during `claude --print` | Run CLI in an empty temp working directory with stripped env vars and explicit non-agentic/no-tools flags; validate `model` strictly. |
| **LLM build-repair loop safety** | Medium | Unsafe patch execution or infinite retry loops | Restrict repairs to typed, bounded patch actions executed only inside disposable build containers with a hard attempt cap (e.g., max 2–3 attempts) and automatic rollback. |

### Approved Architectural Decisions (Recorded in `docs/adr/` during Phase 0)

All six previously unresolved decisions have been approved and recorded as ADRs:

1. **Branding (`ADR-002`):** CyberSentinelAI branding using the Crystalline design system (`react-mui`); no Bureau Veritas logos, trademarks, or copyright footers.
2. **Python Environment (`ADR-003`):** Dedicated virtual environment targeting `requires-python = ">=3.13"`; because `python3.13` is absent on Ubuntu 26.04.1 LTS and all 11 backend packages + native extensions publish Python 3.14 wheels, host Python 3.14.4 in `backend/.venv` is the recommended local default (with optional `uv`-managed Python 3.13).
3. **LLM Architecture (`ADR-004`):** Provider-agnostic backend `LLMProvider` abstraction; preserve `claude_proxy.py` untouched until its hardened replacement is implemented and verified in Phase 4.
4. **First Reference Tool Adapter (`ADR-006`):** Lightweight deterministic mock security scanner in a minimal hardened Docker container for the initial end-to-end workflow.
5. **External LLM Privacy (`ADR-005`):** Disabled by default; require explicit consent before transmitting private source code or assessment evidence to cloud providers.
6. **Desktop Theme Persistence (`ADR-007`):** Retain Crystalline cookie (`cybersentinel_theme`) + `data-theme` contract, with local backend settings persistence as a desktop fallback.

*(See also `ADR-001` for the local-first, hybrid-ready architecture baseline.)*
