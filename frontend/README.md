# CyberSentinelAI Frontend & Desktop Shell (Phase 2B)

React 19 + TypeScript 5.9 + Vite 7 + Material UI 7 (Crystalline `react-mui` track) desktop UI packaged with Tauri 2 (`../src-tauri`).

---

## Prerequisites

- **Node.js `v26.13.1`** (`lts/lithium` via NVM) and **`npm 11.20.0`**
- **Rust / Cargo** (`rustc 1.100.1+`, `cargo 1.100.1+`) and Linux WebKitGTK 4.1 development libraries (`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`) for Tauri 2 desktop builds.

Ensure NVM and Cargo are loaded in your shell:

```bash
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
source "$HOME/.cargo/env"
```

---

## Install Dependencies

```bash
cd /home/destiny/Maxim-Auto/frontend
npm install
```

---

## Development & Verification Commands

Run from `/home/destiny/Maxim-Auto/frontend`:

```bash
# Start Vite dev server (loopback only: http://127.0.0.1:5173)
npm run dev

# Static TypeScript type checking (strict mode)
npm run typecheck

# ESLint checks
npm run lint

# Vitest unit & component tests
npm test

# Production frontend bundle (tsc -b && vite build)
npm run build
```

---

## Tauri 2 Desktop Commands

Always set `CARGO_BUILD_JOBS=2` on resource-constrained workstations to keep Rust compilation memory bounded:

```bash
cd /home/destiny/Maxim-Auto/frontend

# Launch Tauri 2 desktop app in development mode (starts Vite automatically)
CARGO_BUILD_JOBS=2 npm run tauri -- dev

# Compile a Tauri 2 debug binary without creating distribution bundles
CARGO_BUILD_JOBS=2 npm run tauri -- build --debug --no-bundle

# Build production desktop bundles (.deb / .AppImage)
CARGO_BUILD_JOBS=2 npm run tauri -- build
```

---

## Design System Rules (`bv-redesign` Crystalline)

- **Theme module:** `src/theme/crystallineMuiTheme.js` (copied from `bv-redesign/assets/crystallineMuiTheme.js` with only `THEME_COOKIE` and `THEME_CHANGE_EVENT` renamed to `cybersentinel_theme` / `cybersentinel:themechange`).
- **Single CSS-variable source:** `MuiCssBaseline` emits `:root` and `[data-theme="dark"]` tokens once; do **not** also link `tokens.css`.
- **Icons:** Inline Tabler-contract SVGs in `src/components/Icons.tsx` only (zero icon packages or icon fonts).
- **Fonts & CSS:** System `Arial, Helvetica, sans-serif` stack only; no Tailwind, Bootstrap, or external webfonts.
- **Branding:** CyberSentinelAI identity only (no Bureau Veritas logos, trademarks, or copyright notices).
