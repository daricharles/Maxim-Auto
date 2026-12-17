# ADR-007: Desktop Theme Persistence Strategy

**Status:** Accepted  
**Date:** 2026-12-17  

## Context

The Crystalline design system (`bv-redesign/reference/dark-mode.md`) specifies a strict dark-mode contract:
- `data-theme="light" | "dark"` explicitly set on `<html>` as the single source of truth, observed by React via `MutationObserver`.
- Blocking `<head>` anti-flash `<style>` + `<script>` (`themeInitSnippet`) executed before the module bundle.
- Persistence via a cookie (`SameSite=Lax`, `Secure` only on `https:`, renamed to application prefix `cybersentinel_theme`) and a `CustomEvent` (`cybersentinel:themechange`) for canvas/third-party widgets. `localStorage` is explicitly forbidden by `bv-redesign`.

In a Tauri 2 Linux desktop application using WebKitGTK 4.1 (`tauri://localhost` or `http://tauri.localhost` custom protocol origins), WebView cookie storage across cold application restarts can vary by WebKitGTK version and custom-scheme handling. Relying solely on WebView cookies risks losing the user's selected theme after restarting the desktop app.

## Decision

Retain the **Crystalline `data-theme` + cookie contract** as the primary browser/runtime mechanism and add **local backend settings persistence as a desktop fallback**:

1. **Preserve Crystalline Contract Intact:**
   - Use `cybersentinel_theme` cookie and `cybersentinel:themechange` `CustomEvent` consistently across `index.html` (`themeInitSnippet`) and `crystallineMuiTheme`.
   - Keep `data-theme` on `<html>` as the single runtime source of truth observed by React (`MutationObserver`), with `color-scheme` in both `:root` and `[data-theme="dark"]`, and zero use of `localStorage`.
2. **Backend Settings Fallback for Desktop Persistence:**
   - Persist the user's theme preference (`light | dark | system`) in the SQLite `settings` table via the local FastAPI backend (`GET/PUT /api/v1/settings/preferences`).
   - On theme toggle, update `data-theme`, write the `cybersentinel_theme` cookie, dispatch `cybersentinel:themechange`, and asynchronously persist the choice to the backend settings endpoint.
   - On desktop startup, if the `cybersentinel_theme` cookie is absent (e.g., cleared by WebKitGTK across restarts) and the backend returns a saved preference, re-apply `data-theme` and re-seed the cookie immediately.
   - Where Tauri serves or bootstraps the initial HTML/WebView state, pass the persisted preference cleanly so cold restarts avoid light/dark flashing.

## Alternatives Considered

- **Cookie-Only Without Backend Fallback:** Rejected because if WebKitGTK clears custom-scheme cookies on restart, desktop users would lose their dark-mode preference every session.
- **Use `localStorage` Instead of Cookies:** Rejected because `bv-redesign` explicitly forbids `localStorage` for theme storage and its audit/verification contract checks for cookie-backed persistence.
- **Backend-Only Without Cookie or Blocking Init Script:** Rejected because waiting for an async HTTP fetch before setting `data-theme` causes a visible light-to-dark flash on every page load/reload (violating `bv-redesign/reference/gotchas.md` item 6).

## Consequences

- **Positive:** 100% compliant with `bv-redesign` dark-mode rules and verification scripts; zero white flash on navigation/reload; reliable cross-restart theme persistence in Tauri 2 Linux desktop environments; aligns with `AGENTS.md` rule to persist durable user preferences in the backend.
- **Negative:** Introduces a lightweight startup reconciliation path between cookie state and backend preference, requiring tests covering both cookie-present and cookie-cleared desktop restarts.
