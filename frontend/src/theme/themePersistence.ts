import {
  applyThemeMode,
  readThemeCookie,
  resolveInitialMode,
  THEME_CHANGE_EVENT,
  THEME_COOKIE,
  type ThemeMode,
} from './crystallineMuiTheme.js';

/**
 * Extensible persistence boundary (ADR-007).
 *
 * The Crystalline cookie + `data-theme` attribute remain the primary browser
 * contract. Future phases can supply a Tauri/backend preference adapter here
 * so desktop restarts preserve theme choices even if WebKitGTK clears cookies.
 */
export interface ThemePersistenceAdapter {
  load(): Promise<ThemeMode | null>;
  save(mode: ThemeMode): Promise<void>;
}

export const noopThemePersistenceAdapter: ThemePersistenceAdapter = {
  async load() {
    return null;
  },
  async save() {
    // No-op in Phase 2B until backend preferences endpoint is wired.
  },
};

export function getDocumentThemeMode(): ThemeMode {
  if (typeof document !== 'undefined') {
    const attr = document.documentElement.dataset.theme;
    if (attr === 'dark' || attr === 'light') {
      return attr;
    }
  }
  return resolveInitialMode({ cookie: THEME_COOKIE });
}

export function hasStoredThemeCookie(): boolean {
  const value = readThemeCookie({ cookie: THEME_COOKIE });
  return value === 'dark' || value === 'light';
}

export function setDocumentThemeMode(mode: ThemeMode): ThemeMode {
  return applyThemeMode(mode, {
    cookie: THEME_COOKIE,
    event: THEME_CHANGE_EVENT,
  });
}

export { THEME_CHANGE_EVENT, THEME_COOKIE, type ThemeMode };
