import {
  applyThemeMode,
  readThemeCookie,
  resolveInitialMode,
  THEME_CHANGE_EVENT,
  THEME_COOKIE,
  type ThemeMode,
} from './crystallineMuiTheme.js';
import {
  PreferencesSyncError,
  tauriPreferencesIpcClient,
  type PreferencesIpcClient,
} from '../lib/preferencesIpc';
import type { ThemePreference } from '../types/ipc';

export type ThemeSyncStatus = 'idle' | 'saving' | 'saved' | 'error';

export interface LoadedThemePreference {
  theme: ThemePreference;
  /** True when explicitly persisted in durable storage (SQLite `updatedAt !== null`). */
  persisted: boolean;
}

/**
 * Durable theme persistence boundary (ADR-007).
 *
 * The Crystalline `cybersentinel_theme` cookie + `data-theme` attribute drive
 * zero-flash initial paint, while the SQLite backend adapter provides durable
 * persistence across desktop restarts even when WebKitGTK clears cookies.
 */
export interface ThemePersistenceAdapter {
  load(): Promise<LoadedThemePreference | ThemePreference | null>;
  save(preference: ThemePreference): Promise<void>;
}

export const noopThemePersistenceAdapter: ThemePersistenceAdapter = {
  async load() {
    return null;
  },
  async save() {
    // No-op default used by isolated unit tests that do not test backend IPC.
  },
};

export function createBackendThemePersistenceAdapter(
  client: PreferencesIpcClient = tauriPreferencesIpcClient,
): ThemePersistenceAdapter {
  return {
    async load(): Promise<LoadedThemePreference> {
      const result = await client.getPreferences();
      if (!result.ok) {
        throw new PreferencesSyncError(result.error);
      }
      return {
        theme: result.data.theme,
        persisted: result.data.updatedAt !== null,
      };
    },
    async save(preference: ThemePreference): Promise<void> {
      const result = await client.updatePreferences({ theme: preference });
      if (!result.ok) {
        throw new PreferencesSyncError(result.error);
      }
    },
  };
}

export const tauriThemePersistenceAdapter: ThemePersistenceAdapter =
  createBackendThemePersistenceAdapter(tauriPreferencesIpcClient);

export function getSystemThemeMode(): ThemeMode {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

export function resolveThemeMode(preference: ThemePreference): ThemeMode {
  if (preference === 'dark' || preference === 'light') {
    return preference;
  }
  return getSystemThemeMode();
}

export function readStoredThemePreference(): ThemePreference | null {
  const value = readThemeCookie({ cookie: THEME_COOKIE });
  if (value === 'system' || value === 'light' || value === 'dark') {
    return value;
  }
  return null;
}

export function writeThemePreferenceCookie(preference: ThemePreference): void {
  if (typeof document === 'undefined' || typeof window === 'undefined') {
    return;
  }
  const secure = window.location.protocol === 'https:' ? ';Secure' : '';
  document.cookie = `${THEME_COOKIE}=${preference};path=/;max-age=31536000;SameSite=Lax${secure}`;
}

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
  return readStoredThemePreference() !== null;
}

/**
 * Apply a theme preference to the Crystalline DOM contract (`<html data-theme>`,
 * `cybersentinel_theme` cookie, and `cybersentinel:themechange` CustomEvent).
 */
export function applyThemePreference(
  preference: ThemePreference,
  options: { writeCookie?: boolean; systemMode?: ThemeMode } = {},
): ThemeMode {
  const resolved =
    preference === 'system'
      ? (options.systemMode ?? getSystemThemeMode())
      : resolveThemeMode(preference);
  if (typeof document === 'undefined' || typeof window === 'undefined') {
    return resolved;
  }

  document.documentElement.dataset.theme = resolved;
  if (options.writeCookie !== false) {
    writeThemePreferenceCookie(preference);
  }
  document.dispatchEvent(
    new CustomEvent(THEME_CHANGE_EVENT, {
      detail: { theme: resolved, preference },
    }),
  );
  return resolved;
}

export function setDocumentThemeMode(mode: ThemeMode): ThemeMode {
  return applyThemeMode(mode, {
    cookie: THEME_COOKIE,
    event: THEME_CHANGE_EVENT,
  });
}

export { THEME_CHANGE_EVENT, THEME_COOKIE, type ThemeMode, type ThemePreference };
