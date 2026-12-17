import { CssBaseline } from '@mui/material';
import { createTheme, ThemeProvider as MuiThemeProvider } from '@mui/material/styles';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { PreferencesSyncError } from '../lib/preferencesIpc';
import { crystallineThemeOptions } from './crystallineMuiTheme.js';
import {
  applyThemePreference,
  getDocumentThemeMode,
  getSystemThemeMode,
  noopThemePersistenceAdapter,
  readStoredThemePreference,
  resolveThemeMode,
  type LoadedThemePreference,
  type ThemeMode,
  type ThemePersistenceAdapter,
  type ThemePreference,
  type ThemeSyncStatus,
} from './themePersistence';

export interface ThemeContextValue {
  /** Selected preference (`system` | `light` | `dark`). */
  preference: ThemePreference;
  /** Resolved active Crystalline palette mode (`light` | `dark`). */
  mode: ThemeMode;
  /** Current OS preferred color scheme (`light` | `dark`). */
  systemMode: ThemeMode;
  /** Durable backend persistence status. */
  syncStatus: ThemeSyncStatus;
  /** True when the browser/WebView theme cookie currently holds a stored preference. */
  hasCookiePreference: boolean;
  /** Sanitized persistence failure message, if any. */
  syncError: string | null;
  /** Apply a theme preference immediately and persist it via the configured adapter. */
  setPreference: (next: ThemePreference) => void;
  /** Explicit light/dark mode setter (backward-compatible helper). */
  setMode: (next: ThemeMode) => void;
  /** Header quick-toggle switching between explicit light and dark modes. */
  toggleMode: () => void;
  /** Manually retry persisting an unsaved theme selection. */
  retrySave: () => Promise<void>;
  /** Signal that the local backend transitioned to ready so pending sync can recover. */
  notifyBackendReady: () => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export interface AppThemeProviderProps {
  children: ReactNode;
  persistenceAdapter?: ThemePersistenceAdapter;
}

interface PendingSaveJob {
  version: number;
  preference: ThemePreference;
}

function normalizeLoadedPreference(
  raw: LoadedThemePreference | ThemePreference | null,
): LoadedThemePreference | null {
  if (raw === null) {
    return null;
  }
  if (raw === 'system' || raw === 'light' || raw === 'dark') {
    return { theme: raw, persisted: true };
  }
  if (
    typeof raw === 'object' &&
    (raw.theme === 'system' || raw.theme === 'light' || raw.theme === 'dark') &&
    typeof raw.persisted === 'boolean'
  ) {
    return raw;
  }
  return null;
}

function sanitizeSyncErrorMessage(error: unknown): string {
  if (error instanceof PreferencesSyncError && error.message.trim().length > 0) {
    return error.message;
  }
  return 'Theme updated for this session, but could not be saved to the local backend.';
}

/**
 * Crystalline React theme provider with durable SQLite fallback (ADR-007).
 *
 * Precedence & reconciliation:
 * 1. Early anti-flash paint comes from `<html data-theme>` seeded by `index.html`
 *    using the `cybersentinel_theme` cookie (or OS preference when absent/system).
 * 2. On mount (and once when the backend transitions to ready if startup was still
 *    in progress), backend preferences hydrate asynchronously without blocking render.
 * 3. Any explicit user interaction (`userChangeVersionRef > 0`) always takes
 *    precedence over delayed initial hydration responses.
 * 4. Writes are strictly serialized (no overlapping IPC calls) with latest-wins
 *    coalescing and version guards so stale responses never overwrite newer choices.
 */
export function AppThemeProvider({
  children,
  persistenceAdapter = noopThemePersistenceAdapter,
}: AppThemeProviderProps) {
  const initialCookiePrefRef = useRef<ThemePreference | null>(readStoredThemePreference());
  const [preference, setPreferenceState] = useState<ThemePreference>(
    () => readStoredThemePreference() ?? 'system',
  );
  const [systemMode, setSystemMode] = useState<ThemeMode>(() => getSystemThemeMode());
  const [mode, setModeState] = useState<ThemeMode>(() => getDocumentThemeMode());
  const [hasCookiePreference, setHasCookiePreference] = useState<boolean>(
    () => readStoredThemePreference() !== null,
  );
  const [syncStatus, setSyncStatus] = useState<ThemeSyncStatus>('idle');
  const [syncError, setSyncError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const adapterRef = useRef(persistenceAdapter);
  const userChangeVersionRef = useRef(0);
  const hydratedRef = useRef(false);
  const hydrateInFlightRef = useRef(false);
  const saveInFlightRef = useRef(false);
  const pendingSaveRef = useRef<PendingSaveJob | null>(null);

  useEffect(() => {
    adapterRef.current = persistenceAdapter;
  }, [persistenceAdapter]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Observe `<html data-theme>` rather than letting React unilaterally own it
  useEffect(() => {
    const syncFromDom = () => {
      const current = document.documentElement.dataset.theme;
      if (current === 'dark' || current === 'light') {
        setModeState(current);
      }
    };

    const observer = new MutationObserver(syncFromDom);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme'],
    });
    return () => observer.disconnect();
  }, []);

  // Attach the OS color-scheme listener ONLY while preference is `system`.
  // Switching to `light` or `dark` cleanly removes the listener via effect cleanup.
  useEffect(() => {
    if (
      preference !== 'system' ||
      typeof window === 'undefined' ||
      typeof window.matchMedia !== 'function'
    ) {
      return undefined;
    }
    const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
    const onSystemChange = (event: MediaQueryListEvent) => {
      const nextSystem: ThemeMode = event.matches ? 'dark' : 'light';
      setSystemMode(nextSystem);
      const applied = applyThemePreference('system', {
        writeCookie: false,
        systemMode: nextSystem,
      });
      setModeState(applied);
    };

    mediaQuery.addEventListener('change', onSystemChange);
    return () => mediaQuery.removeEventListener('change', onSystemChange);
  }, [preference]);

  const hydrateFromBackend = useCallback(async () => {
    if (
      !mountedRef.current ||
      hydratedRef.current ||
      hydrateInFlightRef.current ||
      userChangeVersionRef.current > 0
    ) {
      return;
    }

    const activeAdapter = adapterRef.current;
    const versionAtStart = userChangeVersionRef.current;
    hydrateInFlightRef.current = true;

    try {
      const rawLoaded = await activeAdapter.load();
      if (!mountedRef.current || adapterRef.current !== activeAdapter) {
        return;
      }

      // User selected a theme while hydration was in flight — never overwrite their newer choice.
      if (userChangeVersionRef.current !== versionAtStart) {
        hydratedRef.current = true;
        return;
      }

      const loaded = normalizeLoadedPreference(rawLoaded);
      hydratedRef.current = true;

      if (loaded === null) {
        return;
      }

      // Reconcile when backend holds an explicitly persisted preference, or when no cookie existed.
      const shouldApply = loaded.persisted || initialCookiePrefRef.current === null;
      if (shouldApply) {
        setPreferenceState(loaded.theme);
        const appliedMode = applyThemePreference(loaded.theme, { writeCookie: loaded.persisted });
        setModeState(appliedMode);
        if (loaded.persisted) {
          setHasCookiePreference(true);
          setSyncStatus('saved');
          setSyncError(null);
        }
      }
    } catch {
      // Backend may still be starting or temporarily unavailable; remain on cookie/OS theme
      // and allow `notifyBackendReady()` to retry hydration once backend becomes ready.
    } finally {
      hydrateInFlightRef.current = false;
    }
  }, []);

  // Run non-blocking initial backend hydration on mount
  useEffect(() => {
    hydratedRef.current = false;
    void hydrateFromBackend();
  }, [hydrateFromBackend, persistenceAdapter]);

  const flushPendingSave = useCallback(async () => {
    if (saveInFlightRef.current || !mountedRef.current) {
      return;
    }

    saveInFlightRef.current = true;
    try {
      while (mountedRef.current && pendingSaveRef.current !== null) {
        const job = pendingSaveRef.current;
        const activeAdapter = adapterRef.current;

        setSyncStatus('saving');
        setSyncError(null);

        try {
          await activeAdapter.save(job.preference);
          if (!mountedRef.current) {
            return;
          }

          // If user made a newer selection while this write was in flight, loop and persist latest.
          if (pendingSaveRef.current?.version !== job.version) {
            continue;
          }

          pendingSaveRef.current = null;
          hydratedRef.current = true;
          setSyncStatus('saved');
          setSyncError(null);
        } catch (err: unknown) {
          if (!mountedRef.current) {
            return;
          }

          // If user already picked a newer preference, try persisting the latest selection next.
          if (pendingSaveRef.current?.version !== job.version) {
            continue;
          }

          // Retain pending job for bounded recovery on next backend-ready transition or manual retry.
          setSyncStatus('error');
          setSyncError(sanitizeSyncErrorMessage(err));
          return;
        }
      }
    } finally {
      saveInFlightRef.current = false;
    }
  }, []);

  const setPreference = useCallback(
    (next: ThemePreference) => {
      const nextVersion = userChangeVersionRef.current + 1;
      userChangeVersionRef.current = nextVersion;

      setPreferenceState(next);
      const appliedMode = applyThemePreference(next, { writeCookie: true });
      setModeState(appliedMode);
      setHasCookiePreference(true);
      setSystemMode(getSystemThemeMode());

      pendingSaveRef.current = { version: nextVersion, preference: next };
      setSyncStatus('saving');
      setSyncError(null);
      void flushPendingSave();
    },
    [flushPendingSave],
  );

  const setMode = useCallback(
    (next: ThemeMode) => {
      setPreference(next);
    },
    [setPreference],
  );

  const toggleMode = useCallback(() => {
    const currentResolved = resolveThemeMode(preference);
    setPreference(currentResolved === 'dark' ? 'light' : 'dark');
  }, [preference, setPreference]);

  const retrySave = useCallback(async () => {
    if (pendingSaveRef.current === null) {
      return;
    }
    await flushPendingSave();
  }, [flushPendingSave]);

  const notifyBackendReady = useCallback(() => {
    if (!mountedRef.current) {
      return;
    }
    if (pendingSaveRef.current !== null && !saveInFlightRef.current) {
      void flushPendingSave();
      return;
    }
    if (!hydratedRef.current && userChangeVersionRef.current === 0 && !hydrateInFlightRef.current) {
      void hydrateFromBackend();
    }
  }, [flushPendingSave, hydrateFromBackend]);

  const theme = useMemo(
    () =>
      createTheme(crystallineThemeOptions({ mode, emitCssVariables: true, glassCards: true }), {
        breakpoints: {
          values: {
            xs: 0,
            sm: 600,
            md: 1024,
            lg: 1280,
            xl: 1536,
          },
        },
      }),
    [mode],
  );

  const contextValue = useMemo<ThemeContextValue>(
    () => ({
      preference,
      mode,
      systemMode,
      syncStatus,
      hasCookiePreference,
      syncError,
      setPreference,
      setMode,
      toggleMode,
      retrySave,
      notifyBackendReady,
    }),
    [
      hasCookiePreference,
      mode,
      notifyBackendReady,
      preference,
      retrySave,
      setMode,
      setPreference,
      syncError,
      syncStatus,
      systemMode,
      toggleMode,
    ],
  );

  return (
    <ThemeContext.Provider value={contextValue}>
      <MuiThemeProvider theme={theme}>
        <CssBaseline />
        {children}
      </MuiThemeProvider>
    </ThemeContext.Provider>
  );
}

export function useAppTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error('useAppTheme must be used within AppThemeProvider');
  }
  return ctx;
}
