import { CssBaseline } from '@mui/material';
import { createTheme, ThemeProvider as MuiThemeProvider } from '@mui/material/styles';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { crystallineThemeOptions } from './crystallineMuiTheme.js';
import {
  getDocumentThemeMode,
  hasStoredThemeCookie,
  noopThemePersistenceAdapter,
  setDocumentThemeMode,
  type ThemeMode,
  type ThemePersistenceAdapter,
} from './themePersistence';

export interface ThemeContextValue {
  mode: ThemeMode;
  setMode: (next: ThemeMode) => void;
  toggleMode: () => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export interface AppThemeProviderProps {
  children: ReactNode;
  persistenceAdapter?: ThemePersistenceAdapter;
}

/**
 * Crystalline React theme provider.
 *
 * - Treats `<html data-theme>` as the single runtime source of truth.
 * - Observes `data-theme` via MutationObserver so external/init changes stay in sync.
 * - Emits `:root` and `[data-theme="dark"]` CSS custom properties once via MuiCssBaseline.
 * - Aligns MUI `md` breakpoint to 1024px to match the Crystalline desktop shell spec.
 */
export function AppThemeProvider({
  children,
  persistenceAdapter = noopThemePersistenceAdapter,
}: AppThemeProviderProps) {
  const [mode, setModeState] = useState<ThemeMode>(() => getDocumentThemeMode());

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

  // Follow OS color-scheme changes only until the user explicitly chooses a theme
  useEffect(() => {
    if (hasStoredThemeCookie() || typeof window === 'undefined' || !window.matchMedia) {
      return undefined;
    }
    const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
    const onSystemChange = (event: MediaQueryListEvent) => {
      if (hasStoredThemeCookie()) {
        return;
      }
      document.documentElement.dataset.theme = event.matches ? 'dark' : 'light';
    };
    mediaQuery.addEventListener('change', onSystemChange);
    return () => mediaQuery.removeEventListener('change', onSystemChange);
  }, []);

  // Extensible desktop fallback hydration (ADR-007) when no cookie is present
  useEffect(() => {
    if (hasStoredThemeCookie()) {
      return undefined;
    }
    let cancelled = false;
    void persistenceAdapter.load().then((savedMode) => {
      if (!cancelled && (savedMode === 'dark' || savedMode === 'light')) {
        setDocumentThemeMode(savedMode);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [persistenceAdapter]);

  const setMode = useCallback(
    (next: ThemeMode) => {
      const applied = setDocumentThemeMode(next);
      setModeState(applied);
      void persistenceAdapter.save(applied);
    },
    [persistenceAdapter],
  );

  const toggleMode = useCallback(() => {
    setMode(mode === 'dark' ? 'light' : 'dark');
  }, [mode, setMode]);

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
    () => ({ mode, setMode, toggleMode }),
    [mode, setMode, toggleMode],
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
