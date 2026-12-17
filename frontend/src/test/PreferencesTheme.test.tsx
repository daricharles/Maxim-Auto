import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes, ThemeBackendSyncBridge } from '../app/App';
import { BackendHealthProvider } from '../hooks/useBackendHealth';
import type { BackendIpcClient } from '../lib/backendIpc';
import {
  PreferencesSyncError,
  tauriPreferencesIpcClient,
} from '../lib/preferencesIpc';
import { AppThemeProvider } from '../theme/ThemeProvider';
import {
  THEME_CHANGE_EVENT,
  THEME_COOKIE,
  createBackendThemePersistenceAdapter,
  type ThemePersistenceAdapter,
} from '../theme/themePersistence';
import type { BackendStatusResponse, ThemePreference } from '../types/ipc';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createReadyHealthClient(): BackendIpcClient {
  return {
    getBackendStatus: vi.fn(async () => ({
      state: 'ready' as const,
      ready: true,
      database: 'ok' as const,
      checkedAt: '2026-12-17T20:20:00Z',
      error: null,
    })),
    getBackendInfo: vi.fn(async () => ({
      ok: true as const,
      data: {
        service: 'cybersentinel-backend',
        version: '0.1.0',
        timestamp: '2026-12-17T20:20:00Z',
      },
    })),
  };
}

function installMatchMediaMock(initialDark = false) {
  let matches = initialDark;
  const colorSchemeListeners = new Set<(event: MediaQueryListEvent) => void>();

  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    configurable: true,
    value: vi.fn((query: string) => {
      const isColorScheme = query === '(prefers-color-scheme: dark)';
      const listeners = isColorScheme
        ? colorSchemeListeners
        : new Set<(event: MediaQueryListEvent) => void>();
      return {
        get matches() {
          return isColorScheme ? matches : true;
        },
        media: query,
        onchange: null,
        addEventListener: vi.fn((type: string, cb: (event: MediaQueryListEvent) => void) => {
          if (type === 'change') {
            listeners.add(cb);
          }
        }),
        removeEventListener: vi.fn((type: string, cb: (event: MediaQueryListEvent) => void) => {
          if (type === 'change') {
            listeners.delete(cb);
          }
        }),
        addListener: vi.fn(),
        removeListener: vi.fn(),
        dispatchEvent: vi.fn(),
      };
    }),
  });

  return {
    listenerCount: () => colorSchemeListeners.size,
    emitChange(nextDark: boolean) {
      matches = nextDark;
      const event = {
        matches: nextDark,
        media: '(prefers-color-scheme: dark)',
      } as MediaQueryListEvent;
      for (const listener of colorSchemeListeners) {
        listener(event);
      }
    },
  };
}

function renderSettings(
  adapter: ThemePersistenceAdapter,
  healthClient: BackendIpcClient = createReadyHealthClient(),
) {
  return render(
    <AppThemeProvider persistenceAdapter={adapter}>
      <BackendHealthProvider client={healthClient} pollIntervalMs={0}>
        <ThemeBackendSyncBridge />
        <MemoryRouter initialEntries={['/settings']}>
          <AppRoutes />
        </MemoryRouter>
      </BackendHealthProvider>
    </AppThemeProvider>,
  );
}

describe('tauriPreferencesIpcClient (Phase 2C.4 IPC contract)', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('invokes only get_preferences and update_preferences and validates responses', async () => {
    invokeMock
      .mockResolvedValueOnce({ theme: 'system', updatedAt: null })
      .mockResolvedValueOnce({ theme: 'dark', updatedAt: '2026-12-17T20:25:00Z' });

    const loaded = await tauriPreferencesIpcClient.getPreferences();
    const updated = await tauriPreferencesIpcClient.updatePreferences({ theme: 'dark' });

    expect(invokeMock).toHaveBeenNthCalledWith(1, 'get_preferences');
    expect(invokeMock).toHaveBeenNthCalledWith(2, 'update_preferences', {
      request: { theme: 'dark' },
    });
    expect(loaded).toEqual({ ok: true, data: { theme: 'system', updatedAt: null } });
    expect(updated).toEqual({
      ok: true,
      data: { theme: 'dark', updatedAt: '2026-12-17T20:25:00Z' },
    });
  });

  it('rejects malformed payloads and sanitizes raw IPC rejections', async () => {
    invokeMock.mockResolvedValueOnce({ theme: 'neon', updatedAt: null });
    const badLoad = await tauriPreferencesIpcClient.getPreferences();
    expect(badLoad.ok).toBe(false);
    if (!badLoad.ok) {
      expect(badLoad.error.code).toBe('invalid_backend_response');
    }

    invokeMock.mockRejectedValueOnce(new Error('raw stack trace secret_bearer_value=abc123'));
    const failedSave = await tauriPreferencesIpcClient.updatePreferences({ theme: 'light' });
    expect(failedSave.ok).toBe(false);
    if (!failedSave.ok) {
      expect(failedSave.error.code).toBe('backend_unavailable');
      expect(failedSave.error.message).not.toMatch(/secret_bearer_value|stack trace/i);
    }
  });
});

describe('Phase 2C.4 durable theme preferences & Settings UI', () => {
  let originalMatchMedia: typeof window.matchMedia;

  beforeEach(() => {
    originalMatchMedia = window.matchMedia;
    document.cookie = `${THEME_COOKIE}=;path=/;max-age=0`;
    document.documentElement.dataset.theme = 'light';
    invokeMock.mockReset();
  });

  afterEach(() => {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      configurable: true,
      value: originalMatchMedia,
    });
  });

  it('renders accessible System, Light, and Dark radio controls and persists each valid selection', async () => {
    installMatchMediaMock(false);
    const savedValues: ThemePreference[] = [];
    const adapter: ThemePersistenceAdapter = {
      load: vi.fn(async () => ({ theme: 'system' as const, persisted: false })),
      save: vi.fn(async (pref: ThemePreference) => {
        savedValues.push(pref);
      }),
    };

    const events: Array<{ theme: string; preference?: string }> = [];
    const onThemeChange = (event: Event) => {
      events.push((event as CustomEvent<{ theme: string; preference?: string }>).detail);
    };
    document.addEventListener(THEME_CHANGE_EVENT, onThemeChange);

    renderSettings(adapter);

    const systemRadio = screen.getByRole('radio', { name: 'System theme' });
    const lightRadio = screen.getByRole('radio', { name: 'Light theme' });
    const darkRadio = screen.getByRole('radio', { name: 'Dark theme' });

    expect(screen.getByText('Theme Preference')).toBeInTheDocument();
    expect(systemRadio).toBeChecked();

    // Switch to Dark -> immediate UI update + persisted
    fireEvent.click(darkRadio);
    expect(darkRadio).toBeChecked();
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(document.cookie).toContain(`${THEME_COOKIE}=dark`);

    await waitFor(() => {
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Saved in Database');
    });

    // Switch to Light
    fireEvent.click(lightRadio);
    expect(lightRadio).toBeChecked();
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(document.cookie).toContain(`${THEME_COOKIE}=light`);

    await waitFor(() => {
      expect(savedValues).toEqual(['dark', 'light']);
    });

    // Switch back to System
    fireEvent.click(systemRadio);
    expect(systemRadio).toBeChecked();
    expect(document.cookie).toContain(`${THEME_COOKIE}=system`);

    await waitFor(() => {
      expect(savedValues).toEqual(['dark', 'light', 'system']);
    });
    expect(events.some((e) => e.theme === 'dark')).toBe(true);

    document.removeEventListener(THEME_CHANGE_EVENT, onThemeChange);
  });

  it('follows live OS color-scheme changes in system mode and cleans up listeners on unmount', async () => {
    const media = installMatchMediaMock(false);
    const adapter: ThemePersistenceAdapter = {
      load: vi.fn(async () => ({ theme: 'system' as const, persisted: true })),
      save: vi.fn(async () => {}),
    };

    const { unmount } = renderSettings(adapter);

    await waitFor(() => {
      expect(screen.getByRole('radio', { name: 'System theme' })).toBeChecked();
    });
    expect(document.documentElement.dataset.theme).toBe('light');

    // OS switches to dark while preference is `system`
    expect(media.listenerCount()).toBe(1);
    act(() => {
      media.emitChange(true);
    });
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(adapter.save).not.toHaveBeenCalled();

    // Switching explicitly to Light immediately removes the OS listener
    fireEvent.click(screen.getByRole('radio', { name: 'Light theme' }));
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(media.listenerCount()).toBe(0);

    act(() => {
      media.emitChange(true);
    });
    expect(document.documentElement.dataset.theme).toBe('light');

    // Switching back to System re-attaches the listener, and unmount removes it
    fireEvent.click(screen.getByRole('radio', { name: 'System theme' }));
    expect(media.listenerCount()).toBe(1);

    unmount();
    expect(media.listenerCount()).toBe(0);
  });

  it('reconciles cookie and durable backend preference cleanly across restart scenarios', async () => {
    installMatchMediaMock(false);

    // Scenario A: WebKitGTK cleared cookie, backend holds persisted `dark`
    const adapterClearedCookie = createBackendThemePersistenceAdapter({
      getPreferences: vi.fn(async () => ({
        ok: true as const,
        data: { theme: 'dark' as const, updatedAt: '2026-12-17T20:30:00Z' },
      })),
      updatePreferences: vi.fn(),
    });

    const first = renderSettings(adapterClearedCookie);
    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('dark');
      expect(screen.getByRole('radio', { name: 'Dark theme' })).toBeChecked();
    });
    expect(document.cookie).toContain(`${THEME_COOKIE}=dark`);
    first.unmount();

    // Scenario B: Stale `dark` cookie exists, backend holds explicitly persisted `system`
    document.cookie = `${THEME_COOKIE}=dark;path=/`;
    document.documentElement.dataset.theme = 'dark';
    const adapterPersistedSystem = createBackendThemePersistenceAdapter({
      getPreferences: vi.fn(async () => ({
        ok: true as const,
        data: { theme: 'system' as const, updatedAt: '2026-12-17T20:31:00Z' },
      })),
      updatePreferences: vi.fn(),
    });

    const second = renderSettings(adapterPersistedSystem);
    await waitFor(() => {
      expect(screen.getByRole('radio', { name: 'System theme' })).toBeChecked();
      expect(document.documentElement.dataset.theme).toBe('light');
    });
    expect(document.cookie).toContain(`${THEME_COOKIE}=system`);
    second.unmount();

    // Scenario C: Cookie `dark` exists, backend has NO saved preference (`updatedAt: null`) -> cookie preserved, Cookie Only shown
    document.cookie = `${THEME_COOKIE}=dark;path=/`;
    document.documentElement.dataset.theme = 'dark';
    const adapterUnsetBackend = createBackendThemePersistenceAdapter({
      getPreferences: vi.fn(async () => ({
        ok: true as const,
        data: { theme: 'system' as const, updatedAt: null },
      })),
      updatePreferences: vi.fn(),
    });

    const third = renderSettings(adapterUnsetBackend);
    await waitFor(() => {
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Cookie Only');
    });
    expect(screen.getByRole('radio', { name: 'Dark theme' })).toBeChecked();
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(document.cookie).toContain(`${THEME_COOKIE}=dark`);
    expect(screen.queryByText(/Saved in Database/i)).not.toBeInTheDocument();
    third.unmount();

    // Scenario D: Initial backend read fails -> existing cookie `dark` is preserved intact
    document.cookie = `${THEME_COOKIE}=dark;path=/`;
    document.documentElement.dataset.theme = 'dark';
    const adapterLoadFailed = createBackendThemePersistenceAdapter({
      getPreferences: vi.fn(async () => ({
        ok: false as const,
        error: { code: 'backend_unavailable' as const, message: 'Local backend is currently unavailable.' },
      })),
      updatePreferences: vi.fn(),
    });

    const fourth = renderSettings(adapterLoadFailed);
    await waitFor(() => {
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Cookie Only');
    });
    expect(screen.getByRole('radio', { name: 'Dark theme' })).toBeChecked();
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(document.cookie).toContain(`${THEME_COOKIE}=dark`);
    fourth.unmount();
  });

  it('ignores delayed initial hydration when the user selects a theme first (out-of-order safety)', async () => {
    installMatchMediaMock(false);
    const loadDeferred = createDeferred<{ theme: ThemePreference; persisted: boolean }>();

    const adapter: ThemePersistenceAdapter = {
      load: vi.fn(() => loadDeferred.promise),
      save: vi.fn(async () => {}),
    };

    renderSettings(adapter);

    // User chooses Dark while initial load() is still pending
    fireEvent.click(screen.getByRole('radio', { name: 'Dark theme' }));
    expect(document.documentElement.dataset.theme).toBe('dark');

    await waitFor(() => {
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Saved in Database');
    });

    // Delayed initial load resolves later with an older `light` value
    await act(async () => {
      loadDeferred.resolve({ theme: 'light', persisted: true });
      await Promise.resolve();
    });

    // User's newer `dark` selection must remain intact!
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(screen.getByRole('radio', { name: 'Dark theme' })).toBeChecked();
  });

  it('serializes rapid consecutive theme changes without overlapping writes and coalesces to latest', async () => {
    installMatchMediaMock(false);
    const firstSave = createDeferred<void>();
    const secondSave = createDeferred<void>();
    const savedOrder: ThemePreference[] = [];
    let activeWrites = 0;
    let maxConcurrentWrites = 0;

    const saveMock = vi.fn((pref: ThemePreference) => {
      savedOrder.push(pref);
      activeWrites += 1;
      maxConcurrentWrites = Math.max(maxConcurrentWrites, activeWrites);
      const deferred = savedOrder.length === 1 ? firstSave : secondSave;
      return deferred.promise.finally(() => {
        activeWrites -= 1;
      });
    });

    const adapter: ThemePersistenceAdapter = {
      load: vi.fn(async () => ({ theme: 'system' as const, persisted: false })),
      save: saveMock,
    };

    renderSettings(adapter);

    // Rapid clicks: Dark -> Light -> System while first save (`dark`) is still in flight
    fireEvent.click(screen.getByRole('radio', { name: 'Dark theme' }));
    expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Saving...');

    fireEvent.click(screen.getByRole('radio', { name: 'Light theme' }));
    fireEvent.click(screen.getByRole('radio', { name: 'System theme' }));

    // Only one write in flight — no overlapping IPC writes!
    expect(saveMock).toHaveBeenCalledTimes(1);
    expect(savedOrder).toEqual(['dark']);
    expect(maxConcurrentWrites).toBe(1);

    // Complete first save: must NOT show Saved Locally yet, must flush latest (`system`), skipping obsolete `light`
    await act(async () => {
      firstSave.resolve();
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(saveMock).toHaveBeenCalledTimes(2);
    });
    expect(savedOrder).toEqual(['dark', 'system']);
    expect(maxConcurrentWrites).toBe(1);
    expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Saving...');

    await act(async () => {
      secondSave.resolve();
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Saved in Database');
    });
    expect(screen.getByRole('radio', { name: 'System theme' })).toBeChecked();
  });

  it('handles persistence failure without false success and retries cleanly when backend becomes ready', async () => {
    installMatchMediaMock(false);

    // Health starts unavailable, then transitions to ready on manual focus/refresh
    const getBackendStatus = vi
      .fn<BackendIpcClient['getBackendStatus']>()
      .mockResolvedValueOnce({
        state: 'unavailable',
        ready: false,
        database: null,
        checkedAt: null,
        error: {
          code: 'backend_unavailable',
          message: 'Local backend is currently unavailable.',
        },
      } satisfies BackendStatusResponse)
      .mockResolvedValue({
        state: 'ready',
        ready: true,
        database: 'ok',
        checkedAt: '2026-12-17T20:35:00Z',
        error: null,
      } satisfies BackendStatusResponse);

    const healthClient: BackendIpcClient = {
      getBackendStatus,
      getBackendInfo: vi.fn(async () => ({
        ok: true as const,
        data: {
          service: 'cybersentinel-backend',
          version: '0.1.0',
          timestamp: '2026-12-17T20:35:00Z',
        },
      })),
    };

    const saveMock = vi
      .fn<(pref: ThemePreference) => Promise<void>>()
      .mockRejectedValueOnce(
        new PreferencesSyncError({
          code: 'backend_unavailable',
          message: 'Local backend is currently unavailable.',
        }),
      )
      .mockResolvedValueOnce(undefined);

    const adapter: ThemePersistenceAdapter = {
      load: vi.fn(async () => {
        throw new PreferencesSyncError({
          code: 'backend_unavailable',
          message: 'Local backend is currently unavailable.',
        });
      }),
      save: saveMock,
    };

    renderSettings(adapter, healthClient);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Unavailable');
    });

    // User switches to Dark while backend is down
    fireEvent.click(screen.getByRole('radio', { name: 'Dark theme' }));
    expect(document.documentElement.dataset.theme).toBe('dark');

    await waitFor(() => {
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Save Failed');
    });
    expect(screen.getByText(/Applied for this session — database save failed/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry Save' })).toBeInTheDocument();
    expect(screen.queryByText(/Saved in Database/i)).not.toBeInTheDocument();

    // Backend recovers (focus event triggers health check -> transitions unavailable -> ready)
    fireEvent(window, new Event('focus'));

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Backend Ready');
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Saved in Database');
    });

    expect(saveMock).toHaveBeenCalledTimes(2);
    expect(saveMock).toHaveBeenLastCalledWith('dark');
    expect(
      screen.queryByText(/Applied for this session — database save failed/i),
    ).not.toBeInTheDocument();
  });

  it('prevents an older failed save from marking a newer successful selection as failed', async () => {
    installMatchMediaMock(false);
    const firstSave = createDeferred<void>();
    const secondSave = createDeferred<void>();
    const attempted: ThemePreference[] = [];

    const adapter: ThemePersistenceAdapter = {
      load: vi.fn(async () => ({ theme: 'system' as const, persisted: false })),
      save: vi.fn((pref: ThemePreference) => {
        attempted.push(pref);
        return attempted.length === 1 ? firstSave.promise : secondSave.promise;
      }),
    };

    renderSettings(adapter);

    // User clicks Dark (v1 in flight), then immediately clicks Light (v2 queued)
    fireEvent.click(screen.getByRole('radio', { name: 'Dark theme' }));
    fireEvent.click(screen.getByRole('radio', { name: 'Light theme' }));

    // Older v1 write rejects — must NOT put UI into error state, must proceed to save v2 (`light`)
    await act(async () => {
      firstSave.reject(new Error('transient v1 failure'));
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(attempted).toEqual(['dark', 'light']);
    });
    expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Saving...');

    await act(async () => {
      secondSave.resolve();
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Saved in Database');
    });
    expect(screen.getByRole('radio', { name: 'Light theme' })).toBeChecked();
    expect(document.documentElement.dataset.theme).toBe('light');
  });

  it('supports manual Retry Save without duplicating in-flight writes and cleans up safely on unmount', async () => {
    installMatchMediaMock(false);
    const retryDeferred = createDeferred<void>();

    const saveMock = vi
      .fn<(pref: ThemePreference) => Promise<void>>()
      .mockRejectedValueOnce(
        new PreferencesSyncError({
          code: 'backend_unavailable',
          message: 'Local backend is currently unavailable.',
        }),
      )
      .mockReturnValueOnce(retryDeferred.promise);

    const adapter: ThemePersistenceAdapter = {
      load: vi.fn(async () => ({ theme: 'system' as const, persisted: false })),
      save: saveMock,
    };

    const { unmount } = renderSettings(adapter);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Backend Ready');
    });

    fireEvent.click(screen.getByRole('radio', { name: 'Dark theme' }));
    await waitFor(() => {
      expect(screen.getByTestId('theme-sync-status')).toHaveTextContent('Save Failed');
    });

    // Click Retry Save twice quickly — only one retry write must be dispatched
    const retryBtn = screen.getByRole('button', { name: 'Retry Save' });
    fireEvent.click(retryBtn);
    fireEvent.click(retryBtn);
    expect(saveMock).toHaveBeenCalledTimes(2);

    // Unmount while retry write is still in flight, then settle — must not throw or warn
    unmount();
    await act(async () => {
      retryDeferred.resolve();
      await Promise.resolve();
    });
  });
});
