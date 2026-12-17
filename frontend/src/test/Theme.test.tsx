import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../app/App';
import { BackendHealthProvider } from '../hooks/useBackendHealth';
import type { BackendIpcClient } from '../lib/backendIpc';
import { AppThemeProvider } from '../theme/ThemeProvider';
import {
  THEME_CHANGE_EVENT,
  THEME_COOKIE,
  type ThemePersistenceAdapter,
} from '../theme/themePersistence';

const mockReadyClient: BackendIpcClient = {
  getBackendStatus: async () => ({
    state: 'ready',
    ready: true,
    database: 'ok',
    checkedAt: '2026-12-17T20:00:00Z',
    error: null,
  }),
  getBackendInfo: async () => ({
    ok: true,
    data: {
      service: 'cybersentinel-backend',
      version: '0.1.0',
      timestamp: '2026-12-17T20:00:00Z',
    },
  }),
};

describe('Crystalline theme and dark mode contract', () => {
  beforeEach(() => {
    document.cookie = `${THEME_COOKIE}=;path=/;max-age=0`;
    document.documentElement.dataset.theme = 'light';
  });

  it('toggles data-theme, persists cookie, dispatches CustomEvent, and calls persistence adapter', async () => {
    const receivedEvents: string[] = [];
    const listener = (event: Event) => {
      const custom = event as CustomEvent<{ theme: string }>;
      receivedEvents.push(custom.detail.theme);
    };
    document.addEventListener(THEME_CHANGE_EVENT, listener);

    const saveSpy = vi.fn(async () => {});
    const adapter: ThemePersistenceAdapter = {
      load: async () => null,
      save: saveSpy,
    };

    render(
      <AppThemeProvider persistenceAdapter={adapter}>
        <BackendHealthProvider client={mockReadyClient} pollIntervalMs={0}>
          <MemoryRouter initialEntries={['/']}>
            <AppRoutes />
          </MemoryRouter>
        </BackendHealthProvider>
      </AppThemeProvider>,
    );

    const toggleButton = screen.getByRole('button', { name: /Switch to dark mode/i });
    fireEvent.click(toggleButton);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Switch to light mode/i })).toBeInTheDocument();
    });

    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(document.cookie).toContain(`${THEME_COOKIE}=dark`);
    expect(receivedEvents).toEqual(['dark']);
    expect(saveSpy).toHaveBeenCalledWith('dark');

    document.removeEventListener(THEME_CHANGE_EVENT, listener);
  });

  it('hydrates from persistence adapter when theme cookie is absent', async () => {
    const adapter: ThemePersistenceAdapter = {
      load: async () => 'dark',
      save: async () => {},
    };

    render(
      <AppThemeProvider persistenceAdapter={adapter}>
        <BackendHealthProvider client={mockReadyClient} pollIntervalMs={0}>
          <MemoryRouter initialEntries={['/']}>
            <AppRoutes />
          </MemoryRouter>
        </BackendHealthProvider>
      </AppThemeProvider>,
    );

    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('dark');
    });
  });
});
