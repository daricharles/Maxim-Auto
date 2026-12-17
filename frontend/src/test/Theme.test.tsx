import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../app/App';
import { AppThemeProvider } from '../theme/ThemeProvider';
import {
  THEME_CHANGE_EVENT,
  THEME_COOKIE,
  type ThemePersistenceAdapter,
} from '../theme/themePersistence';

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
        <MemoryRouter initialEntries={['/']}>
          <AppRoutes />
        </MemoryRouter>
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
        <MemoryRouter initialEntries={['/']}>
          <AppRoutes />
        </MemoryRouter>
      </AppThemeProvider>,
    );

    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('dark');
    });
  });
});
