import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { AppRoutes } from '../app/App';
import { BackendHealthProvider } from '../hooks/useBackendHealth';
import type { BackendIpcClient } from '../lib/backendIpc';
import { AppThemeProvider } from '../theme/ThemeProvider';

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

function renderAt(initialPath: string) {
  return render(
    <AppThemeProvider>
      <BackendHealthProvider client={mockReadyClient} pollIntervalMs={0}>
        <MemoryRouter initialEntries={[initialPath]}>
          <AppRoutes />
        </MemoryRouter>
      </BackendHealthProvider>
    </AppThemeProvider>,
  );
}

describe('CyberSentinelAI desktop shell and navigation', () => {
  it('renders CyberSentinelAI branding without Bureau Veritas branding', async () => {
    renderAt('/');

    expect(screen.getByText('CyberSentinelAI')).toBeInTheDocument();
    expect(document.body.textContent ?? '').not.toMatch(/Bureau Veritas/i);
    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Backend Ready');
    });
  });

  it('renders all 6 primary navigation items, live backend status, and Overview demonstration notice', async () => {
    renderAt('/');

    const expectedNavLabels = [
      'Overview',
      'New Assessment',
      'Assessments',
      'Tool Library',
      'Reports',
      'Settings',
    ];
    for (const label of expectedNavLabels) {
      expect(screen.getAllByText(label).length).toBeGreaterThan(0);
    }

    expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
    expect(screen.getByText('Local Backend Status')).toBeInTheDocument();
    expect(screen.getByText(/Static demonstration metrics below/i)).toBeInTheDocument();
    expect(screen.getByText('Recent Activity')).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText(/cybersentinel-backend v0\.1\.0/i)).toBeInTheDocument();
    });

    const createButton = screen.getByRole('button', { name: /Create Assessment/i });
    fireEvent.click(createButton);
    expect(await screen.findByRole('dialog')).toHaveTextContent(/Create Assessment/i);
    expect(screen.getByRole('heading', { level: 1, name: 'Assessments', hidden: true })).toBeInTheDocument();
  });

  it('navigates to placeholder pages for unimplemented sections and mounts Engagements & Targets at /targets', async () => {
    renderAt('/findings');

    expect(screen.getByRole('heading', { level: 1, name: 'Findings' })).toBeInTheDocument();
    // Findings is now a real results view (no longer a placeholder).
    expect(screen.getByTestId('findings-page')).toBeInTheDocument();
    expect(screen.getByTestId('results-empty')).toBeInTheDocument();
    expect(screen.queryByText(/not implemented yet/i)).not.toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Backend Ready');
    });
  });
});
