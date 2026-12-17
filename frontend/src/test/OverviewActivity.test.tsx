import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { BackendHealthProvider } from '../hooks/useBackendHealth';
import type { AuditEventsIpcResult, AuditIpcClient } from '../lib/auditIpc';
import type { BackendIpcClient } from '../lib/backendIpc';
import { OverviewPage } from '../pages/OverviewPage';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type { AuditEventDto } from '../types/ipc';

const mockHealthClient: BackendIpcClient = {
  getBackendStatus: async () => ({
    state: 'ready',
    ready: true,
    database: 'ok',
    checkedAt: '2026-12-17T21:00:00Z',
    error: null,
  }),
  getBackendInfo: async () => ({
    ok: true,
    data: {
      service: 'cybersentinel-backend',
      version: '0.1.0',
      timestamp: '2026-12-17T21:00:00Z',
    },
  }),
};

const SAMPLE_LIVE_EVENTS: AuditEventDto[] = [
  {
    id: 'evt-1',
    schemaVersion: 1,
    eventType: 'engagement.created',
    actor: 'local_user',
    source: 'desktop_api',
    outcome: 'success',
    resourceType: 'engagement',
    resourceId: '11111111-2222-4333-8444-555555555555',
    metadata: { status: 'draft' },
    occurredAt: '2026-12-17T21:10:00Z',
  },
  {
    id: 'evt-2',
    schemaVersion: 1,
    eventType: 'target.created',
    actor: 'local_user',
    source: 'desktop_api',
    outcome: 'success',
    resourceType: 'target',
    resourceId: '22222222-3333-4444-8555-666666666666',
    metadata: { target_type: 'url' },
    occurredAt: '2026-12-17T21:05:00Z',
  },
];

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

function renderOverview(auditClient: AuditIpcClient) {
  return render(
    <AppThemeProvider>
      <BackendHealthProvider client={mockHealthClient} pollIntervalMs={0}>
        <MemoryRouter initialEntries={['/']}>
          <Routes>
            <Route path="/" element={<OverviewPage auditClient={auditClient} />} />
            <Route path="/activity-log" element={<div>Activity Log Destination</div>} />
          </Routes>
        </MemoryRouter>
      </BackendHealthProvider>
    </AppThemeProvider>,
  );
}

describe('Phase 3A.3 Overview live Recent Activity', () => {
  it('shows loading state then renders the five newest live audit events and links to Activity Log', async () => {
    const deferred = createDeferred<AuditEventsIpcResult>();
    const listAuditEvents = vi.fn().mockReturnValueOnce(deferred.promise);
    const auditClient: AuditIpcClient = { listAuditEvents };

    renderOverview(auditClient);

    expect(screen.getByTestId('overview-activity-loading')).toBeInTheDocument();
    expect(listAuditEvents).toHaveBeenCalledWith({ limit: 5, offset: 0, eventType: null });

    deferred.resolve({
      ok: true,
      data: {
        items: SAMPLE_LIVE_EVENTS,
        total: 2,
        limit: 5,
        offset: 0,
      },
    });

    await waitFor(() => {
      expect(screen.getAllByTestId('overview-activity-row')).toHaveLength(2);
    });
    expect(screen.getByText('engagement.created')).toBeInTheDocument();
    expect(screen.getByText('target.created')).toBeInTheDocument();
    // Static sample activity strings must never appear
    expect(screen.queryByText(/Sample — 09:00 UTC/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('link', { name: 'Open Activity Log' }));
    expect(screen.getByText('Activity Log Destination')).toBeInTheDocument();
  });

  it('shows explicit empty state with zero fallback to fabricated sample events', async () => {
    const auditClient: AuditIpcClient = {
      listAuditEvents: vi.fn(async () => ({
        ok: true as const,
        data: { items: [], total: 0, limit: 5, offset: 0 },
      })),
    };

    renderOverview(auditClient);

    await waitFor(() => {
      expect(screen.getByTestId('overview-activity-empty')).toBeInTheDocument();
    });
    expect(screen.getByText('No audit events recorded yet')).toBeInTheDocument();
    expect(screen.queryByText(/Sample — 09:00 UTC/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/desktop shell initialized/i)).not.toBeInTheDocument();
  });

  it('shows backend unavailable state with retry and zero fallback to sample events', async () => {
    const listAuditEvents = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        error: { code: 'backend_unavailable', message: 'Local backend is currently unavailable.' },
      })
      .mockResolvedValueOnce({
        ok: true,
        data: { items: SAMPLE_LIVE_EVENTS, total: 2, limit: 5, offset: 0 },
      });

    renderOverview({ listAuditEvents });

    await waitFor(() => {
      expect(screen.getByTestId('overview-activity-error')).toBeInTheDocument();
    });
    expect(screen.getByText('Local backend unavailable')).toBeInTheDocument();
    expect(screen.queryByText(/Sample — 09:00 UTC/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => {
      expect(screen.getAllByTestId('overview-activity-row')).toHaveLength(2);
    });
  });

  it('refreshes recent activity when navigating away and back to Overview', async () => {
    const listAuditEvents = vi.fn(async () => ({
      ok: true as const,
      data: { items: SAMPLE_LIVE_EVENTS, total: 2, limit: 5, offset: 0 },
    }));

    function NavHarness() {
      const navigate = useNavigate();
      return (
        <>
          <button type="button" onClick={() => navigate('/other')}>
            Go Other
          </button>
          <button type="button" onClick={() => navigate('/')}>
            Go Overview
          </button>
          <Routes>
            <Route path="/" element={<OverviewPage auditClient={{ listAuditEvents }} />} />
            <Route path="/other" element={<div>Other View</div>} />
          </Routes>
        </>
      );
    }

    render(
      <AppThemeProvider>
        <BackendHealthProvider client={mockHealthClient} pollIntervalMs={0}>
          <MemoryRouter initialEntries={['/']}>
            <NavHarness />
          </MemoryRouter>
        </BackendHealthProvider>
      </AppThemeProvider>,
    );

    await waitFor(() => {
      expect(listAuditEvents).toHaveBeenCalledTimes(1);
    });

    fireEvent.click(screen.getByRole('button', { name: 'Go Other' }));
    expect(screen.getByText('Other View')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Go Overview' }));
    await waitFor(() => {
      expect(listAuditEvents).toHaveBeenCalledTimes(2);
    });
  });
});
