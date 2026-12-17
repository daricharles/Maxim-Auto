import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  tauriAuditIpcClient,
  type AuditEventsIpcResult,
  type AuditIpcClient,
} from '../lib/auditIpc';
import { ActivityLogPage } from '../pages/ActivityLogPage';
import { AppThemeProvider } from '../theme/ThemeProvider';
import { THEME_COOKIE } from '../theme/themePersistence';
import type { AuditEventDto } from '../types/ipc';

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

function sampleEvent(overrides: Partial<AuditEventDto> = {}): AuditEventDto {
  return {
    id: 'evt-001',
    schemaVersion: 1,
    eventType: 'preferences.theme_updated',
    actor: 'local_user',
    source: 'desktop_api',
    outcome: 'success',
    resourceType: 'app_preferences',
    resourceId: 'default',
    metadata: { previous_theme: 'system', theme: 'dark' },
    occurredAt: '2026-12-17T20:30:00Z',
    ...overrides,
  };
}

function renderActivityLog(client: AuditIpcClient, pageSize?: number) {
  return render(
    <AppThemeProvider>
      <ActivityLogPage client={client} pageSize={pageSize} />
    </AppThemeProvider>,
  );
}

describe('tauriAuditIpcClient (Phase 2C.5 IPC contract)', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('invokes only list_audit_events and parses valid responses', async () => {
    const response = {
      items: [sampleEvent()],
      total: 1,
      limit: 25,
      offset: 0,
    };
    invokeMock.mockResolvedValueOnce(response);

    const result = await tauriAuditIpcClient.listAuditEvents({
      limit: 25,
      offset: 0,
      eventType: '  preferences.theme_updated  ',
    });

    expect(invokeMock).toHaveBeenCalledTimes(1);
    expect(invokeMock).toHaveBeenCalledWith('list_audit_events', {
      request: {
        limit: 25,
        offset: 0,
        eventType: 'preferences.theme_updated',
      },
    });
    expect(result).toEqual({ ok: true, data: response });
  });

  it('rejects malformed payloads, invalid filter characters, and sanitizes raw rejections', async () => {
    const badFilter = await tauriAuditIpcClient.listAuditEvents({
      eventType: 'invalid?query=1',
    });
    expect(badFilter.ok).toBe(false);
    if (!badFilter.ok) {
      expect(badFilter.error.code).toBe('invalid_request');
    }
    expect(invokeMock).not.toHaveBeenCalled();

    invokeMock.mockResolvedValueOnce({ items: [{ id: 'x', outcome: 'bogus' }], total: 1, limit: 25, offset: 0 });
    const badPayload = await tauriAuditIpcClient.listAuditEvents();
    expect(badPayload.ok).toBe(false);
    if (!badPayload.ok) {
      expect(badPayload.error.code).toBe('invalid_backend_response');
    }

    invokeMock.mockRejectedValueOnce(new Error('raw stack trace secret_value=12345'));
    const failed = await tauriAuditIpcClient.listAuditEvents();
    expect(failed.ok).toBe(false);
    if (!failed.ok) {
      expect(failed.error.code).toBe('backend_unavailable');
      expect(failed.error.message).not.toMatch(/secret_value|stack trace/i);
    }
  });
});

describe('ActivityLogPage UI (Phase 2C.5)', () => {
  beforeEach(() => {
    document.cookie = `${THEME_COOKIE}=;path=/;max-age=0`;
    document.documentElement.dataset.theme = 'light';
    invokeMock.mockReset();
  });

  it('shows initial loading state and renders persisted audit events as strictly read-only', async () => {
    const deferred = createDeferred<AuditEventsIpcResult>();
    const client: AuditIpcClient = {
      listAuditEvents: vi.fn(() => deferred.promise),
    };

    renderActivityLog(client);

    expect(screen.getByTestId('activity-log-loading')).toHaveAttribute('aria-busy', 'true');

    deferred.resolve({
      ok: true,
      data: {
        items: [
          sampleEvent({
            id: 'evt-2',
            eventType: 'preferences.theme_updated',
            outcome: 'success',
            occurredAt: '2026-12-17T20:32:00Z',
          }),
          sampleEvent({
            id: 'evt-1',
            eventType: 'policy.check_denied',
            actor: 'orchestrator',
            source: 'policy_engine',
            outcome: 'denied',
            resourceType: 'target',
            resourceId: 'example-01',
            metadata: { reason: 'out_of_scope' },
            occurredAt: '2026-12-17T20:30:00Z',
          }),
        ],
        total: 2,
        limit: 25,
        offset: 0,
      },
    });

    await waitFor(() => {
      expect(screen.getAllByTestId('activity-log-row')).toHaveLength(2);
    });

    expect(screen.getByTestId('activity-log-count-badge')).toHaveTextContent('2 Events');
    expect(screen.getByText('preferences.theme_updated')).toBeInTheDocument();
    expect(screen.getByText('preferences')).toBeInTheDocument();
    expect(screen.getByText('Success')).toBeInTheDocument();
    expect(screen.getByText('Denied')).toBeInTheDocument();
    expect(screen.getByText('2026-12-17 20:32:00 UTC')).toBeInTheDocument();
    expect(screen.getByText('target:example-01')).toBeInTheDocument();
    expect(screen.getByText(/out_of_scope/)).toBeInTheDocument();

    // Strictly read-only: no Edit or Delete controls exist
    expect(screen.queryByRole('button', { name: /delete|edit|remove/i })).not.toBeInTheDocument();
  });

  it('renders an informative empty state when no audit events exist', async () => {
    const client: AuditIpcClient = {
      listAuditEvents: vi.fn(async () => ({
        ok: true as const,
        data: { items: [], total: 0, limit: 25, offset: 0 },
      })),
    };

    renderActivityLog(client);

    await waitFor(() => {
      expect(screen.getByTestId('activity-log-empty')).toBeInTheDocument();
    });
    expect(screen.getByText('No audit events recorded yet')).toBeInTheDocument();
    expect(screen.getByTestId('activity-log-count-badge')).toHaveTextContent('0 Events');
  });

  it('renders backend unavailable and request error states distinctly with working Retry', async () => {
    const listAuditEvents = vi
      .fn<AuditIpcClient['listAuditEvents']>()
      .mockResolvedValueOnce({
        ok: false,
        error: {
          code: 'backend_unavailable',
          message: 'Local backend is currently unavailable.',
        },
      })
      .mockResolvedValueOnce({
        ok: false,
        error: {
          code: 'unexpected_status',
          message: 'Local backend returned unexpected HTTP status 500.',
        },
      })
      .mockResolvedValueOnce({
        ok: true,
        data: { items: [sampleEvent()], total: 1, limit: 25, offset: 0 },
      });

    renderActivityLog({ listAuditEvents });

    await waitFor(() => {
      expect(screen.getByTestId('activity-log-error')).toBeInTheDocument();
    });
    expect(screen.getByText('Local backend unavailable')).toBeInTheDocument();

    // Retry -> request error state
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => {
      expect(screen.getByText('Unable to load audit events')).toBeInTheDocument();
    });

    // Retry -> succeeds
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => {
      expect(screen.getAllByTestId('activity-log-row')).toHaveLength(1);
    });
  });

  it('supports manual refresh, pagination, and event_type filtering', async () => {
    const listAuditEvents = vi
      .fn<AuditIpcClient['listAuditEvents']>()
      .mockImplementation(async (req = {}) => {
        if (req.eventType === 'system.startup') {
          return {
            ok: true,
            data: {
              items: [sampleEvent({ id: 'evt-sys', eventType: 'system.startup', outcome: 'info' })],
              total: 1,
              limit: req.limit ?? 2,
              offset: req.offset ?? 0,
            },
          };
        }
        if ((req.offset ?? 0) === 2) {
          return {
            ok: true,
            data: {
              items: [sampleEvent({ id: 'evt-page2', eventType: 'page2.event' })],
              total: 3,
              limit: 2,
              offset: 2,
            },
          };
        }
        return {
          ok: true,
          data: {
            items: [
              sampleEvent({ id: 'evt-a', eventType: 'page1.first' }),
              sampleEvent({ id: 'evt-b', eventType: 'page1.second' }),
            ],
            total: 3,
            limit: 2,
            offset: 0,
          },
        };
      });

    renderActivityLog({ listAuditEvents }, 2);

    await waitFor(() => {
      expect(screen.getByText('page1.first')).toBeInTheDocument();
    });
    expect(screen.getByTestId('activity-log-pagination-summary')).toHaveTextContent(
      'Showing 1–2 of 3 events (Page 1 of 2)',
    );

    // Go to Next page
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(screen.getByText('page2.event')).toBeInTheDocument();
    });
    expect(listAuditEvents).toHaveBeenLastCalledWith({ limit: 2, offset: 2, eventType: null });

    // Go back to Previous page
    fireEvent.click(screen.getByRole('button', { name: 'Previous' }));
    await waitFor(() => {
      expect(screen.getByText('page1.first')).toBeInTheDocument();
    });

    // Apply event_type filter (resets offset to 0)
    const input = screen.getByLabelText('Event Type Filter');
    fireEvent.change(input, { target: { value: 'system.startup' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Filter' }));

    await waitFor(() => {
      expect(screen.getByText('system.startup')).toBeInTheDocument();
    });
    expect(listAuditEvents).toHaveBeenLastCalledWith({
      limit: 2,
      offset: 0,
      eventType: 'system.startup',
    });

    // Manual Refresh re-queries with active filter
    const callsBeforeRefresh = listAuditEvents.mock.calls.length;
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => {
      expect(listAuditEvents.mock.calls.length).toBe(callsBeforeRefresh + 1);
    });

    // Clear filter returns to unfiltered list
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    await waitFor(() => {
      expect(screen.getByText('page1.first')).toBeInTheDocument();
    });
  });

  it('safely renders untrusted HTML/script metadata as escaped text and works in dark mode', async () => {
    document.cookie = `${THEME_COOKIE}=dark;path=/`;
    document.documentElement.dataset.theme = 'dark';

    const xssPayload = '<script>window.__xss=true</script><img src="x" onerror="alert(1)">';
    const client: AuditIpcClient = {
      listAuditEvents: vi.fn(async () => ({
        ok: true as const,
        data: {
          items: [
            sampleEvent({
              id: 'evt-xss',
              metadata: { untrusted_note: xssPayload },
            }),
          ],
          total: 1,
          limit: 25,
          offset: 0,
        },
      })),
    };

    const { container } = renderActivityLog(client);

    await waitFor(() => {
      expect(screen.getByTestId('activity-log-row')).toBeInTheDocument();
    });

    // Untrusted HTML must appear literally as escaped text with zero injected DOM elements
    expect(screen.getByText(new RegExp('<script>window\\.__xss=true</script>'))).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(document.documentElement.dataset.theme).toBe('dark');
  });
});
