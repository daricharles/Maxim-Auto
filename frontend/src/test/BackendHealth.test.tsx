import { StrictMode } from 'react';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../app/App';
import {
  BackendHealthProvider,
  DEFAULT_HEALTH_POLL_INTERVAL_MS,
} from '../hooks/useBackendHealth';
import {
  tauriBackendIpcClient,
  type BackendIpcClient,
} from '../lib/backendIpc';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type { BackendStatusResponse } from '../types/ipc';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

function renderAppWithClient(client: BackendIpcClient, pollIntervalMs = 0) {
  return render(
    <AppThemeProvider>
      <BackendHealthProvider client={client} pollIntervalMs={pollIntervalMs}>
        <MemoryRouter initialEntries={['/']}>
          <AppRoutes />
        </MemoryRouter>
      </BackendHealthProvider>
    </AppThemeProvider>,
  );
}

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('tauriBackendIpcClient (Phase 2C.3 IPC bridge)', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('invokes only approved Tauri commands and parses valid readiness and info responses', async () => {
    const readyPayload: BackendStatusResponse = {
      state: 'ready',
      ready: true,
      database: 'ok',
      checkedAt: '2026-12-17T21:00:00Z',
      error: null,
    };
    const infoPayload = {
      service: 'cybersentinel-backend',
      version: '0.1.0',
      timestamp: '2026-12-17T21:00:01Z',
    };

    invokeMock.mockResolvedValueOnce(readyPayload).mockResolvedValueOnce(infoPayload);

    const status = await tauriBackendIpcClient.getBackendStatus();
    const info = await tauriBackendIpcClient.getBackendInfo();

    expect(invokeMock).toHaveBeenNthCalledWith(1, 'get_backend_status');
    expect(invokeMock).toHaveBeenNthCalledWith(2, 'get_backend_info');
    expect(status).toEqual(readyPayload);
    expect(info).toEqual({ ok: true, data: infoPayload });
  });

  it('normalizes raw IPC rejections into safe backend_unavailable errors without leaking details', async () => {
    invokeMock.mockRejectedValueOnce(new Error('Internal stack trace: secret_token=abc123'));

    const status = await tauriBackendIpcClient.getBackendStatus();

    expect(status.state).toBe('unavailable');
    expect(status.ready).toBe(false);
    expect(status.database).toBeNull();
    expect(status.error?.code).toBe('backend_unavailable');
    expect(status.error?.message).not.toMatch(/secret_token|stack trace/i);
  });

  it('preserves sanitized structured IpcError rejections from Rust', async () => {
    invokeMock.mockRejectedValueOnce({
      code: 'request_timeout',
      message: 'Backend request timed out.',
    });

    const info = await tauriBackendIpcClient.getBackendInfo();

    expect(info).toEqual({
      ok: false,
      error: {
        code: 'request_timeout',
        message: 'Backend request timed out.',
      },
    });
  });

  it('rejects malformed or unknown status and info payloads defensively', async () => {
    const malformedPayloads: unknown[] = [
      null,
      undefined,
      'ready',
      {},
      { state: 'bogus_state', ready: true, database: 'ok', checkedAt: null, error: null },
      { state: 'ready', ready: 'yes', database: 'ok', checkedAt: null, error: null },
      { state: 'ready', ready: true, database: 'corrupt', checkedAt: null, error: null },
      {
        state: 'unavailable',
        ready: false,
        database: null,
        checkedAt: null,
        error: { code: 'not_a_real_code', message: 'oops' },
      },
    ];

    for (const payload of malformedPayloads) {
      invokeMock.mockResolvedValueOnce(payload);
      const status = await tauriBackendIpcClient.getBackendStatus();
      expect(status.state).toBe('unavailable');
      expect(status.ready).toBe(false);
      expect(status.database).toBeNull();
      expect(status.error?.code).toBe('invalid_backend_response');
    }

    invokeMock.mockResolvedValueOnce({ service: 'cybersentinel-backend' });
    const badInfo = await tauriBackendIpcClient.getBackendInfo();
    expect(badInfo.ok).toBe(false);
    if (!badInfo.ok) {
      expect(badInfo.error.code).toBe('invalid_backend_response');
    }
  });
});

describe('Backend health state modeling, shell indicator, and Overview integration', () => {
  afterEach(() => {
    vi.useRealTimers();
    invokeMock.mockReset();
  });

  it('displays initial loading state before transitioning to ready with separate database readiness', async () => {
    const statusDeferred = createDeferred<BackendStatusResponse>();
    const client: BackendIpcClient = {
      getBackendStatus: vi.fn(() => statusDeferred.promise),
      getBackendInfo: vi.fn(async () => ({
        ok: true as const,
        data: {
          service: 'cybersentinel-backend',
          version: '0.1.0',
          timestamp: '2026-12-17T21:05:00Z',
        },
      })),
    };

    renderAppWithClient(client);

    // Loading state before IPC resolves
    const headerStatus = screen.getByTestId('header-backend-status');
    expect(headerStatus).toHaveTextContent('Checking...');
    expect(
      screen.getByText(/Checking local backend connectivity and database readiness/i),
    ).toBeInTheDocument();

    statusDeferred.resolve({
      state: 'ready',
      ready: true,
      database: 'ok',
      checkedAt: '2026-12-17T21:05:00Z',
      error: null,
    });

    await waitFor(() => {
      expect(headerStatus).toHaveTextContent('Backend Ready');
    });

    const card = screen.getByTestId('overview-backend-health-card');
    expect(within(card).getByText('Backend Service')).toBeInTheDocument();
    expect(within(card).getByText('Database Readiness')).toBeInTheDocument();
    expect(within(card).getByText('Ready')).toBeInTheDocument();
    expect(within(card).getByText(/cybersentinel-backend v0\.1\.0/i)).toBeInTheDocument();
    expect(within(card).getByText('2026-12-17 21:05:00 UTC')).toBeInTheDocument();
    expect(within(card).queryByRole('alert')).not.toBeInTheDocument();
    // Static demonstration notice remains visible alongside live health
    expect(screen.getByText(/Static demonstration metrics below/i)).toBeInTheDocument();
  });

  it('renders backend starting state distinctly with unknown database readiness', async () => {
    const client: BackendIpcClient = {
      getBackendStatus: vi.fn<BackendIpcClient['getBackendStatus']>(async () => ({
        state: 'starting',
        ready: false,
        database: null,
        checkedAt: null,
        error: {
          code: 'backend_starting',
          message: 'Backend is starting up.',
        },
      })),
      getBackendInfo: vi.fn<BackendIpcClient['getBackendInfo']>(),
    };

    renderAppWithClient(client);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Starting');
    });

    const card = screen.getByTestId('overview-backend-health-card');
    expect(within(card).getAllByText('Backend Starting').length).toBeGreaterThan(0);
    expect(within(card).getByText('Unknown')).toBeInTheDocument();
    expect(within(card).getByRole('alert')).toHaveTextContent('Backend is starting up.');
    expect(client.getBackendInfo).not.toHaveBeenCalled();
  });

  it('displays database unavailable separately and does not mark backend as ready', async () => {
    const client: BackendIpcClient = {
      getBackendStatus: vi.fn<BackendIpcClient['getBackendStatus']>(async () => ({
        state: 'unavailable',
        ready: false,
        database: 'unavailable',
        checkedAt: '2026-12-17T21:10:00Z',
        error: {
          code: 'backend_not_ready',
          message: 'Backend database readiness check failed.',
        },
      })),
      getBackendInfo: vi.fn<BackendIpcClient['getBackendInfo']>(),
    };

    renderAppWithClient(client);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Not Ready');
    });

    const card = screen.getByTestId('overview-backend-health-card');
    expect(within(card).getAllByText('Backend Not Ready').length).toBeGreaterThan(0);
    expect(within(card).getByText('Unavailable')).toBeInTheDocument();
    expect(within(card).getByRole('alert')).toHaveTextContent(
      'Backend database readiness check failed.',
    );
    expect(client.getBackendInfo).not.toHaveBeenCalled();
  });

  it('never treats state="ready" with database="unavailable" as ready', async () => {
    const client: BackendIpcClient = {
      getBackendStatus: vi.fn<BackendIpcClient['getBackendStatus']>(async () => ({
        state: 'ready',
        ready: false,
        database: 'unavailable',
        checkedAt: '2026-12-17T21:12:00Z',
        error: null,
      })),
      getBackendInfo: vi.fn<BackendIpcClient['getBackendInfo']>(),
    };

    renderAppWithClient(client);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Not Ready');
    });
    expect(client.getBackendInfo).not.toHaveBeenCalled();
  });

  it('renders backend shutting down state accurately', async () => {
    const client: BackendIpcClient = {
      getBackendStatus: vi.fn<BackendIpcClient['getBackendStatus']>(async () => ({
        state: 'shuttingDown',
        ready: false,
        database: null,
        checkedAt: null,
        error: {
          code: 'backend_shutting_down',
          message: 'Backend is shutting down.',
        },
      })),
      getBackendInfo: vi.fn<BackendIpcClient['getBackendInfo']>(),
    };

    renderAppWithClient(client);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Shutting Down');
    });

    const card = screen.getByTestId('overview-backend-health-card');
    expect(within(card).getAllByText('Backend Shutting Down').length).toBeGreaterThan(0);
    expect(within(card).getByRole('alert')).toHaveTextContent('Backend is shutting down.');
  });

  it('distinguishes backend unexpectedly exited from ordinary unavailability', async () => {
    const client: BackendIpcClient = {
      getBackendStatus: vi.fn<BackendIpcClient['getBackendStatus']>(async () => ({
        state: 'exitedUnexpectedly',
        ready: false,
        database: null,
        checkedAt: null,
        error: {
          code: 'backend_exited_unexpectedly',
          message: 'Backend process terminated unexpectedly.',
        },
      })),
      getBackendInfo: vi.fn<BackendIpcClient['getBackendInfo']>(),
    };

    renderAppWithClient(client);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Backend Exited');
    });

    const card = screen.getByTestId('overview-backend-health-card');
    expect(within(card).getAllByText('Backend Exited Unexpectedly').length).toBeGreaterThan(0);
    expect(within(card).getByRole('alert')).toHaveTextContent(
      'Backend process terminated unexpectedly.',
    );
  });

  it('handles backend unavailable and clears stale ready status on subsequent failure', async () => {
    const getBackendStatus = vi
      .fn<BackendIpcClient['getBackendStatus']>()
      .mockResolvedValueOnce({
        state: 'ready',
        ready: true,
        database: 'ok',
        checkedAt: '2026-12-17T21:15:00Z',
        error: null,
      })
      .mockRejectedValueOnce(new Error('IPC bridge dropped'));

    const client: BackendIpcClient = {
      getBackendStatus,
      getBackendInfo: vi.fn(async () => ({
        ok: true as const,
        data: {
          service: 'cybersentinel-backend',
          version: '0.1.0',
          timestamp: '2026-12-17T21:15:00Z',
        },
      })),
    };

    renderAppWithClient(client);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Backend Ready');
    });

    // Trigger manual refresh which encounters a failure
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Unavailable');
    });

    const card = screen.getByTestId('overview-backend-health-card');
    expect(within(card).getByRole('alert')).toHaveTextContent(
      'Unable to communicate with the local desktop backend.',
    );
    expect(within(card).getByText(/Last verified ready: 2026-12-17 21:15:00 UTC/i)).toBeInTheDocument();
    expect(within(card).queryByText(/cybersentinel-backend v0\.1\.0/i)).not.toBeInTheDocument();
  });

  it('polls on the configured interval and cleans up timers on unmount', async () => {
    vi.useFakeTimers();

    const getBackendStatus = vi.fn<BackendIpcClient['getBackendStatus']>(async () => ({
      state: 'starting',
      ready: false,
      database: null,
      checkedAt: null,
      error: {
        code: 'backend_starting',
        message: 'Backend is starting up.',
      },
    }));
    const client: BackendIpcClient = {
      getBackendStatus,
      getBackendInfo: vi.fn(),
    };

    const { unmount } = renderAppWithClient(client, DEFAULT_HEALTH_POLL_INTERVAL_MS);

    await act(async () => {
      await Promise.resolve();
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_HEALTH_POLL_INTERVAL_MS);
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(2);

    unmount();

    await act(async () => {
      window.dispatchEvent(new Event('focus'));
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(DEFAULT_HEALTH_POLL_INTERVAL_MS * 3);
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(2);
  });

  it('prevents duplicate polling loops under React StrictMode remounting', async () => {
    vi.useFakeTimers();

    const firstDeferred = createDeferred<BackendStatusResponse>();
    const getBackendStatus = vi
      .fn<BackendIpcClient['getBackendStatus']>()
      .mockReturnValueOnce(firstDeferred.promise)
      .mockResolvedValue({
        state: 'ready',
        ready: true,
        database: 'ok',
        checkedAt: '2026-12-17T21:25:00Z',
        error: null,
      });

    const client: BackendIpcClient = {
      getBackendStatus,
      getBackendInfo: vi.fn(async () => ({
        ok: true as const,
        data: {
          service: 'cybersentinel-backend',
          version: '0.1.0',
          timestamp: '2026-12-17T21:25:00Z',
        },
      })),
    };

    const { unmount } = render(
      <StrictMode>
        <AppThemeProvider>
          <BackendHealthProvider client={client} pollIntervalMs={DEFAULT_HEALTH_POLL_INTERVAL_MS}>
            <MemoryRouter initialEntries={['/']}>
              <AppRoutes />
            </MemoryRouter>
          </BackendHealthProvider>
        </AppThemeProvider>
      </StrictMode>,
    );

    // StrictMode mounts, cleans up, and remounts; only one initial IPC call must be issued.
    expect(getBackendStatus).toHaveBeenCalledTimes(1);

    // Advancing past the poll interval while the initial call is still pending must not start a second loop.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_HEALTH_POLL_INTERVAL_MS * 2);
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(1);

    await act(async () => {
      firstDeferred.resolve({
        state: 'starting',
        ready: false,
        database: null,
        checkedAt: null,
        error: { code: 'backend_starting', message: 'Backend is starting up.' },
      });
      await Promise.resolve();
    });

    // Exactly one subsequent poll per interval (not two duplicate loops).
    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_HEALTH_POLL_INTERVAL_MS);
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(2);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_HEALTH_POLL_INTERVAL_MS);
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(3);

    unmount();
  });

  it('does not trigger an uncontrolled retry loop when IPC checks repeatedly fail', async () => {
    vi.useFakeTimers();

    const getBackendStatus = vi
      .fn<BackendIpcClient['getBackendStatus']>()
      .mockRejectedValue(new Error('IPC unavailable'));

    const client: BackendIpcClient = {
      getBackendStatus,
      getBackendInfo: vi.fn<BackendIpcClient['getBackendInfo']>(),
    };

    const { unmount } = renderAppWithClient(client, DEFAULT_HEALTH_POLL_INTERVAL_MS);

    await act(async () => {
      await Promise.resolve();
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(1);

    // Half-interval elapsed: no premature retries on failure.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_HEALTH_POLL_INTERVAL_MS - 100);
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(1);

    // Full interval elapsed: exactly one scheduled retry.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100);
    });
    expect(getBackendStatus).toHaveBeenCalledTimes(2);

    unmount();
  });

  it('never reports database readiness as Ready when backend state is unavailable', async () => {
    const client: BackendIpcClient = {
      getBackendStatus: vi.fn<BackendIpcClient['getBackendStatus']>(async () => ({
        state: 'unavailable',
        ready: false,
        database: 'ok',
        checkedAt: '2026-12-17T21:30:00Z',
        error: {
          code: 'backend_unavailable',
          message: 'Backend is unavailable.',
        },
      })),
      getBackendInfo: vi.fn<BackendIpcClient['getBackendInfo']>(),
    };

    renderAppWithClient(client);

    await waitFor(() => {
      expect(screen.getByTestId('header-backend-status')).toHaveTextContent('Unavailable');
    });

    const card = screen.getByTestId('overview-backend-health-card');
    expect(within(card).getByText('Unknown')).toBeInTheDocument();
    expect(within(card).queryByText('Ready')).not.toBeInTheDocument();
  });

  it('prevents overlapping status requests during slow IPC responses', async () => {
    vi.useFakeTimers();

    const firstDeferred = createDeferred<BackendStatusResponse>();
    const getBackendStatus = vi
      .fn<BackendIpcClient['getBackendStatus']>()
      .mockReturnValueOnce(firstDeferred.promise)
      .mockResolvedValue({
        state: 'ready',
        ready: true,
        database: 'ok',
        checkedAt: '2026-12-17T21:20:00Z',
        error: null,
      });

    const client: BackendIpcClient = {
      getBackendStatus,
      getBackendInfo: vi.fn(async () => ({
        ok: true as const,
        data: {
          service: 'cybersentinel-backend',
          version: '0.1.0',
          timestamp: '2026-12-17T21:20:00Z',
        },
      })),
    };

    renderAppWithClient(client, DEFAULT_HEALTH_POLL_INTERVAL_MS);

    expect(getBackendStatus).toHaveBeenCalledTimes(1);

    // Fire focus, visibilitychange, and advance timers while first request is still pending
    await act(async () => {
      window.dispatchEvent(new Event('focus'));
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(DEFAULT_HEALTH_POLL_INTERVAL_MS * 2);
    });

    // Still only 1 in-flight request — no overlap!
    expect(getBackendStatus).toHaveBeenCalledTimes(1);

    // Resolve first request; timer schedules next poll after completion
    await act(async () => {
      firstDeferred.resolve({
        state: 'starting',
        ready: false,
        database: null,
        checkedAt: null,
        error: { code: 'backend_starting', message: 'Backend is starting up.' },
      });
      await Promise.resolve();
    });

    await act(async () => {
      await vi.advanceTimersByTimeAsync(DEFAULT_HEALTH_POLL_INTERVAL_MS);
    });

    expect(getBackendStatus).toHaveBeenCalledTimes(2);
  });
});
