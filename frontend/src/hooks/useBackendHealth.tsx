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
import {
  buildBackendHealthPresentation,
  resolveFrontendBackendState,
  type BackendHealthSnapshot,
} from '../lib/backendHealthModel';
import {
  tauriBackendIpcClient,
  type BackendIpcClient,
} from '../lib/backendIpc';
import type { BackendInfoResponse, BackendStatusResponse } from '../types/ipc';

/** Default status polling interval while the desktop window is active (5 seconds). */
export const DEFAULT_HEALTH_POLL_INTERVAL_MS = 5000;

export interface BackendHealthContextValue {
  health: BackendHealthSnapshot;
  refresh: () => Promise<void>;
}

const BackendHealthContext = createContext<BackendHealthContextValue | null>(null);

export interface BackendHealthProviderProps {
  children: ReactNode;
  client?: BackendIpcClient;
  pollIntervalMs?: number;
}

/**
 * Lightweight React Context provider polling local backend health through Tauri IPC.
 *
 * Guarantees:
 * - No overlapping requests (`inFlightPromiseRef` coalescing + post-completion timer scheduling).
 * - Safe under React StrictMode remounts (per-effect cancellation prevents duplicate polling loops).
 * - Cleans up timers and lifecycle listeners on unmount.
 * - Refreshes on window focus / visibility restoration without triggering concurrent requests.
 * - Never keeps stale `ready` status when a subsequent check fails.
 */
export function BackendHealthProvider({
  children,
  client = tauriBackendIpcClient,
  pollIntervalMs = DEFAULT_HEALTH_POLL_INTERVAL_MS,
}: BackendHealthProviderProps) {
  const [isInitialLoading, setIsInitialLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [status, setStatus] = useState<BackendStatusResponse | null>(null);
  const [info, setInfo] = useState<BackendInfoResponse | null>(null);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);
  const [lastVerifiedReadyAt, setLastVerifiedReadyAt] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const inFlightPromiseRef = useRef<Promise<void> | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const infoLoadedRef = useRef(false);
  const activeClientRef = useRef(client);

  useEffect(() => {
    if (activeClientRef.current !== client) {
      activeClientRef.current = client;
      infoLoadedRef.current = false;
    }
  }, [client]);

  const clearScheduledPoll = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const runCheck = useCallback((): Promise<void> => {
    if (!mountedRef.current) {
      return Promise.resolve();
    }
    if (inFlightPromiseRef.current !== null) {
      return inFlightPromiseRef.current;
    }

    const requestClient = client;
    setIsRefreshing(true);

    let pending: Promise<void> | null = null;
    pending = (async () => {
      try {
        const nextStatus = await requestClient.getBackendStatus();
        if (!mountedRef.current || activeClientRef.current !== requestClient) {
          return;
        }

        const checkedTimestamp = nextStatus.checkedAt ?? new Date().toISOString();
        setStatus(nextStatus);
        setLastCheckedAt(checkedTimestamp);

        const isCurrentlyReady =
          nextStatus.state === 'ready' && nextStatus.ready && nextStatus.database === 'ok';

        if (isCurrentlyReady) {
          setLastVerifiedReadyAt(checkedTimestamp);
          if (!infoLoadedRef.current) {
            const infoResult = await requestClient.getBackendInfo();
            if (!mountedRef.current || activeClientRef.current !== requestClient) {
              return;
            }
            if (infoResult.ok) {
              infoLoadedRef.current = true;
              setInfo(infoResult.data);
            }
          }
        } else {
          // Backend is not ready; clear cached service info so we re-verify once ready again.
          infoLoadedRef.current = false;
          setInfo(null);
        }
      } catch {
        if (!mountedRef.current || activeClientRef.current !== requestClient) {
          return;
        }
        infoLoadedRef.current = false;
        setInfo(null);
        setLastCheckedAt(new Date().toISOString());
        setStatus({
          state: 'unavailable',
          ready: false,
          database: null,
          checkedAt: null,
          error: {
            code: 'backend_unavailable',
            message: 'Unable to communicate with the local desktop backend.',
          },
        });
      } finally {
        if (inFlightPromiseRef.current === pending) {
          inFlightPromiseRef.current = null;
        }
        if (mountedRef.current && activeClientRef.current === requestClient) {
          setIsInitialLoading(false);
          setIsRefreshing(false);
        }
      }
    })();

    inFlightPromiseRef.current = pending;
    return pending;
  }, [client]);

  useEffect(() => {
    let cancelled = false;
    mountedRef.current = true;

    const scheduleNext = () => {
      clearScheduledPoll();
      if (cancelled || !mountedRef.current || pollIntervalMs <= 0) {
        return;
      }
      timerRef.current = setTimeout(() => {
        void executeCycle();
      }, pollIntervalMs);
    };

    const executeCycle = async () => {
      await runCheck();
      scheduleNext();
    };

    void executeCycle();

    const handleVisibilityOrFocus = () => {
      if (cancelled || (typeof document !== 'undefined' && document.hidden)) {
        return;
      }
      if (inFlightPromiseRef.current !== null) {
        return;
      }
      clearScheduledPoll();
      void executeCycle();
    };

    window.addEventListener('focus', handleVisibilityOrFocus);
    document.addEventListener('visibilitychange', handleVisibilityOrFocus);

    return () => {
      cancelled = true;
      mountedRef.current = false;
      clearScheduledPoll();
      window.removeEventListener('focus', handleVisibilityOrFocus);
      document.removeEventListener('visibilitychange', handleVisibilityOrFocus);
    };
  }, [clearScheduledPoll, pollIntervalMs, runCheck]);

  const refresh = useCallback(async () => {
    await runCheck();
  }, [runCheck]);

  const health = useMemo<BackendHealthSnapshot>(() => {
    const state = resolveFrontendBackendState(isInitialLoading, status);
    const presentation = buildBackendHealthPresentation(state, status);
    return {
      isInitialLoading,
      isRefreshing,
      state,
      status,
      info,
      error: status?.error ?? null,
      lastCheckedAt,
      lastVerifiedReadyAt,
      presentation,
    };
  }, [info, isInitialLoading, isRefreshing, lastCheckedAt, lastVerifiedReadyAt, status]);

  const value = useMemo<BackendHealthContextValue>(
    () => ({ health, refresh }),
    [health, refresh],
  );

  return (
    <BackendHealthContext.Provider value={value}>
      {children}
    </BackendHealthContext.Provider>
  );
}

export function useBackendHealth(): BackendHealthContextValue {
  const ctx = useContext(BackendHealthContext);
  if (!ctx) {
    throw new Error('useBackendHealth must be used within BackendHealthProvider');
  }
  return ctx;
}
