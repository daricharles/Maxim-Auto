import { useCallback, useEffect, useState } from 'react';
import { tauriAuditIpcClient, type AuditIpcClient } from '../lib/auditIpc';
import type { AuditEventDto, IpcError } from '../types/ipc';

export const OVERVIEW_RECENT_ACTIVITY_LIMIT = 5;

export interface UseRecentActivityOptions {
  client?: AuditIpcClient;
  limit?: number;
}

export interface UseRecentActivityResult {
  items: readonly AuditEventDto[];
  isInitialLoading: boolean;
  isRefreshing: boolean;
  error: IpcError | null;
  refresh: () => void;
}

/**
 * Fetches the newest persisted audit events for the Overview Recent Activity card.
 *
 * Never falls back to fabricated sample events when the backend is unavailable or empty.
 */
export function useRecentActivity({
  client = tauriAuditIpcClient,
  limit = OVERVIEW_RECENT_ACTIVITY_LIMIT,
}: UseRecentActivityOptions = {}): UseRecentActivityResult {
  const [items, setItems] = useState<AuditEventDto[]>([]);
  const [reloadTick, setReloadTick] = useState(0);
  const [settledKey, setSettledKey] = useState<string | null>(null);
  const [error, setError] = useState<IpcError | null>(null);

  const activeQueryKey = `${limit}|${reloadTick}`;
  const isInitialLoading = settledKey === null;
  const isRefreshing = settledKey !== activeQueryKey;

  useEffect(() => {
    let cancelled = false;

    const load = async () => {
      try {
        const result = await client.listAuditEvents({ limit, offset: 0, eventType: null });
        if (cancelled) {
          return;
        }
        if (result.ok) {
          setItems(result.data.items);
          setError(null);
        } else {
          setItems([]);
          setError(result.error);
        }
      } catch {
        if (cancelled) {
          return;
        }
        setItems([]);
        setError({
          code: 'backend_unavailable',
          message: 'Unable to communicate with the local desktop backend.',
        });
      } finally {
        if (!cancelled) {
          setSettledKey(activeQueryKey);
        }
      }
    };

    void load();

    return () => {
      cancelled = true;
    };
  }, [activeQueryKey, client, limit]);

  const refresh = useCallback(() => {
    setReloadTick((prev) => prev + 1);
  }, []);

  return {
    items,
    isInitialLoading,
    isRefreshing,
    error,
    refresh,
  };
}
