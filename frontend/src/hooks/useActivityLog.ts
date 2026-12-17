import { useCallback, useEffect, useState } from 'react';
import {
  DEFAULT_ACTIVITY_LOG_PAGE_SIZE,
  tauriAuditIpcClient,
  type AuditIpcClient,
} from '../lib/auditIpc';
import type { AuditEventDto, IpcError } from '../types/ipc';

export interface UseActivityLogOptions {
  client?: AuditIpcClient;
  pageSize?: number;
}

export interface UseActivityLogResult {
  items: readonly AuditEventDto[];
  total: number;
  limit: number;
  offset: number;
  eventTypeFilter: string;
  isInitialLoading: boolean;
  isRefreshing: boolean;
  error: IpcError | null;
  lastRefreshedAt: string | null;
  refresh: () => void;
  applyEventTypeFilter: (nextFilter: string) => void;
  clearEventTypeFilter: () => void;
  goToNextPage: () => void;
  goToPreviousPage: () => void;
}

/**
 * Read-only data hook for paginated Activity Log audit events over Rust IPC.
 *
 * Guarantees:
 * - Per-effect cancellation discards out-of-order responses from superseded page/filter queries.
 * - Cleans up safely on unmount with zero post-unmount state mutations.
 * - Never displays stale event lists as current when a request fails.
 */
export function useActivityLog({
  client = tauriAuditIpcClient,
  pageSize = DEFAULT_ACTIVITY_LOG_PAGE_SIZE,
}: UseActivityLogOptions = {}): UseActivityLogResult {
  const [items, setItems] = useState<AuditEventDto[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [eventTypeFilter, setEventTypeFilter] = useState('');
  const [reloadTick, setReloadTick] = useState(0);
  const [settledKey, setSettledKey] = useState<string | null>(null);
  const [error, setError] = useState<IpcError | null>(null);
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string | null>(null);

  const activeQueryKey = `${pageSize}|${offset}|${eventTypeFilter}|${reloadTick}`;
  const isInitialLoading = settledKey === null;
  const isRefreshing = settledKey !== activeQueryKey;

  useEffect(() => {
    let cancelled = false;

    const load = async () => {
      try {
        const result = await client.listAuditEvents({
          limit: pageSize,
          offset,
          eventType: eventTypeFilter.trim() || null,
        });

        if (cancelled) {
          return;
        }

        if (result.ok) {
          setItems(result.data.items);
          setTotal(result.data.total);
          setError(null);
          setLastRefreshedAt(new Date().toISOString());
        } else {
          // Never leave stale records looking live when the backend cannot be queried.
          setItems([]);
          setTotal(0);
          setError(result.error);
        }
      } catch {
        if (cancelled) {
          return;
        }
        setItems([]);
        setTotal(0);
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
  }, [activeQueryKey, client, eventTypeFilter, offset, pageSize]);

  const refresh = useCallback(() => {
    setReloadTick((prev) => prev + 1);
  }, []);

  const applyEventTypeFilter = useCallback((nextFilter: string) => {
    const trimmed = nextFilter.trim();
    setOffset(0);
    setEventTypeFilter(trimmed);
  }, []);

  const clearEventTypeFilter = useCallback(() => {
    setOffset(0);
    setEventTypeFilter('');
  }, []);

  const goToNextPage = useCallback(() => {
    setOffset((prev) => (prev + pageSize < total ? prev + pageSize : prev));
  }, [pageSize, total]);

  const goToPreviousPage = useCallback(() => {
    setOffset((prev) => Math.max(0, prev - pageSize));
  }, [pageSize]);

  return {
    items,
    total,
    limit: pageSize,
    offset,
    eventTypeFilter,
    isInitialLoading,
    isRefreshing,
    error,
    lastRefreshedAt,
    refresh,
    applyEventTypeFilter,
    clearEventTypeFilter,
    goToNextPage,
    goToPreviousPage,
  };
}
