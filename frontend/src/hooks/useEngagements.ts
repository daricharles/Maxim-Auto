import { useCallback, useEffect, useRef, useState } from 'react';
import {
  tauriEngagementsIpcClient,
  type EngagementsIpcClient,
  type IpcResult,
} from '../lib/engagementsIpc';
import type {
  CreateEngagementRequest,
  EngagementDto,
  EngagementStatus,
  IpcError,
} from '../types/ipc';

export interface UseEngagementsOptions {
  client?: EngagementsIpcClient;
  pageSize?: number;
}

export interface UseEngagementsResult {
  items: readonly EngagementDto[];
  total: number;
  limit: number;
  offset: number;
  statusFilter: EngagementStatus | null;
  isInitialLoading: boolean;
  isRefreshing: boolean;
  isCreating: boolean;
  error: IpcError | null;
  refresh: () => void;
  setStatusFilter: (status: EngagementStatus | null) => void;
  goToNextPage: () => void;
  goToPreviousPage: () => void;
  createEngagement: (request: CreateEngagementRequest) => Promise<IpcResult<EngagementDto>>;
}

export function useEngagements({
  client = tauriEngagementsIpcClient,
  pageSize = 25,
}: UseEngagementsOptions = {}): UseEngagementsResult {
  const [items, setItems] = useState<EngagementDto[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [statusFilter, setStatusFilterState] = useState<EngagementStatus | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const [settledKey, setSettledKey] = useState<string | null>(null);
  const [error, setError] = useState<IpcError | null>(null);
  const [isCreating, setIsCreating] = useState(false);

  const createInFlightRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const activeQueryKey = `${pageSize}|${offset}|${statusFilter ?? 'all'}|${reloadTick}`;
  const isInitialLoading = settledKey === null;
  const isRefreshing = settledKey !== activeQueryKey;

  useEffect(() => {
    let cancelled = false;

    const load = async () => {
      try {
        const result = await client.listEngagements({
          limit: pageSize,
          offset,
          status: statusFilter,
        });
        if (cancelled) {
          return;
        }
        if (result.ok) {
          setItems(result.data.items);
          setTotal(result.data.total);
          setError(null);
        } else {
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
  }, [activeQueryKey, client, offset, pageSize, statusFilter]);

  const refresh = useCallback(() => {
    setReloadTick((prev) => prev + 1);
  }, []);

  const setStatusFilter = useCallback((next: EngagementStatus | null) => {
    setOffset(0);
    setStatusFilterState(next);
  }, []);

  const goToNextPage = useCallback(() => {
    setOffset((prev) => (prev + pageSize < total ? prev + pageSize : prev));
  }, [pageSize, total]);

  const goToPreviousPage = useCallback(() => {
    setOffset((prev) => Math.max(0, prev - pageSize));
  }, [pageSize]);

  const createEngagement = useCallback(
    async (request: CreateEngagementRequest): Promise<IpcResult<EngagementDto>> => {
      if (createInFlightRef.current) {
        return {
          ok: false,
          error: {
            code: 'invalid_request',
            message: 'An engagement creation request is already in progress.',
          },
        };
      }
      createInFlightRef.current = true;
      setIsCreating(true);
      try {
        const result = await client.createEngagement(request);
        if (mountedRef.current && result.ok) {
          setOffset(0);
          setReloadTick((prev) => prev + 1);
        }
        return result;
      } finally {
        createInFlightRef.current = false;
        if (mountedRef.current) {
          setIsCreating(false);
        }
      }
    },
    [client],
  );

  return {
    items,
    total,
    limit: pageSize,
    offset,
    statusFilter,
    isInitialLoading,
    isRefreshing,
    isCreating,
    error,
    refresh,
    setStatusFilter,
    goToNextPage,
    goToPreviousPage,
    createEngagement,
  };
}
