import { useCallback, useEffect, useRef, useState } from 'react';
import {
  tauriEngagementsIpcClient,
  type EngagementsIpcClient,
  type IpcResult,
} from '../lib/engagementsIpc';
import type {
  AuthorizationDto,
  CreateAuthorizationRequest,
  CreateTargetRequest,
  EngagementDto,
  IpcError,
  TargetDto,
  UpdateAuthorizationRequest,
  UpdateEngagementRequest,
  UpdateTargetRequest,
} from '../types/ipc';

export interface UseEngagementDetailOptions {
  engagementId: string | null;
  client?: EngagementsIpcClient;
}

export interface UseEngagementDetailResult {
  engagement: EngagementDto | null;
  targets: readonly TargetDto[];
  targetsTotal: number;
  authorizations: readonly AuthorizationDto[];
  authorizationsTotal: number;
  isLoading: boolean;
  isRefreshing: boolean;
  isMutating: boolean;
  engagementError: IpcError | null;
  targetsError: IpcError | null;
  authorizationsError: IpcError | null;
  refresh: () => void;
  updateEngagement: (
    request: Omit<UpdateEngagementRequest, 'engagementId'>,
  ) => Promise<IpcResult<EngagementDto>>;
  createTarget: (
    request: Omit<CreateTargetRequest, 'engagementId'>,
  ) => Promise<IpcResult<TargetDto>>;
  updateTarget: (
    request: Omit<UpdateTargetRequest, 'engagementId'>,
  ) => Promise<IpcResult<TargetDto>>;
  createAuthorization: (
    request: Omit<CreateAuthorizationRequest, 'engagementId'>,
  ) => Promise<IpcResult<AuthorizationDto>>;
  updateAuthorization: (
    request: Omit<UpdateAuthorizationRequest, 'engagementId'>,
  ) => Promise<IpcResult<AuthorizationDto>>;
}

/**
 * Isolated detail-view hook for a single engagement, its targets, and its authorizations.
 *
 * Guarantees:
 * - Immediately clears previously selected engagement data on `engagementId` change so
 *   targets or authorization records from one engagement can never appear under another.
 * - Discards out-of-order async responses when selection changes or unmounts.
 * - Prevents duplicate concurrent mutations.
 */
export function useEngagementDetail({
  engagementId,
  client = tauriEngagementsIpcClient,
}: UseEngagementDetailOptions): UseEngagementDetailResult {
  const [loadedForId, setLoadedForId] = useState<string | null>(null);
  const [engagement, setEngagement] = useState<EngagementDto | null>(null);
  const [targets, setTargets] = useState<TargetDto[]>([]);
  const [targetsTotal, setTargetsTotal] = useState(0);
  const [authorizations, setAuthorizations] = useState<AuthorizationDto[]>([]);
  const [authorizationsTotal, setAuthorizationsTotal] = useState(0);

  const [engagementError, setEngagementError] = useState<IpcError | null>(null);
  const [targetsError, setTargetsError] = useState<IpcError | null>(null);
  const [authorizationsError, setAuthorizationsError] = useState<IpcError | null>(null);

  const [reloadTick, setReloadTick] = useState(0);
  const [settledKey, setSettledKey] = useState<string | null>(null);
  const [isMutating, setIsMutating] = useState(false);

  const mutatingRef = useRef(false);
  const mountedRef = useRef(true);
  const activeEngagementIdRef = useRef<string | null>(engagementId);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    activeEngagementIdRef.current = engagementId;
  }, [engagementId]);

  const activeQueryKey = engagementId ? `${engagementId}|${reloadTick}` : 'none';
  const isSameEngagement = engagementId !== null && loadedForId === engagementId;
  const isLoading = engagementId !== null && !isSameEngagement;
  const isRefreshing = engagementId !== null && settledKey !== activeQueryKey;

  useEffect(() => {
    if (!engagementId) {
      return;
    }

    let cancelled = false;
    const requestedId = engagementId;

    const loadAll = async () => {
      try {
        const [engRes, targetsRes, authsRes] = await Promise.all([
          client.getEngagement({ engagementId: requestedId }),
          client.listTargets({ engagementId: requestedId, limit: 100, offset: 0 }),
          client.listAuthorizations({ engagementId: requestedId, limit: 100, offset: 0 }),
        ]);

        if (cancelled || activeEngagementIdRef.current !== requestedId) {
          return;
        }

        if (engRes.ok) {
          setEngagement(engRes.data);
          setEngagementError(null);
        } else {
          setEngagement(null);
          setEngagementError(engRes.error);
        }

        if (targetsRes.ok) {
          setTargets(targetsRes.data.items);
          setTargetsTotal(targetsRes.data.total);
          setTargetsError(null);
        } else {
          setTargets([]);
          setTargetsTotal(0);
          setTargetsError(targetsRes.error);
        }

        if (authsRes.ok) {
          setAuthorizations(authsRes.data.items);
          setAuthorizationsTotal(authsRes.data.total);
          setAuthorizationsError(null);
        } else {
          setAuthorizations([]);
          setAuthorizationsTotal(0);
          setAuthorizationsError(authsRes.error);
        }

        setLoadedForId(requestedId);
      } catch {
        if (cancelled || activeEngagementIdRef.current !== requestedId) {
          return;
        }
        const fallbackErr: IpcError = {
          code: 'backend_unavailable',
          message: 'Unable to communicate with the local desktop backend.',
        };
        setEngagement(null);
        setTargets([]);
        setTargetsTotal(0);
        setAuthorizations([]);
        setAuthorizationsTotal(0);
        setEngagementError(fallbackErr);
        setTargetsError(fallbackErr);
        setAuthorizationsError(fallbackErr);
        setLoadedForId(requestedId);
      } finally {
        if (!cancelled && activeEngagementIdRef.current === requestedId) {
          setSettledKey(activeQueryKey);
        }
      }
    };

    void loadAll();

    return () => {
      cancelled = true;
    };
  }, [activeQueryKey, client, engagementId]);

  const refresh = useCallback(() => {
    setReloadTick((prev) => prev + 1);
  }, []);

  const runMutation = useCallback(
    async <T,>(fn: (id: string) => Promise<IpcResult<T>>): Promise<IpcResult<T>> => {
      const currentId = activeEngagementIdRef.current;
      if (!currentId) {
        return {
          ok: false,
          error: {
            code: 'invalid_request',
            message: 'No engagement is currently selected.',
          },
        };
      }
      if (mutatingRef.current) {
        return {
          ok: false,
          error: {
            code: 'invalid_request',
            message: 'Another update is currently in progress.',
          },
        };
      }

      mutatingRef.current = true;
      setIsMutating(true);
      try {
        const result = await fn(currentId);
        if (mountedRef.current && result.ok && activeEngagementIdRef.current === currentId) {
          setReloadTick((prev) => prev + 1);
        }
        return result;
      } finally {
        mutatingRef.current = false;
        if (mountedRef.current) {
          setIsMutating(false);
        }
      }
    },
    [],
  );

  const updateEngagement = useCallback(
    (request: Omit<UpdateEngagementRequest, 'engagementId'>) =>
      runMutation((id) => client.updateEngagement({ ...request, engagementId: id })),
    [client, runMutation],
  );

  const createTarget = useCallback(
    (request: Omit<CreateTargetRequest, 'engagementId'>) =>
      runMutation((id) => client.createTarget({ ...request, engagementId: id })),
    [client, runMutation],
  );

  const updateTarget = useCallback(
    (request: Omit<UpdateTargetRequest, 'engagementId'>) =>
      runMutation((id) => client.updateTarget({ ...request, engagementId: id })),
    [client, runMutation],
  );

  const createAuthorization = useCallback(
    (request: Omit<CreateAuthorizationRequest, 'engagementId'>) =>
      runMutation((id) => client.createAuthorization({ ...request, engagementId: id })),
    [client, runMutation],
  );

  const updateAuthorization = useCallback(
    (request: Omit<UpdateAuthorizationRequest, 'engagementId'>) =>
      runMutation((id) => client.updateAuthorization({ ...request, engagementId: id })),
    [client, runMutation],
  );

  // Strict cross-engagement isolation: never surface state belonging to a prior engagementId.
  return {
    engagement: isSameEngagement ? engagement : null,
    targets: isSameEngagement ? targets : [],
    targetsTotal: isSameEngagement ? targetsTotal : 0,
    authorizations: isSameEngagement ? authorizations : [],
    authorizationsTotal: isSameEngagement ? authorizationsTotal : 0,
    isLoading,
    isRefreshing,
    isMutating,
    engagementError: isSameEngagement ? engagementError : null,
    targetsError: isSameEngagement ? targetsError : null,
    authorizationsError: isSameEngagement ? authorizationsError : null,
    refresh,
    updateEngagement,
    createTarget,
    updateTarget,
    createAuthorization,
    updateAuthorization,
  };
}
