import { useCallback, useEffect, useState } from 'react';
import { tauriControlIpcClient, type ControlIpcClient } from '../lib/controlIpc';
import type { ControlStateDto } from '../types/ipc';

export const CONTROL_POLL_INTERVAL_MS = 2000;

export interface ExecutionControl {
  state: ControlStateDto | null;
  /** Set while the backend cannot be asked: when the state was last known. */
  unknownSince: Date | null;
  closeBlockedState: string | null;
  busy: boolean;
  actionError: string | null;
  stop: () => Promise<void>;
  reset: () => Promise<void>;
  closeAnyway: () => Promise<void>;
  dismissClose: () => void;
}

function messageOf(reason: unknown): string {
  if (typeof reason === 'object' && reason !== null && 'message' in reason) {
    return String(reason.message);
  }
  return 'The request could not be completed.';
}

export function useExecutionControl(
  client: ControlIpcClient = tauriControlIpcClient,
): ExecutionControl {
  const [state, setState] = useState<ControlStateDto | null>(null);
  const [unknownSince, setUnknownSince] = useState<Date | null>(null);
  const [lastKnownAt, setLastKnownAt] = useState<Date | null>(null);
  const [closeBlockedState, setCloseBlockedState] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    let next: ControlStateDto | null = null;
    try {
      next = await client.getControlState();
    } catch {
      next = null;
    }
    setState(next);
    if (next?.stop) {
      setLastKnownAt(new Date());
      setUnknownSince(null);
    } else if (next?.error?.code !== 'backend_starting') {
      setUnknownSince((since) => since ?? new Date());
    }
  }, [client]);

  useEffect(() => {
    const first = window.setTimeout(() => void refresh(), 0);
    const timer = window.setInterval(() => void refresh(), CONTROL_POLL_INTERVAL_MS);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(timer);
    };
  }, [refresh]);

  useEffect(() => client.onCloseBlocked(setCloseBlockedState), [client]);

  const run = useCallback(
    async (action: () => Promise<void>) => {
      setBusy(true);
      setActionError(null);
      try {
        await action();
      } catch (reason: unknown) {
        setActionError(messageOf(reason));
      } finally {
        setBusy(false);
        await refresh();
      }
    },
    [refresh],
  );

  return {
    state,
    unknownSince: unknownSince ? (lastKnownAt ?? unknownSince) : null,
    closeBlockedState,
    busy,
    actionError,
    stop: () => run(() => client.emergencyStop()),
    reset: () => run(() => client.resetEmergencyStop()),
    closeAnyway: () => run(() => client.closeAnyway()),
    dismissClose: () => setCloseBlockedState(null),
  };
}
