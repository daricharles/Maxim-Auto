import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';
import type {
  BackendInfoResponse,
  BackendStatusResponse,
  IpcError,
  IpcErrorCode,
} from '../types/ipc';

/**
 * Explicit frontend view state distinguishing all backend lifecycle and
 * readiness outcomes without collapsing distinct failure modes.
 */
export type FrontendBackendState =
  | 'loading'
  | 'ready'
  | 'starting'
  | 'notReady'
  | 'shuttingDown'
  | 'exitedUnexpectedly'
  | 'unavailable';

export type DatabaseReadinessState = 'ok' | 'unavailable' | 'unknown';

export interface BackendHealthPresentation {
  state: FrontendBackendState;
  label: string;
  compactLabel: string;
  tint: CrystallineTint;
  summary: string;
  databaseState: DatabaseReadinessState;
  databaseLabel: string;
  databaseTint: CrystallineTint;
  databaseSummary: string;
}

export interface BackendHealthSnapshot {
  isInitialLoading: boolean;
  isRefreshing: boolean;
  state: FrontendBackendState;
  status: BackendStatusResponse | null;
  info: BackendInfoResponse | null;
  error: IpcError | null;
  lastCheckedAt: string | null;
  lastVerifiedReadyAt: string | null;
  presentation: BackendHealthPresentation;
}

/**
 * Resolve the explicit frontend backend state from a validated IPC response.
 *
 * Never treats an HTTP response with `ready: false` or `database !== 'ok'` as ready.
 */
export function resolveFrontendBackendState(
  isInitialLoading: boolean,
  status: BackendStatusResponse | null,
): FrontendBackendState {
  if (isInitialLoading || status === null) {
    return 'loading';
  }

  if (status.state === 'starting') {
    return 'starting';
  }
  if (status.state === 'shuttingDown') {
    return 'shuttingDown';
  }
  if (status.state === 'exitedUnexpectedly') {
    return 'exitedUnexpectedly';
  }
  if (status.error?.code === 'backend_not_ready') {
    return 'notReady';
  }
  if (status.state === 'ready') {
    if (status.ready && status.database === 'ok') {
      return 'ready';
    }
    return 'notReady';
  }
  return 'unavailable';
}

/** Name the specific problem with the installed service, when there is one. */
function serviceProblemLabels(code: IpcErrorCode | undefined): {
  label: string;
  compactLabel: string;
} {
  switch (code) {
    case 'service_not_installed':
      return { label: 'Backend Service Not Installed', compactLabel: 'Not Installed' };
    case 'service_permission_denied':
      return { label: 'Backend Service Permission Denied', compactLabel: 'Permission Denied' };
    case 'service_not_listening':
      return { label: 'Backend Socket Not Listening', compactLabel: 'Not Listening' };
    case 'service_socket_insecure':
      return { label: 'Backend Socket Not Trusted', compactLabel: 'Socket Not Trusted' };
    case 'backend_incompatible':
      return { label: 'Incompatible Backend Version', compactLabel: 'Incompatible' };
    default:
      return { label: 'Backend Unavailable', compactLabel: 'Unavailable' };
  }
}

export function buildBackendHealthPresentation(
  state: FrontendBackendState,
  status: BackendStatusResponse | null,
): BackendHealthPresentation {
  const canTrustDatabaseOk = state === 'ready' || state === 'notReady';
  const databaseState: DatabaseReadinessState =
    state === 'loading'
      ? 'unknown'
      : status?.database === 'ok' && canTrustDatabaseOk
        ? 'ok'
        : status?.database === 'unavailable'
          ? 'unavailable'
          : 'unknown';

  const databaseLabel =
    databaseState === 'ok'
      ? 'Ready'
      : databaseState === 'unavailable'
        ? 'Unavailable'
        : 'Unknown';

  const databaseTint: CrystallineTint =
    databaseState === 'ok'
      ? 'mint'
      : databaseState === 'unavailable'
        ? 'red'
        : 'slate';

  const databaseSummary =
    databaseState === 'ok'
      ? 'SQLite connection verified by the backend readiness check.'
      : databaseState === 'unavailable'
        ? 'Local database connection check failed or is not ready.'
        : 'Database readiness cannot be verified until the backend responds.';

  switch (state) {
    case 'loading':
      return {
        state,
        label: 'Checking Backend',
        compactLabel: 'Checking...',
        tint: 'slate',
        summary: 'Verifying local backend readiness via secure desktop IPC.',
        databaseState,
        databaseLabel,
        databaseTint,
        databaseSummary,
      };
    case 'ready':
      return {
        state,
        label: 'Backend Ready',
        compactLabel: 'Backend Ready',
        tint: 'mint',
        summary: 'Local FastAPI backend is running and verified ready.',
        databaseState,
        databaseLabel,
        databaseTint,
        databaseSummary,
      };
    case 'starting':
      return {
        state,
        label: 'Backend Starting',
        compactLabel: 'Starting',
        tint: 'indigo',
        summary:
          status?.error?.message ??
          'Local backend is running startup migrations and initializing.',
        databaseState,
        databaseLabel,
        databaseTint,
        databaseSummary,
      };
    case 'notReady':
      return {
        state,
        label: 'Backend Not Ready',
        compactLabel: 'Not Ready',
        tint: 'amber',
        summary:
          status?.error?.message ??
          'Local backend process is reachable but did not pass readiness checks.',
        databaseState,
        databaseLabel,
        databaseTint,
        databaseSummary,
      };
    case 'shuttingDown':
      return {
        state,
        label: 'Backend Shutting Down',
        compactLabel: 'Shutting Down',
        tint: 'amber',
        summary: status?.error?.message ?? 'Local backend is shutting down gracefully.',
        databaseState,
        databaseLabel,
        databaseTint,
        databaseSummary,
      };
    case 'exitedUnexpectedly':
      return {
        state,
        label: 'Backend Exited Unexpectedly',
        compactLabel: 'Backend Exited',
        tint: 'red',
        summary:
          status?.error?.message ??
          'The local backend process terminated unexpectedly. Restart the desktop app to recover.',
        databaseState,
        databaseLabel,
        databaseTint,
        databaseSummary,
      };
    case 'unavailable':
      return {
        state,
        ...serviceProblemLabels(status?.error?.code),
        tint: 'red',
        summary:
          status?.error?.message ??
          'Unable to verify local backend status through the desktop bridge.',
        databaseState,
        databaseLabel,
        databaseTint,
        databaseSummary,
      };
  }
}

export function formatUtcTimestamp(isoTimestamp: string | null): string {
  if (!isoTimestamp) {
    return 'Not yet verified';
  }
  const date = new Date(isoTimestamp);
  if (Number.isNaN(date.getTime())) {
    return isoTimestamp;
  }
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}
