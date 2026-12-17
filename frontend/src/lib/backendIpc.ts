import { invoke } from '@tauri-apps/api/core';
import type {
  BackendInfoResponse,
  BackendStatusKind,
  BackendStatusResponse,
  DatabaseStatusKind,
  IpcError,
  IpcErrorCode,
} from '../types/ipc';

const VALID_STATUS_KINDS: ReadonlySet<string> = new Set<BackendStatusKind>([
  'ready',
  'starting',
  'shuttingDown',
  'exitedUnexpectedly',
  'unavailable',
]);

const VALID_DATABASE_KINDS: ReadonlySet<string> = new Set<DatabaseStatusKind>([
  'ok',
  'unavailable',
]);

const VALID_IPC_ERROR_CODES: ReadonlySet<string> = new Set<IpcErrorCode>([
  'backend_unavailable',
  'backend_starting',
  'backend_shutting_down',
  'backend_exited_unexpectedly',
  'backend_not_ready',
  'request_timeout',
  'invalid_request',
  'not_found',
  'conflict',
  'invalid_backend_response',
  'response_too_large',
  'unauthorized',
  'unexpected_status',
]);

/**
 * Narrowly scoped frontend IPC interface.
 *
 * Exposes ONLY the approved Phase 2C.2 Tauri commands (`get_backend_status` and
 * `get_backend_info`). Never uses direct `fetch()` to FastAPI and never handles
 * backend API tokens.
 */
export interface BackendIpcClient {
  getBackendStatus(): Promise<BackendStatusResponse>;
  getBackendInfo(): Promise<BackendInfoResult>;
}

export type BackendInfoResult =
  | { ok: true; data: BackendInfoResponse }
  | { ok: false; error: IpcError };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isIpcError(value: unknown): value is IpcError {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.code === 'string' &&
    VALID_IPC_ERROR_CODES.has(value.code) &&
    typeof value.message === 'string' &&
    value.message.trim().length > 0
  );
}

function normalizeRejectedError(reason: unknown): IpcError {
  if (isIpcError(reason)) {
    return {
      code: reason.code,
      message: reason.message,
    };
  }
  return {
    code: 'backend_unavailable',
    message: 'Unable to communicate with the local desktop backend.',
  };
}

/**
 * Defensively validate a raw IPC response from `get_backend_status`.
 *
 * Never silently treats malformed or incomplete payloads as ready.
 */
export function parseBackendStatusResponse(raw: unknown): BackendStatusResponse {
  if (!isRecord(raw)) {
    return malformedStatusResponse();
  }

  const { state, ready, database, checkedAt, error } = raw;

  if (typeof state !== 'string' || !VALID_STATUS_KINDS.has(state)) {
    return malformedStatusResponse();
  }
  if (typeof ready !== 'boolean') {
    return malformedStatusResponse();
  }
  if (
    database !== null &&
    (typeof database !== 'string' || !VALID_DATABASE_KINDS.has(database))
  ) {
    return malformedStatusResponse();
  }
  if (checkedAt !== null && typeof checkedAt !== 'string') {
    return malformedStatusResponse();
  }
  if (error !== null && !isIpcError(error)) {
    return malformedStatusResponse();
  }

  return {
    state: state as BackendStatusKind,
    ready,
    database: database as DatabaseStatusKind | null,
    checkedAt,
    error: error ? { code: error.code, message: error.message } : null,
  };
}

/**
 * Defensively validate a raw IPC response from `get_backend_info`.
 */
export function parseBackendInfoResponse(raw: unknown): BackendInfoResponse | null {
  if (!isRecord(raw)) {
    return null;
  }
  const { service, version, timestamp } = raw;
  if (
    typeof service !== 'string' ||
    !service.trim() ||
    typeof version !== 'string' ||
    !version.trim() ||
    typeof timestamp !== 'string' ||
    !timestamp.trim()
  ) {
    return null;
  }
  return { service, version, timestamp };
}

function malformedStatusResponse(): BackendStatusResponse {
  return {
    state: 'unavailable',
    ready: false,
    database: null,
    checkedAt: null,
    error: {
      code: 'invalid_backend_response',
      message: 'Received a malformed status response from the local desktop bridge.',
    },
  };
}

/**
 * Production Tauri IPC client invoking only approved Rust commands.
 */
export const tauriBackendIpcClient: BackendIpcClient = {
  async getBackendStatus(): Promise<BackendStatusResponse> {
    try {
      const raw = await invoke<unknown>('get_backend_status');
      return parseBackendStatusResponse(raw);
    } catch (reason: unknown) {
      return {
        state: 'unavailable',
        ready: false,
        database: null,
        checkedAt: null,
        error: normalizeRejectedError(reason),
      };
    }
  },

  async getBackendInfo(): Promise<BackendInfoResult> {
    try {
      const raw = await invoke<unknown>('get_backend_info');
      const parsed = parseBackendInfoResponse(raw);
      if (!parsed) {
        return {
          ok: false,
          error: {
            code: 'invalid_backend_response',
            message: 'Received a malformed service info response from the local desktop bridge.',
          },
        };
      }
      return { ok: true, data: parsed };
    } catch (reason: unknown) {
      return {
        ok: false,
        error: normalizeRejectedError(reason),
      };
    }
  },
};

export {
  DEFAULT_ENGAGEMENT_PAGE_LIMIT,
  MAX_ENGAGEMENT_PAGE_LIMIT,
  MAX_ENGAGEMENT_PAGE_OFFSET,
  isValidUuid,
  parseAuthorizationDto,
  parseAuthorizationListResponse,
  parseEngagementDto,
  parseEngagementListResponse,
  parseTargetDto,
  parseTargetListResponse,
  tauriEngagementsIpcClient,
} from './engagementsIpc';
export type { EngagementsIpcClient, IpcResult } from './engagementsIpc';
