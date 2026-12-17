import { invoke } from '@tauri-apps/api/core';
import type {
  IpcError,
  IpcErrorCode,
  PreferencesResponse,
  ThemePreference,
  UpdatePreferencesRequest,
} from '../types/ipc';

const VALID_THEME_PREFERENCES: ReadonlySet<string> = new Set<ThemePreference>([
  'system',
  'light',
  'dark',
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

export type PreferencesIpcResult =
  | { ok: true; data: PreferencesResponse }
  | { ok: false; error: IpcError };

/**
 * Narrowly scoped frontend IPC client for durable preferences.
 *
 * Invokes ONLY `get_preferences` and `update_preferences` via Tauri IPC.
 * Never performs direct HTTP calls to FastAPI and never handles API tokens.
 */
export interface PreferencesIpcClient {
  getPreferences(): Promise<PreferencesIpcResult>;
  updatePreferences(request: UpdatePreferencesRequest): Promise<PreferencesIpcResult>;
}

/** Sanitized error thrown by the backend theme persistence adapter on IPC failure. */
export class PreferencesSyncError extends Error {
  readonly code: IpcErrorCode;

  constructor(error: IpcError) {
    super(error.message);
    this.name = 'PreferencesSyncError';
    this.code = error.code;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isValidThemePreference(value: unknown): value is ThemePreference {
  return typeof value === 'string' && VALID_THEME_PREFERENCES.has(value);
}

function isPreferencesIpcError(value: unknown): value is IpcError {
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

function normalizeRejectedPreferencesError(reason: unknown): IpcError {
  if (isPreferencesIpcError(reason)) {
    return {
      code: reason.code,
      message: reason.message,
    };
  }
  return {
    code: 'backend_unavailable',
    message: 'Unable to reach the local backend to sync preferences.',
  };
}

/**
 * Defensively validate raw IPC payloads returned by `get_preferences` or `update_preferences`.
 */
export function parsePreferencesResponse(raw: unknown): PreferencesResponse | null {
  if (!isRecord(raw)) {
    return null;
  }
  const { theme, updatedAt } = raw;
  if (!isValidThemePreference(theme)) {
    return null;
  }
  if (updatedAt !== null && typeof updatedAt !== 'string') {
    return null;
  }
  return {
    theme,
    updatedAt,
  };
}

/**
 * Production Tauri IPC client for durable preferences.
 */
export const tauriPreferencesIpcClient: PreferencesIpcClient = {
  async getPreferences(): Promise<PreferencesIpcResult> {
    try {
      const raw = await invoke<unknown>('get_preferences');
      const parsed = parsePreferencesResponse(raw);
      if (!parsed) {
        return {
          ok: false,
          error: {
            code: 'invalid_backend_response',
            message: 'Received an invalid preferences payload from the local desktop bridge.',
          },
        };
      }
      return { ok: true, data: parsed };
    } catch (reason: unknown) {
      return {
        ok: false,
        error: normalizeRejectedPreferencesError(reason),
      };
    }
  },

  async updatePreferences(request: UpdatePreferencesRequest): Promise<PreferencesIpcResult> {
    if (!isValidThemePreference(request.theme)) {
      return {
        ok: false,
        error: {
          code: 'invalid_request',
          message: 'Theme preference must be system, light, or dark.',
        },
      };
    }

    try {
      const raw = await invoke<unknown>('update_preferences', {
        request: { theme: request.theme },
      });
      const parsed = parsePreferencesResponse(raw);
      if (!parsed) {
        return {
          ok: false,
          error: {
            code: 'invalid_backend_response',
            message: 'Received an invalid preferences response from the local desktop bridge.',
          },
        };
      }
      return { ok: true, data: parsed };
    } catch (reason: unknown) {
      return {
        ok: false,
        error: normalizeRejectedPreferencesError(reason),
      };
    }
  },
};
