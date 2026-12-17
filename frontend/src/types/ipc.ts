/**
 * Typed IPC contracts matching `src-tauri/src/ipc/commands.rs`.
 *
 * Phase 2C.2 defines the type contract only; frontend health UI integration
 * is intentionally deferred to Phase 2C.3.
 */

export type BackendStatusKind =
  | 'ready'
  | 'starting'
  | 'shuttingDown'
  | 'exitedUnexpectedly'
  | 'unavailable';

export type DatabaseStatusKind = 'ok' | 'unavailable';

export type IpcErrorCode =
  | 'backend_unavailable'
  | 'backend_starting'
  | 'backend_shutting_down'
  | 'backend_exited_unexpectedly'
  | 'backend_not_ready'
  | 'request_timeout'
  | 'invalid_backend_response'
  | 'response_too_large'
  | 'unauthorized'
  | 'unexpected_status';

export interface IpcError {
  code: IpcErrorCode;
  message: string;
}

export interface BackendStatusResponse {
  state: BackendStatusKind;
  ready: boolean;
  database: DatabaseStatusKind | null;
  checkedAt: string | null;
  error: IpcError | null;
}

export interface BackendInfoResponse {
  service: string;
  version: string;
  timestamp: string;
}
