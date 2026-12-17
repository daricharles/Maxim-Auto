/**
 * Typed IPC contracts matching `src-tauri/src/ipc/commands.rs`.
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
  | 'invalid_request'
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

export type ThemePreference = 'system' | 'light' | 'dark';

export interface PreferencesResponse {
  theme: ThemePreference;
  updatedAt: string | null;
}

export interface UpdatePreferencesRequest {
  theme: ThemePreference;
}

export type AuditOutcome = 'success' | 'denied' | 'failure' | 'info';

export interface AuditEventDto {
  id: string;
  schemaVersion: number;
  eventType: string;
  actor: string;
  source: string;
  outcome: AuditOutcome;
  resourceType: string | null;
  resourceId: string | null;
  metadata: Record<string, unknown>;
  occurredAt: string;
}

export interface AuditEventsResponse {
  items: AuditEventDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface ListAuditEventsRequest {
  limit?: number;
  offset?: number;
  eventType?: string | null;
}
