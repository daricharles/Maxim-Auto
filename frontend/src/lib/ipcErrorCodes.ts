import type { IpcErrorCode } from '../types/ipc';

/** Every error code the Rust bridge can return. */
export const IPC_ERROR_CODES: readonly IpcErrorCode[] = [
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
  'service_not_installed',
  'service_permission_denied',
  'service_not_listening',
  'service_socket_insecure',
  'backend_incompatible',
  'emergency_stop_active',
  'stop_not_complete',
  'session_held',
  'session_not_held',
  'request_expired',
  'outcome_unknown',
];
