import { invoke } from '@tauri-apps/api/core';
import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';
import type {
  AuditEventDto,
  AuditEventsResponse,
  AuditOutcome,
  IpcError,
  IpcErrorCode,
  ListAuditEventsRequest,
} from '../types/ipc';

const VALID_AUDIT_OUTCOMES: ReadonlySet<string> = new Set<AuditOutcome>([
  'success',
  'denied',
  'failure',
  'info',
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

export const DEFAULT_ACTIVITY_LOG_PAGE_SIZE = 25;
export const MAX_ACTIVITY_LOG_PAGE_SIZE = 100;
const SAFE_EVENT_TYPE_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;

export type AuditEventsIpcResult =
  | { ok: true; data: AuditEventsResponse }
  | { ok: false; error: IpcError };

/**
 * Narrowly scoped, read-only frontend IPC client for persisted audit events.
 *
 * Invokes ONLY `list_audit_events` through Tauri IPC. Never performs direct
 * HTTP requests to FastAPI and never accesses backend credentials.
 */
export interface AuditIpcClient {
  listAuditEvents(request?: ListAuditEventsRequest): Promise<AuditEventsIpcResult>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isAuditIpcError(value: unknown): value is IpcError {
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

function normalizeAuditError(reason: unknown): IpcError {
  if (isAuditIpcError(reason)) {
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

export function parseAuditEventDto(raw: unknown): AuditEventDto | null {
  if (!isRecord(raw)) {
    return null;
  }
  const {
    id,
    schemaVersion,
    eventType,
    actor,
    source,
    outcome,
    resourceType,
    resourceId,
    metadata,
    occurredAt,
  } = raw;

  if (
    typeof id !== 'string' ||
    !id.trim() ||
    typeof schemaVersion !== 'number' ||
    !Number.isInteger(schemaVersion) ||
    schemaVersion < 1 ||
    typeof eventType !== 'string' ||
    !eventType.trim() ||
    typeof actor !== 'string' ||
    !actor.trim() ||
    typeof source !== 'string' ||
    !source.trim() ||
    typeof outcome !== 'string' ||
    !VALID_AUDIT_OUTCOMES.has(outcome) ||
    (resourceType !== null && typeof resourceType !== 'string') ||
    (resourceId !== null && typeof resourceId !== 'string') ||
    !isRecord(metadata) ||
    typeof occurredAt !== 'string' ||
    !occurredAt.trim()
  ) {
    return null;
  }

  return {
    id,
    schemaVersion,
    eventType,
    actor,
    source,
    outcome: outcome as AuditOutcome,
    resourceType,
    resourceId,
    metadata,
    occurredAt,
  };
}

export function parseAuditEventsResponse(raw: unknown): AuditEventsResponse | null {
  if (!isRecord(raw)) {
    return null;
  }
  const { items, total, limit, offset } = raw;
  if (
    !Array.isArray(items) ||
    typeof total !== 'number' ||
    !Number.isInteger(total) ||
    total < 0 ||
    typeof limit !== 'number' ||
    !Number.isInteger(limit) ||
    limit < 1 ||
    limit > MAX_ACTIVITY_LOG_PAGE_SIZE ||
    typeof offset !== 'number' ||
    !Number.isInteger(offset) ||
    offset < 0
  ) {
    return null;
  }

  const parsedItems: AuditEventDto[] = [];
  for (const item of items) {
    const parsed = parseAuditEventDto(item);
    if (!parsed) {
      return null;
    }
    parsedItems.push(parsed);
  }

  return {
    items: parsedItems,
    total,
    limit,
    offset,
  };
}

export function isValidEventTypeFilter(raw: string): boolean {
  const trimmed = raw.trim();
  return trimmed.length === 0 || SAFE_EVENT_TYPE_PATTERN.test(trimmed);
}

/**
 * Production read-only Tauri IPC client for Activity Log audit events.
 */
export const tauriAuditIpcClient: AuditIpcClient = {
  async listAuditEvents(request: ListAuditEventsRequest = {}): Promise<AuditEventsIpcResult> {
    const limit = request.limit ?? DEFAULT_ACTIVITY_LOG_PAGE_SIZE;
    const offset = request.offset ?? 0;
    const trimmedFilter = request.eventType ? request.eventType.trim() : '';

    if (
      !Number.isInteger(limit) ||
      limit < 1 ||
      limit > MAX_ACTIVITY_LOG_PAGE_SIZE ||
      !Number.isInteger(offset) ||
      offset < 0 ||
      (trimmedFilter.length > 0 && !SAFE_EVENT_TYPE_PATTERN.test(trimmedFilter))
    ) {
      return {
        ok: false,
        error: {
          code: 'invalid_request',
          message: 'Audit filter or pagination parameters are invalid.',
        },
      };
    }

    try {
      const payload: ListAuditEventsRequest = {
        limit,
        offset,
        eventType: trimmedFilter.length > 0 ? trimmedFilter : null,
      };
      const raw = await invoke<unknown>('list_audit_events', { request: payload });
      const parsed = parseAuditEventsResponse(raw);
      if (!parsed) {
        return {
          ok: false,
          error: {
            code: 'invalid_backend_response',
            message: 'Received a malformed audit-event response from the local desktop bridge.',
          },
        };
      }
      return { ok: true, data: parsed };
    } catch (reason: unknown) {
      return {
        ok: false,
        error: normalizeAuditError(reason),
      };
    }
  },
};

/**
 * Extract structural category prefix from a dotted `eventType` (e.g. `preferences.theme_updated` -> `preferences`).
 * Returns `null` when the event type has no dotted prefix rather than fabricating a category.
 */
export function deriveEventCategory(eventType: string): string | null {
  const dotIndex = eventType.indexOf('.');
  if (dotIndex <= 0) {
    return null;
  }
  return eventType.slice(0, dotIndex);
}

export function formatAuditTimestamp(isoTimestamp: string): string {
  const date = new Date(isoTimestamp);
  if (Number.isNaN(date.getTime())) {
    return isoTimestamp;
  }
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function getOutcomePresentation(outcome: AuditOutcome): {
  label: string;
  tint: CrystallineTint;
} {
  switch (outcome) {
    case 'success':
      return { label: 'Success', tint: 'mint' };
    case 'denied':
      return { label: 'Denied', tint: 'amber' };
    case 'failure':
      return { label: 'Failure', tint: 'red' };
    case 'info':
      return { label: 'Info', tint: 'slate' };
  }
}

/**
 * Convert untrusted metadata values into safe plain-text key/value entries.
 * Rendered solely as escaped React text nodes — never as raw HTML.
 */
export function formatMetadataEntries(
  metadata: Record<string, unknown>,
): Array<{ key: string; value: string }> {
  return Object.entries(metadata).map(([key, rawValue]) => {
    let textValue: string;
    if (rawValue === null || rawValue === undefined) {
      textValue = 'null';
    } else if (typeof rawValue === 'string') {
      textValue = rawValue;
    } else if (typeof rawValue === 'number' || typeof rawValue === 'boolean') {
      textValue = String(rawValue);
    } else {
      try {
        textValue = JSON.stringify(rawValue);
      } catch {
        textValue = '[unserializable]';
      }
    }
    return { key, value: textValue };
  });
}
