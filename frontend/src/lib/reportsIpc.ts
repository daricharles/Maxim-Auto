import { invoke } from '@tauri-apps/api/core';
import type {
  IpcErrorCode,
  ReportDestinationResponse,
  ReportExportResponse,
} from '../types/ipc';
import { IPC_ERROR_CODES } from './ipcErrorCodes';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SOURCES = ['configured', 'desktop_default', 'unavailable'] as const;
const MAX_DIRECTORY_LENGTH = 4096;

export class ReportIpcError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'ReportIpcError';
    this.code = code;
  }
}

function normalizeError(err: unknown): ReportIpcError {
  if (err instanceof ReportIpcError) {
    return err;
  }
  if (typeof err === 'object' && err !== null) {
    const rec = err as Record<string, unknown>;
    if (
      typeof rec.code === 'string' &&
      typeof rec.message === 'string' &&
      (IPC_ERROR_CODES as readonly string[]).includes(rec.code)
    ) {
      return new ReportIpcError(rec.code as IpcErrorCode, rec.message);
    }
  }
  return new ReportIpcError(
    'backend_unavailable',
    'Unable to communicate with the local desktop backend.',
  );
}

function isDestination(value: unknown): value is ReportDestinationResponse {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  const optionalString = (x: unknown) => x === null || typeof x === 'string';
  return (
    optionalString(v.configuredDirectory) &&
    optionalString(v.effectiveDirectory) &&
    optionalString(v.updatedAt) &&
    typeof v.source === 'string' &&
    (SOURCES as readonly string[]).includes(v.source)
  );
}

function isExport(value: unknown): value is ReportExportResponse {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.filename === 'string' &&
    v.filename.length > 0 &&
    typeof v.directory === 'string' &&
    typeof v.sha256 === 'string' &&
    /^[0-9a-f]{64}$/.test(v.sha256) &&
    typeof v.sizeBytes === 'number' &&
    typeof v.exportedAt === 'string' &&
    typeof v.schemaVersion === 'string'
  );
}

function malformed(): ReportIpcError {
  return new ReportIpcError(
    'invalid_backend_response',
    'Received a malformed response from the backend.',
  );
}

export async function getReportDestination(): Promise<ReportDestinationResponse> {
  try {
    const resp = await invoke<unknown>('get_report_destination');
    if (!isDestination(resp)) throw malformed();
    return resp;
  } catch (err) {
    throw normalizeError(err);
  }
}

/** `null` clears the setting and returns to the Desktop default. */
export async function updateReportDestination(
  directory: string | null,
): Promise<ReportDestinationResponse> {
  const trimmed = directory === null ? null : directory.trim();
  if (
    trimmed !== null &&
    (trimmed.length === 0 || trimmed.length > MAX_DIRECTORY_LENGTH || trimmed.includes('\0'))
  ) {
    throw new ReportIpcError('invalid_request', 'Enter a valid absolute folder path.');
  }
  try {
    const resp = await invoke<unknown>('update_report_destination', {
      request: { directory: trimmed },
    });
    if (!isDestination(resp)) throw malformed();
    return resp;
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function exportAssessmentReport(
  assessmentId: string,
): Promise<ReportExportResponse> {
  const id = assessmentId.trim();
  if (!UUID_PATTERN.test(id)) {
    throw new ReportIpcError('invalid_request', 'Invalid assessmentId UUID.');
  }
  try {
    const resp = await invoke<unknown>('export_assessment_report', {
      request: { assessmentId: id.toLowerCase() },
    });
    if (!isExport(resp)) throw malformed();
    return resp;
  } catch (err) {
    throw normalizeError(err);
  }
}
