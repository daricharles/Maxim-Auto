import { invoke } from '@tauri-apps/api/core';
import { IPC_ERROR_CODES } from './ipcErrorCodes';
import type {
  AssessmentDto,
  AssessmentListResponse,
  AssessmentStatus,
  CancelAssessmentRequest,
  CreateAssessmentRequest,
  DeleteAssessmentRequest,
  GetAssessmentRequest,
  IpcError,
  IpcErrorCode,
  ListAssessmentsRequest,
  PolicyOutcome,
} from '../types/ipc';

export const DEFAULT_ASSESSMENT_PAGE_LIMIT = 50;
export const MAX_ASSESSMENT_PAGE_LIMIT = 100;
export const MAX_ASSESSMENT_PAGE_OFFSET = 1_000_000;
export const MAX_ASSESSMENT_NAME_LEN = 256;
export const MAX_ASSESSMENT_DESCRIPTION_LEN = 2000;
export const MAX_CANCELLATION_REASON_LEN = 512;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const VALID_ASSESSMENT_STATUSES: ReadonlySet<string> = new Set<AssessmentStatus>([
  'policy_verified',
  'policy_denied',
  'policy_indeterminate',
  'cancelled',
]);

const VALID_POLICY_OUTCOMES: ReadonlySet<string> = new Set<PolicyOutcome>([
  'allow',
  'deny',
  'indeterminate',
]);

const VALID_IPC_ERROR_CODES: ReadonlySet<string> = new Set<IpcErrorCode>(IPC_ERROR_CODES);

const ASSESSMENT_KEYS = new Set([
  'id',
  'engagementId',
  'targetId',
  'name',
  'description',
  'status',
  'checkpointAOutcome',
  'checkpointAReasonCodes',
  'checkpointASnapshotId',
  'allowsExecution',
  'cancelledAt',
  'cancellationReason',
  'createdAt',
  'updatedAt',
]);

export class AssessmentIpcError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'AssessmentIpcError';
    this.code = code;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string';
}

function assertValidUuid(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (!UUID_PATTERN.test(trimmed)) {
    throw new AssessmentIpcError('invalid_request', `Invalid ${fieldName} UUID.`);
  }
  return trimmed.toLowerCase();
}

function normalizeIpcError(err: unknown): AssessmentIpcError {
  if (err instanceof AssessmentIpcError) {
    return err;
  }
  if (isRecord(err)) {
    const code = err.code;
    const message = err.message;
    if (
      typeof code === 'string' &&
      VALID_IPC_ERROR_CODES.has(code) &&
      typeof message === 'string' &&
      message.trim().length > 0
    ) {
      return new AssessmentIpcError(code as IpcErrorCode, message);
    }
  }
  return new AssessmentIpcError(
    'backend_unavailable',
    'Unable to communicate with the local desktop backend.',
  );
}

function parseAssessmentDto(raw: unknown): AssessmentDto {
  if (!isRecord(raw)) {
    throw new AssessmentIpcError(
      'invalid_backend_response',
      'Received malformed assessment payload from backend.',
    );
  }
  for (const key of Object.keys(raw)) {
    if (!ASSESSMENT_KEYS.has(key)) {
      throw new AssessmentIpcError(
        'invalid_backend_response',
        'Received unexpected fields in assessment payload.',
      );
    }
  }
  const {
    id,
    engagementId,
    targetId,
    name,
    description,
    status,
    checkpointAOutcome,
    checkpointAReasonCodes,
    checkpointASnapshotId,
    allowsExecution,
    cancelledAt,
    cancellationReason,
    createdAt,
    updatedAt,
  } = raw;

  if (
    !isNonEmptyString(id) ||
    !UUID_PATTERN.test(id) ||
    !isNonEmptyString(engagementId) ||
    !UUID_PATTERN.test(engagementId) ||
    !isNonEmptyString(targetId) ||
    !UUID_PATTERN.test(targetId) ||
    !isNonEmptyString(name) ||
    !isNullableString(description) ||
    typeof status !== 'string' ||
    !VALID_ASSESSMENT_STATUSES.has(status) ||
    typeof checkpointAOutcome !== 'string' ||
    !VALID_POLICY_OUTCOMES.has(checkpointAOutcome) ||
    !Array.isArray(checkpointAReasonCodes) ||
    checkpointAReasonCodes.length === 0 ||
    !checkpointAReasonCodes.every(isNonEmptyString) ||
    !(
      checkpointASnapshotId === null ||
      (isNonEmptyString(checkpointASnapshotId) && UUID_PATTERN.test(checkpointASnapshotId))
    ) ||
    allowsExecution !== false ||
    !isNullableString(cancelledAt) ||
    !isNullableString(cancellationReason) ||
    !isNonEmptyString(createdAt) ||
    !isNonEmptyString(updatedAt)
  ) {
    throw new AssessmentIpcError(
      'invalid_backend_response',
      'Received malformed assessment DTO from backend.',
    );
  }

  return {
    id,
    engagementId,
    targetId,
    name,
    description,
    status: status as AssessmentStatus,
    checkpointAOutcome: checkpointAOutcome as PolicyOutcome,
    checkpointAReasonCodes: [...checkpointAReasonCodes],
    checkpointASnapshotId,
    allowsExecution: false,
    cancelledAt,
    cancellationReason,
    createdAt,
    updatedAt,
  };
}

function parseAssessmentListResponse(raw: unknown): AssessmentListResponse {
  if (!isRecord(raw)) {
    throw new AssessmentIpcError(
      'invalid_backend_response',
      'Received malformed assessment list payload from backend.',
    );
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
    limit > MAX_ASSESSMENT_PAGE_LIMIT ||
    typeof offset !== 'number' ||
    !Number.isInteger(offset) ||
    offset < 0
  ) {
    throw new AssessmentIpcError(
      'invalid_backend_response',
      'Received malformed assessment list pagination metadata.',
    );
  }
  return {
    items: items.map(parseAssessmentDto),
    total,
    limit,
    offset,
  };
}

export async function createAssessment(request: CreateAssessmentRequest): Promise<AssessmentDto> {
  const engagementId = assertValidUuid(request.engagementId, 'engagementId');
  const targetId = assertValidUuid(request.targetId, 'targetId');
  const name = request.name.trim();
  if (!name || name.length > MAX_ASSESSMENT_NAME_LEN) {
    throw new AssessmentIpcError('invalid_request', 'Assessment name is invalid.');
  }
  const payload: CreateAssessmentRequest = { engagementId, targetId, name };
  if (request.description !== undefined && request.description !== null) {
    const desc = request.description.trim();
    if (desc.length > MAX_ASSESSMENT_DESCRIPTION_LEN) {
      throw new AssessmentIpcError('invalid_request', 'Assessment description is too long.');
    }
    if (desc.length > 0) {
      payload.description = desc;
    }
  }
  try {
    const raw = await invoke<unknown>('create_assessment', { request: payload });
    return parseAssessmentDto(raw);
  } catch (err: unknown) {
    throw normalizeIpcError(err);
  }
}

export async function listAssessments(
  request: ListAssessmentsRequest,
): Promise<AssessmentListResponse> {
  const engagementId = assertValidUuid(request.engagementId, 'engagementId');
  const limit = request.limit ?? DEFAULT_ASSESSMENT_PAGE_LIMIT;
  const offset = request.offset ?? 0;
  if (
    !Number.isInteger(limit) ||
    limit < 1 ||
    limit > MAX_ASSESSMENT_PAGE_LIMIT ||
    !Number.isInteger(offset) ||
    offset < 0 ||
    offset > MAX_ASSESSMENT_PAGE_OFFSET
  ) {
    throw new AssessmentIpcError('invalid_request', 'Invalid pagination parameters.');
  }
  const payload: ListAssessmentsRequest = { engagementId, limit, offset };
  if (request.status !== undefined && request.status !== null) {
    if (!VALID_ASSESSMENT_STATUSES.has(request.status)) {
      throw new AssessmentIpcError('invalid_request', 'Invalid assessment status filter.');
    }
    payload.status = request.status;
  }
  try {
    const raw = await invoke<unknown>('list_assessments', { request: payload });
    return parseAssessmentListResponse(raw);
  } catch (err: unknown) {
    throw normalizeIpcError(err);
  }
}

export async function getAssessment(request: GetAssessmentRequest): Promise<AssessmentDto> {
  const assessmentId = assertValidUuid(request.assessmentId, 'assessmentId');
  try {
    const raw = await invoke<unknown>('get_assessment', {
      request: { assessmentId },
    });
    return parseAssessmentDto(raw);
  } catch (err: unknown) {
    throw normalizeIpcError(err);
  }
}

export async function cancelAssessment(request: CancelAssessmentRequest): Promise<AssessmentDto> {
  const assessmentId = assertValidUuid(request.assessmentId, 'assessmentId');
  const reason = request.reason.trim();
  if (!reason || reason.length > MAX_CANCELLATION_REASON_LEN) {
    throw new AssessmentIpcError('invalid_request', 'Cancellation reason is invalid.');
  }
  try {
    const raw = await invoke<unknown>('cancel_assessment', {
      request: { assessmentId, reason },
    });
    return parseAssessmentDto(raw);
  } catch (err: unknown) {
    throw normalizeIpcError(err);
  }
}

export async function deleteAssessment(request: DeleteAssessmentRequest): Promise<void> {
  const assessmentId = assertValidUuid(request.assessmentId, 'assessmentId');
  try {
    await invoke<void>('delete_assessment', {
      request: { assessmentId },
    });
  } catch (err: unknown) {
    throw normalizeIpcError(err);
  }
}

export type { IpcError };
