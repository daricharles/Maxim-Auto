import { invoke } from '@tauri-apps/api/core';
import { IPC_ERROR_CODES } from './ipcErrorCodes';
import type {
  AuthorizationDto,
  AuthorizationListResponse,
  CreateAuthorizationRequest,
  CreateEngagementRequest,
  CreateHostnameAttestationRequest,
  CreateTargetRequest,
  EngagementDto,
  EngagementListResponse,
  EngagementStatus,
  GetEngagementRequest,
  GetTargetRequest,
  HostnameAttestationDto,
  HostnameAttestationListResponse,
  IpcError,
  IpcErrorCode,
  ListAuthorizationsRequest,
  ListEngagementsRequest,
  ListHostnameAttestationsRequest,
  ListTargetsRequest,
  RevokeHostnameAttestationRequest,
  TargetDto,
  TargetListResponse,
  TargetType,
  UpdateAuthorizationRequest,
  UpdateEngagementRequest,
  UpdateTargetRequest,
} from '../types/ipc';

export const DEFAULT_ENGAGEMENT_PAGE_LIMIT = 50;
export const MAX_ENGAGEMENT_PAGE_LIMIT = 100;
export const MAX_ENGAGEMENT_PAGE_OFFSET = 1_000_000;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const VALID_ENGAGEMENT_STATUSES: ReadonlySet<string> = new Set<EngagementStatus>([
  'draft',
  'active',
  'completed',
  'archived',
]);

const VALID_TARGET_TYPES: ReadonlySet<string> = new Set<TargetType>([
  'hostname',
  'ip',
  'cidr',
  'url',
]);

const VALID_IPC_ERROR_CODES: ReadonlySet<string> = new Set<IpcErrorCode>(IPC_ERROR_CODES);

const ENGAGEMENT_KEYS = new Set([
  'id',
  'name',
  'description',
  'status',
  'createdAt',
  'updatedAt',
]);

const TARGET_KEYS = new Set([
  'id',
  'engagementId',
  'name',
  'targetType',
  'value',
  'description',
  'createdAt',
  'updatedAt',
]);

const AUTHORIZATION_KEYS = new Set([
  'id',
  'engagementId',
  'authorizationReference',
  'authorizedBy',
  'validFrom',
  'validUntil',
  'notes',
  'createdAt',
  'updatedAt',
]);

const LIST_KEYS = new Set(['items', 'total', 'limit', 'offset']);

export type IpcResult<T> = { ok: true; data: T } | { ok: false; error: IpcError };

/**
 * Narrowly scoped frontend IPC interface for Engagements, Targets, and Authorization Records.
 *
 * Invokes ONLY the 11 approved Phase 3A.2 Rust/Tauri commands.
 * Never calls FastAPI directly, never uses `fetch()` or `EventSource`, and never
 * touches backend authentication tokens.
 */
export interface EngagementsIpcClient {
  createEngagement(request: CreateEngagementRequest): Promise<IpcResult<EngagementDto>>;
  listEngagements(request?: ListEngagementsRequest): Promise<IpcResult<EngagementListResponse>>;
  getEngagement(request: GetEngagementRequest): Promise<IpcResult<EngagementDto>>;
  updateEngagement(request: UpdateEngagementRequest): Promise<IpcResult<EngagementDto>>;
  createTarget(request: CreateTargetRequest): Promise<IpcResult<TargetDto>>;
  listTargets(request: ListTargetsRequest): Promise<IpcResult<TargetListResponse>>;
  getTarget(request: GetTargetRequest): Promise<IpcResult<TargetDto>>;
  updateTarget(request: UpdateTargetRequest): Promise<IpcResult<TargetDto>>;
  createAuthorization(request: CreateAuthorizationRequest): Promise<IpcResult<AuthorizationDto>>;
  listAuthorizations(
    request: ListAuthorizationsRequest,
  ): Promise<IpcResult<AuthorizationListResponse>>;
  updateAuthorization(request: UpdateAuthorizationRequest): Promise<IpcResult<AuthorizationDto>>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOnlyAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  return Object.keys(obj).every((key) => allowed.has(key));
}

export function isValidUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID_PATTERN.test(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string';
}

function isEngagementIpcError(value: unknown): value is IpcError {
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

function normalizeIpcError(reason: unknown): IpcError {
  if (isEngagementIpcError(reason)) {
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

function invalidRequestResult<T>(message: string): IpcResult<T> {
  return {
    ok: false,
    error: {
      code: 'invalid_request',
      message,
    },
  };
}

function malformedResponseResult<T>(resource: string): IpcResult<T> {
  return {
    ok: false,
    error: {
      code: 'invalid_backend_response',
      message: `Received a malformed ${resource} response from the local desktop bridge.`,
    },
  };
}

function validatePaginationParams(
  limit: number | undefined,
  offset: number | undefined,
): { limit: number; offset: number } | null {
  const resolvedLimit = limit ?? DEFAULT_ENGAGEMENT_PAGE_LIMIT;
  const resolvedOffset = offset ?? 0;
  if (
    !Number.isInteger(resolvedLimit) ||
    resolvedLimit < 1 ||
    resolvedLimit > MAX_ENGAGEMENT_PAGE_LIMIT ||
    !Number.isInteger(resolvedOffset) ||
    resolvedOffset < 0 ||
    resolvedOffset > MAX_ENGAGEMENT_PAGE_OFFSET
  ) {
    return null;
  }
  return { limit: resolvedLimit, offset: resolvedOffset };
}

// ---------------------------------------------------------------------------
// Runtime Response Validators (strict key and invariant checking)
// ---------------------------------------------------------------------------

export function parseEngagementDto(raw: unknown): EngagementDto | null {
  if (!isRecord(raw) || !hasOnlyAllowedKeys(raw, ENGAGEMENT_KEYS)) {
    return null;
  }
  const { id, name, description, status, createdAt, updatedAt } = raw;
  if (
    !isValidUuid(id) ||
    !isNonEmptyString(name) ||
    !isNullableString(description) ||
    typeof status !== 'string' ||
    !VALID_ENGAGEMENT_STATUSES.has(status) ||
    !isNonEmptyString(createdAt) ||
    !isNonEmptyString(updatedAt)
  ) {
    return null;
  }
  return {
    id,
    name,
    description,
    status: status as EngagementStatus,
    createdAt,
    updatedAt,
  };
}

export function parseEngagementListResponse(raw: unknown): EngagementListResponse | null {
  if (!isRecord(raw) || !hasOnlyAllowedKeys(raw, LIST_KEYS)) {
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
    limit > MAX_ENGAGEMENT_PAGE_LIMIT ||
    typeof offset !== 'number' ||
    !Number.isInteger(offset) ||
    offset < 0 ||
    offset > MAX_ENGAGEMENT_PAGE_OFFSET ||
    items.length > limit ||
    items.length > total
  ) {
    return null;
  }
  const parsedItems: EngagementDto[] = [];
  for (const item of items) {
    const parsed = parseEngagementDto(item);
    if (!parsed) {
      return null;
    }
    parsedItems.push(parsed);
  }
  return { items: parsedItems, total, limit, offset };
}

export function parseTargetDto(
  raw: unknown,
  expectedEngagementId?: string,
): TargetDto | null {
  if (!isRecord(raw) || !hasOnlyAllowedKeys(raw, TARGET_KEYS)) {
    return null;
  }
  const { id, engagementId, name, targetType, value, description, createdAt, updatedAt } = raw;
  if (
    !isValidUuid(id) ||
    !isValidUuid(engagementId) ||
    !isNonEmptyString(name) ||
    typeof targetType !== 'string' ||
    !VALID_TARGET_TYPES.has(targetType) ||
    !isNonEmptyString(value) ||
    !isNullableString(description) ||
    !isNonEmptyString(createdAt) ||
    !isNonEmptyString(updatedAt)
  ) {
    return null;
  }
  if (
    expectedEngagementId !== undefined &&
    engagementId.toLowerCase() !== expectedEngagementId.toLowerCase()
  ) {
    return null;
  }
  return {
    id,
    engagementId,
    name,
    targetType: targetType as TargetType,
    value,
    description,
    createdAt,
    updatedAt,
  };
}

export function parseTargetListResponse(
  raw: unknown,
  expectedEngagementId?: string,
): TargetListResponse | null {
  if (!isRecord(raw) || !hasOnlyAllowedKeys(raw, LIST_KEYS)) {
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
    limit > MAX_ENGAGEMENT_PAGE_LIMIT ||
    typeof offset !== 'number' ||
    !Number.isInteger(offset) ||
    offset < 0 ||
    offset > MAX_ENGAGEMENT_PAGE_OFFSET ||
    items.length > limit ||
    items.length > total
  ) {
    return null;
  }
  const parsedItems: TargetDto[] = [];
  for (const item of items) {
    const parsed = parseTargetDto(item, expectedEngagementId);
    if (!parsed) {
      return null;
    }
    parsedItems.push(parsed);
  }
  return { items: parsedItems, total, limit, offset };
}

export function parseAuthorizationDto(
  raw: unknown,
  expectedEngagementId?: string,
): AuthorizationDto | null {
  if (!isRecord(raw) || !hasOnlyAllowedKeys(raw, AUTHORIZATION_KEYS)) {
    return null;
  }
  const {
    id,
    engagementId,
    authorizationReference,
    authorizedBy,
    validFrom,
    validUntil,
    notes,
    createdAt,
    updatedAt,
  } = raw;
  if (
    !isValidUuid(id) ||
    !isValidUuid(engagementId) ||
    !isNullableString(authorizationReference) ||
    !isNullableString(authorizedBy) ||
    !isNullableString(validFrom) ||
    !isNullableString(validUntil) ||
    !isNullableString(notes) ||
    !isNonEmptyString(createdAt) ||
    !isNonEmptyString(updatedAt)
  ) {
    return null;
  }
  if (
    expectedEngagementId !== undefined &&
    engagementId.toLowerCase() !== expectedEngagementId.toLowerCase()
  ) {
    return null;
  }
  return {
    id,
    engagementId,
    authorizationReference,
    authorizedBy,
    validFrom,
    validUntil,
    notes,
    createdAt,
    updatedAt,
  };
}

export function parseAuthorizationListResponse(
  raw: unknown,
  expectedEngagementId?: string,
): AuthorizationListResponse | null {
  if (!isRecord(raw) || !hasOnlyAllowedKeys(raw, LIST_KEYS)) {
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
    limit > MAX_ENGAGEMENT_PAGE_LIMIT ||
    typeof offset !== 'number' ||
    !Number.isInteger(offset) ||
    offset < 0 ||
    offset > MAX_ENGAGEMENT_PAGE_OFFSET ||
    items.length > limit ||
    items.length > total
  ) {
    return null;
  }
  const parsedItems: AuthorizationDto[] = [];
  for (const item of items) {
    const parsed = parseAuthorizationDto(item, expectedEngagementId);
    if (!parsed) {
      return null;
    }
    parsedItems.push(parsed);
  }
  return { items: parsedItems, total, limit, offset };
}

// ---------------------------------------------------------------------------
// Production Tauri IPC Client (11 Narrow Commands)
// ---------------------------------------------------------------------------

export const tauriEngagementsIpcClient: EngagementsIpcClient = {
  async createEngagement(request: CreateEngagementRequest): Promise<IpcResult<EngagementDto>> {
    if (!isNonEmptyString(request.name)) {
      return invalidRequestResult('Engagement name must not be empty.');
    }
    if (request.status !== undefined && !VALID_ENGAGEMENT_STATUSES.has(request.status)) {
      return invalidRequestResult('Engagement status is invalid.');
    }

    const payload: Record<string, unknown> = { name: request.name };
    if (request.description !== undefined) {
      payload.description = request.description;
    }
    if (request.status !== undefined) {
      payload.status = request.status;
    }

    try {
      const raw = await invoke<unknown>('create_engagement', { request: payload });
      const parsed = parseEngagementDto(raw);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('engagement');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async listEngagements(
    request: ListEngagementsRequest = {},
  ): Promise<IpcResult<EngagementListResponse>> {
    const page = validatePaginationParams(request.limit, request.offset);
    if (!page) {
      return invalidRequestResult('Engagement pagination parameters are invalid.');
    }
    if (
      request.status !== undefined &&
      request.status !== null &&
      !VALID_ENGAGEMENT_STATUSES.has(request.status)
    ) {
      return invalidRequestResult('Engagement status filter is invalid.');
    }

    const payload: Record<string, unknown> = {
      limit: page.limit,
      offset: page.offset,
    };
    if (request.status !== undefined && request.status !== null) {
      payload.status = request.status;
    }

    try {
      const raw = await invoke<unknown>('list_engagements', { request: payload });
      const parsed = parseEngagementListResponse(raw);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('engagement list');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async getEngagement(request: GetEngagementRequest): Promise<IpcResult<EngagementDto>> {
    if (!isValidUuid(request.engagementId)) {
      return invalidRequestResult('Engagement identifier must be a valid UUID.');
    }
    try {
      const raw = await invoke<unknown>('get_engagement', {
        request: { engagementId: request.engagementId },
      });
      const parsed = parseEngagementDto(raw);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('engagement');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async updateEngagement(request: UpdateEngagementRequest): Promise<IpcResult<EngagementDto>> {
    if (!isValidUuid(request.engagementId)) {
      return invalidRequestResult('Engagement identifier must be a valid UUID.');
    }
    const payload: Record<string, unknown> = { engagementId: request.engagementId };
    let hasMutation = false;

    if (request.name !== undefined) {
      if (!isNonEmptyString(request.name)) {
        return invalidRequestResult('Engagement name must not be empty.');
      }
      payload.name = request.name;
      hasMutation = true;
    }
    if (request.description !== undefined) {
      payload.description = request.description;
      hasMutation = true;
    }
    if (request.status !== undefined) {
      if (!VALID_ENGAGEMENT_STATUSES.has(request.status)) {
        return invalidRequestResult('Engagement status is invalid.');
      }
      payload.status = request.status;
      hasMutation = true;
    }
    if (!hasMutation) {
      return invalidRequestResult('At least one engagement field must be provided for update.');
    }

    try {
      const raw = await invoke<unknown>('update_engagement', { request: payload });
      const parsed = parseEngagementDto(raw);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('engagement');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async createTarget(request: CreateTargetRequest): Promise<IpcResult<TargetDto>> {
    if (!isValidUuid(request.engagementId)) {
      return invalidRequestResult('Engagement identifier must be a valid UUID.');
    }
    if (!isNonEmptyString(request.name) || !isNonEmptyString(request.value)) {
      return invalidRequestResult('Target name and value must not be empty.');
    }
    if (!VALID_TARGET_TYPES.has(request.targetType)) {
      return invalidRequestResult('Target type is invalid.');
    }

    const payload: Record<string, unknown> = {
      engagementId: request.engagementId,
      name: request.name,
      targetType: request.targetType,
      value: request.value,
    };
    if (request.description !== undefined) {
      payload.description = request.description;
    }

    try {
      const raw = await invoke<unknown>('create_target', { request: payload });
      const parsed = parseTargetDto(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('target');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async listTargets(request: ListTargetsRequest): Promise<IpcResult<TargetListResponse>> {
    if (!isValidUuid(request.engagementId)) {
      return invalidRequestResult('Engagement identifier must be a valid UUID.');
    }
    const page = validatePaginationParams(request.limit, request.offset);
    if (!page) {
      return invalidRequestResult('Target pagination parameters are invalid.');
    }

    try {
      const raw = await invoke<unknown>('list_targets', {
        request: {
          engagementId: request.engagementId,
          limit: page.limit,
          offset: page.offset,
        },
      });
      const parsed = parseTargetListResponse(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('target list');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async getTarget(request: GetTargetRequest): Promise<IpcResult<TargetDto>> {
    if (!isValidUuid(request.engagementId) || !isValidUuid(request.targetId)) {
      return invalidRequestResult('Engagement and target identifiers must be valid UUIDs.');
    }

    try {
      const raw = await invoke<unknown>('get_target', {
        request: {
          engagementId: request.engagementId,
          targetId: request.targetId,
        },
      });
      const parsed = parseTargetDto(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('target');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async updateTarget(request: UpdateTargetRequest): Promise<IpcResult<TargetDto>> {
    if (!isValidUuid(request.engagementId) || !isValidUuid(request.targetId)) {
      return invalidRequestResult('Engagement and target identifiers must be valid UUIDs.');
    }
    const payload: Record<string, unknown> = {
      engagementId: request.engagementId,
      targetId: request.targetId,
    };
    let hasMutation = false;

    if (request.name !== undefined) {
      if (!isNonEmptyString(request.name)) {
        return invalidRequestResult('Target name must not be empty.');
      }
      payload.name = request.name;
      hasMutation = true;
    }
    if (request.description !== undefined) {
      payload.description = request.description;
      hasMutation = true;
    }
    if (!hasMutation) {
      return invalidRequestResult('At least one target field must be provided for update.');
    }

    try {
      const raw = await invoke<unknown>('update_target', { request: payload });
      const parsed = parseTargetDto(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('target');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async createAuthorization(
    request: CreateAuthorizationRequest,
  ): Promise<IpcResult<AuthorizationDto>> {
    if (!isValidUuid(request.engagementId)) {
      return invalidRequestResult('Engagement identifier must be a valid UUID.');
    }

    const payload: Record<string, unknown> = {
      engagementId: request.engagementId,
    };
    if (request.authorizationReference !== undefined) {
      payload.authorizationReference = request.authorizationReference;
    }
    if (request.authorizedBy !== undefined) {
      payload.authorizedBy = request.authorizedBy;
    }
    if (request.validFrom !== undefined) {
      payload.validFrom = request.validFrom;
    }
    if (request.validUntil !== undefined) {
      payload.validUntil = request.validUntil;
    }
    if (request.notes !== undefined) {
      payload.notes = request.notes;
    }

    try {
      const raw = await invoke<unknown>('create_authorization', { request: payload });
      const parsed = parseAuthorizationDto(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('authorization record');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async listAuthorizations(
    request: ListAuthorizationsRequest,
  ): Promise<IpcResult<AuthorizationListResponse>> {
    if (!isValidUuid(request.engagementId)) {
      return invalidRequestResult('Engagement identifier must be a valid UUID.');
    }
    const page = validatePaginationParams(request.limit, request.offset);
    if (!page) {
      return invalidRequestResult('Authorization pagination parameters are invalid.');
    }

    try {
      const raw = await invoke<unknown>('list_authorizations', {
        request: {
          engagementId: request.engagementId,
          limit: page.limit,
          offset: page.offset,
        },
      });
      const parsed = parseAuthorizationListResponse(raw, request.engagementId);
      return parsed
        ? { ok: true, data: parsed }
        : malformedResponseResult('authorization record list');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async updateAuthorization(
    request: UpdateAuthorizationRequest,
  ): Promise<IpcResult<AuthorizationDto>> {
    if (!isValidUuid(request.engagementId) || !isValidUuid(request.authorizationId)) {
      return invalidRequestResult(
        'Engagement and authorization identifiers must be valid UUIDs.',
      );
    }

    const payload: Record<string, unknown> = {
      engagementId: request.engagementId,
      authorizationId: request.authorizationId,
    };
    let hasMutation = false;

    if (request.authorizationReference !== undefined) {
      payload.authorizationReference = request.authorizationReference;
      hasMutation = true;
    }
    if (request.authorizedBy !== undefined) {
      payload.authorizedBy = request.authorizedBy;
      hasMutation = true;
    }
    if (request.validFrom !== undefined) {
      payload.validFrom = request.validFrom;
      hasMutation = true;
    }
    if (request.validUntil !== undefined) {
      payload.validUntil = request.validUntil;
      hasMutation = true;
    }
    if (request.notes !== undefined) {
      payload.notes = request.notes;
      hasMutation = true;
    }
    if (!hasMutation) {
      return invalidRequestResult(
        'At least one authorization field must be provided for update.',
      );
    }

    try {
      const raw = await invoke<unknown>('update_authorization', { request: payload });
      const parsed = parseAuthorizationDto(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('authorization record');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },
};

// ---------------------------------------------------------------------------
// HTTPS hostname-scope attestations (ADR-020 section 26, Model B)
// ---------------------------------------------------------------------------

const HOSTNAME_ATTESTATION_KEYS = new Set([
  'id',
  'engagementId',
  'pinnedIp',
  'hostnames',
  'evidence',
  'attestedBy',
  'validFrom',
  'validUntil',
  'contentHash',
  'revokedAt',
  'createdAt',
  'notice',
]);

export const MAX_ATTESTATION_HOSTNAMES = 16;
export const MAX_ATTESTATION_EVIDENCE_LENGTH = 4000;

export interface HostnameAttestationIpcClient {
  createHostnameAttestation(
    request: CreateHostnameAttestationRequest,
  ): Promise<IpcResult<HostnameAttestationDto>>;
  listHostnameAttestations(
    request: ListHostnameAttestationsRequest,
  ): Promise<IpcResult<HostnameAttestationListResponse>>;
  revokeHostnameAttestation(
    request: RevokeHostnameAttestationRequest,
  ): Promise<IpcResult<HostnameAttestationDto>>;
}

export function parseHostnameAttestationDto(
  raw: unknown,
  expectedEngagementId?: string,
): HostnameAttestationDto | null {
  if (!isRecord(raw) || !hasOnlyAllowedKeys(raw, HOSTNAME_ATTESTATION_KEYS)) {
    return null;
  }
  const {
    id,
    engagementId,
    pinnedIp,
    hostnames,
    evidence,
    attestedBy,
    validFrom,
    validUntil,
    contentHash,
    revokedAt,
    createdAt,
    notice,
  } = raw;
  if (
    !isValidUuid(id) ||
    !isValidUuid(engagementId) ||
    !isNonEmptyString(pinnedIp) ||
    !Array.isArray(hostnames) ||
    hostnames.length === 0 ||
    hostnames.length > MAX_ATTESTATION_HOSTNAMES ||
    !hostnames.every(isNonEmptyString) ||
    !isNonEmptyString(evidence) ||
    !isNonEmptyString(attestedBy) ||
    !isNonEmptyString(validFrom) ||
    !isNonEmptyString(validUntil) ||
    !isNonEmptyString(contentHash) ||
    !isNullableString(revokedAt) ||
    !isNonEmptyString(createdAt) ||
    !isNonEmptyString(notice)
  ) {
    return null;
  }
  if (
    expectedEngagementId !== undefined &&
    engagementId.toLowerCase() !== expectedEngagementId.toLowerCase()
  ) {
    return null;
  }
  return {
    id,
    engagementId,
    pinnedIp,
    hostnames: [...(hostnames as string[])],
    evidence,
    attestedBy,
    validFrom,
    validUntil,
    contentHash,
    revokedAt,
    createdAt,
    notice,
  };
}

export function parseHostnameAttestationListResponse(
  raw: unknown,
  expectedEngagementId?: string,
): HostnameAttestationListResponse | null {
  if (!isRecord(raw) || !hasOnlyAllowedKeys(raw, LIST_KEYS)) {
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
    limit > MAX_ENGAGEMENT_PAGE_LIMIT ||
    typeof offset !== 'number' ||
    !Number.isInteger(offset) ||
    offset < 0 ||
    offset > MAX_ENGAGEMENT_PAGE_OFFSET ||
    items.length > limit ||
    items.length > total
  ) {
    return null;
  }
  const parsedItems: HostnameAttestationDto[] = [];
  for (const item of items) {
    const parsed = parseHostnameAttestationDto(item, expectedEngagementId);
    if (!parsed) {
      return null;
    }
    parsedItems.push(parsed);
  }
  return { items: parsedItems, total, limit, offset };
}

export const tauriHostnameAttestationIpcClient: HostnameAttestationIpcClient = {
  async createHostnameAttestation(
    request: CreateHostnameAttestationRequest,
  ): Promise<IpcResult<HostnameAttestationDto>> {
    if (!isValidUuid(request.engagementId)) {
      return invalidRequestResult('Engagement identifier must be a valid UUID.');
    }
    if (
      !isNonEmptyString(request.pinnedIp) ||
      request.hostnames.length === 0 ||
      request.hostnames.length > MAX_ATTESTATION_HOSTNAMES ||
      !request.hostnames.every(isNonEmptyString) ||
      !isNonEmptyString(request.evidence) ||
      request.evidence.length > MAX_ATTESTATION_EVIDENCE_LENGTH ||
      !isNonEmptyString(request.attestedBy) ||
      !isNonEmptyString(request.validUntil)
    ) {
      return invalidRequestResult('The attestation is incomplete or too large.');
    }
    const payload: Record<string, unknown> = {
      engagementId: request.engagementId,
      pinnedIp: request.pinnedIp.trim(),
      hostnames: request.hostnames.map((name) => name.trim()),
      evidence: request.evidence.trim(),
      attestedBy: request.attestedBy.trim(),
      validUntil: request.validUntil,
    };
    if (request.validFrom !== undefined && request.validFrom !== null) {
      payload.validFrom = request.validFrom;
    }
    try {
      const raw = await invoke<unknown>('create_hostname_attestation', { request: payload });
      const parsed = parseHostnameAttestationDto(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('attestation');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async listHostnameAttestations(
    request: ListHostnameAttestationsRequest,
  ): Promise<IpcResult<HostnameAttestationListResponse>> {
    if (!isValidUuid(request.engagementId)) {
      return invalidRequestResult('Engagement identifier must be a valid UUID.');
    }
    const page = validatePaginationParams(request.limit, request.offset);
    if (!page) {
      return invalidRequestResult('Attestation pagination parameters are invalid.');
    }
    try {
      const raw = await invoke<unknown>('list_hostname_attestations', {
        request: { engagementId: request.engagementId, limit: page.limit, offset: page.offset },
      });
      const parsed = parseHostnameAttestationListResponse(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('attestation list');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },

  async revokeHostnameAttestation(
    request: RevokeHostnameAttestationRequest,
  ): Promise<IpcResult<HostnameAttestationDto>> {
    if (!isValidUuid(request.engagementId) || !isValidUuid(request.attestationId)) {
      return invalidRequestResult('Engagement and attestation identifiers must be valid UUIDs.');
    }
    try {
      const raw = await invoke<unknown>('revoke_hostname_attestation', {
        request: { engagementId: request.engagementId, attestationId: request.attestationId },
      });
      const parsed = parseHostnameAttestationDto(raw, request.engagementId);
      return parsed ? { ok: true, data: parsed } : malformedResponseResult('attestation');
    } catch (reason: unknown) {
      return { ok: false, error: normalizeIpcError(reason) };
    }
  },
};
