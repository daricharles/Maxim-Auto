import { invoke } from '@tauri-apps/api/core';
import type {
  EngagementPolicySettingsDto,
  GetEngagementPolicySettingsRequest,
  IpcErrorCode,
  RedirectPolicy,
  UpdateEngagementPolicySettingsRequest,
} from '../types/ipc';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_REDIRECT_POLICIES: ReadonlySet<string> = new Set<RedirectPolicy>([
  'deny',
  'allow_in_scope',
]);

export class PolicySettingsIpcError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'PolicySettingsIpcError';
    this.code = code;
  }
}

function assertValidUuid(value: string): string {
  const trimmed = value.trim();
  if (!UUID_PATTERN.test(trimmed)) {
    throw new PolicySettingsIpcError('invalid_request', 'Invalid engagementId UUID.');
  }
  return trimmed.toLowerCase();
}

function normalizeError(err: unknown): PolicySettingsIpcError {
  if (err instanceof PolicySettingsIpcError) {
    return err;
  }
  if (typeof err === 'object' && err !== null) {
    const rec = err as Record<string, unknown>;
    if (typeof rec.code === 'string' && typeof rec.message === 'string') {
      return new PolicySettingsIpcError(rec.code as IpcErrorCode, rec.message);
    }
  }
  return new PolicySettingsIpcError(
    'backend_unavailable',
    'Unable to communicate with the local desktop backend.',
  );
}

function parsePolicySettingsDto(raw: unknown): EngagementPolicySettingsDto {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new PolicySettingsIpcError(
      'invalid_backend_response',
      'Malformed policy settings payload from backend.',
    );
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.engagementId !== 'string' ||
    typeof obj.allowPrivateTargets !== 'boolean' ||
    typeof obj.redirectPolicy !== 'string' ||
    !VALID_REDIRECT_POLICIES.has(obj.redirectPolicy) ||
    typeof obj.updatedAt !== 'string'
  ) {
    throw new PolicySettingsIpcError(
      'invalid_backend_response',
      'Backend policy settings response failed validation.',
    );
  }
  return {
    engagementId: obj.engagementId,
    allowPrivateTargets: obj.allowPrivateTargets,
    redirectPolicy: obj.redirectPolicy as RedirectPolicy,
    updatedAt: obj.updatedAt,
  };
}

export async function getEngagementPolicySettings(
  request: GetEngagementPolicySettingsRequest,
): Promise<EngagementPolicySettingsDto> {
  const engagementId = assertValidUuid(request.engagementId);
  try {
    const raw = await invoke<unknown>('get_engagement_policy_settings', {
      request: { engagementId },
    });
    return parsePolicySettingsDto(raw);
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function updateEngagementPolicySettings(
  request: UpdateEngagementPolicySettingsRequest,
): Promise<EngagementPolicySettingsDto> {
  const engagementId = assertValidUuid(request.engagementId);
  if (request.allowPrivateTargets === undefined && request.redirectPolicy === undefined) {
    throw new PolicySettingsIpcError(
      'invalid_request',
      'At least one policy setting must be provided.',
    );
  }
  try {
    const raw = await invoke<unknown>('update_engagement_policy_settings', {
      request: {
        engagementId,
        ...(request.allowPrivateTargets !== undefined
          ? { allowPrivateTargets: request.allowPrivateTargets }
          : {}),
        ...(request.redirectPolicy !== undefined ? { redirectPolicy: request.redirectPolicy } : {}),
      },
    });
    return parsePolicySettingsDto(raw);
  } catch (err) {
    throw normalizeError(err);
  }
}
