import { invoke } from '@tauri-apps/api/core';
import type {
  EngagementPolicySettingsDto,
  EvaluateEngagementPolicyRequest,
  GetEngagementPolicySettingsRequest,
  IpcErrorCode,
  ListScopeExclusionsRequest,
  PolicyCheckpoint,
  PolicyDecisionDto,
  PolicyOutcome,
  RedirectPolicy,
  ScopeExclusionDto,
  ScopeExclusionListResponse,
  TargetType,
  UpdateEngagementPolicySettingsRequest,
} from '../types/ipc';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_REDIRECT_POLICIES: ReadonlySet<string> = new Set<RedirectPolicy>([
  'deny',
  'allow_in_scope',
]);
const VALID_POLICY_OUTCOMES: ReadonlySet<string> = new Set<PolicyOutcome>([
  'allow',
  'deny',
  'indeterminate',
]);
const VALID_TARGET_TYPES: ReadonlySet<string> = new Set<TargetType>([
  'hostname',
  'ip',
  'cidr',
  'url',
]);
const VALID_CHECKPOINTS: ReadonlySet<string> = new Set<PolicyCheckpoint>([
  'assessment_create',
  'pre_execution',
]);

export class PolicySettingsIpcError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'PolicySettingsIpcError';
    this.code = code;
  }
}

function assertValidUuid(value: string, fieldName = 'engagementId'): string {
  const trimmed = value.trim();
  if (!UUID_PATTERN.test(trimmed)) {
    throw new PolicySettingsIpcError('invalid_request', `Invalid ${fieldName} UUID.`);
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

export async function listScopeExclusions(
  request: ListScopeExclusionsRequest,
): Promise<ScopeExclusionListResponse> {
  const engagementId = assertValidUuid(request.engagementId);
  try {
    const raw = await invoke<unknown>('list_scope_exclusions', {
      request: {
        engagementId,
        ...(request.limit !== undefined ? { limit: request.limit } : {}),
        ...(request.offset !== undefined ? { offset: request.offset } : {}),
      },
    });
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new PolicySettingsIpcError(
        'invalid_backend_response',
        'Malformed scope exclusions response from backend.',
      );
    }
    const obj = raw as Record<string, unknown>;
    if (!Array.isArray(obj.items) || typeof obj.total !== 'number') {
      throw new PolicySettingsIpcError(
        'invalid_backend_response',
        'Invalid scope exclusions list format.',
      );
    }
    const items: ScopeExclusionDto[] = obj.items.map((entry: unknown) => {
      if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
        throw new PolicySettingsIpcError(
          'invalid_backend_response',
          'Malformed scope exclusion entry.',
        );
      }
      const rec = entry as Record<string, unknown>;
      if (
        typeof rec.id !== 'string' ||
        typeof rec.engagementId !== 'string' ||
        typeof rec.exclusionType !== 'string' ||
        !VALID_TARGET_TYPES.has(rec.exclusionType) ||
        typeof rec.canonicalValue !== 'string' ||
        typeof rec.includeSubdomains !== 'boolean'
      ) {
        throw new PolicySettingsIpcError(
          'invalid_backend_response',
          'Scope exclusion entry failed validation.',
        );
      }
      return {
        id: rec.id,
        engagementId: rec.engagementId,
        exclusionType: rec.exclusionType as TargetType,
        submittedValue:
          typeof rec.submittedValue === 'string' ? rec.submittedValue : rec.canonicalValue,
        canonicalValue: rec.canonicalValue,
        includeSubdomains: rec.includeSubdomains,
        description: typeof rec.description === 'string' ? rec.description : null,
        createdAt: typeof rec.createdAt === 'string' ? rec.createdAt : '',
        updatedAt: typeof rec.updatedAt === 'string' ? rec.updatedAt : '',
      };
    });
    return {
      items,
      total: obj.total,
      limit: typeof obj.limit === 'number' ? obj.limit : items.length,
      offset: typeof obj.offset === 'number' ? obj.offset : 0,
    };
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function evaluateEngagementPolicy(
  request: EvaluateEngagementPolicyRequest,
): Promise<PolicyDecisionDto> {
  const engagementId = assertValidUuid(request.engagementId);
  const targetId =
    request.targetId !== undefined && request.targetId !== null
      ? assertValidUuid(request.targetId, 'targetId')
      : null;
  try {
    const raw = await invoke<unknown>('evaluate_engagement_policy', {
      request: {
        engagementId,
        targetId,
        checkpoint: request.checkpoint ?? 'assessment_create',
        requireTarget: request.requireTarget ?? true,
      },
    });
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new PolicySettingsIpcError(
        'invalid_backend_response',
        'Malformed policy decision response from backend.',
      );
    }
    const obj = raw as Record<string, unknown>;
    if (obj.allowsExecution !== false) {
      throw new PolicySettingsIpcError(
        'invalid_backend_response',
        'Backend policy decision violated allowsExecution=false invariant.',
      );
    }
    if (
      typeof obj.decisionId !== 'string' ||
      typeof obj.outcome !== 'string' ||
      !VALID_POLICY_OUTCOMES.has(obj.outcome) ||
      typeof obj.engagementId !== 'string' ||
      typeof obj.checkpoint !== 'string' ||
      !VALID_CHECKPOINTS.has(obj.checkpoint) ||
      !Array.isArray(obj.reasonCodes) ||
      typeof obj.explanation !== 'string'
    ) {
      throw new PolicySettingsIpcError(
        'invalid_backend_response',
        'Policy decision payload failed validation.',
      );
    }
    return {
      decisionId: obj.decisionId,
      outcome: obj.outcome as PolicyOutcome,
      allowsExecution: false,
      engagementId: obj.engagementId,
      targetId: typeof obj.targetId === 'string' ? obj.targetId : null,
      assessmentId: typeof obj.assessmentId === 'string' ? obj.assessmentId : null,
      checkpoint: obj.checkpoint as PolicyCheckpoint,
      evaluatedAt: typeof obj.evaluatedAt === 'string' ? obj.evaluatedAt : '',
      policyVersion: typeof obj.policyVersion === 'string' ? obj.policyVersion : '',
      reasonCodes: obj.reasonCodes.map((c) => String(c)),
      explanation: obj.explanation,
      matchedAuthorizationIds: Array.isArray(obj.matchedAuthorizationIds)
        ? obj.matchedAuthorizationIds.map((id) => String(id))
        : [],
      retryable: Boolean(obj.retryable),
      scopeStatus: typeof obj.scopeStatus === 'string' ? obj.scopeStatus : null,
      addressTier: typeof obj.addressTier === 'string' ? obj.addressTier : null,
      addressCategory: typeof obj.addressCategory === 'string' ? obj.addressCategory : null,
      dnsVerified: Boolean(obj.dnsVerified),
      matcherVersion: typeof obj.matcherVersion === 'string' ? obj.matcherVersion : null,
      classifierVersion: typeof obj.classifierVersion === 'string' ? obj.classifierVersion : null,
    };
  } catch (err) {
    throw normalizeError(err);
  }
}
