import { invoke } from '@tauri-apps/api/core';
import { IPC_ERROR_CODES } from './ipcErrorCodes';
import { isValidUuid, type IpcResult } from './engagementsIpc';
import type {
  GetPermittedClassesRequest,
  IpcError,
  IpcErrorCode,
  LaunchDecisionDto,
  LaunchDecisionListResponse,
  PermittableClass,
  PermittedClassesDto,
  SetPermittedClassesRequest,
} from '../types/ipc';

/** The closed set an engagement can list; mirrors the backend (ADR-020 section 28). */
export const PERMITTABLE_CLASSES: readonly PermittableClass[] = ['simulation', 'real'];

const VALID_CODES: ReadonlySet<string> = new Set<IpcErrorCode>(IPC_ERROR_CODES);
const STAGES: ReadonlySet<string> = new Set(['prelaunch', 'fence']);
const OUTCOMES: ReadonlySet<string> = new Set(['provision_authorized', 'launch_permitted', 'denied']);
const MAX_DECISIONS = 8;
const MAX_REASON_CODES = 64;
const MAX_REASON_LENGTH = 96;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOnly(obj: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(obj).every((key) => keys.includes(key));
}

function nonEmpty(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function failure<T>(code: IpcErrorCode, message: string): IpcResult<T> {
  return { ok: false, error: { code, message } };
}

function normalize(reason: unknown): IpcError {
  if (
    isRecord(reason) &&
    typeof reason.code === 'string' &&
    VALID_CODES.has(reason.code) &&
    nonEmpty(reason.message)
  ) {
    return { code: reason.code as IpcErrorCode, message: reason.message };
  }
  return {
    code: 'backend_unavailable',
    message: 'Unable to communicate with the local desktop backend.',
  };
}

export function parsePermittedClasses(
  raw: unknown,
  expectedEngagementId?: string,
): PermittedClassesDto | null {
  if (
    !isRecord(raw) ||
    !hasOnly(raw, ['engagementId', 'classes', 'realPermitted', 'warning'])
  ) {
    return null;
  }
  const { engagementId, classes, realPermitted, warning } = raw;
  if (
    !isValidUuid(engagementId) ||
    !Array.isArray(classes) ||
    classes.length === 0 ||
    classes.length > PERMITTABLE_CLASSES.length ||
    !classes.every((c) => PERMITTABLE_CLASSES.includes(c as PermittableClass)) ||
    new Set(classes).size !== classes.length ||
    !classes.includes('simulation') ||
    typeof realPermitted !== 'boolean' ||
    realPermitted !== classes.includes('real') ||
    !nonEmpty(warning)
  ) {
    return null;
  }
  if (
    expectedEngagementId !== undefined &&
    engagementId.toLowerCase() !== expectedEngagementId.toLowerCase()
  ) {
    return null;
  }
  return { engagementId, classes: classes as PermittableClass[], realPermitted, warning };
}

export function parseLaunchDecisions(raw: unknown): LaunchDecisionListResponse | null {
  if (!isRecord(raw) || !hasOnly(raw, ['items']) || !Array.isArray(raw.items)) {
    return null;
  }
  if (raw.items.length > MAX_DECISIONS) {
    return null;
  }
  const items: LaunchDecisionDto[] = [];
  for (const item of raw.items) {
    if (
      !isRecord(item) ||
      !hasOnly(item, [
        'stage',
        'outcome',
        'reasonCodes',
        'executionClass',
        'hostnameScopeBasis',
        'decidedAt',
      ])
    ) {
      return null;
    }
    const { stage, outcome, reasonCodes, executionClass, hostnameScopeBasis, decidedAt } = item;
    if (
      typeof stage !== 'string' ||
      !STAGES.has(stage) ||
      typeof outcome !== 'string' ||
      !OUTCOMES.has(outcome) ||
      !Array.isArray(reasonCodes) ||
      reasonCodes.length > MAX_REASON_CODES ||
      !reasonCodes.every(
        (c) => typeof c === 'string' && c.length > 0 && c.length <= MAX_REASON_LENGTH,
      ) ||
      !nonEmpty(executionClass) ||
      !nonEmpty(hostnameScopeBasis) ||
      !nonEmpty(decidedAt)
    ) {
      return null;
    }
    items.push({
      stage: stage as LaunchDecisionDto['stage'],
      outcome: outcome as LaunchDecisionDto['outcome'],
      reasonCodes: [...(reasonCodes as string[])],
      executionClass,
      hostnameScopeBasis,
      decidedAt,
    });
  }
  return { items };
}

export interface RealRunIpcClient {
  getPermittedClasses(request: GetPermittedClassesRequest): Promise<IpcResult<PermittedClassesDto>>;
  setPermittedClasses(request: SetPermittedClassesRequest): Promise<IpcResult<PermittedClassesDto>>;
  listLaunchDecisions(executionId: string): Promise<IpcResult<LaunchDecisionListResponse>>;
}

export const tauriRealRunIpcClient: RealRunIpcClient = {
  async getPermittedClasses(request) {
    if (!isValidUuid(request.engagementId)) {
      return failure('invalid_request', 'Engagement identifier must be a valid UUID.');
    }
    try {
      const raw = await invoke<unknown>('get_permitted_classes', {
        request: { engagementId: request.engagementId },
      });
      const parsed = parsePermittedClasses(raw, request.engagementId);
      return parsed
        ? { ok: true, data: parsed }
        : failure('invalid_backend_response', 'Received a malformed permitted-classes response.');
    } catch (reason: unknown) {
      return { ok: false, error: normalize(reason) };
    }
  },

  async setPermittedClasses(request) {
    if (!isValidUuid(request.engagementId)) {
      return failure('invalid_request', 'Engagement identifier must be a valid UUID.');
    }
    const classes = request.classes;
    if (
      classes.length === 0 ||
      classes.length > PERMITTABLE_CLASSES.length ||
      !classes.every((c) => PERMITTABLE_CLASSES.includes(c)) ||
      new Set(classes).size !== classes.length ||
      !classes.includes('simulation')
    ) {
      return failure('invalid_request', 'The permitted classes must be simulation, or simulation and real.');
    }
    if (classes.includes('real') && request.confirmRealNetworkActions !== true) {
      return failure('invalid_request', 'Permitting real runs needs explicit confirmation.');
    }
    try {
      const raw = await invoke<unknown>('set_permitted_classes', {
        request: {
          engagementId: request.engagementId,
          classes,
          confirmRealNetworkActions: request.confirmRealNetworkActions === true,
        },
      });
      const parsed = parsePermittedClasses(raw, request.engagementId);
      return parsed
        ? { ok: true, data: parsed }
        : failure('invalid_backend_response', 'Received a malformed permitted-classes response.');
    } catch (reason: unknown) {
      return { ok: false, error: normalize(reason) };
    }
  },

  async listLaunchDecisions(executionId) {
    if (!isValidUuid(executionId)) {
      return failure('invalid_request', 'Execution identifier must be a valid UUID.');
    }
    try {
      const raw = await invoke<unknown>('list_launch_decisions', { request: { executionId } });
      const parsed = parseLaunchDecisions(raw);
      return parsed
        ? { ok: true, data: parsed }
        : failure('invalid_backend_response', 'Received a malformed launch-decision response.');
    } catch (reason: unknown) {
      return { ok: false, error: normalize(reason) };
    }
  },
};
