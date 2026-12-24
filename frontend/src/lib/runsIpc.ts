/**
 * Typed Tauri IPC wrappers for multi-tool AssessmentRuns (Milestone 3).
 *
 * Security boundary:
 * - Communicates exclusively through Tauri IPC commands; never accesses FastAPI directly
 *   and never receives or handles the backend bearer token.
 */

import { invoke } from '@tauri-apps/api/core';
import { IPC_ERROR_CODES } from './ipcErrorCodes';
import type { ExecutionDto, FindingDto, IpcErrorCode } from '../types/ipc';

const VALID_IPC_ERROR_CODES: ReadonlySet<string> = new Set<IpcErrorCode>(IPC_ERROR_CODES);

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export class RunsIpcError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'RunsIpcError';
    this.code = code;
  }
}

function normalizeRunsError(err: unknown, fallback: string): RunsIpcError {
  if (err instanceof RunsIpcError) {
    return err;
  }
  if (typeof err === 'object' && err !== null) {
    const rec = err as Record<string, unknown>;
    if (typeof rec.code === 'string' && typeof rec.message === 'string' && rec.message.trim()) {
      const code = VALID_IPC_ERROR_CODES.has(rec.code)
        ? (rec.code as IpcErrorCode)
        : 'unexpected_status';
      return new RunsIpcError(code, rec.message);
    }
    if (typeof rec.message === 'string' && rec.message.trim()) {
      return new RunsIpcError('unexpected_status', rec.message);
    }
  }
  if (typeof err === 'string' && err.trim()) {
    return new RunsIpcError('unexpected_status', err);
  }
  return new RunsIpcError('backend_unavailable', fallback);
}

export type RunExecutionMode = 'sequential' | 'controlled_parallel';

export type RunStatus =
  | 'queued'
  | 'running'
  | 'cancelling'
  | 'completed'
  | 'partial_success'
  | 'failed'
  | 'cancelled';

export interface ToolSlotInput {
  toolId: string;
  toolVersion: string;
  toolConfig?: Record<string, unknown>;
  timeoutSeconds?: number;
  toolProfileId?: string;
  toolEnvironmentId?: string;
  toolCommitSha?: string;
  llmProviderId?: string;
  llmModelId?: string;
}

export interface AssessmentRunDto {
  id: string;
  assessmentId: string;
  engagementId: string;
  targetId: string;
  executionMode: RunExecutionMode;
  maxConcurrency: number;
  status: RunStatus;
  selectedTools: Array<Record<string, unknown>>;
  totalChildren: number;
  completedChildren: number;
  failedChildren: number;
  cancelledChildren: number;
  blockedChildren: number;
  cancellationRequestedAt: string | null;
  cancellationReason: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AssessmentRunDetailDto {
  run: AssessmentRunDto;
  children: ExecutionDto[];
}

export interface AssessmentRunListDto {
  items: AssessmentRunDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface RunFindingsDto {
  runId: string;
  items: FindingDto[];
  total: number;
  overlapGroups: Record<string, string[]>;
}

export async function createAssessmentRun(params: {
  assessmentId: string;
  toolSlots: ToolSlotInput[];
  executionMode?: RunExecutionMode;
  maxConcurrency?: number;
}): Promise<AssessmentRunDetailDto> {
  if (!isTauriRuntime()) {
    throw new RunsIpcError(
      'backend_unavailable',
      'Multi-tool runs require the CyberSentinelAI desktop runtime.',
    );
  }
  try {
    return await invoke<AssessmentRunDetailDto>('create_assessment_run', {
      request: {
        assessmentId: params.assessmentId,
        toolSlots: params.toolSlots,
        executionMode: params.executionMode ?? 'sequential',
        maxConcurrency: params.maxConcurrency ?? 1,
      },
    });
  } catch (err) {
    throw normalizeRunsError(err, 'Unable to queue multi-tool run (Checkpoint B).');
  }
}

export async function listAssessmentRuns(
  assessmentId: string,
  limit = 25,
  offset = 0,
): Promise<AssessmentRunListDto> {
  if (!isTauriRuntime()) {
    return { items: [], total: 0, limit, offset };
  }
  try {
    return await invoke<AssessmentRunListDto>('list_assessment_runs', {
      request: { assessmentId, limit, offset },
    });
  } catch (err) {
    throw normalizeRunsError(err, 'Unable to load multi-tool runs.');
  }
}

export async function getAssessmentRun(runId: string): Promise<AssessmentRunDetailDto> {
  if (!isTauriRuntime()) {
    throw new RunsIpcError(
      'backend_unavailable',
      'Multi-tool runs require the CyberSentinelAI desktop runtime.',
    );
  }
  try {
    return await invoke<AssessmentRunDetailDto>('get_assessment_run', {
      request: { runId },
    });
  } catch (err) {
    throw normalizeRunsError(err, 'Unable to load multi-tool run details.');
  }
}

export async function cancelAssessmentRun(
  runId: string,
  reason: string,
): Promise<AssessmentRunDetailDto> {
  if (!isTauriRuntime()) {
    throw new RunsIpcError(
      'backend_unavailable',
      'Multi-tool runs require the CyberSentinelAI desktop runtime.',
    );
  }
  try {
    return await invoke<AssessmentRunDetailDto>('cancel_assessment_run', {
      request: { runId, reason },
    });
  } catch (err) {
    throw normalizeRunsError(err, 'Unable to cancel multi-tool run.');
  }
}

export async function cancelRunChildExecution(
  runId: string,
  executionId: string,
  reason: string,
): Promise<AssessmentRunDetailDto> {
  if (!isTauriRuntime()) {
    throw new RunsIpcError(
      'backend_unavailable',
      'Multi-tool runs require the CyberSentinelAI desktop runtime.',
    );
  }
  try {
    return await invoke<AssessmentRunDetailDto>('cancel_run_child_execution', {
      request: { runId, executionId, reason },
    });
  } catch (err) {
    throw normalizeRunsError(err, 'Unable to cancel child execution.');
  }
}

export async function listRunFindings(runId: string): Promise<RunFindingsDto> {
  if (!isTauriRuntime()) {
    return { runId, items: [], total: 0, overlapGroups: {} };
  }
  try {
    return await invoke<RunFindingsDto>('list_run_findings', {
      request: { runId },
    });
  } catch (err) {
    throw normalizeRunsError(err, 'Unable to load run findings.');
  }
}
