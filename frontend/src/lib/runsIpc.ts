/**
 * Typed Tauri IPC wrappers for multi-tool AssessmentRuns (Milestone 3).
 *
 * Security boundary:
 * - Communicates exclusively through Tauri IPC commands; never accesses FastAPI directly
 *   and never receives or handles the backend bearer token.
 */

import { invoke } from '@tauri-apps/api/core';
import type { ExecutionDto, FindingDto } from '../types/ipc';

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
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
    throw new Error('Multi-tool runs require the CyberSentinelAI desktop runtime.');
  }
  return invoke<AssessmentRunDetailDto>('create_assessment_run', {
    request: {
      assessmentId: params.assessmentId,
      toolSlots: params.toolSlots,
      executionMode: params.executionMode ?? 'sequential',
      maxConcurrency: params.maxConcurrency ?? 1,
    },
  });
}

export async function listAssessmentRuns(
  assessmentId: string,
  limit = 25,
  offset = 0,
): Promise<AssessmentRunListDto> {
  if (!isTauriRuntime()) {
    return { items: [], total: 0, limit, offset };
  }
  return invoke<AssessmentRunListDto>('list_assessment_runs', {
    request: { assessmentId, limit, offset },
  });
}

export async function getAssessmentRun(runId: string): Promise<AssessmentRunDetailDto> {
  if (!isTauriRuntime()) {
    throw new Error('Multi-tool runs require the CyberSentinelAI desktop runtime.');
  }
  return invoke<AssessmentRunDetailDto>('get_assessment_run', {
    request: { runId },
  });
}

export async function cancelAssessmentRun(
  runId: string,
  reason: string,
): Promise<AssessmentRunDetailDto> {
  if (!isTauriRuntime()) {
    throw new Error('Multi-tool runs require the CyberSentinelAI desktop runtime.');
  }
  return invoke<AssessmentRunDetailDto>('cancel_assessment_run', {
    request: { runId, reason },
  });
}

export async function cancelRunChildExecution(
  runId: string,
  executionId: string,
  reason: string,
): Promise<AssessmentRunDetailDto> {
  if (!isTauriRuntime()) {
    throw new Error('Multi-tool runs require the CyberSentinelAI desktop runtime.');
  }
  return invoke<AssessmentRunDetailDto>('cancel_run_child_execution', {
    request: { runId, executionId, reason },
  });
}

export async function listRunFindings(runId: string): Promise<RunFindingsDto> {
  if (!isTauriRuntime()) {
    return { runId, items: [], total: 0, overlapGroups: {} };
  }
  return invoke<RunFindingsDto>('list_run_findings', {
    request: { runId },
  });
}
