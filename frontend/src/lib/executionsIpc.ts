import { invoke } from '@tauri-apps/api/core';
import type {
  AssessmentReportResponse,
  CancelExecutionRequest,
  EvidenceIntegrityResponse,
  EvidenceListResponse,
  ExecutionAdapterListResponse,
  ExecutionDto,
  ExecutionListResponse,
  ExecutionLogsResponse,
  FindingListResponse,
  IpcErrorCode,
  PrepareExecutionRequest,
  PrepareExecutionResponse,
  RealLaunchResult,
} from '../types/ipc';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class ExecutionIpcError extends Error {
  readonly code: IpcErrorCode;

  constructor(code: IpcErrorCode, message: string) {
    super(message);
    this.name = 'ExecutionIpcError';
    this.code = code;
  }
}

function assertValidUuid(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (!UUID_PATTERN.test(trimmed)) {
    throw new ExecutionIpcError('invalid_request', `Invalid ${fieldName} UUID.`);
  }
  return trimmed.toLowerCase();
}

function normalizeError(err: unknown): ExecutionIpcError {
  if (err instanceof ExecutionIpcError) {
    return err;
  }
  if (typeof err === 'object' && err !== null) {
    const rec = err as Record<string, unknown>;
    if (typeof rec.code === 'string' && typeof rec.message === 'string') {
      return new ExecutionIpcError(rec.code as IpcErrorCode, rec.message);
    }
  }
  return new ExecutionIpcError(
    'backend_unavailable',
    'Unable to communicate with the local desktop backend.',
  );
}

export async function prepareExecution(
  request: PrepareExecutionRequest,
): Promise<PrepareExecutionResponse> {
  const assessmentId = assertValidUuid(request.assessmentId, 'assessmentId');
  try {
    const resp = await invoke<PrepareExecutionResponse>('prepare_execution', {
      request: {
        assessmentId,
        toolId: request.toolId.trim(),
        toolVersion: request.toolVersion.trim(),
        toolConfig: request.toolConfig ?? {},
        ...(request.timeoutSeconds !== undefined ? { timeoutSeconds: request.timeoutSeconds } : {}),
      },
    });
    if (resp.allowsRuntimeLaunch !== false) {
      throw new ExecutionIpcError(
        'invalid_backend_response',
        'Backend response violated allowsRuntimeLaunch=false invariant.',
      );
    }
    return resp;
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Asks the backend to launch a queued real execution. The backend decides and fails closed; a
 * resolved promise means "accepted for launch", never "finished" or "stopped".
 */
export async function requestRealLaunch(executionId: string): Promise<RealLaunchResult> {
  const validId = assertValidUuid(executionId, 'executionId');
  try {
    const resp = await invoke<RealLaunchResult>('request_real_launch', {
      request: { executionId: validId },
    });
    if (resp.executionId !== validId || typeof resp.status !== 'string') {
      throw new ExecutionIpcError(
        'invalid_backend_response',
        'Backend answered for a different execution.',
      );
    }
    return resp;
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function getExecution(executionId: string): Promise<ExecutionDto> {
  const validId = assertValidUuid(executionId, 'executionId');
  try {
    const dto = await invoke<ExecutionDto>('get_execution', {
      request: { executionId: validId },
    });
    if (dto.allowsExecution !== false) {
      throw new ExecutionIpcError(
        'invalid_backend_response',
        'Backend response violated allowsExecution=false invariant.',
      );
    }
    return dto;
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function listExecutionFindings(
  executionId: string,
  limit = 100,
  offset = 0,
): Promise<FindingListResponse> {
  const validId = assertValidUuid(executionId, 'executionId');
  try {
    return await invoke<FindingListResponse>('list_execution_findings', {
      request: { executionId: validId, limit, offset },
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function listExecutionEvidence(
  executionId: string,
  limit = 50,
  offset = 0,
): Promise<EvidenceListResponse> {
  const validId = assertValidUuid(executionId, 'executionId');
  try {
    return await invoke<EvidenceListResponse>('list_execution_evidence', {
      request: { executionId: validId, limit, offset },
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function cancelExecution(request: CancelExecutionRequest): Promise<ExecutionDto> {
  const executionId = assertValidUuid(request.executionId, 'executionId');
  try {
    return await invoke<ExecutionDto>('cancel_execution', {
      request: {
        executionId,
        ...(request.reason !== undefined ? { reason: request.reason } : {}),
      },
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function listExecutionAdapters(): Promise<ExecutionAdapterListResponse> {
  try {
    const raw = await invoke<ExecutionAdapterListResponse>('list_execution_adapters');
    if (
      typeof raw !== 'object' ||
      raw === null ||
      !Array.isArray(raw.items) ||
      typeof raw.builderIsolationMode !== 'string'
    ) {
      throw new ExecutionIpcError(
        'invalid_backend_response',
        'Received malformed execution adapter readiness list from backend.',
      );
    }
    return raw;
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function listAssessmentExecutions(
  assessmentId: string,
  limit = 50,
  offset = 0,
): Promise<ExecutionListResponse> {
  const id = assertValidUuid(assessmentId, 'assessmentId');
  try {
    const resp = await invoke<ExecutionListResponse>('list_assessment_executions', {
      request: { assessmentId: id, limit, offset },
    });
    if (resp.items.some((item) => item.allowsExecution !== false)) {
      throw new ExecutionIpcError(
        'invalid_backend_response',
        'Backend response violated allowsExecution=false invariant.',
      );
    }
    return resp;
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function listAssessmentFindings(
  assessmentId: string,
  limit = 100,
  offset = 0,
): Promise<FindingListResponse> {
  const id = assertValidUuid(assessmentId, 'assessmentId');
  try {
    return await invoke<FindingListResponse>('list_assessment_findings', {
      request: { assessmentId: id, limit, offset },
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function getExecutionLogs(executionId: string): Promise<ExecutionLogsResponse> {
  const id = assertValidUuid(executionId, 'executionId');
  try {
    return await invoke<ExecutionLogsResponse>('get_execution_logs', {
      request: { executionId: id },
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function verifyExecutionEvidence(
  executionId: string,
  evidenceId: string,
): Promise<EvidenceIntegrityResponse> {
  const execId = assertValidUuid(executionId, 'executionId');
  const evId = assertValidUuid(evidenceId, 'evidenceId');
  try {
    return await invoke<EvidenceIntegrityResponse>('verify_execution_evidence', {
      request: { executionId: execId, evidenceId: evId },
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

export async function getAssessmentReport(
  assessmentId: string,
): Promise<AssessmentReportResponse> {
  const id = assertValidUuid(assessmentId, 'assessmentId');
  try {
    const resp = await invoke<AssessmentReportResponse>('get_assessment_report', {
      request: { assessmentId: id },
    });
    if (typeof resp?.report?.schema_version !== 'string') {
      throw new ExecutionIpcError(
        'invalid_backend_response',
        'Received a malformed report from the backend.',
      );
    }
    return resp;
  } catch (err) {
    throw normalizeError(err);
  }
}
