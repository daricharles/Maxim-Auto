/**
 * Typed IPC contracts matching `src-tauri/src/ipc/commands.rs`.
 */

export type BackendStatusKind =
  | 'ready'
  | 'starting'
  | 'shuttingDown'
  | 'exitedUnexpectedly'
  | 'unavailable';

export type DatabaseStatusKind = 'ok' | 'unavailable';

export type IpcErrorCode =
  | 'backend_unavailable'
  | 'backend_starting'
  | 'backend_shutting_down'
  | 'backend_exited_unexpectedly'
  | 'backend_not_ready'
  | 'request_timeout'
  | 'invalid_request'
  | 'not_found'
  | 'conflict'
  | 'invalid_backend_response'
  | 'response_too_large'
  | 'unauthorized'
  | 'unexpected_status';

export interface IpcError {
  code: IpcErrorCode;
  message: string;
}

export interface BackendStatusResponse {
  state: BackendStatusKind;
  ready: boolean;
  database: DatabaseStatusKind | null;
  checkedAt: string | null;
  error: IpcError | null;
}

export interface BackendInfoResponse {
  service: string;
  version: string;
  timestamp: string;
}

export type ThemePreference = 'system' | 'light' | 'dark';

export interface PreferencesResponse {
  theme: ThemePreference;
  updatedAt: string | null;
}

export interface UpdatePreferencesRequest {
  theme: ThemePreference;
}

export type AuditOutcome = 'success' | 'denied' | 'failure' | 'info';

export interface AuditEventDto {
  id: string;
  schemaVersion: number;
  eventType: string;
  actor: string;
  source: string;
  outcome: AuditOutcome;
  resourceType: string | null;
  resourceId: string | null;
  metadata: Record<string, unknown>;
  occurredAt: string;
}

export interface AuditEventsResponse {
  items: AuditEventDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface ListAuditEventsRequest {
  limit?: number;
  offset?: number;
  eventType?: string | null;
}

// ---------------------------------------------------------------------------
// Engagements, Targets, and Authorization Records (Phase 3A.2)
// ---------------------------------------------------------------------------

export type EngagementStatus = 'draft' | 'active' | 'completed' | 'archived';

export type TargetType = 'hostname' | 'ip' | 'cidr' | 'url';

export interface EngagementDto {
  id: string;
  name: string;
  description: string | null;
  status: EngagementStatus;
  createdAt: string;
  updatedAt: string;
}

export interface EngagementListResponse {
  items: EngagementDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface CreateEngagementRequest {
  name: string;
  description?: string | null;
  status?: EngagementStatus;
}

export interface ListEngagementsRequest {
  limit?: number;
  offset?: number;
  status?: EngagementStatus | null;
}

export interface GetEngagementRequest {
  engagementId: string;
}

export interface UpdateEngagementRequest {
  engagementId: string;
  name?: string;
  description?: string | null;
  status?: EngagementStatus;
}

export interface TargetDto {
  id: string;
  engagementId: string;
  name: string;
  targetType: TargetType;
  value: string;
  description: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface TargetListResponse {
  items: TargetDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface CreateTargetRequest {
  engagementId: string;
  name: string;
  targetType: TargetType;
  value: string;
  description?: string | null;
}

export interface ListTargetsRequest {
  engagementId: string;
  limit?: number;
  offset?: number;
}

export interface GetTargetRequest {
  engagementId: string;
  targetId: string;
}

export interface UpdateTargetRequest {
  engagementId: string;
  targetId: string;
  name?: string;
  description?: string | null;
}

export interface AuthorizationDto {
  id: string;
  engagementId: string;
  authorizationReference: string | null;
  authorizedBy: string | null;
  validFrom: string | null;
  validUntil: string | null;
  notes: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AuthorizationListResponse {
  items: AuthorizationDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface CreateAuthorizationRequest {
  engagementId: string;
  authorizationReference?: string | null;
  authorizedBy?: string | null;
  validFrom?: string | null;
  validUntil?: string | null;
  notes?: string | null;
}

export interface ListAuthorizationsRequest {
  engagementId: string;
  limit?: number;
  offset?: number;
}

export interface UpdateAuthorizationRequest {
  engagementId: string;
  authorizationId: string;
  authorizationReference?: string | null;
  authorizedBy?: string | null;
  validFrom?: string | null;
  validUntil?: string | null;
  notes?: string | null;
}

// ---------------------------------------------------------------------------
// Assessments (Phase 3C.3)
// ---------------------------------------------------------------------------

export type AssessmentStatus =
  | 'policy_verified'
  | 'policy_denied'
  | 'policy_indeterminate'
  | 'cancelled';

export type PolicyOutcome = 'allow' | 'deny' | 'indeterminate';

export interface CreateAssessmentRequest {
  engagementId: string;
  targetId: string;
  name: string;
  description?: string | null;
}

export interface ListAssessmentsRequest {
  engagementId: string;
  limit?: number;
  offset?: number;
  status?: AssessmentStatus | null;
}

export interface GetAssessmentRequest {
  assessmentId: string;
}

export interface CancelAssessmentRequest {
  assessmentId: string;
  reason: string;
}

export interface AssessmentDto {
  id: string;
  engagementId: string;
  targetId: string;
  name: string;
  description: string | null;
  status: AssessmentStatus;
  checkpointAOutcome: PolicyOutcome;
  checkpointAReasonCodes: string[];
  checkpointASnapshotId: string | null;
  allowsExecution: false;
  cancelledAt: string | null;
  cancellationReason: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AssessmentListResponse {
  items: AssessmentDto[];
  total: number;
  limit: number;
  offset: number;
}


// ---------------------------------------------------------------------------
// Execution, Findings & Evidence IPC Contracts (MVP Phase 3D)
// ---------------------------------------------------------------------------

export type ExecutionStatus =
  | 'policy_blocked'
  | 'queued'
  | 'preparing'
  | 'running'
  | 'cancelling'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'timed_out';

export type CleanupStatus = 'not_started' | 'pending' | 'verified' | 'failed';

export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface PrepareExecutionRequest {
  assessmentId: string;
  toolId: string;
  toolVersion: string;
  toolConfig?: Record<string, unknown>;
  timeoutSeconds?: number;
}

export interface ExecutionDto {
  id: string;
  assessmentId: string;
  engagementId: string;
  targetId: string;
  attemptNumber: number;
  checkpointASnapshotId: string;
  checkpointBSnapshotId: string;
  checkpointBOutcome: PolicyOutcome;
  checkpointBReasonCodes: string[];
  allowsExecution: boolean;
  toolId: string;
  toolVersion: string;
  toolImageDigest: string | null;
  toolConfig: Record<string, unknown>;
  status: ExecutionStatus;
  workerId: string | null;
  containerId: string | null;
  exitCode: number | null;
  cleanupStatus: CleanupStatus;
  timeoutSeconds: number;
  cancellationRequestedAt: string | null;
  cancellationReason: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PrepareExecutionResponse {
  checkpointOutcome: PolicyOutcome;
  checkpointSnapshotId: string | null;
  reasonCodes: string[];
  explanation: string;
  queuedForFutureWorker: boolean;
  allowsRuntimeLaunch: boolean;
  execution: ExecutionDto | null;
}

export interface FindingDto {
  id: string;
  stableKey: string;
  executionId: string;
  assessmentId: string;
  engagementId: string;
  targetId: string;
  scannerId: string;
  scannerVersion: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  affectedAsset: string;
  isSimulated: boolean;
  evidenceId: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface FindingListResponse {
  items: FindingDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface EvidenceDto {
  id: string;
  executionId: string;
  assessmentId: string;
  engagementId: string;
  artifactKind: string;
  contentType: string;
  sizeBytes: number;
  hashAlgorithm: string;
  sha256Digest: string;
  createdAt: string;
}

export interface EvidenceListResponse {
  items: EvidenceDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface CancelExecutionRequest {
  executionId: string;
  reason?: string;
}
