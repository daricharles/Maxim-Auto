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
  | 'unexpected_status'
  | 'service_not_installed'
  | 'service_permission_denied'
  | 'service_not_listening'
  | 'service_socket_insecure'
  | 'backend_incompatible'
  | 'emergency_stop_active'
  | 'stop_not_complete'
  | 'session_held'
  | 'session_not_held'
  | 'request_expired'
  | 'report_destination_required'
  | 'report_destination_invalid'
  | 'outcome_unknown';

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
// HTTPS hostname-scope attestations (ADR-020 section 26, Model B)
// ---------------------------------------------------------------------------

/** The owner's attestation that a pinned IPv4 serves only the listed hostnames. */
export interface HostnameAttestationDto {
  id: string;
  engagementId: string;
  pinnedIp: string;
  hostnames: string[];
  evidence: string;
  attestedBy: string;
  validFrom: string;
  validUntil: string;
  contentHash: string;
  revokedAt: string | null;
  createdAt: string;
  /** Standing wording; shown wherever the attestation is shown. */
  notice: string;
}

export interface HostnameAttestationListResponse {
  items: HostnameAttestationDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface CreateHostnameAttestationRequest {
  engagementId: string;
  pinnedIp: string;
  hostnames: string[];
  evidence: string;
  attestedBy: string;
  validFrom?: string | null;
  validUntil: string;
}

export interface ListHostnameAttestationsRequest {
  engagementId: string;
  limit?: number;
  offset?: number;
}

export interface RevokeHostnameAttestationRequest {
  engagementId: string;
  attestationId: string;
}

// ---------------------------------------------------------------------------
// Real runs: engagement opt-in and recorded launch decisions (ADR-020 section 28)
// ---------------------------------------------------------------------------

/** The only classes an engagement can list. `unclassified` is never permittable. */
export type PermittableClass = 'simulation' | 'real';

export interface PermittedClassesDto {
  engagementId: string;
  classes: PermittableClass[];
  realPermitted: boolean;
  /** Standing warning the confirmation dialog shows, sent by the backend. */
  warning: string;
}

export interface GetPermittedClassesRequest {
  engagementId: string;
}

export interface SetPermittedClassesRequest {
  engagementId: string;
  classes: PermittableClass[];
  /** Required (true) whenever `real` is being permitted; withdrawing needs no confirmation. */
  confirmRealNetworkActions?: boolean;
}

export interface LaunchDecisionDto {
  stage: 'prelaunch' | 'fence';
  outcome: 'provision_authorized' | 'launch_permitted' | 'denied';
  reasonCodes: string[];
  executionClass: string;
  hostnameScopeBasis: string;
  decidedAt: string;
}

export interface LaunchDecisionListResponse {
  items: LaunchDecisionDto[];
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

export interface DeleteAssessmentRequest {
  assessmentId: string;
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

export type RuntimeKind = 'rootful' | 'rootless';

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
  runId: string | null;
  toolSlotIndex: number | null;
  /** Null only for executions recorded before runtime assignment existed. */
  runtimeKind: RuntimeKind | null;
  daemonId: string | null;
  /** Recorded by the backend (ADR-020); absent from an older backend. */
  executionClass?: ExecutionClass | null;
  networkMode?: RecordedNetworkMode | null;
}

export type ExecutionClass = 'simulation' | 'real' | 'unclassified';

export type RecordedNetworkMode =
  | 'none'
  | 'internal_only'
  | 'restricted_egress'
  | 'unrecorded';

/** The backend's accepted answer to a real-launch request. Acceptance is not completion. */
export interface RealLaunchResult {
  executionId: string;
  status: string;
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

export interface ExecutionListResponse {
  items: ExecutionDto[];
  total: number;
  limit: number;
  offset: number;
}

export type LogStreamKind = 'structured_output' | 'stdout_raw' | 'stderr_raw';

export interface LogStreamDto {
  kind: LogStreamKind;
  evidenceId: string;
  sizeBytes: number;
  sha256Digest: string;
  integrityVerified: boolean;
  truncated: boolean;
  /** Null when the stored bytes failed SHA-256 verification. */
  content: string | null;
}

export interface ExecutionLogsResponse {
  executionId: string;
  streams: LogStreamDto[];
}

export interface EvidenceIntegrityResponse {
  evidenceId: string;
  executionId: string;
  sha256Digest: string;
  sizeBytes: number;
  verified: boolean;
  detail: string;
}

export interface ReportFinding {
  id: string;
  execution_id: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  affected_asset: string;
  source_tool: string;
  source_tool_version: string;
  is_simulated: boolean;
  evidence_id: string | null;
  verification_status: string;
}

export interface ReportExecution {
  execution_id: string;
  attempt_number: number;
  tool_id: string;
  tool_version: string;
  status: ExecutionStatus;
  exit_code: number | null;
  cleanup_status: CleanupStatus;
  timeout_seconds: number;
  started_at: string | null;
  finished_at: string | null;
  cancellation_reason: string | null;
  /** Recorded by the backend (ADR-020); absent from an older report. */
  execution_class?: ExecutionClass;
  class_basis?: string;
  network_mode?: RecordedNetworkMode;
  /** Present when the run's hostname scope rests on an attestation (ADR-020 section 26). */
  hostname_scope_basis?: string | null;
  hostname_scope_notice?: string;
}

export interface AssessmentReport {
  schema_version: string;
  generated_at: string;
  overview: {
    assessment_id: string;
    name: string;
    description: string | null;
    status: string;
    created_at: string | null;
    execution_attempts: number;
    latest_outcome: ExecutionStatus | null;
    finding_total: number;
    simulated_finding_total: number;
  };
  target_and_scope: {
    engagement_id: string;
    engagement_name: string;
    target_id: string;
    target_name: string;
    target_type: string;
    target_value: string;
  };
  authorization_and_policy: {
    checkpoint_a_outcome: string;
    checkpoint_a_reason_codes: string[];
    checkpoint_a_snapshot_id: string | null;
    checkpoints_b: {
      execution_id: string;
      outcome: string;
      reason_codes: string[];
      snapshot_id: string;
    }[];
  };
  tools: { tool_id: string; tool_version: string }[];
  executions: ReportExecution[];
  findings_by_severity: Record<FindingSeverity, ReportFinding[]>;
  severity_counts: Record<FindingSeverity, number>;
  evidence: {
    id: string;
    execution_id: string;
    artifact_kind: string;
    content_type: string;
    size_bytes: number;
    hash_algorithm: string;
    sha256_digest: string;
    integrity_verified: boolean;
  }[];
  notice: string | null;
}

export interface AssessmentReportResponse {
  report: AssessmentReport;
}


// ---------------------------------------------------------------------------
// Engagement Policy Settings IPC Contracts
// ---------------------------------------------------------------------------

export type RedirectPolicy = 'deny' | 'allow_in_scope';

export interface GetEngagementPolicySettingsRequest {
  engagementId: string;
}

export interface UpdateEngagementPolicySettingsRequest {
  engagementId: string;
  allowPrivateTargets?: boolean;
  redirectPolicy?: RedirectPolicy;
}

export interface EngagementPolicySettingsDto {
  engagementId: string;
  allowPrivateTargets: boolean;
  redirectPolicy: RedirectPolicy;
  updatedAt: string;
}

export interface ScopeExclusionDto {
  id: string;
  engagementId: string;
  exclusionType: TargetType;
  submittedValue: string;
  canonicalValue: string;
  includeSubdomains: boolean;
  description: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ScopeExclusionListResponse {
  items: ScopeExclusionDto[];
  total: number;
  limit: number;
  offset: number;
}

export interface ListScopeExclusionsRequest {
  engagementId: string;
  limit?: number;
  offset?: number;
}

export type PolicyCheckpoint = 'assessment_create' | 'pre_execution';

export interface EvaluateEngagementPolicyRequest {
  engagementId: string;
  targetId?: string | null;
  checkpoint?: PolicyCheckpoint;
  requireTarget?: boolean;
}

export interface PolicyDecisionDto {
  decisionId: string;
  outcome: PolicyOutcome;
  allowsExecution: boolean;
  engagementId: string;
  targetId: string | null;
  assessmentId: string | null;
  checkpoint: PolicyCheckpoint;
  evaluatedAt: string;
  policyVersion: string;
  reasonCodes: string[];
  explanation: string;
  matchedAuthorizationIds: string[];
  retryable: boolean;
  scopeStatus: string | null;
  addressTier: string | null;
  addressCategory: string | null;
  dnsVerified: boolean;
  matcherVersion: string | null;
  classifierVersion: string | null;
}

export interface ExecutionAdapterReadinessDto {
  toolId: string;
  toolVersion: string;
  displayName: string;
  pinnedCommitSha: string | null;
  supportedTargetTypes: string[];
  requiresLlmBroker: boolean;
  requiresTemporalSidecar: boolean;
  requiresSourceMountRo: boolean;
  networkMode: string;
  outputFormats: string[];
  isSimulated: boolean;
  defaultTimeoutSeconds: number;
  maxTimeoutSeconds: number;
  ready: boolean;
  readinessReasonCode: string;
  readinessDetail: string;
}

export interface ExecutionAdapterListResponse {
  items: ExecutionAdapterReadinessDto[];
  builderIsolationMode: string;
  builderIsolationNote: string;
}

// ---------------------------------------------------------------------------
// Tool Library & Repository Management IPC Contracts (Milestone 1)
// ---------------------------------------------------------------------------

export type ToolReadinessStatus =
  | 'imported'
  | 'analyzing'
  | 'analysis_completed'
  | 'configuration_required'
  | 'preparing_environment'
  | 'validating_environment'
  | 'ready'
  | 'needs_attention'
  | 'failed'
  | 'disabled'
  | 'removed';

export type DuplicateImportStrategy = 'reject' | 'reuse' | 'new_version';

export interface ImportToolRepositoryRequest {
  repositoryUrl: string;
  requestedRef?: string;
  duplicateStrategy?: DuplicateImportStrategy;
  runAsync?: boolean;
}

export interface ListToolsRequest {
  status?: ToolReadinessStatus;
  includeRemoved?: boolean;
  limit?: number;
  offset?: number;
}

export interface ToolIdRequest {
  toolId: string;
}

export interface UpdateToolMetadataRequest {
  toolId: string;
  displayName?: string;
  description?: string;
  operatorNotes?: string;
  markedForManualReview?: boolean;
}

export interface ToolManualOverridesDto {
  displayName: string | null;
  description: string | null;
  operatorNotes: string | null;
  markedForManualReview: boolean;
  updatedAt: string | null;
}

export interface ToolEvidenceItem {
  category: string;
  summary: string;
  file_path: string;
  provenance: 'author_claim' | 'observed_fact' | 'inference' | 'unknown';
  confidence: 'high' | 'medium' | 'low' | 'unknown';
}

export interface ToolSecurityRisk {
  code: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  file_path: string;
  provenance: string;
}

export interface ToolAnalysisPayload {
  schema_version?: string;
  static_analysis_disclaimer?: string;
  identity?: {
    detected_name?: string;
    detected_description?: string | null;
    detected_version?: string | null;
    license_spdx?: string | null;
  };
  purpose_and_capabilities?: {
    categories?: string[];
    operating_model?: string;
    author_claimed_summary?: string | null;
  };
  testing_approach?: {
    approach?: string;
    required_knowledge?: string;
    credential_assumptions?: string[];
    authorization_note?: string;
  };
  runtime_and_dependencies?: {
    docker_detected?: boolean;
    docker_compose_detected?: boolean;
    languages?: string[];
    manifests?: string[];
    environment_variables?: string[];
    config_files?: string[];
    external_services?: string[];
    entrypoints?: string[];
  };
  llm_requirements?: {
    requirement_level?: string;
    providers_detected?: string[];
    model_references?: string[];
    direct_provider_api_detected?: boolean;
    broker_integration_notes?: string;
  };
  inputs_and_outputs?: {
    target_input_mechanisms?: string[];
    supported_target_types?: string[];
    credential_inputs?: string[];
    output_formats?: string[];
    output_locations?: string[];
  };
  security_risks?: ToolSecurityRisk[];
  evidence?: ToolEvidenceItem[];
  unknowns?: string[];
  stats?: {
    files_inspected?: number;
    files_skipped_oversized?: number;
    files_skipped_binary?: number;
    total_bytes_read?: number;
    prompt_injection_signals?: number;
  };
}

export interface ToolProfileDto {
  id: string;
  name: string;
  effectiveName: string;
  description: string | null;
  effectiveDescription: string | null;
  canonicalRepoUrl: string;
  originalRepoUrl: string;
  repoHost: string;
  repoOwner: string;
  repoName: string;
  requestedRef: string | null;
  pinnedCommitSha: string | null;
  detectedVersion: string | null;
  licenseSpdx: string | null;
  status: ToolReadinessStatus;
  isExecutable: boolean;
  errorMessage: string | null;
  analysis: ToolAnalysisPayload;
  manualOverrides: ToolManualOverridesDto;
  importedAt: string | null;
  analyzedAt: string | null;
  createdAt: string;
  updatedAt: string;
  disabledAt: string | null;
  removedAt: string | null;
}

export interface ToolProfileListResponse {
  items: ToolProfileDto[];
  total: number;
  limit: number;
  offset: number;
}

// ---------------------------------------------------------------------------
// LLM Providers & Tool Environment Preparation IPC Contracts (Milestone 2)
// ---------------------------------------------------------------------------

export type LLMProviderKind = 'openai_compatible' | 'gemini' | 'claude_proxy';
export type LLMProviderLocality = 'local' | 'external_cloud';
export type LLMHealthStatus =
  | 'unknown'
  | 'ok'
  | 'connection_failed'
  | 'auth_failed'
  | 'unsupported_model'
  | 'quota_exceeded'
  | 'consent_required'
  | 'invalid_config';

export interface CreateLLMProviderRequest {
  name: string;
  providerKind: LLMProviderKind;
  baseUrl: string;
  defaultModel: string;
  apiKey?: string;
}

export interface LLMProviderDto {
  id: string;
  name: string;
  providerKind: LLMProviderKind;
  locality: LLMProviderLocality;
  baseUrl: string;
  defaultModel: string;
  credentialConfigured: boolean;
  externalConsentRequired: boolean;
  isEnabled: boolean;
  lastHealthStatus: LLMHealthStatus;
  lastHealthError: string | null;
  lastCheckedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface LLMProviderListResponse {
  items: LLMProviderDto[];
}

export interface LLMHealthCheckDto {
  providerId: string;
  status: LLMHealthStatus;
  detail: string;
  availableModels: string[];
  checkedAt: string;
}

export interface ToolConfigFieldSpecDto {
  name: string;
  required: boolean;
  isSecret: boolean;
  defaultValue: string | null;
  evidencePath: string;
  uncertain: boolean;
  description: string;
}

export interface PreparationPlanDto {
  toolProfileId: string;
  pinnedCommitSha: string | null;
  compatible: boolean;
  compatibilityReason: string;
  buildMethod: string;
  dockerfilePath: string | null;
  baseImages: string[];
  mutableDependencyRisks: string[];
  blockingSecurityFindings: string[];
  configFields: ToolConfigFieldSpecDto[];
  llmRequired: boolean;
  llmProvidersDetected: string[];
  builderIsolationMode: 'rootless_docker' | 'rootful_docker_constrained' | 'unavailable';
  builderIsolationNote: string;
  canPrepare: boolean;
}

export interface SaveToolConfigurationRequest {
  toolId: string;
  nonSecretValues: Record<string, string>;
  secretValues: Record<string, string>;
  llmProviderId?: string;
  llmModel?: string;
  operatorApproved: boolean;
}

export interface ToolConfigurationDto {
  id: string;
  toolProfileId: string;
  nonSecretValues: Record<string, string>;
  secretFieldsConfigured: string[];
  llmProviderId: string | null;
  llmModel: string | null;
  operatorApproved: boolean;
  approvedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ToolEnvironmentDto {
  id: string;
  toolProfileId: string;
  pinnedCommitSha: string;
  buildMethod: string;
  builderIsolationMode: string;
  status: 'pending' | 'preparing' | 'validating' | 'ready' | 'failed' | 'cancelled';
  operatorApproved: boolean;
  baseImages: string[];
  mutableDependencyRisks: string[];
  imageRef: string | null;
  imageDigest: string | null;
  healthCheckPassed: boolean;
  healthCheckDetail: string | null;
  cleanupVerified: boolean;
  buildLogsExcerpt: string | null;
  troubleshootingAdvice: string | null;
  errorMessage: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ToolEnvironmentListResponse {
  items: ToolEnvironmentDto[];
}

// --- Execution control (ADR-016) ---

export interface StopItemDto {
  kind: string;
  item_id: string;
  state: string;
  detail: string;
}

export interface StopStatusDto {
  state: 'idle' | 'stopped' | 'stopping' | 'stop_unconfirmed' | 'stop_failed';
  latched: boolean;
  items: StopItemDto[];
  active_work: number;
}

export type SessionStateDto = 'not_required' | 'held' | 'held_elsewhere' | 'unavailable';

export interface ControlStateDto {
  session: SessionStateDto;
  stopPending: boolean;
  /** Null when the backend could not be asked. Never treat that as stopped. */
  stop: StopStatusDto | null;
  error: IpcError | null;
}

export type ReportDestinationSource = 'configured' | 'desktop_default' | 'unavailable';

export interface ReportDestinationResponse {
  configuredDirectory: string | null;
  effectiveDirectory: string | null;
  source: ReportDestinationSource;
  updatedAt: string | null;
}

export interface ReportExportResponse {
  filename: string;
  directory: string;
  sha256: string;
  sizeBytes: number;
  exportedAt: string;
  schemaVersion: string;
}
