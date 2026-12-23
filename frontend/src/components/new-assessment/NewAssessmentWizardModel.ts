import type {
  AuthorizationDto,
  EngagementDto,
  ExecutionAdapterReadinessDto,
  PolicyDecisionDto,
  TargetDto,
  ToolProfileDto,
} from '../../types/ipc';
import { classifyAuthorizationValidity } from '../../lib/engagementsModel';

export const MAX_WIZARD_TOOL_SLOTS = 8;

export type SelectedToolSource = 'adapter' | 'library';

export interface SelectedToolSlot {
  key: string;
  source: SelectedToolSource;
  toolId: string;
  toolVersion: string;
  displayName: string;
  isSimulated: boolean;
  ready: boolean;
  readinessReasonCode: string;
  readinessDetail: string;
  pinnedCommitSha: string | null;
  requiresLlmBroker: boolean;
  requiresTemporalSidecar: boolean;
  networkMode: string;
  maxTimeoutSeconds: number;
  timeoutSeconds: number;
  scenario: 'baseline' | 'empty' | 'fail';
  findingCount: number;
  exploit: boolean;
}

export type WorkflowReadinessKind = 'ready' | 'awaiting_tools' | 'incomplete' | 'blocked';

export interface WorkflowReadinessSummary {
  kind: WorkflowReadinessKind;
  label: string;
  detail: string;
  hasActiveAuthorization: boolean;
  engagementIsActive: boolean;
  readyToolCount: number;
  blockedToolCount: number;
  canCreateAssessment: boolean;
  canQueueAllSelectedTools: boolean;
}

export function adapterToSlot(adapter: ExecutionAdapterReadinessDto): SelectedToolSlot {
  return {
    key: `adapter:${adapter.toolId}@${adapter.toolVersion}:${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    source: 'adapter',
    toolId: adapter.toolId,
    toolVersion: adapter.toolVersion,
    displayName: adapter.displayName,
    isSimulated: adapter.isSimulated,
    ready: adapter.ready,
    readinessReasonCode: adapter.readinessReasonCode,
    readinessDetail: adapter.readinessDetail,
    pinnedCommitSha: adapter.pinnedCommitSha,
    requiresLlmBroker: adapter.requiresLlmBroker,
    requiresTemporalSidecar: adapter.requiresTemporalSidecar,
    networkMode: adapter.networkMode,
    maxTimeoutSeconds: adapter.maxTimeoutSeconds,
    timeoutSeconds: Math.min(60, adapter.maxTimeoutSeconds),
    scenario: 'baseline',
    findingCount: 2,
    exploit: false,
  };
}

export function libraryToolToSlot(tool: ToolProfileDto): SelectedToolSlot {
  const ready = tool.status === 'ready' && tool.isExecutable;
  return {
    key: `library:${tool.id}`,
    source: 'library',
    toolId: tool.repoName,
    toolVersion: tool.detectedVersion ?? '0.0.0',
    displayName: tool.effectiveName,
    isSimulated: false,
    ready,
    readinessReasonCode: ready ? 'READY' : tool.status.toUpperCase(),
    readinessDetail: ready
      ? 'Tool Library environment prepared and ready.'
      : `Tool Library status is "${tool.status.replaceAll('_', ' ')}". Complete preparation in Tool Library before running.`,
    pinnedCommitSha: tool.pinnedCommitSha,
    requiresLlmBroker: tool.analysis?.llm_requirements?.requirement_level === 'required',
    requiresTemporalSidecar: false,
    networkMode: 'restricted_egress',
    maxTimeoutSeconds: 300,
    timeoutSeconds: 120,
    scenario: 'baseline',
    findingCount: 0,
    exploit: false,
  };
}

export function buildSlotToolConfig(slot: SelectedToolSlot): Record<string, unknown> {
  if (slot.toolId === 'mock-scanner') {
    return {
      scenario: slot.scenario,
      finding_count: slot.scenario === 'baseline' ? slot.findingCount : 0,
    };
  }
  if (slot.toolId === 'shannon') {
    return {
      exploit: slot.exploit,
      pipeline_testing: false,
      agentic_sast: false,
      sarif_output: true,
    };
  }
  return {};
}

export function suggestAssessmentName(
  engagement: EngagementDto | null,
  target: TargetDto | null,
): string {
  if (!engagement && !target) return '';
  if (target) return `${target.name} Assessment`;
  return `${engagement?.name ?? ''} Assessment`.trim();
}

export function explainPolicyReasonCode(code: string): string {
  const map: Record<string, string> = {
    ENGAGEMENT_NOT_ACTIVE:
      'This engagement is not active yet. Activate it in Step 1 so policy evaluation can proceed.',
    NO_ACTIVE_AUTHORIZATION:
      'No valid, unexpired, non-revoked authorization record covers this engagement.',
    AUTHORIZATION_EXPIRED: 'The authorization record has expired.',
    AUTHORIZATION_NOT_YET_VALID: 'The authorization window has not started yet.',
    AUTHORIZATION_REVOKED: 'The authorization record was permanently revoked.',
    TARGET_NOT_FOUND: 'The selected target could not be found in this engagement.',
    TARGET_OUT_OF_SCOPE: 'The target does not match the engagement scope rules.',
    TARGET_EXCLUDED: 'A scope exclusion explicitly blocks this target.',
    DESTINATION_PRIVATE_OPT_IN_REQUIRED:
      'This target uses a private network address (RFC 1918). Enable private-network testing opt-in in Step 2 only if explicitly authorized.',
    DESTINATION_TIER1_PROHIBITED:
      'Loopback, link-local, cloud metadata, and reserved addresses are always prohibited.',
    SCOPE_MATCHED_OFFLINE:
      'Offline scope and authorization checks passed. Final Checkpoint A will also perform live DNS verification when you submit.',
    DNS_VALIDATED_PINNED: 'DNS resolved and pinned to authorized addresses.',
    CHECKPOINT_EXECUTION_DISABLED:
      'Creating an assessment never starts a scan automatically (allowsExecution remains false).',
  };
  return map[code] ?? code.replaceAll('_', ' ').toLowerCase();
}

export function computeWorkflowReadiness(params: {
  engagement: EngagementDto | null;
  target: TargetDto | null;
  authorizations: readonly AuthorizationDto[];
  policyDecision: PolicyDecisionDto | null;
  selectedTools: readonly SelectedToolSlot[];
  assessmentName: string;
}): WorkflowReadinessSummary {
  const engagementIsActive = params.engagement?.status === 'active';
  const hasActiveAuthorization = params.authorizations.some(
    (auth) => classifyAuthorizationValidity(auth.validFrom, auth.validUntil).kind === 'within_window',
  );
  const readyToolCount = params.selectedTools.filter((t) => t.ready).length;
  const blockedToolCount = params.selectedTools.length - readyToolCount;

  if (!params.engagement || !params.target || !params.assessmentName.trim()) {
    return {
      kind: 'incomplete',
      label: 'Incomplete',
      detail: 'Select an engagement, target, and provide an assessment name to continue.',
      hasActiveAuthorization,
      engagementIsActive,
      readyToolCount,
      blockedToolCount,
      canCreateAssessment: false,
      canQueueAllSelectedTools: false,
    };
  }

  if (params.policyDecision && params.policyDecision.outcome !== 'allow') {
    return {
      kind: 'blocked',
      label: params.policyDecision.outcome === 'deny' ? 'Blocked by Policy' : 'Policy Indeterminate',
      detail: params.policyDecision.explanation,
      hasActiveAuthorization,
      engagementIsActive,
      readyToolCount,
      blockedToolCount,
      canCreateAssessment: true, // Allowed to record the audited denied/indeterminate assessment.
      canQueueAllSelectedTools: false,
    };
  }

  if (!engagementIsActive || !hasActiveAuthorization) {
    return {
      kind: 'blocked',
      label: 'Authorization Required',
      detail: !engagementIsActive
        ? 'Activate the engagement before Checkpoint A can verify it.'
        : 'Record an active authorization window covering today before Checkpoint A can verify it.',
      hasActiveAuthorization,
      engagementIsActive,
      readyToolCount,
      blockedToolCount,
      canCreateAssessment: true,
      canQueueAllSelectedTools: false,
    };
  }

  if (params.selectedTools.length === 0) {
    return {
      kind: 'incomplete',
      label: 'No Tools Selected',
      detail:
        'You can still create the policy-verified assessment now, or select one or more tools in Step 3.',
      hasActiveAuthorization,
      engagementIsActive,
      readyToolCount,
      blockedToolCount,
      canCreateAssessment: true,
      canQueueAllSelectedTools: false,
    };
  }

  if (blockedToolCount > 0) {
    return {
      kind: 'awaiting_tools',
      label: 'Awaiting Tool Preparation',
      detail: `${blockedToolCount} selected tool(s) are not ready to run yet. Assessment creation still works via Checkpoint A.`,
      hasActiveAuthorization,
      engagementIsActive,
      readyToolCount,
      blockedToolCount,
      canCreateAssessment: true,
      canQueueAllSelectedTools: false,
    };
  }

  return {
    kind: 'ready',
    label: 'Ready',
    detail:
      'Scope pre-check passed and all selected tools are ready. Submission records Checkpoint A without auto-executing.',
    hasActiveAuthorization,
    engagementIsActive,
    readyToolCount,
    blockedToolCount,
    canCreateAssessment: true,
    canQueueAllSelectedTools: true,
  };
}
