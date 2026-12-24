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
  authorizationRevoked: boolean;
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
  const prepared = tool.status === 'ready' && tool.isExecutable;
  return {
    key: `library:${tool.id}`,
    source: 'library',
    toolId: tool.repoName,
    toolVersion: tool.detectedVersion ?? '0.0.0',
    displayName: tool.effectiveName,
    isSimulated: false,
    // Tool Library profiles cannot be queued directly until a matching closed ExecutionAdapter is registered.
    ready: false,
    readinessReasonCode: prepared ? 'ADAPTER_NOT_REGISTERED' : tool.status.toUpperCase(),
    readinessDetail: prepared
      ? 'Environment is prepared in Tool Library, but no execution adapter is registered for direct Checkpoint B queueing yet.'
      : `Tool Library status is "${tool.status.replaceAll('_', ' ')}". Complete preparation in Tool Library; direct queueing also requires a registered execution adapter.`,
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
    ENGAGEMENT_NOT_FOUND: 'The selected engagement could not be found in the database.',
    ENGAGEMENT_NOT_ACTIVE:
      'This engagement is not active yet. Activate it in Step 1 so policy evaluation can proceed.',
    AUTHORIZATION_MISSING:
      'No valid, unexpired, non-revoked authorization record covers this engagement.',
    AUTHORIZATION_INCOMPLETE:
      'The authorization record is missing required fields (reference, approver, or validity window).',
    AUTHORIZATION_NOT_YET_VALID: 'The authorization window has not started yet.',
    AUTHORIZATION_EXPIRED: 'The authorization record has expired.',
    AUTHORIZATION_REVOKED: 'The authorization record was permanently revoked.',
    AUTHORIZATION_INVALID_DATES:
      'The authorization validity window is invalid (end timestamp must be later than start).',
    TARGET_NOT_FOUND: 'The selected target could not be found in this engagement.',
    TARGET_OWNERSHIP_MISMATCH: 'The selected target does not belong to this engagement.',
    TARGET_NOT_REGISTERED: 'The target is not registered under this engagement.',
    SCOPE_NOT_INCLUDED: 'The target does not match the engagement scope rules.',
    EXCLUSION_MATCHED: 'A scope exclusion explicitly blocks this target.',
    DESTINATION_PRIVATE_OPT_IN_REQUIRED:
      'This target uses a private network address (RFC 1918). Enable private-network testing opt-in in Step 2 only if explicitly authorized.',
    DESTINATION_PRIVATE_OPT_IN_PERMITTED:
      'Private-network destination is permitted under this engagement’s explicit opt-in setting.',
    DESTINATION_PUBLIC_GLOBAL: 'Destination resolves within public global address space.',
    DESTINATION_TIER1_PROHIBITED:
      'Loopback, link-local, cloud metadata, and reserved addresses are always prohibited.',
    SCOPE_MATCHED_OFFLINE:
      'Offline scope and authorization checks passed. Final Checkpoint A will also perform live DNS verification when you submit.',
    DNS_VALIDATION_REQUIRED: 'Live DNS validation is required at Checkpoint A submission.',
    DNS_VALIDATED_PINNED: 'DNS resolved and pinned to authorized addresses.',
    DNS_RESOLUTION_FAILED: 'DNS resolution failed or timed out during verification.',
    DNS_RESOLUTION_AMBIGUOUS: 'DNS returned ambiguous or conflicting records.',
    DNS_EMPTY_RESPONSE: 'DNS returned no usable address records for the target.',
    DNS_MIXED_ADDRESS_TIERS_PROHIBITED:
      'DNS returned a mix of public and private/prohibited addresses, which is denied.',
    DNS_PIN_EXPIRED: 'The pinned DNS validation expired before execution could start.',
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
  const decisionForEngagement =
    params.policyDecision && params.engagement && params.policyDecision.engagementId === params.engagement.id
      ? params.policyDecision
      : null;
  const authorizationRevoked =
    decisionForEngagement?.reasonCodes.includes('AUTHORIZATION_REVOKED') ?? false;
  const hasActiveAuthorization = authorizationRevoked
    ? false
    : decisionForEngagement
      ? decisionForEngagement.matchedAuthorizationIds.length > 0
      : params.authorizations.some(
          (auth) =>
            classifyAuthorizationValidity(auth.validFrom, auth.validUntil).kind === 'within_window',
        );
  const readyToolCount = params.selectedTools.filter((t) => t.ready).length;
  const blockedToolCount = params.selectedTools.length - readyToolCount;

  if (!params.engagement || !params.target || !params.assessmentName.trim()) {
    return {
      kind: 'incomplete',
      label: 'Incomplete',
      detail: 'Select an engagement, target, and provide an assessment name to continue.',
      hasActiveAuthorization,
      authorizationRevoked,
      engagementIsActive,
      readyToolCount,
      blockedToolCount,
      canCreateAssessment: false,
      canQueueAllSelectedTools: false,
    };
  }

  if (decisionForEngagement && decisionForEngagement.outcome !== 'allow') {
    return {
      kind: 'blocked',
      label:
        decisionForEngagement.outcome === 'deny' ? 'Blocked by Policy' : 'Policy Indeterminate',
      detail: decisionForEngagement.explanation,
      hasActiveAuthorization,
      authorizationRevoked,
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
        : authorizationRevoked
          ? 'The authorization record was revoked. Record a new active authorization before Checkpoint A can verify it.'
          : 'Record an active authorization window covering today before Checkpoint A can verify it.',
      hasActiveAuthorization,
      authorizationRevoked,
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
      authorizationRevoked,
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
      authorizationRevoked,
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
    authorizationRevoked,
    engagementIsActive,
    readyToolCount,
    blockedToolCount,
    canCreateAssessment: true,
    canQueueAllSelectedTools: true,
  };
}
