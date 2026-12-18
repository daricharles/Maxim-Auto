import { MAX_ENGAGEMENT_PAGE_LIMIT, type EngagementsIpcClient } from './engagementsIpc';
import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';
import type {
  AssessmentDto,
  AssessmentStatus,
  EngagementDto,
  IpcError,
  PolicyOutcome,
  TargetDto,
} from '../types/ipc';

export const ASSESSMENT_STATUS_OPTIONS: readonly AssessmentStatus[] = [
  'policy_verified',
  'policy_denied',
  'policy_indeterminate',
  'cancelled',
];

/**
 * Bounded safety ceiling on sequential selector pagination requests.
 * 10 pages * 100 items/page = 1,000 items max, preventing unbounded loops
 * while surfacing an explicit operator notice if more records exist.
 */
export const MAX_SELECTOR_PAGES = 10;

export type BoundedCollectionResult<T> =
  | { ok: true; items: T[]; total: number; truncated: boolean }
  | { ok: false; error: IpcError };

export async function loadAllEngagementsBounded(
  client: EngagementsIpcClient,
  isCancelled: () => boolean = () => false,
  maxPages: number = MAX_SELECTOR_PAGES,
): Promise<BoundedCollectionResult<EngagementDto>> {
  const seen = new Set<string>();
  const collected: EngagementDto[] = [];
  let offset = 0;
  let total = 0;

  for (let page = 0; page < maxPages; page += 1) {
    if (isCancelled()) {
      return { ok: true, items: collected, total, truncated: false };
    }
    const res = await client.listEngagements({
      limit: MAX_ENGAGEMENT_PAGE_LIMIT,
      offset,
    });
    if (isCancelled()) {
      return { ok: true, items: collected, total, truncated: false };
    }
    if (!res.ok) {
      return { ok: false, error: res.error };
    }
    total = res.data.total;
    for (const item of res.data.items) {
      if (!seen.has(item.id)) {
        seen.add(item.id);
        collected.push(item);
      }
    }
    offset += res.data.items.length;
    if (
      res.data.items.length === 0 ||
      res.data.items.length < MAX_ENGAGEMENT_PAGE_LIMIT ||
      collected.length >= total
    ) {
      break;
    }
  }

  return {
    ok: true,
    items: collected,
    total,
    truncated: collected.length < total,
  };
}

export async function loadAllTargetsBounded(
  client: EngagementsIpcClient,
  engagementId: string,
  isCancelled: () => boolean = () => false,
  maxPages: number = MAX_SELECTOR_PAGES,
): Promise<BoundedCollectionResult<TargetDto>> {
  const seen = new Set<string>();
  const collected: TargetDto[] = [];
  let offset = 0;
  let total = 0;

  for (let page = 0; page < maxPages; page += 1) {
    if (isCancelled()) {
      return { ok: true, items: collected, total, truncated: false };
    }
    const res = await client.listTargets({
      engagementId,
      limit: MAX_ENGAGEMENT_PAGE_LIMIT,
      offset,
    });
    if (isCancelled()) {
      return { ok: true, items: collected, total, truncated: false };
    }
    if (!res.ok) {
      return { ok: false, error: res.error };
    }
    total = res.data.total;
    for (const item of res.data.items) {
      if (!seen.has(item.id)) {
        seen.add(item.id);
        collected.push(item);
      }
    }
    offset += res.data.items.length;
    if (
      res.data.items.length === 0 ||
      res.data.items.length < MAX_ENGAGEMENT_PAGE_LIMIT ||
      collected.length >= total
    ) {
      break;
    }
  }

  return {
    ok: true,
    items: collected,
    total,
    truncated: collected.length < total,
  };
}

export interface AssessmentStatusPresentation {
  label: string;
  shortLabel: string;
  tint: CrystallineTint;
  description: string;
}

export function getAssessmentStatusPresentation(
  status: AssessmentStatus,
): AssessmentStatusPresentation {
  switch (status) {
    case 'policy_verified':
      return {
        label: 'Policy Verified (Not Executing)',
        shortLabel: 'Policy Verified',
        tint: 'indigo',
        description:
          'Checkpoint A policy validation succeeded. Assessment execution is not enabled yet and no scan has run.',
      };
    case 'policy_denied':
      return {
        label: 'Policy Denied',
        shortLabel: 'Policy Denied',
        tint: 'red',
        description:
          'Checkpoint A policy validation denied this assessment request. Execution is prohibited.',
      };
    case 'policy_indeterminate':
      return {
        label: 'Policy Indeterminate',
        shortLabel: 'Policy Indeterminate',
        tint: 'amber',
        description:
          'Checkpoint A could not deterministically verify policy or DNS eligibility. Execution is prohibited.',
      };
    case 'cancelled':
      return {
        label: 'Cancelled',
        shortLabel: 'Cancelled',
        tint: 'slate',
        description: 'This assessment was explicitly cancelled by an operator before execution.',
      };
  }
}

export interface PolicyOutcomePresentation {
  label: string;
  tint: CrystallineTint;
}

export function getPolicyOutcomePresentation(outcome: PolicyOutcome): PolicyOutcomePresentation {
  switch (outcome) {
    case 'allow':
      return { label: 'ALLOW', tint: 'mint' };
    case 'deny':
      return { label: 'DENY', tint: 'red' };
    case 'indeterminate':
      return { label: 'INDETERMINATE', tint: 'amber' };
  }
}

export function isAssessmentCancellable(status: AssessmentStatus): boolean {
  return status === 'policy_verified';
}

export interface AssessmentCreationFeedback {
  severity: 'success' | 'warning' | 'info';
  title: string;
  detail: string;
}

export function getCreationFeedback(assessment: AssessmentDto): AssessmentCreationFeedback {
  switch (assessment.status) {
    case 'policy_verified':
      return {
        severity: 'success',
        title: `Assessment "${assessment.name}" recorded — Policy Verified (not executing)`,
        detail:
          'Checkpoint A returned ALLOW and persisted a policy snapshot. Security tool execution is not enabled in this phase; no scan has started.',
      };
    case 'policy_denied':
      return {
        severity: 'warning',
        title: `Assessment "${assessment.name}" recorded — Policy Denied`,
        detail:
          'Checkpoint A returned DENY. The assessment record and policy reason codes were persisted for auditability, and execution is prohibited.',
      };
    case 'policy_indeterminate':
      return {
        severity: 'warning',
        title: `Assessment "${assessment.name}" recorded — Policy Indeterminate`,
        detail:
          'Checkpoint A returned INDETERMINATE and failed closed. Inspect the assessment details for the recorded policy reason codes.',
      };
    case 'cancelled':
      return {
        severity: 'info',
        title: `Assessment "${assessment.name}" recorded — Cancelled`,
        detail: 'The assessment record is in cancelled state.',
      };
  }
}
