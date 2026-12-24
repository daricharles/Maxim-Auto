import type { ExecutionDto, FindingDto, FindingSeverity } from '../types/ipc';
import { listExecutionFindings } from './executionsIpc';

export const SEVERITIES: readonly FindingSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];

const RANK: Record<FindingSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export type SeverityCounts = Record<FindingSeverity, number>;

export function severityCounts(findings: readonly FindingDto[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export interface FindingChange {
  stableKey: string;
  before: FindingDto;
  after: FindingDto;
  direction: 'worse' | 'better';
}

export interface FindingComparison {
  /** In the comparison attempt only. */
  added: FindingDto[];
  /** In the baseline attempt only. */
  removed: FindingDto[];
  /** In both with a different severity. */
  changed: FindingChange[];
  /** In both with the same severity. */
  unchanged: FindingDto[];
}

/** One finding per stable key; if a key repeats, the most severe copy is kept. */
function indexByKey(findings: readonly FindingDto[]): Map<string, FindingDto> {
  const index = new Map<string, FindingDto>();
  for (const f of findings) {
    const existing = index.get(f.stableKey);
    if (!existing || RANK[f.severity] > RANK[existing.severity]) index.set(f.stableKey, f);
  }
  return index;
}

const bySeverityThenTitle = (a: FindingDto, b: FindingDto) =>
  RANK[b.severity] - RANK[a.severity] || a.title.localeCompare(b.title);

export function compareFindings(
  baseline: readonly FindingDto[],
  other: readonly FindingDto[],
): FindingComparison {
  const base = indexByKey(baseline);
  const next = indexByKey(other);
  const result: FindingComparison = { added: [], removed: [], changed: [], unchanged: [] };
  for (const [key, after] of next) {
    const before = base.get(key);
    if (!before) {
      result.added.push(after);
    } else if (before.severity === after.severity) {
      result.unchanged.push(after);
    } else {
      result.changed.push({
        stableKey: key,
        before,
        after,
        direction: RANK[after.severity] > RANK[before.severity] ? 'worse' : 'better',
      });
    }
  }
  for (const [key, before] of base) {
    if (!next.has(key)) result.removed.push(before);
  }
  result.added.sort(bySeverityThenTitle);
  result.removed.sort(bySeverityThenTitle);
  result.unchanged.sort(bySeverityThenTitle);
  result.changed.sort((a, b) => bySeverityThenTitle(a.after, b.after));
  return result;
}

export function durationSeconds(execution: ExecutionDto): number | null {
  if (!execution.startedAt || !execution.finishedAt) return null;
  const ms = Date.parse(execution.finishedAt) - Date.parse(execution.startedAt);
  return Number.isFinite(ms) && ms >= 0 ? Math.round(ms / 1000) : null;
}

export type ComparisonCaveat =
  | 'same_attempt'
  | 'different_target'
  | 'baseline_incomplete'
  | 'other_incomplete'
  | 'different_tool'
  | 'truncated';

/**
 * Reasons the difference may not mean what it appears to. An attempt that did
 * not complete has not finished looking, so "removed" cannot be read as fixed.
 */
export function comparisonCaveats(
  baseline: ExecutionDto,
  other: ExecutionDto,
  truncated: boolean,
): ComparisonCaveat[] {
  const caveats: ComparisonCaveat[] = [];
  if (baseline.id === other.id) caveats.push('same_attempt');
  if (baseline.targetId !== other.targetId) caveats.push('different_target');
  if (baseline.status !== 'completed') caveats.push('baseline_incomplete');
  if (other.status !== 'completed') caveats.push('other_incomplete');
  if (baseline.toolId !== other.toolId || baseline.toolVersion !== other.toolVersion) {
    caveats.push('different_tool');
  }
  if (truncated) caveats.push('truncated');
  return caveats;
}

const PAGE = 200;
const MAX_PAGES = 5;

/** Every finding of one attempt, bounded; `truncated` is set when the bound cut it short. */
export async function loadAttemptFindings(
  executionId: string,
): Promise<{ items: FindingDto[]; truncated: boolean }> {
  const items: FindingDto[] = [];
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const resp = await listExecutionFindings(executionId, PAGE, page * PAGE);
    items.push(...resp.items);
    if (items.length >= resp.total || resp.items.length === 0) {
      return { items, truncated: false };
    }
  }
  return { items, truncated: true };
}
