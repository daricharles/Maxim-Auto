import { describe, expect, it } from 'vitest';
import {
  compareFindings,
  comparisonCaveats,
  durationSeconds,
  severityCounts,
} from '../lib/comparisonModel';
import type { ExecutionDto, FindingDto, FindingSeverity } from '../types/ipc';

function finding(key: string, severity: FindingSeverity, title = key): FindingDto {
  return {
    id: `id-${key}-${severity}`,
    stableKey: key,
    executionId: 'e',
    assessmentId: 'a',
    engagementId: 'g',
    targetId: 't',
    scannerId: 's',
    scannerVersion: '1',
    title,
    description: '',
    severity,
    affectedAsset: 'x',
    isSimulated: true,
    evidenceId: null,
    metadata: {},
    createdAt: '',
  };
}

function exec(over: Partial<ExecutionDto> = {}): ExecutionDto {
  return {
    id: 'e1',
    targetId: 't1',
    toolId: 'mock-scanner',
    toolVersion: '1.0.0',
    status: 'completed',
    startedAt: '2026-12-24T10:00:00Z',
    finishedAt: '2026-12-24T10:00:42Z',
    ...over,
  } as ExecutionDto;
}

describe('compareFindings', () => {
  it('splits added, removed, changed and unchanged by stable key', () => {
    const base = [finding('a', 'high'), finding('b', 'low'), finding('c', 'medium')];
    const next = [finding('b', 'low'), finding('c', 'critical'), finding('d', 'info')];
    const r = compareFindings(base, next);
    expect(r.added.map((f) => f.stableKey)).toEqual(['d']);
    expect(r.removed.map((f) => f.stableKey)).toEqual(['a']);
    expect(r.unchanged.map((f) => f.stableKey)).toEqual(['b']);
    expect(r.changed).toHaveLength(1);
    expect(r.changed[0]).toMatchObject({ stableKey: 'c', direction: 'worse' });
  });

  it('reports a lower severity as better', () => {
    const r = compareFindings([finding('a', 'critical')], [finding('a', 'low')]);
    expect(r.changed[0]?.direction).toBe('better');
  });

  it('keeps the most severe copy when a key repeats within one side', () => {
    const r = compareFindings([], [finding('a', 'low'), finding('a', 'high')]);
    expect(r.added).toHaveLength(1);
    expect(r.added[0]?.severity).toBe('high');
  });

  it('sorts by severity then title and handles empty sides', () => {
    const r = compareFindings([], [finding('x', 'low', 'b'), finding('y', 'high', 'z'), finding('w', 'low', 'a')]);
    expect(r.added.map((f) => f.title)).toEqual(['z', 'a', 'b']);
    expect(compareFindings([], [])).toEqual({ added: [], removed: [], changed: [], unchanged: [] });
  });
});

describe('severityCounts and durationSeconds', () => {
  it('counts every severity, including zeros', () => {
    expect(severityCounts([finding('a', 'high'), finding('b', 'high'), finding('c', 'info')])).toEqual({
      critical: 0,
      high: 2,
      medium: 0,
      low: 0,
      info: 1,
    });
  });

  it('derives a duration only from real timestamps', () => {
    expect(durationSeconds(exec())).toBe(42);
    expect(durationSeconds(exec({ finishedAt: null }))).toBeNull();
    expect(durationSeconds(exec({ finishedAt: '2026-12-24T09:00:00Z' }))).toBeNull();
  });
});

describe('comparisonCaveats', () => {
  it('is empty for two completed attempts on the same target and tool', () => {
    expect(comparisonCaveats(exec({ id: 'a' }), exec({ id: 'b' }), false)).toEqual([]);
  });

  it('flags every reason the diff may mislead', () => {
    const caveats = comparisonCaveats(
      exec({ id: 'a', status: 'failed' }),
      exec({ id: 'a', status: 'cancelled', targetId: 't2', toolVersion: '2.0.0' }),
      true,
    );
    expect(caveats).toEqual([
      'same_attempt',
      'different_target',
      'baseline_incomplete',
      'other_incomplete',
      'different_tool',
      'truncated',
    ]);
  });
});
