import type { OverviewSummaryMetric, PreviewActivityItem } from '../types/overview';

/**
 * Static preview data for Phase 2B layout verification only.
 *
 * Does NOT represent live security assessments, discovered targets, or real
 * vulnerability findings. Backend integration begins in subsequent phases.
 */
export const MOCK_OVERVIEW_METRICS: readonly OverviewSummaryMetric[] = [
  {
    id: 'assessments',
    eyebrow: 'Assessments',
    title: 'Active & Scheduled Runs',
    value: '0',
    subtitle: 'Orchestration engine will connect in a later phase (preview placeholder).',
    badgeLabel: 'Preview',
    badgeTint: 'slate',
  },
  {
    id: 'findings',
    eyebrow: 'Findings',
    title: 'Normalized Issues',
    value: '0',
    subtitle: 'No real security scans have been executed yet (sample baseline).',
    badgeLabel: 'No Scans Yet',
    badgeTint: 'indigo',
  },
  {
    id: 'targets',
    eyebrow: 'Targets',
    title: 'Authorized Scope Items',
    value: '0',
    subtitle: 'Configure explicit authorization and scope before running assessments.',
    badgeLabel: 'Policy Pending',
    badgeTint: 'amber',
  },
];

export const MOCK_RECENT_ACTIVITY: readonly PreviewActivityItem[] = [
  {
    id: 'preview-1',
    timestamp: 'Sample — 09:00 UTC',
    category: 'Workspace',
    summary: 'CyberSentinelAI desktop shell initialized with Crystalline design system.',
    actor: 'Local Desktop',
    statusLabel: 'Preview',
    statusTint: 'mint',
  },
  {
    id: 'preview-2',
    timestamp: 'Sample — 09:02 UTC',
    category: 'Policy Engine',
    summary: 'Default-deny engagement authorization rules awaiting Phase 3 implementation.',
    actor: 'System',
    statusLabel: 'Not Connected',
    statusTint: 'slate',
  },
  {
    id: 'preview-3',
    timestamp: 'Sample — 09:05 UTC',
    category: 'Runtime',
    summary: 'Isolated Docker tool execution and LLM providers remain disabled in this stage.',
    actor: 'System',
    statusLabel: 'Disabled',
    statusTint: 'locked',
  },
];
