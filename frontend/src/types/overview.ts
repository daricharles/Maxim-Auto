import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';

export interface OverviewSummaryMetric {
  id: string;
  eyebrow: string;
  title: string;
  value: string;
  subtitle: string;
  badgeLabel: string;
  badgeTint: CrystallineTint;
}

export interface PreviewActivityItem {
  id: string;
  timestamp: string;
  category: string;
  summary: string;
  actor: string;
  statusLabel: string;
  statusTint: CrystallineTint;
}
