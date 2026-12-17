import type { ReactNode } from 'react';

export type NavRouteKey =
  | 'overview'
  | 'assessments'
  | 'targets'
  | 'findings'
  | 'reports'
  | 'activity-log'
  | 'settings';

export interface NavItem {
  key: NavRouteKey;
  label: string;
  href: string;
  icon: ReactNode;
}

export interface NavSection {
  label: string;
  items: readonly NavItem[];
}
