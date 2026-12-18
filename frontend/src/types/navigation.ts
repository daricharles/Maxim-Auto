import type { ReactNode } from 'react';

export type NavRouteKey =
  | 'overview'
  | 'new-assessment'
  | 'assessments'
  | 'tool-library'
  | 'reports'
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
