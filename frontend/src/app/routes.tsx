import {
  IconAlertTriangle,
  IconBook,
  IconClipboardText,
  IconFileText,
  IconLayoutDashboard,
  IconSettings,
  IconTargetScope,
} from '../components/Icons';
import type { NavRouteKey, NavSection } from '../types/navigation';

export const NAVIGATION_SECTIONS: readonly NavSection[] = [
  {
    label: 'Navigation',
    items: [
      { key: 'overview', label: 'Overview', href: '/', icon: <IconLayoutDashboard /> },
      { key: 'assessments', label: 'Assessments', href: '/assessments', icon: <IconClipboardText /> },
      { key: 'targets', label: 'Targets', href: '/targets', icon: <IconTargetScope /> },
      { key: 'findings', label: 'Findings', href: '/findings', icon: <IconAlertTriangle /> },
      { key: 'reports', label: 'Reports', href: '/reports', icon: <IconFileText /> },
      { key: 'activity-log', label: 'Activity Log', href: '/activity-log', icon: <IconBook /> },
      { key: 'settings', label: 'Settings', href: '/settings', icon: <IconSettings /> },
    ],
  },
];

export function resolveActiveNavKey(pathname: string): NavRouteKey {
  if (pathname.startsWith('/assessments')) return 'assessments';
  if (pathname.startsWith('/targets')) return 'targets';
  if (pathname.startsWith('/findings')) return 'findings';
  if (pathname.startsWith('/reports')) return 'reports';
  if (pathname.startsWith('/activity-log')) return 'activity-log';
  if (pathname.startsWith('/settings')) return 'settings';
  return 'overview';
}
