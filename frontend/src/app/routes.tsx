import {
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
      {
        key: 'new-assessment',
        label: 'New Assessment',
        href: '/new-assessment',
        icon: <IconTargetScope />,
      },
      {
        key: 'assessments',
        label: 'Assessments',
        href: '/assessments',
        icon: <IconClipboardText />,
      },
      {
        key: 'tool-library',
        label: 'Tool Library',
        href: '/tools',
        icon: <IconBook />,
      },
      { key: 'reports', label: 'Reports', href: '/reports', icon: <IconFileText /> },
      { key: 'settings', label: 'Settings', href: '/settings', icon: <IconSettings /> },
    ],
  },
];

export function resolveActiveNavKey(pathname: string): NavRouteKey {
  if (pathname.startsWith('/new-assessment')) return 'new-assessment';
  if (pathname.startsWith('/assessments') || pathname.startsWith('/targets')) return 'assessments';
  if (pathname.startsWith('/tools')) return 'tool-library';
  if (pathname.startsWith('/reports') ||
    pathname.startsWith('/findings') ||
    pathname.startsWith('/compare')) return 'reports';
  if (pathname.startsWith('/settings') || pathname.startsWith('/activity-log')) return 'settings';
  return 'overview';
}
