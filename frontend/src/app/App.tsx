import { useCallback } from 'react';
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { OverviewPage } from '../pages/OverviewPage';
import {
  ActivityLogPage,
  AssessmentsPage,
  FindingsPage,
  ReportsPage,
  SettingsPage,
  TargetsPage,
} from '../pages/SectionPlaceholderPages';
import { AppThemeProvider } from '../theme/ThemeProvider';
import { NAVIGATION_SECTIONS, resolveActiveNavKey } from './routes';
import { CrystallineShell } from './shell/CrystallineShell';
import type { SidebarRenderLinkProps } from './shell/Sidebar';

export function AppRoutes() {
  const location = useLocation();
  const activeKey = resolveActiveNavKey(location.pathname);

  const renderLink = useCallback(
    ({ href, children, onNavigate, ariaCurrent }: SidebarRenderLinkProps) => (
      <Link
        to={href}
        onClick={onNavigate}
        aria-current={ariaCurrent}
        style={{ width: '100%', textDecoration: 'none' }}
      >
        {children}
      </Link>
    ),
    [],
  );

  return (
    <CrystallineShell
      sections={NAVIGATION_SECTIONS}
      activeKey={activeKey}
      renderLink={renderLink}
    >
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/assessments" element={<AssessmentsPage />} />
        <Route path="/targets" element={<TargetsPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/activity-log" element={<ActivityLogPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </CrystallineShell>
  );
}

export function App() {
  return (
    <AppThemeProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AppThemeProvider>
  );
}
