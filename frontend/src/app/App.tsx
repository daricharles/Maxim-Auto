import { useCallback, useEffect, useRef } from 'react';
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { BackendHealthProvider, useBackendHealth } from '../hooks/useBackendHealth';
import { ActivityLogPage } from '../pages/ActivityLogPage';
import { AssessmentsPage } from '../pages/AssessmentsPage';
import { ComparisonPage } from '../pages/ComparisonPage';
import { EngagementsTargetsPage } from '../pages/EngagementsTargetsPage';
import { NewAssessmentPage } from '../pages/NewAssessmentPage';
import { OverviewPage } from '../pages/OverviewPage';
import { ResultsPage } from '../pages/ResultsPage';
import { SettingsPage } from '../pages/SettingsPage';
import { ToolLibraryPage } from '../pages/ToolLibraryPage';
import { AppThemeProvider, useAppTheme } from '../theme/ThemeProvider';
import { tauriThemePersistenceAdapter } from '../theme/themePersistence';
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
        <Route path="/new-assessment" element={<NewAssessmentPage />} />
        <Route path="/assessments" element={<AssessmentsPage />} />
        <Route path="/tools" element={<ToolLibraryPage />} />
        <Route path="/targets" element={<EngagementsTargetsPage />} />
        <Route path="/targets/:engagementId" element={<EngagementsTargetsPage />} />
        <Route path="/findings" element={<ResultsPage view="findings" />} />
        <Route path="/reports" element={<ResultsPage view="reports" />} />
        <Route path="/compare" element={<ComparisonPage />} />
        <Route path="/activity-log" element={<ActivityLogPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </CrystallineShell>
  );
}

/**
 * Connects backend readiness transitions to theme persistence recovery without
 * coupling `AppThemeProvider` directly to `BackendHealthProvider`.
 */
export function ThemeBackendSyncBridge() {
  const { health } = useBackendHealth();
  const { notifyBackendReady } = useAppTheme();
  const previousStateRef = useRef(health.state);

  useEffect(() => {
    const previous = previousStateRef.current;
    previousStateRef.current = health.state;
    if (health.state === 'ready' && previous !== 'ready') {
      notifyBackendReady();
    }
  }, [health.state, notifyBackendReady]);

  return null;
}

export function App() {
  return (
    <AppThemeProvider persistenceAdapter={tauriThemePersistenceAdapter}>
      <BackendHealthProvider>
        <ThemeBackendSyncBridge />
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </BackendHealthProvider>
    </AppThemeProvider>
  );
}
