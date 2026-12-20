import { Box, useMediaQuery } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { useCallback, useState, type ReactNode } from 'react';
import { useAppTheme } from '../../theme/ThemeProvider';
import { ExecutionControlBanner } from '../../components/ExecutionControl';
import { useExecutionControl } from '../../hooks/useExecutionControl';
import type { NavRouteKey, NavSection } from '../../types/navigation';
import { Footer } from './Footer';
import { Header } from './Header';
import { MainContent } from './MainContent';
import { Sidebar, type SidebarRenderLinkProps } from './Sidebar';

export interface CrystallineShellProps {
  sections: readonly NavSection[];
  activeKey: NavRouteKey;
  renderLink: (props: SidebarRenderLinkProps) => ReactNode;
  children: ReactNode;
}

export function CrystallineShell({
  sections,
  activeKey,
  renderLink,
  children,
}: CrystallineShellProps) {
  const theme = useTheme();
  const { mode, toggleMode } = useAppTheme();
  const isDesktop = useMediaQuery(theme.breakpoints.up('md'), { noSsr: true });
  const [mobileOpen, setMobileOpen] = useState(false);
  const control = useExecutionControl();

  const handleCloseMobile = useCallback(() => {
    setMobileOpen(false);
  }, []);

  const handleToggleMobile = useCallback(() => {
    setMobileOpen((prev) => !prev);
  }, []);

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      <Sidebar
        isDesktop={isDesktop}
        mobileOpen={mobileOpen}
        onClose={handleCloseMobile}
        sections={sections}
        activeKey={activeKey}
        renderLink={renderLink}
      />

      <Box
        sx={{
          flex: 1,
          display: 'flex',
          flexDirection: 'column',
          minHeight: '100vh',
          minWidth: 0,
          isolation: 'isolate',
        }}
      >
        <Header
          mode={mode}
          mobileOpen={mobileOpen}
          onMenuToggle={handleToggleMobile}
          onThemeToggle={toggleMode}
          control={control}
        />
        <ExecutionControlBanner control={control} />
        <MainContent>{children}</MainContent>
        <Footer />
      </Box>
    </Box>
  );
}
