import { Avatar, Box, IconButton, Tooltip, Typography } from '@mui/material';
import { styled } from '@mui/material/styles';
import { EmergencyStopButton } from '../../components/ExecutionControl';
import type { ExecutionControl } from '../../hooks/useExecutionControl';
import { BackendStatusIndicator } from '../../components/BackendStatusIndicator';
import { IconMenu2, IconMoon, IconSun } from '../../components/Icons';
import type { ThemeMode } from '../../theme/themePersistence';
import { SIDEBAR_ID } from './Sidebar';

/**
 * 64px sticky glass header built from styled(Box) — never MUI AppBar.
 * Includes the mandatory @supports fallback for non-backdrop-filter engines.
 */
const StyledHeader = styled(Box)(({ theme }) => ({
  height: theme.palette.header.height,
  position: 'sticky',
  top: 0,
  zIndex: 90,
  backgroundColor: theme.palette.header.background,
  backdropFilter: theme.palette.header.blur,
  WebkitBackdropFilter: theme.palette.header.blur,
  borderBottom: `1px solid ${theme.palette.header.border}`,
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'space-between',
  padding: '0 40px',
  [theme.breakpoints.down('md')]: {
    padding: '0 16px',
  },
  '@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px)))': {
    backgroundColor: theme.palette.header.backgroundOpaque,
  },
}));

const HamburgerButton = styled(IconButton)(({ theme }) => ({
  width: 36,
  height: 36,
  borderRadius: '8px',
  border: `1px solid ${theme.palette.divider}`,
  backgroundColor: theme.palette.sidebar.background,
  '& svg': {
    width: 20,
    height: 20,
  },
}));

const ThemeToggleButton = styled(IconButton)(({ theme }) => ({
  width: 32,
  height: 32,
  borderRadius: '8px',
  border: `1px solid ${theme.palette.divider}`,
  backgroundColor: theme.palette.sidebar.background,
  '& svg': {
    width: 16,
    height: 16,
  },
}));

const WorkspaceChip = styled(Box)({
  display: 'flex',
  alignItems: 'center',
  gap: '10px',
});

export interface HeaderProps {
  mode: ThemeMode;
  mobileOpen: boolean;
  onMenuToggle: () => void;
  onThemeToggle: () => void;
  control: ExecutionControl;
}

export function Header({ mode, mobileOpen, onMenuToggle, onThemeToggle, control }: HeaderProps) {
  const nextThemeLabel = mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';

  return (
    <StyledHeader as="header">
      <Box sx={{ display: 'flex', alignItems: 'center' }}>
        <HamburgerButton
          aria-label="Open navigation menu"
          aria-controls={SIDEBAR_ID}
          aria-expanded={mobileOpen}
          onClick={onMenuToggle}
          sx={{ display: { xs: 'inline-flex', md: 'none' } }}
        >
          <IconMenu2 />
        </HamburgerButton>
      </Box>

      <Box sx={{ display: 'flex', alignItems: 'center', gap: { xs: '10px', sm: '16px' }, minWidth: 0 }}>
        <BackendStatusIndicator />
        <EmergencyStopButton control={control} />

        <Tooltip title={nextThemeLabel}>
          <ThemeToggleButton
            id="theme-toggle"
            aria-label={nextThemeLabel}
            onClick={onThemeToggle}
          >
            {mode === 'dark' ? <IconSun /> : <IconMoon />}
          </ThemeToggleButton>
        </Tooltip>

        <WorkspaceChip>
          <Avatar aria-hidden="true">CS</Avatar>
          <Box sx={{ display: { xs: 'none', sm: 'flex' }, flexDirection: 'column', lineHeight: 1.2 }}>
            <Typography component="span" sx={{ fontSize: 13, fontWeight: 600, color: 'text.primary' }}>
              Local Analyst
            </Typography>
            <Typography component="span" sx={{ fontSize: 11, color: 'text.secondary' }}>
              Desktop Workspace
            </Typography>
          </Box>
        </WorkspaceChip>
      </Box>
    </StyledHeader>
  );
}
