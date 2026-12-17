import { Box, Drawer, List, ListItem, Typography } from '@mui/material';
import { styled, useTheme } from '@mui/material/styles';
import type { ReactNode } from 'react';
import { IconShieldSentinel } from '../../components/Icons';
import type { NavRouteKey, NavSection } from '../../types/navigation';

export const SIDEBAR_ID = 'cybersentinel-sidebar';

const StyledDrawer = styled(Drawer)(({ theme }) => ({
  '& .MuiDrawer-paper': {
    width: theme.palette.sidebar.width,
    boxSizing: 'border-box',
    backgroundColor: theme.palette.sidebar.background,
    backgroundImage: 'none',
    borderRight: `1px solid ${theme.palette.sidebar.divider}`,
    display: 'flex',
    flexDirection: 'column',
    '&::-webkit-scrollbar': {
      width: '4px',
    },
    '&::-webkit-scrollbar-thumb': {
      backgroundColor: theme.palette.sidebar.scrollbarThumb,
      borderRadius: '4px',
    },
  },
}));

const BrandRow = styled(Box)({
  display: 'flex',
  alignItems: 'center',
  gap: '12px',
  padding: '24px',
});

const BrandTile = styled(Box)(({ theme }) => ({
  width: 36,
  height: 36,
  borderRadius: '4px',
  backgroundColor: theme.palette.background.paper,
  border: `1px solid ${theme.palette.sidebar.divider}`,
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  flexShrink: 0,
  color: theme.palette.sidebar.app,
  '& svg': {
    width: 20,
    height: 20,
  },
}));

const BrandTitle = styled(Typography)(({ theme }) => ({
  fontSize: 17,
  fontWeight: 900,
  lineHeight: 1.25,
  letterSpacing: '-0.45px',
  color: theme.palette.sidebar.textActive,
}));

const BrandSubtitle = styled(Typography)(({ theme }) => ({
  fontSize: 10,
  fontWeight: 700,
  lineHeight: 1.4,
  letterSpacing: '2px',
  textTransform: 'uppercase',
  color: theme.palette.sidebar.textSection,
}));

const NavScroll = styled(Box)({
  flex: 1,
  overflowY: 'auto',
  paddingBottom: '24px',
});

const SectionLabel = styled(Typography)(({ theme }) => ({
  padding: '24px 24px 16px',
  color: theme.palette.sidebar.textSection,
}));

const NavItemSurface = styled(Box, {
  shouldForwardProp: (prop) => prop !== '$active',
})<{ $active: boolean }>(({ theme, $active }) => ({
  display: 'flex',
  alignItems: 'center',
  gap: '12px',
  padding: '12px 24px',
  fontSize: 14,
  fontWeight: $active ? 600 : 500,
  color: $active ? theme.palette.sidebar.textActive : theme.palette.sidebar.textInactive,
  backgroundColor: $active ? theme.palette.sidebar.activeBackground : 'transparent',
  borderLeft: `4px solid ${$active ? theme.palette.sidebar.page : 'transparent'}`,
  transition: 'all 0.15s ease',
  textDecoration: 'none',
  width: '100%',
  '&:hover': {
    backgroundColor: $active
      ? theme.palette.sidebar.activeBackground
      : theme.palette.sidebar.hoverBackground,
    color: theme.palette.sidebar.textActive,
    textDecoration: 'none',
  },
  '& svg': {
    width: 20,
    height: 20,
    flexShrink: 0,
    color: $active ? theme.palette.sidebar.iconActive : theme.palette.sidebar.iconInactive,
  },
}));

export interface SidebarRenderLinkProps {
  href: string;
  children: ReactNode;
  onNavigate: () => void;
  ariaCurrent?: 'page';
}

export interface SidebarProps {
  isDesktop: boolean;
  mobileOpen: boolean;
  onClose: () => void;
  sections: readonly NavSection[];
  activeKey: NavRouteKey;
  renderLink: (props: SidebarRenderLinkProps) => ReactNode;
}

export function Sidebar({
  isDesktop,
  mobileOpen,
  onClose,
  sections,
  activeKey,
  renderLink,
}: SidebarProps) {
  const theme = useTheme();

  const content = (
    <Box
      id={SIDEBAR_ID}
      component="nav"
      aria-label="Primary navigation"
      sx={{ display: 'flex', flexDirection: 'column', height: '100%' }}
    >
      <BrandRow>
        <BrandTile aria-hidden="true">
          <IconShieldSentinel />
        </BrandTile>
        <Box sx={{ minWidth: 0 }}>
          <BrandTitle as="div">CyberSentinelAI</BrandTitle>
          <BrandSubtitle as="div">Security Platform</BrandSubtitle>
        </Box>
      </BrandRow>

      <NavScroll>
        {sections.map((section) => (
          <Box key={section.label}>
            <SectionLabel variant="overline">{section.label}</SectionLabel>
            <List disablePadding>
              {section.items.map((item) => {
                const isActive = item.key === activeKey;
                return (
                  <ListItem key={item.key} disablePadding>
                    {renderLink({
                      href: item.href,
                      onNavigate: onClose,
                      ariaCurrent: isActive ? 'page' : undefined,
                      children: (
                        <NavItemSurface $active={isActive}>
                          {item.icon}
                          <span>{item.label}</span>
                        </NavItemSurface>
                      ),
                    })}
                  </ListItem>
                );
              })}
            </List>
          </Box>
        ))}
      </NavScroll>
    </Box>
  );

  return (
    <StyledDrawer
      variant={isDesktop ? 'permanent' : 'temporary'}
      open={isDesktop ? true : mobileOpen}
      onClose={onClose}
      ModalProps={{ keepMounted: true }}
      sx={{
        width: isDesktop ? theme.palette.sidebar.width : 0,
        flexShrink: 0,
      }}
    >
      {content}
    </StyledDrawer>
  );
}
