import { Box, Typography } from '@mui/material';
import { styled } from '@mui/material/styles';

const StyledFooter = styled(Box)(({ theme }) => ({
  minHeight: 55,
  backgroundColor: theme.palette.sidebar.background,
  borderTop: `1px solid ${theme.palette.divider}`,
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'space-between',
  flexWrap: 'wrap',
  gap: '8px',
  padding: '12px 40px',
  [theme.breakpoints.down('sm')]: {
    padding: '12px 16px',
  },
}));

export function Footer() {
  return (
    <StyledFooter as="footer">
      <Typography sx={{ fontSize: 13, color: 'text.secondary' }}>
        CyberSentinelAI — Local-First Security Assessment Platform
      </Typography>
      <Typography sx={{ fontSize: 12, color: 'text.disabled' }}>
        Desktop Foundation v0.1.0
      </Typography>
    </StyledFooter>
  );
}
