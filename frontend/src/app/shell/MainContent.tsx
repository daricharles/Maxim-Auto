import { Box } from '@mui/material';
import { styled } from '@mui/material/styles';
import type { ReactNode } from 'react';

const StyledMain = styled(Box)(({ theme }) => ({
  flex: 1,
  width: '100%',
  maxWidth: 1280,
  padding: '40px',
  [theme.breakpoints.down('sm')]: {
    padding: '24px 16px',
  },
}));

export interface MainContentProps {
  children: ReactNode;
}

export function MainContent({ children }: MainContentProps) {
  return (
    <StyledMain as="main" id="main-content" tabIndex={-1}>
      {children}
    </StyledMain>
  );
}
