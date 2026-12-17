import { Box, Typography } from '@mui/material';
import type { ReactNode } from 'react';

export interface PageHeaderProps {
  eyebrow?: string;
  title: string;
  description?: string;
  action?: ReactNode;
}

export function PageHeader({ eyebrow, title, description, action }: PageHeaderProps) {
  return (
    <Box
      sx={{
        display: 'flex',
        alignItems: { xs: 'flex-start', sm: 'center' },
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '16px',
        mb: '32px',
      }}
    >
      <Box sx={{ minWidth: 0, flex: '1 1 320px' }}>
        {eyebrow ? <Typography variant="eyebrow">{eyebrow}</Typography> : null}
        <Typography variant="h1">{title}</Typography>
        {description ? (
          <Typography variant="body2" sx={{ mt: '8px', maxWidth: 680 }}>
            {description}
          </Typography>
        ) : null}
      </Box>
      {action ? <Box sx={{ flexShrink: 0 }}>{action}</Box> : null}
    </Box>
  );
}
