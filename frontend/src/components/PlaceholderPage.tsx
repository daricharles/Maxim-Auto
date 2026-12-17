import { Box, Card, CardContent, Typography } from '@mui/material';
import type { ReactNode } from 'react';
import { PageHeader } from './PageHeader';
import { StatusBadge } from './StatusBadge';

export interface PlaceholderPageProps {
  eyebrow: string;
  title: string;
  description: string;
  plannedPhase: string;
  icon: ReactNode;
  details: string;
}

export function PlaceholderPage({
  eyebrow,
  title,
  description,
  plannedPhase,
  icon,
  details,
}: PlaceholderPageProps) {
  return (
    <Box>
      <PageHeader eyebrow={eyebrow} title={title} description={description} />
      <Card>
        <CardContent
          sx={{
            py: '48px',
            px: '24px',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            textAlign: 'center',
            gap: '12px',
          }}
        >
          <Box
            sx={{
              width: 48,
              height: 48,
              borderRadius: '8px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              backgroundColor: 'action.hover',
              color: 'text.secondary',
              '& svg': { width: 24, height: 24 },
            }}
          >
            {icon}
          </Box>
          <StatusBadge label={`Planned — ${plannedPhase}`} tint="slate" />
          <Typography variant="h6" sx={{ mt: '4px' }}>
            {title} is not implemented yet
          </Typography>
          <Typography variant="body2" sx={{ maxWidth: 520, color: 'text.secondary' }}>
            {details}
          </Typography>
        </CardContent>
      </Card>
    </Box>
  );
}
