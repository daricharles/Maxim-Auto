import { Box, Card, CardContent, Typography } from '@mui/material';
import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';
import { StatusBadge } from './StatusBadge';

export interface StatCardProps {
  eyebrow: string;
  title: string;
  value: string;
  subtitle: string;
  badgeLabel: string;
  badgeTint: CrystallineTint;
}

export function StatCard({
  eyebrow,
  title,
  value,
  subtitle,
  badgeLabel,
  badgeTint,
}: StatCardProps) {
  return (
    <Card sx={{ height: '100%' }}>
      <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '12px', height: '100%' }}>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
          <Typography variant="eyebrow" sx={{ mb: 0 }}>
            {eyebrow}
          </Typography>
          <StatusBadge label={badgeLabel} tint={badgeTint} size="small" />
        </Box>
        <Typography
          component="div"
          sx={{
            fontSize: 32,
            fontWeight: 900,
            letterSpacing: '-0.8px',
            lineHeight: 1.1,
            color: 'text.primary',
          }}
        >
          {value}
        </Typography>
        <Box>
          <Typography variant="subtitle2" sx={{ mb: '4px' }}>
            {title}
          </Typography>
          <Typography variant="caption" sx={{ display: 'block', lineHeight: 1.45 }}>
            {subtitle}
          </Typography>
        </Box>
      </CardContent>
    </Card>
  );
}
