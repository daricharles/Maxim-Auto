import { Box, Tooltip, Typography } from '@mui/material';
import { useBackendHealth } from '../hooks/useBackendHealth';
import { formatUtcTimestamp } from '../lib/backendHealthModel';
import { StatusBadge } from './StatusBadge';

/**
 * Compact, persistent Crystalline status indicator for the 64px desktop header.
 *
 * Uses explicit text + Crystalline `data-tint` chip and an accessible tooltip
 * detailing both backend availability and database readiness.
 */
export function BackendStatusIndicator() {
  const { health } = useBackendHealth();
  const { presentation, info, lastCheckedAt } = health;

  const ariaLabel = `Backend status: ${presentation.label}. Database: ${presentation.databaseLabel}.`;

  const tooltipContent = (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: '4px', maxWidth: 280 }}>
      <Typography component="div" sx={{ fontSize: 12, fontWeight: 700, color: 'inherit' }}>
        {presentation.label}
      </Typography>
      <Typography component="div" sx={{ fontSize: 11, color: 'inherit', opacity: 0.92 }}>
        {presentation.summary}
      </Typography>
      <Typography component="div" sx={{ fontSize: 11, color: 'inherit', mt: '2px' }}>
        Database: {presentation.databaseLabel}
      </Typography>
      {info ? (
        <Typography component="div" sx={{ fontSize: 11, color: 'inherit' }}>
          Service: {info.service} v{info.version}
        </Typography>
      ) : null}
      <Typography component="div" sx={{ fontSize: 11, color: 'inherit', opacity: 0.85 }}>
        Checked: {formatUtcTimestamp(lastCheckedAt)}
      </Typography>
    </Box>
  );

  return (
    <Tooltip title={tooltipContent} arrow>
      <Box
        component="span"
        role="status"
        aria-live="polite"
        aria-label={ariaLabel}
        data-testid="header-backend-status"
        sx={{
          display: 'inline-flex',
          alignItems: 'center',
          flexShrink: 0,
          whiteSpace: 'nowrap',
        }}
      >
        <StatusBadge
          label={presentation.compactLabel}
          tint={presentation.tint}
          size="small"
        />
      </Box>
    </Tooltip>
  );
}
