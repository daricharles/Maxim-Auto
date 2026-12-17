import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Typography,
} from '@mui/material';
import { useBackendHealth } from '../hooks/useBackendHealth';
import { formatUtcTimestamp } from '../lib/backendHealthModel';
import { IconAlertTriangle, IconInfoCircle } from './Icons';
import { StatusBadge } from './StatusBadge';

/**
 * Live local backend & database readiness card for the Overview dashboard.
 *
 * Displays backend availability separately from database readiness, handles
 * initial loading and sanitized error states cleanly, and never displays stale
 * readiness as current success.
 */
export function BackendHealthCard() {
  const { health, refresh } = useBackendHealth();
  const {
    isInitialLoading,
    isRefreshing,
    state,
    info,
    lastCheckedAt,
    lastVerifiedReadyAt,
    presentation,
  } = health;

  const alertSeverity =
    state === 'exitedUnexpectedly' || state === 'unavailable'
      ? 'error'
      : state === 'notReady' || state === 'shuttingDown'
        ? 'warning'
        : 'info';

  return (
    <Card sx={{ mb: '24px' }} data-testid="overview-backend-health-card">
      <CardHeader
        title="Local Backend Status"
        subheader="Live process availability and database readiness via secure Rust IPC"
        sx={{
          flexDirection: { xs: 'column', sm: 'row' },
          alignItems: { xs: 'flex-start', sm: 'center' },
          gap: '12px',
          '& .MuiCardHeader-action': {
            m: 0,
            alignSelf: { xs: 'flex-start', sm: 'center' },
          },
        }}
        action={
          <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <StatusBadge label={presentation.label} tint={presentation.tint} size="small" />
            <Button
              variant="outlined"
              size="small"
              disabled={isRefreshing}
              onClick={() => {
                void refresh();
              }}
            >
              {isRefreshing ? 'Checking...' : 'Refresh'}
            </Button>
          </Box>
        }
      />

      <CardContent>
        {isInitialLoading ? (
          <Box
            role="status"
            aria-live="polite"
            aria-busy="true"
            sx={{ py: '8px' }}
          >
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>
              Checking local backend connectivity and database readiness...
            </Typography>
          </Box>
        ) : (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: { xs: '1fr', md: 'repeat(3, minmax(0, 1fr))' },
                gap: '20px',
              }}
            >
              <Box>
                <Typography variant="overline" sx={{ mb: '6px' }}>
                  Backend Service
                </Typography>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', mb: '6px' }}>
                  <StatusBadge label={presentation.label} tint={presentation.tint} />
                </Box>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  {state === 'ready' && info
                    ? `${info.service} v${info.version} responding on loopback.`
                    : presentation.summary}
                </Typography>
              </Box>

              <Box>
                <Typography variant="overline" sx={{ mb: '6px' }}>
                  Database Readiness
                </Typography>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', mb: '6px' }}>
                  <StatusBadge
                    label={presentation.databaseLabel}
                    tint={presentation.databaseTint}
                  />
                </Box>
                <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                  {presentation.databaseSummary}
                </Typography>
              </Box>

              <Box>
                <Typography variant="overline" sx={{ mb: '6px' }}>
                  Last Checked
                </Typography>
                <Typography
                  variant="body2"
                  sx={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: 12,
                    color: 'text.primary',
                    mb: '6px',
                  }}
                >
                  {formatUtcTimestamp(lastCheckedAt)}
                </Typography>
                {state !== 'ready' && lastVerifiedReadyAt ? (
                  <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}>
                    Last verified ready: {formatUtcTimestamp(lastVerifiedReadyAt)} (current status
                    unverified)
                  </Typography>
                ) : (
                  <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary' }}>
                    Automatically polled every 5 seconds while active.
                  </Typography>
                )}
              </Box>
            </Box>

            {state !== 'ready' ? (
              <Alert
                severity={alertSeverity}
                icon={alertSeverity === 'info' ? <IconInfoCircle /> : <IconAlertTriangle />}
              >
                <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                  {presentation.label}
                </Typography>
                <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                  {presentation.summary}
                </Typography>
              </Alert>
            ) : null}
          </Box>
        )}
      </CardContent>
    </Card>
  );
}
