import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { useState } from 'react';
import { Link as RouterLink } from 'react-router-dom';
import { BackendHealthCard } from '../components/BackendHealthCard';
import { IconAlertTriangle, IconBook, IconInfoCircle, IconPlus } from '../components/Icons';
import { PageHeader } from '../components/PageHeader';
import { StatCard } from '../components/StatCard';
import { StatusBadge } from '../components/StatusBadge';
import { useRecentActivity } from '../hooks/useRecentActivity';
import {
  formatAuditTimestamp,
  getOutcomePresentation,
  tauriAuditIpcClient,
  type AuditIpcClient,
} from '../lib/auditIpc';
import { isBackendUnavailableError } from '../lib/engagementsModel';
import { MOCK_OVERVIEW_METRICS } from '../lib/mockOverviewData';

export interface OverviewPageProps {
  auditClient?: AuditIpcClient;
}

export function OverviewPage({ auditClient = tauriAuditIpcClient }: OverviewPageProps) {
  const [startDialogOpen, setStartDialogOpen] = useState(false);
  const {
    items: recentEvents,
    isInitialLoading,
    isRefreshing,
    error: activityError,
    refresh: refreshActivity,
  } = useRecentActivity({ client: auditClient });

  return (
    <Box>
      <PageHeader
        eyebrow="Workspace Overview"
        title="Overview"
        description="Local-first console for managing authorized security assessments, explicit engagement scopes, and verifiable evidence."
        action={
          <Button
            color="primary"
            startIcon={<IconPlus />}
            onClick={() => setStartDialogOpen(true)}
          >
            Start Assessment
          </Button>
        }
      />

      <BackendHealthCard />

      <Alert severity="info" icon={<IconInfoCircle />} sx={{ mb: '24px' }}>
        <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
          Static demonstration metrics below
        </Typography>
        <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
          Backend status above and Recent Activity below reflect live data from the local backend.
          Summary metric cards remain static demonstration placeholders and do not represent real
          scans or security findings.
        </Typography>
      </Alert>

      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: 'repeat(3, minmax(0, 1fr))' },
          gap: '24px',
          mb: '32px',
        }}
      >
        {MOCK_OVERVIEW_METRICS.map((metric) => (
          <StatCard
            key={metric.id}
            eyebrow={metric.eyebrow}
            title={metric.title}
            value={metric.value}
            subtitle={metric.subtitle}
            badgeLabel={metric.badgeLabel}
            badgeTint={metric.badgeTint}
          />
        ))}
      </Box>

      <Card data-testid="overview-recent-activity-card">
        <CardHeader
          title="Recent Activity"
          subheader="Five newest persisted audit events from the local SQLite database"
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
              <Button
                variant="outlined"
                size="small"
                disabled={isRefreshing}
                onClick={refreshActivity}
              >
                {isRefreshing ? 'Refreshing...' : 'Refresh Activity'}
              </Button>
              <Button
                component={RouterLink}
                to="/activity-log"
                variant="outlined"
                size="small"
              >
                Open Activity Log
              </Button>
            </Box>
          }
        />

        <CardContent
          sx={{
            p: recentEvents.length > 0 && !isInitialLoading && !activityError ? 0 : '16px 24px 24px',
            '&:last-child': {
              pb: recentEvents.length > 0 && !isInitialLoading && !activityError ? 0 : '24px',
            },
          }}
        >
          {isInitialLoading ? (
            <Box
              role="status"
              aria-busy="true"
              data-testid="overview-activity-loading"
              sx={{ py: '24px', textAlign: 'center' }}
            >
              <Typography variant="body2" color="text.secondary">
                Loading recent audit activity from the local backend...
              </Typography>
            </Box>
          ) : activityError ? (
            <Alert
              severity="error"
              role="alert"
              icon={<IconAlertTriangle />}
              data-testid="overview-activity-error"
              action={
                <Button variant="outlined" size="small" onClick={refreshActivity}>
                  Retry
                </Button>
              }
            >
              <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                {isBackendUnavailableError(activityError.code)
                  ? 'Local backend unavailable'
                  : 'Unable to load recent activity'}
              </Typography>
              <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                {activityError.message}
              </Typography>
            </Alert>
          ) : recentEvents.length === 0 ? (
            <Box
              role="status"
              data-testid="overview-activity-empty"
              sx={(theme) => ({
                py: '28px',
                px: '20px',
                textAlign: 'center',
                borderRadius: '12px',
                border: `1px solid ${theme.palette.divider}`,
                backgroundColor: theme.palette.crystalline['color-surface-subtle'],
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                gap: '8px',
              })}
            >
              <Box
                sx={{
                  width: 36,
                  height: 36,
                  borderRadius: '10px',
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: 'text.secondary',
                  '& svg': { width: 20, height: 20 },
                }}
              >
                <IconBook />
              </Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 700, color: 'text.primary' }}>
                No audit events recorded yet
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ maxWidth: 460 }}>
                Persisted engagement, target, authorization, and preference audit events will appear
                here automatically.
              </Typography>
            </Box>
          ) : (
            <TableContainer>
              <Table aria-label="Recent workspace activity">
                <TableHead>
                  <TableRow>
                    <TableCell>Timestamp</TableCell>
                    <TableCell>Event Type</TableCell>
                    <TableCell>Actor</TableCell>
                    <TableCell>Outcome</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {recentEvents.map((entry) => {
                    const outcomeView = getOutcomePresentation(entry.outcome);
                    return (
                      <TableRow key={entry.id} data-testid="overview-activity-row">
                        <TableCell
                          sx={{ whiteSpace: 'nowrap', fontFamily: 'var(--font-mono)', fontSize: 12 }}
                          title={entry.occurredAt}
                        >
                          {formatAuditTimestamp(entry.occurredAt)}
                        </TableCell>
                        <TableCell
                          sx={{
                            fontFamily: 'var(--font-mono)',
                            fontSize: 13,
                            fontWeight: 600,
                            color: 'text.primary',
                            wordBreak: 'break-word',
                          }}
                        >
                          {entry.eventType}
                        </TableCell>
                        <TableCell sx={{ whiteSpace: 'nowrap' }}>{entry.actor}</TableCell>
                        <TableCell sx={{ whiteSpace: 'nowrap' }}>
                          <StatusBadge
                            label={outcomeView.label}
                            tint={outcomeView.tint}
                            size="small"
                          />
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardContent>
      </Card>

      <Dialog
        open={startDialogOpen}
        onClose={() => setStartDialogOpen(false)}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle>Assessment Execution Not Enabled Yet</DialogTitle>
        <DialogContent>
          <Typography variant="body1" sx={{ mb: '12px' }}>
            Launching an assessment requires an authorized engagement, deterministic scope policy
            validation, and an isolated execution adapter.
          </Typography>
          <Typography variant="body2" color="text.secondary">
            Real scanning, target discovery, Docker execution, and LLM calls remain disabled until
            engagement scope policy and tool adapters are implemented in later phases.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button variant="contained" onClick={() => setStartDialogOpen(false)}>
            Close
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
