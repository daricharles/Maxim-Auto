import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import { useState, type FormEvent } from 'react';
import { IconAlertTriangle, IconBook, IconInfoCircle } from '../components/Icons';
import { PageHeader } from '../components/PageHeader';
import { StatusBadge } from '../components/StatusBadge';
import { useActivityLog } from '../hooks/useActivityLog';
import {
  deriveEventCategory,
  formatAuditTimestamp,
  formatMetadataEntries,
  getOutcomePresentation,
  isValidEventTypeFilter,
  tauriAuditIpcClient,
  type AuditIpcClient,
} from '../lib/auditIpc';
import type { IpcErrorCode } from '../types/ipc';

export interface ActivityLogPageProps {
  client?: AuditIpcClient;
  pageSize?: number;
}

function isUnavailableCode(code: IpcErrorCode): boolean {
  return (
    code === 'backend_unavailable' ||
    code === 'backend_starting' ||
    code === 'backend_shutting_down' ||
    code === 'backend_exited_unexpectedly'
  );
}

export function ActivityLogPage({
  client = tauriAuditIpcClient,
  pageSize,
}: ActivityLogPageProps) {
  const {
    items,
    total,
    limit,
    offset,
    eventTypeFilter,
    isInitialLoading,
    isRefreshing,
    error,
    refresh,
    applyEventTypeFilter,
    clearEventTypeFilter,
    goToNextPage,
    goToPreviousPage,
  } = useActivityLog({ client, pageSize });

  const [filterInput, setFilterInput] = useState(eventTypeFilter);
  const [filterValidationError, setFilterValidationError] = useState<string | null>(null);

  const handleFilterSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!isValidEventTypeFilter(filterInput)) {
      setFilterValidationError(
        'Event type filter may contain only letters, digits, dots, underscores, hyphens, and colons (max 128 chars).',
      );
      return;
    }
    setFilterValidationError(null);
    applyEventTypeFilter(filterInput);
  };

  const handleClearFilter = () => {
    setFilterInput('');
    setFilterValidationError(null);
    clearEventTypeFilter();
  };

  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + items.length, total);

  const summaryBadgeLabel = isInitialLoading
    ? 'Loading...'
    : error
      ? isUnavailableCode(error.code)
        ? 'Backend Unavailable'
        : 'Load Error'
      : `${total} ${total === 1 ? 'Event' : 'Events'}`;

  const summaryBadgeTint = isInitialLoading
    ? 'slate'
    : error
      ? 'red'
      : total > 0
        ? 'indigo'
        : 'slate';

  return (
    <Box>
      <PageHeader
        eyebrow="Governance"
        title="Activity Log"
        description="Read-only append-only audit trail persisted in the local CyberSentinelAI SQLite database."
        action={
          <Button
            variant="outlined"
            disabled={isRefreshing}
            onClick={() => {
              void refresh();
            }}
          >
            {isRefreshing ? 'Refreshing...' : 'Refresh'}
          </Button>
        }
      />

      <Card sx={{ mb: '24px' }} data-testid="activity-log-card">
        <CardHeader
          title="Persisted Audit Events"
          subheader="Newest events first · Strictly read-only view via authenticated Rust IPC"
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
            <Box
              role="status"
              aria-live="polite"
              data-testid="activity-log-count-badge"
              sx={{ display: 'inline-flex', alignItems: 'center' }}
            >
              <StatusBadge label={summaryBadgeLabel} tint={summaryBadgeTint} size="small" />
            </Box>
          }
        />

        <CardContent sx={{ pb: '20px' }}>
          <Box
            component="form"
            onSubmit={handleFilterSubmit}
            sx={{
              display: 'flex',
              flexDirection: { xs: 'column', sm: 'row' },
              alignItems: { xs: 'stretch', sm: 'flex-end' },
              gap: '12px',
              mb: '20px',
            }}
          >
            <Box sx={{ flex: 1, minWidth: 0 }}>
              <TextField
                id="audit-event-type-filter"
                label="Event Type Filter"
                placeholder="e.g. preferences.theme_updated"
                value={filterInput}
                onChange={(e) => {
                  setFilterInput(e.target.value);
                  if (filterValidationError) {
                    setFilterValidationError(null);
                  }
                }}
                error={filterValidationError !== null}
                helperText={
                  filterValidationError ??
                  'Exact match filter on persisted event_type (leave empty to show all events).'
                }
                size="small"
              />
            </Box>

            <Box
              sx={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                pb: { xs: 0, sm: '22px' },
                flexShrink: 0,
              }}
            >
              <Button type="submit" color="primary" disabled={isRefreshing}>
                Apply Filter
              </Button>
              {eventTypeFilter || filterInput ? (
                <Button variant="outlined" onClick={handleClearFilter} disabled={isRefreshing}>
                  Clear
                </Button>
              ) : null}
            </Box>
          </Box>

          {isInitialLoading ? (
            <Box
              role="status"
              aria-live="polite"
              aria-busy="true"
              data-testid="activity-log-loading"
              sx={{
                py: '32px',
                px: '16px',
                textAlign: 'center',
                borderRadius: '12px',
                border: '1px solid',
                borderColor: 'divider',
              }}
            >
              <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                Loading persisted audit events from the local backend...
              </Typography>
            </Box>
          ) : error ? (
            <Alert
              severity="error"
              role="alert"
              icon={<IconAlertTriangle />}
              data-testid="activity-log-error"
              action={
                <Button
                  variant="outlined"
                  size="small"
                  disabled={isRefreshing}
                  onClick={() => {
                    void refresh();
                  }}
                >
                  Retry
                </Button>
              }
            >
              <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                {isUnavailableCode(error.code)
                  ? 'Local backend unavailable'
                  : 'Unable to load audit events'}
              </Typography>
              <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                {error.message}
              </Typography>
            </Alert>
          ) : items.length === 0 ? (
            <Box
              role="status"
              aria-live="polite"
              data-testid="activity-log-empty"
              sx={(theme) => ({
                py: '40px',
                px: '24px',
                textAlign: 'center',
                borderRadius: '12px',
                border: `1px solid ${theme.palette.divider}`,
                backgroundColor: theme.palette.crystalline['color-surface-subtle'],
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                gap: '10px',
              })}
            >
              <Box
                sx={{
                  width: 40,
                  height: 40,
                  borderRadius: '10px',
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: 'text.secondary',
                  '& svg': { width: 22, height: 22 },
                }}
              >
                <IconBook />
              </Box>
              <Typography variant="h6" sx={{ color: 'text.primary' }}>
                {eventTypeFilter
                  ? 'No audit events match the active filter'
                  : 'No audit events recorded yet'}
              </Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', maxWidth: 480 }}>
                {eventTypeFilter
                  ? `No persisted records matched event type "${eventTypeFilter}".`
                  : 'Security-relevant and preference lifecycle events recorded by the local backend will appear here automatically.'}
              </Typography>
              {eventTypeFilter ? (
                <Button variant="outlined" size="small" onClick={handleClearFilter} sx={{ mt: '4px' }}>
                  Clear Filter
                </Button>
              ) : null}
            </Box>
          ) : (
            <Box>
              <TableContainer
                sx={(theme) => ({
                  border: `1px solid ${theme.palette.divider}`,
                  borderRadius: '12px',
                  overflowX: 'auto',
                })}
              >
                <Table aria-label="Persisted audit events">
                  <TableHead>
                    <TableRow>
                      <TableCell>Timestamp</TableCell>
                      <TableCell>Event</TableCell>
                      <TableCell>Outcome</TableCell>
                      <TableCell>Actor &amp; Source</TableCell>
                      <TableCell>Metadata</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {items.map((event) => {
                      const category = deriveEventCategory(event.eventType);
                      const outcomeView = getOutcomePresentation(event.outcome);
                      const metadataEntries = formatMetadataEntries(event.metadata);

                      return (
                        <TableRow key={event.id} data-testid="activity-log-row">
                          <TableCell sx={{ whiteSpace: 'nowrap', verticalAlign: 'top' }}>
                            <Typography
                              component="div"
                              title={event.occurredAt}
                              sx={{
                                fontFamily: 'var(--font-mono)',
                                fontSize: 12,
                                color: 'text.primary',
                              }}
                            >
                              {formatAuditTimestamp(event.occurredAt)}
                            </Typography>
                            <Typography
                              component="div"
                              sx={{
                                fontFamily: 'var(--font-mono)',
                                fontSize: 11,
                                color: 'text.disabled',
                                mt: '2px',
                              }}
                            >
                              {event.occurredAt}
                            </Typography>
                          </TableCell>

                          <TableCell sx={{ verticalAlign: 'top' }}>
                            <Typography
                              component="div"
                              sx={{
                                fontFamily: 'var(--font-mono)',
                                fontSize: 13,
                                fontWeight: 600,
                                color: 'text.primary',
                                wordBreak: 'break-word',
                              }}
                            >
                              {event.eventType}
                            </Typography>
                            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '6px', mt: '6px' }}>
                              {category ? (
                                <StatusBadge label={category} tint="slate" size="small" />
                              ) : null}
                              {event.resourceType ? (
                                <Typography
                                  component="span"
                                  variant="caption"
                                  sx={{ color: 'text.secondary', fontFamily: 'var(--font-mono)' }}
                                >
                                  {event.resourceId
                                    ? `${event.resourceType}:${event.resourceId}`
                                    : event.resourceType}
                                </Typography>
                              ) : null}
                            </Box>
                          </TableCell>

                          <TableCell sx={{ whiteSpace: 'nowrap', verticalAlign: 'top' }}>
                            <StatusBadge
                              label={outcomeView.label}
                              tint={outcomeView.tint}
                              size="small"
                            />
                          </TableCell>

                          <TableCell sx={{ whiteSpace: 'nowrap', verticalAlign: 'top' }}>
                            <Typography
                              component="div"
                              sx={{ fontSize: 13, fontWeight: 600, color: 'text.primary' }}
                            >
                              {event.actor}
                            </Typography>
                            <Typography
                              component="div"
                              variant="caption"
                              sx={{ color: 'text.secondary' }}
                            >
                              {event.source}
                            </Typography>
                          </TableCell>

                          <TableCell sx={{ verticalAlign: 'top', maxWidth: 320 }}>
                            {metadataEntries.length === 0 ? (
                              <Typography variant="caption" sx={{ color: 'text.disabled' }}>
                                —
                              </Typography>
                            ) : (
                              <Box
                                sx={{
                                  display: 'flex',
                                  flexDirection: 'column',
                                  gap: '4px',
                                }}
                              >
                                {metadataEntries.map((entry) => (
                                  <Typography
                                    key={entry.key}
                                    component="div"
                                    sx={{
                                      fontFamily: 'var(--font-mono)',
                                      fontSize: 12,
                                      color: 'text.secondary',
                                      wordBreak: 'break-word',
                                    }}
                                  >
                                    <Box
                                      component="span"
                                      sx={{ fontWeight: 600, color: 'text.primary' }}
                                    >
                                      {entry.key}
                                    </Box>
                                    {': '}
                                    {entry.value}
                                  </Typography>
                                ))}
                              </Box>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </TableContainer>

              <Box
                sx={{
                  display: 'flex',
                  flexDirection: { xs: 'column', sm: 'row' },
                  alignItems: { xs: 'flex-start', sm: 'center' },
                  justifyContent: 'space-between',
                  gap: '12px',
                  mt: '16px',
                }}
              >
                <Typography
                  variant="caption"
                  sx={{ color: 'text.secondary' }}
                  data-testid="activity-log-pagination-summary"
                >
                  Showing {rangeStart}–{rangeEnd} of {total} events (Page {currentPage} of{' '}
                  {totalPages})
                </Typography>

                <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Button
                    variant="outlined"
                    size="small"
                    disabled={isRefreshing || offset === 0}
                    onClick={goToPreviousPage}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="outlined"
                    size="small"
                    disabled={isRefreshing || offset + limit >= total}
                    onClick={goToNextPage}
                  >
                    Next
                  </Button>
                </Box>
              </Box>
            </Box>
          )}
        </CardContent>
      </Card>

      <Alert severity="info" icon={<IconInfoCircle />}>
        <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
          Read-only append-only audit log
        </Typography>
        <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
          Audit events are stored append-only through the local backend service with sensitive fields redacted before persistence. Editing and deleting audit records are disabled in the desktop interface.
        </Typography>
      </Alert>
    </Box>
  );
}
