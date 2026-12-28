import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Chip,
  Typography,
} from '@mui/material';
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { AuthorizationsSection } from '../components/engagements/AuthorizationsSection';
import { PermittedClassesSection } from '../components/engagements/PermittedClassesSection';
import { HostnameAttestationsSection } from '../components/engagements/HostnameAttestationsSection';
import {
  CreateEngagementDialog,
  EditEngagementDialog,
} from '../components/engagements/EngagementDialogs';
import { PolicySettingsSection } from '../components/engagements/PolicySettingsSection';
import { TargetsSection } from '../components/engagements/TargetsSection';
import {
  IconAlertTriangle,
  IconArrowLeft,
  IconLock,
  IconPencil,
  IconPlus,
  IconRefresh,
  IconTargetScope,
} from '../components/Icons';
import { PageHeader } from '../components/PageHeader';
import { StatusBadge } from '../components/StatusBadge';
import { useEngagementDetail } from '../hooks/useEngagementDetail';
import { useEngagements } from '../hooks/useEngagements';
import { tauriEngagementsIpcClient, type EngagementsIpcClient } from '../lib/engagementsIpc';
import {
  ENGAGEMENT_STATUS_OPTIONS,
  formatUtcTimestamp,
  getEngagementStatusPresentation,
  isBackendUnavailableError,
} from '../lib/engagementsModel';
import type { EngagementStatus } from '../types/ipc';

export interface EngagementsTargetsPageProps {
  client?: EngagementsIpcClient;
  nowMs?: number;
}

export function EngagementsTargetsPage({
  client = tauriEngagementsIpcClient,
  nowMs,
}: EngagementsTargetsPageProps) {
  const { engagementId } = useParams<{ engagementId?: string }>();

  if (engagementId) {
    return (
      <EngagementDetailView engagementId={engagementId} client={client} nowMs={nowMs} />
    );
  }

  return <EngagementListView client={client} />;
}

interface EngagementListViewProps {
  client: EngagementsIpcClient;
}

function EngagementListView({ client }: EngagementListViewProps) {
  const navigate = useNavigate();
  const {
    items,
    total,
    limit,
    offset,
    statusFilter,
    isInitialLoading,
    isRefreshing,
    isCreating,
    error,
    refresh,
    setStatusFilter,
    goToNextPage,
    goToPreviousPage,
    createEngagement,
  } = useEngagements({ client });

  const [createOpen, setCreateOpen] = useState(false);

  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + items.length, total);

  const countBadgeLabel = isInitialLoading
    ? 'Loading...'
    : error
      ? isBackendUnavailableError(error.code)
        ? 'Backend Unavailable'
        : 'Load Error'
      : `${total} ${total === 1 ? 'Engagement' : 'Engagements'}`;

  const countBadgeTint = isInitialLoading
    ? 'slate'
    : error
      ? 'red'
      : total > 0
        ? 'indigo'
        : 'slate';

  return (
    <Box>
      <PageHeader
        eyebrow="Scope & Authorization"
        title="Engagements & Targets"
        description="Manage security assessment engagements, register intended target assets, and document authorization records."
        action={
          <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <Button
              variant="outlined"
              startIcon={<IconRefresh />}
              disabled={isRefreshing}
              onClick={refresh}
            >
              {isRefreshing ? 'Refreshing...' : 'Refresh'}
            </Button>
            <Button
              color="primary"
              startIcon={<IconPlus />}
              onClick={() => setCreateOpen(true)}
            >
              Create Engagement
            </Button>
          </Box>
        }
      />

      <Card sx={{ mb: '24px' }} data-testid="engagements-list-card">
        <CardHeader
          title="Engagements"
          subheader="Select an engagement to manage its registered targets and authorization records"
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
            <Box role="status" aria-live="polite" data-testid="engagements-count-badge">
              <StatusBadge label={countBadgeLabel} tint={countBadgeTint} size="small" />
            </Box>
          }
        />

        <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <Box
            role="group"
            aria-label="Filter engagements by status"
            sx={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}
          >
            <Chip
              label="All"
              clickable
              variant={statusFilter === null ? 'filled' : 'outlined'}
              data-tint={statusFilter === null ? 'indigo' : 'slate'}
              onClick={() => setStatusFilter(null)}
            />
            {ENGAGEMENT_STATUS_OPTIONS.map((opt: EngagementStatus) => {
              const meta = getEngagementStatusPresentation(opt);
              const active = statusFilter === opt;
              return (
                <Chip
                  key={opt}
                  label={meta.label}
                  clickable
                  variant={active ? 'filled' : 'outlined'}
                  data-tint={active ? meta.tint : 'slate'}
                  onClick={() => setStatusFilter(opt)}
                />
              );
            })}
          </Box>

          {isInitialLoading ? (
            <Box
              role="status"
              aria-live="polite"
              aria-busy="true"
              data-testid="engagements-loading"
              sx={{
                py: '32px',
                px: '16px',
                textAlign: 'center',
                borderRadius: '12px',
                border: '1px solid',
                borderColor: 'divider',
              }}
            >
              <Typography variant="body2" color="text.secondary">
                Loading engagements from the local backend...
              </Typography>
            </Box>
          ) : error ? (
            <Alert
              severity="error"
              role="alert"
              icon={<IconAlertTriangle />}
              data-testid="engagements-error"
              action={
                <Button variant="outlined" size="small" onClick={refresh} disabled={isRefreshing}>
                  Retry
                </Button>
              }
            >
              <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                {isBackendUnavailableError(error.code)
                  ? 'Local backend unavailable'
                  : 'Unable to load engagements'}
              </Typography>
              <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                {error.message}
              </Typography>
            </Alert>
          ) : items.length === 0 ? (
            <Box
              role="status"
              aria-live="polite"
              data-testid="engagements-empty"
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
                <IconTargetScope />
              </Box>
              <Typography variant="h6" sx={{ color: 'text.primary' }}>
                {statusFilter
                  ? `No ${getEngagementStatusPresentation(statusFilter).label.toLowerCase()} engagements`
                  : 'No engagements created yet'}
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ maxWidth: 480 }}>
                {statusFilter
                  ? 'Try selecting a different status filter or create a new engagement.'
                  : 'Create an engagement to register intended assessment targets and document explicit authorization records.'}
              </Typography>
              {statusFilter ? (
                <Button variant="outlined" size="small" onClick={() => setStatusFilter(null)}>
                  Show All Engagements
                </Button>
              ) : (
                <Button
                  color="primary"
                  size="small"
                  startIcon={<IconPlus />}
                  onClick={() => setCreateOpen(true)}
                  sx={{ mt: '4px' }}
                >
                  Create First Engagement
                </Button>
              )}
            </Box>
          ) : (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {items.map((engagement) => {
                const statusMeta = getEngagementStatusPresentation(engagement.status);

                return (
                  <Box
                    key={engagement.id}
                    data-testid="engagement-row"
                    sx={(theme) => ({
                      p: '16px',
                      border: `1px solid ${theme.palette.divider}`,
                      borderRadius: '12px',
                      backgroundColor: theme.palette.crystalline['color-surface-subtle'],
                      display: 'flex',
                      flexDirection: { xs: 'column', sm: 'row' },
                      alignItems: { xs: 'flex-start', sm: 'center' },
                      justifyContent: 'space-between',
                      gap: '14px',
                      transition: 'border-color 0.15s ease, background-color 0.15s ease',
                      '&:hover': {
                        backgroundColor: theme.palette.crystalline['color-surface-hover'],
                      },
                    })}
                  >
                    <Box sx={{ minWidth: 0, flex: 1 }}>
                      <Box
                        sx={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: '10px',
                          flexWrap: 'wrap',
                          mb: '4px',
                        }}
                      >
                        <Typography
                          variant="subtitle1"
                          sx={{ fontWeight: 700, color: 'text.primary' }}
                        >
                          {engagement.name}
                        </Typography>
                        <StatusBadge
                          label={statusMeta.label}
                          tint={statusMeta.tint}
                          size="small"
                        />
                      </Box>

                      <Typography
                        variant="body2"
                        color="text.secondary"
                        sx={{ mb: '6px', wordBreak: 'break-word' }}
                      >
                        {engagement.description ?? 'No description recorded.'}
                      </Typography>

                      <Typography
                        variant="caption"
                        sx={{ fontFamily: 'var(--font-mono)', color: 'text.disabled' }}
                      >
                        Created {formatUtcTimestamp(engagement.createdAt)} · Updated{' '}
                        {formatUtcTimestamp(engagement.updatedAt)}
                      </Typography>
                    </Box>

                    <Button
                      variant="outlined"
                      size="small"
                      onClick={() => navigate(`/targets/${engagement.id}`)}
                      sx={{ flexShrink: 0 }}
                    >
                      Open Workspace
                    </Button>
                  </Box>
                );
              })}

              {total > limit ? (
                <Box
                  sx={{
                    display: 'flex',
                    flexDirection: { xs: 'column', sm: 'row' },
                    alignItems: { xs: 'flex-start', sm: 'center' },
                    justifyContent: 'space-between',
                    gap: '12px',
                    pt: '8px',
                  }}
                >
                  <Typography variant="caption" color="text.secondary">
                    Showing {rangeStart}–{rangeEnd} of {total} engagements (Page {currentPage} of{' '}
                    {totalPages})
                  </Typography>
                  <Box sx={{ display: 'flex', gap: '8px' }}>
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
              ) : null}
            </Box>
          )}
        </CardContent>
      </Card>

      <CreateEngagementDialog
        open={createOpen}
        isSubmitting={isCreating}
        onClose={() => setCreateOpen(false)}
        onSubmit={createEngagement}
      />
    </Box>
  );
}

interface EngagementDetailViewProps {
  engagementId: string;
  client: EngagementsIpcClient;
  nowMs?: number;
}

function EngagementDetailView({ engagementId, client, nowMs }: EngagementDetailViewProps) {
  const navigate = useNavigate();
  const {
    engagement,
    targets,
    targetsTotal,
    authorizations,
    authorizationsTotal,
    isLoading,
    isRefreshing,
    isMutating,
    engagementError,
    targetsError,
    authorizationsError,
    refresh,
    updateEngagement,
    createTarget,
    updateTarget,
    createAuthorization,
    updateAuthorization,
  } = useEngagementDetail({ engagementId, client });

  const [editOpen, setEditOpen] = useState(false);

  const statusMeta = engagement ? getEngagementStatusPresentation(engagement.status) : null;

  return (
    <Box>
      <Box sx={{ mb: '16px' }}>
        <Button
          variant="text"
          size="small"
          startIcon={<IconArrowLeft />}
          onClick={() => navigate('/targets')}
        >
          Back to Engagements
        </Button>
      </Box>

      <PageHeader
        eyebrow="Engagement Workspace"
        title={engagement ? engagement.name : isLoading ? 'Loading Engagement...' : 'Engagement'}
        description={
          engagement?.description ??
          (isLoading
            ? 'Fetching engagement metadata, registered targets, and authorization records.'
            : 'Manage registered targets and authorization documentation for this engagement.')
        }
        action={
          <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <Button
              variant="outlined"
              startIcon={<IconRefresh />}
              disabled={isRefreshing}
              onClick={refresh}
            >
              {isRefreshing ? 'Refreshing...' : 'Refresh'}
            </Button>
            {engagement ? (
              <Button
                variant="outlined"
                startIcon={<IconPencil />}
                onClick={() => setEditOpen(true)}
              >
                Edit Engagement
              </Button>
            ) : null}
            <Button
              variant="outlined"
              startIcon={<IconLock />}
              disabled
              title="Assessment execution requires the Phase 3B deterministic scope policy engine and tool adapters."
            >
              Start Assessment (Disabled)
            </Button>
          </Box>
        }
      />

      {isLoading ? (
        <Card sx={{ mb: '24px' }}>
          <CardContent>
            <Box
              role="status"
              aria-busy="true"
              data-testid="engagement-detail-loading"
              sx={{ py: '24px', textAlign: 'center' }}
            >
              <Typography variant="body2" color="text.secondary">
                Loading engagement details from the local backend...
              </Typography>
            </Box>
          </CardContent>
        </Card>
      ) : engagementError ? (
        <Alert
          severity="error"
          role="alert"
          icon={<IconAlertTriangle />}
          data-testid="engagement-detail-error"
          sx={{ mb: '24px' }}
          action={
            <Button variant="outlined" size="small" onClick={refresh}>
              Retry
            </Button>
          }
        >
          <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
            {isBackendUnavailableError(engagementError.code)
              ? 'Local backend unavailable'
              : engagementError.code === 'not_found'
                ? 'Engagement not found'
                : 'Unable to load engagement'}
          </Typography>
          <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
            {engagementError.message}
          </Typography>
        </Alert>
      ) : engagement && statusMeta ? (
        <>
          <Card sx={{ mb: '24px' }} data-testid="engagement-metadata-card">
            <CardHeader
              title="Engagement Details"
              subheader="Persisted metadata and lifecycle state"
              action={
                <StatusBadge label={statusMeta.label} tint={statusMeta.tint} size="small" />
              }
            />
            <CardContent
              sx={{
                display: 'grid',
                gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, minmax(0, 1fr))' },
                gap: '16px',
              }}
            >
              <Box>
                <Typography variant="caption" color="text.disabled" display="block">
                  Status
                </Typography>
                <Typography variant="body2" sx={{ fontWeight: 600, color: 'text.primary' }}>
                  {statusMeta.label}
                </Typography>
              </Box>
              <Box>
                <Typography variant="caption" color="text.disabled" display="block">
                  Created (UTC)
                </Typography>
                <Typography
                  variant="caption"
                  sx={{ fontFamily: 'var(--font-mono)', color: 'text.secondary' }}
                >
                  {formatUtcTimestamp(engagement.createdAt)}
                </Typography>
              </Box>
              <Box>
                <Typography variant="caption" color="text.disabled" display="block">
                  Last Updated (UTC)
                </Typography>
                <Typography
                  variant="caption"
                  sx={{ fontFamily: 'var(--font-mono)', color: 'text.secondary' }}
                >
                  {formatUtcTimestamp(engagement.updatedAt)}
                </Typography>
              </Box>
            </CardContent>
          </Card>

          <PolicySettingsSection engagementId={engagement.id} />

          <TargetsSection
            targets={targets}
            total={targetsTotal}
            isLoading={isLoading}
            isMutating={isMutating}
            error={targetsError}
            onRetry={refresh}
            onCreateTarget={createTarget}
            onUpdateTarget={updateTarget}
          />

          <AuthorizationsSection
            authorizations={authorizations}
            total={authorizationsTotal}
            isLoading={isLoading}
            isMutating={isMutating}
            error={authorizationsError}
            nowMs={nowMs}
            onRetry={refresh}
            onCreateAuthorization={createAuthorization}
            onUpdateAuthorization={updateAuthorization}
          />

          <PermittedClassesSection engagementId={engagement.id} />

          <HostnameAttestationsSection engagementId={engagement.id} nowMs={nowMs} />

          {editOpen ? (
            <EditEngagementDialog
              key={`${engagement.id}-${engagement.updatedAt}`}
              open
              engagement={engagement}
              isSubmitting={isMutating}
              onClose={() => setEditOpen(false)}
              onSubmit={updateEngagement}
            />
          ) : null}
        </>
      ) : null}
    </Box>
  );
}
