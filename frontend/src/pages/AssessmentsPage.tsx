import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Chip,
  MenuItem,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link as RouterLink, useNavigate, useSearchParams } from 'react-router-dom';
import { AssessmentDetailDialog } from '../components/assessments/AssessmentDetailDialog';
import { CancelAssessmentDialog } from '../components/assessments/CancelAssessmentDialog';
import { CreateAssessmentDialog } from '../components/assessments/CreateAssessmentDialog';
import { DeleteAssessmentDialog } from '../components/assessments/DeleteAssessmentDialog';
import {
  IconAlertTriangle,
  IconClipboardText,
  IconInfoCircle,
  IconPlus,
  IconRefresh,
} from '../components/Icons';
import { PageHeader } from '../components/PageHeader';
import { StatusBadge } from '../components/StatusBadge';
import { AssessmentIpcError, listAssessments } from '../lib/assessmentsIpc';
import {
  ASSESSMENT_STATUS_OPTIONS,
  getAssessmentStatusPresentation,
  getCreationFeedback,
  getPolicyOutcomePresentation,
  isAssessmentCancellable,
  loadAllEngagementsBounded,
  loadAllTargetsBounded,
  type AssessmentCreationFeedback,
} from '../lib/assessmentsModel';
import { tauriEngagementsIpcClient, type EngagementsIpcClient } from '../lib/engagementsIpc';
import { formatUtcTimestamp, isBackendUnavailableError } from '../lib/engagementsModel';
import type {
  AssessmentDto,
  AssessmentStatus,
  EngagementDto,
  IpcError,
  TargetDto,
} from '../types/ipc';

export const DEFAULT_ASSESSMENTS_UI_PAGE_SIZE = 20;

const DEEP_LINK_UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function readUuidParam(params: URLSearchParams, key: string): string | null {
  const value = params.get(key)?.trim();
  return value && DEEP_LINK_UUID_PATTERN.test(value) ? value.toLowerCase() : null;
}

export interface AssessmentsPageProps {
  engagementsClient?: EngagementsIpcClient;
  pageSize?: number;
}

export function AssessmentsPage({
  engagementsClient = tauriEngagementsIpcClient,
  pageSize = DEFAULT_ASSESSMENTS_UI_PAGE_SIZE,
}: AssessmentsPageProps) {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();

  // Engagements & targets context (needed because list_assessments is engagement-scoped).
  const [engagements, setEngagements] = useState<EngagementDto[]>([]);
  const [engagementsTotal, setEngagementsTotal] = useState(0);
  const [engagementsTruncated, setEngagementsTruncated] = useState(false);
  const [engagementsLoading, setEngagementsLoading] = useState(true);
  const [engagementsError, setEngagementsError] = useState<IpcError | null>(null);
  const [engagementsReloadNonce, setEngagementsReloadNonce] = useState(0);
  const [selectedEngagementId, setSelectedEngagementId] = useState<string>('');
  const [targetsState, setTargetsState] = useState<{
    engagementId: string;
    items: TargetDto[];
  }>({ engagementId: '', items: [] });

  // Assessment list state.
  const [items, setItems] = useState<AssessmentDto[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [statusFilter, setStatusFilter] = useState<AssessmentStatus | null>(null);
  const [listReloadNonce, setListReloadNonce] = useState(0);
  const [isInitialLoading, setIsInitialLoading] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [listError, setListError] = useState<AssessmentIpcError | null>(null);

  // Dialog & feedback state.
  const [createOpen, setCreateOpen] = useState(() => searchParams.get('create') === '1');
  const [pendingDeepLinkEngagementId] = useState<string | null>(() =>
    readUuidParam(searchParams, 'engagementId'),
  );
  const [detailAssessmentId, setDetailAssessmentId] = useState<string | null>(() =>
    readUuidParam(searchParams, 'assessmentId'),
  );
  const [detailRefreshToken, setDetailRefreshToken] = useState(0);
  const [cancelTarget, setCancelTarget] = useState<AssessmentDto | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AssessmentDto | null>(null);
  const [activeExecutionIds, setActiveExecutionIds] = useState<ReadonlySet<string>>(
    () => new Set(),
  );
  const [feedback, setFeedback] = useState<AssessmentCreationFeedback | null>(null);

  const listSeqRef = useRef(0);
  const hasLoadedListRef = useRef(false);

  // Strip ?create=1 and deep-link params from URL once consumed.
  useEffect(() => {
    const hasCreate = searchParams.get('create') === '1';
    const hasEngagement = searchParams.has('engagementId');
    const hasAssessment = searchParams.has('assessmentId');
    if (hasCreate || hasEngagement || hasAssessment) {
      const next = new URLSearchParams(searchParams);
      next.delete('create');
      next.delete('engagementId');
      next.delete('assessmentId');
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, setSearchParams]);

  // Load all engagements using bounded sequential pagination.
  useEffect(() => {
    let active = true;
    const isCancelled = () => !active;

    void loadAllEngagementsBounded(engagementsClient, isCancelled).then((res) => {
      if (!active) {
        return;
      }
      if (res.ok) {
        setEngagements(res.items);
        setEngagementsTotal(res.total);
        setEngagementsTruncated(res.truncated);
        setEngagementsError(null);
        setSelectedEngagementId((prev) => {
          const nextId =
            prev && res.items.some((e) => e.id === prev)
              ? prev
              : pendingDeepLinkEngagementId &&
                  res.items.some((e) => e.id === pendingDeepLinkEngagementId)
                ? pendingDeepLinkEngagementId
                : (res.items[0]?.id ?? '');
          if (nextId && !hasLoadedListRef.current) {
            setIsInitialLoading(true);
          }
          return nextId;
        });
      } else {
        setEngagements([]);
        setEngagementsTotal(0);
        setEngagementsTruncated(false);
        setEngagementsError(res.error);
      }
      setEngagementsLoading(false);
    });
    return () => {
      active = false;
    };
  }, [engagementsClient, engagementsReloadNonce, pendingDeepLinkEngagementId]);

  // Load targets for the selected engagement (bounded pagination) to resolve names in table/details.
  useEffect(() => {
    if (!selectedEngagementId) {
      return;
    }
    let active = true;
    const isCancelled = () => !active;
    void loadAllTargetsBounded(engagementsClient, selectedEngagementId, isCancelled).then((res) => {
      if (active && res.ok) {
        setTargetsState({ engagementId: selectedEngagementId, items: res.items });
      }
    });
    return () => {
      active = false;
    };
  }, [selectedEngagementId, engagementsClient]);

  // Load engagement-scoped assessments.
  useEffect(() => {
    if (!selectedEngagementId) {
      return;
    }

    const seq = ++listSeqRef.current;
    let active = true;

    void listAssessments({
      engagementId: selectedEngagementId,
      limit: pageSize,
      offset,
      status: statusFilter,
    })
      .then((res) => {
        if (!active || seq !== listSeqRef.current) {
          return;
        }
        hasLoadedListRef.current = true;
        setItems(res.items);
        setTotal(res.total);
        setListError(null);
        setIsInitialLoading(false);
        setIsRefreshing(false);
      })
      .catch((err: unknown) => {
        if (!active || seq !== listSeqRef.current) {
          return;
        }
        setListError(
          err instanceof AssessmentIpcError
            ? err
            : new AssessmentIpcError('backend_unavailable', 'Unable to load assessments.'),
        );
        setIsInitialLoading(false);
        setIsRefreshing(false);
      });

    return () => {
      active = false;
    };
  }, [selectedEngagementId, offset, statusFilter, pageSize, listReloadNonce]);

  const engagementLookup = useMemo(() => {
    const map = new Map<string, EngagementDto>();
    for (const eng of engagements) {
      map.set(eng.id, eng);
    }
    return map;
  }, [engagements]);

  const targetLookup = useMemo(() => {
    const map = new Map<string, TargetDto>();
    if (targetsState.engagementId === selectedEngagementId) {
      for (const tgt of targetsState.items) {
        map.set(tgt.id, tgt);
      }
    }
    return map;
  }, [targetsState, selectedEngagementId]);

  function triggerEngagementsReload() {
    setEngagementsLoading(true);
    setEngagementsError(null);
    setEngagementsReloadNonce((n) => n + 1);
  }

  function triggerListReload(resetInitial = false) {
    if (resetInitial || !hasLoadedListRef.current) {
      setIsInitialLoading(true);
    } else {
      setIsRefreshing(true);
    }
    setListError(null);
    setListReloadNonce((n) => n + 1);
  }

  function handleEngagementChange(nextId: string) {
    if (nextId === selectedEngagementId) {
      return;
    }
    hasLoadedListRef.current = false;
    setSelectedEngagementId(nextId);
    setActiveExecutionIds(new Set());
    setOffset(0);
    setFeedback(null);
    setIsInitialLoading(Boolean(nextId));
    setListError(null);
  }

  function handleStatusFilterChange(nextStatus: AssessmentStatus | null) {
    if (nextStatus === statusFilter && offset === 0) {
      return;
    }
    setStatusFilter(nextStatus);
    setOffset(0);
    setIsRefreshing(true);
    setListError(null);
  }

  function handleRefresh() {
    if (engagementsError) {
      triggerEngagementsReload();
      return;
    }
    triggerListReload(false);
  }

  function handleCreated(created: AssessmentDto) {
    setCreateOpen(false);
    setFeedback(getCreationFeedback(created));

    if (created.engagementId !== selectedEngagementId) {
      hasLoadedListRef.current = false;
      setSelectedEngagementId(created.engagementId);
      setStatusFilter(null);
      setOffset(0);
      setIsInitialLoading(true);
    } else {
      if (statusFilter !== null && statusFilter !== created.status) {
        setStatusFilter(null);
      }
      setOffset(0);
      triggerListReload(false);
    }
  }

  function handleCancelled(updated: AssessmentDto) {
    setCancelTarget(null);
    setFeedback({
      severity: 'info',
      title: `Assessment "${updated.name}" cancelled`,
      detail: 'The assessment has transitioned to terminal Cancelled status and been audited.',
    });
    setDetailRefreshToken((n) => n + 1);
    triggerListReload(false);
  }

  function handleCancelConflict() {
    setDetailRefreshToken((n) => n + 1);
    triggerListReload(false);
  }

  const handleActiveExecutionChange = useCallback(
    (assessmentId: string, hasActive: boolean) => {
      setActiveExecutionIds((prev) => {
        if (hasActive === prev.has(assessmentId)) {
          return prev;
        }
        const next = new Set(prev);
        if (hasActive) {
          next.add(assessmentId);
        } else {
          next.delete(assessmentId);
        }
        return next;
      });
    },
    [],
  );

  function handleDeleted(deleted: AssessmentDto) {
    setDeleteTarget(null);
    if (detailAssessmentId === deleted.id) {
      setDetailAssessmentId(null);
    }
    if (cancelTarget?.id === deleted.id) {
      setCancelTarget(null);
    }
    setActiveExecutionIds((prev) => {
      if (!prev.has(deleted.id)) return prev;
      const next = new Set(prev);
      next.delete(deleted.id);
      return next;
    });
    setFeedback({
      severity: 'info',
      title: `Assessment "${deleted.name}" deleted`,
      detail:
        'The assessment has been hidden from assessment, execution, findings, and report views. Its audit history, underlying records, and stored evidence remain preserved.',
    });
    if (items.length === 1 && offset > 0) {
      setOffset(Math.max(0, offset - pageSize));
      setIsRefreshing(true);
    } else {
      triggerListReload(false);
    }
  }

  const currentPage = Math.floor(offset / pageSize) + 1;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const hasPrevious = offset > 0;
  const hasNext = offset + items.length < total;
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + items.length, total);

  const countBadgeLabel =
    engagementsLoading || isInitialLoading
      ? 'Loading...'
      : engagementsError || listError
        ? 'Load Error'
        : `${total} ${total === 1 ? 'Assessment' : 'Assessments'}`;

  const countBadgeTint =
    engagementsLoading || isInitialLoading
      ? 'slate'
      : engagementsError || listError
        ? 'red'
        : total > 0
          ? 'indigo'
          : 'slate';

  return (
    <Box>
      <PageHeader
        eyebrow="Operations"
        title="Assessments"
        description="Record policy-gated assessments for authorized targets and inspect Checkpoint A validation outcomes. Security tool execution remains disabled in this phase."
        action={
          <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <Button
              variant="outlined"
              startIcon={<IconRefresh />}
              disabled={engagementsLoading || isRefreshing}
              onClick={handleRefresh}
            >
              {isRefreshing ? 'Refreshing...' : 'Refresh'}
            </Button>
            <Button
              color="primary"
              startIcon={<IconPlus />}
              disabled={engagementsLoading || engagements.length === 0}
              onClick={() => setCreateOpen(true)}
              data-testid="assessments-create-button"
            >
              Create Assessment
            </Button>
          </Box>
        }
      />

      <Alert severity="info" icon={<IconInfoCircle />} sx={{ mb: '24px' }}>
        <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
          Policy validation only — execution is not enabled yet
        </Typography>
        <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
          A <strong>Policy Verified</strong> assessment confirms Checkpoint A authorization, scope,
          and DNS validation succeeded. It does not mean a security scan has executed or completed.
        </Typography>
      </Alert>

      {engagementsTruncated ? (
        <Alert
          severity="warning"
          icon={<IconAlertTriangle />}
          sx={{ mb: '24px' }}
          data-testid="assessments-engagements-truncated"
        >
          Showing the first {engagements.length} of {engagementsTotal} engagements in the selector
          (safety ceiling reached). Additional engagements exist in the local database.
        </Alert>
      ) : null}

      {feedback ? (
        <Alert
          severity={feedback.severity}
          onClose={() => setFeedback(null)}
          sx={{ mb: '24px' }}
          data-testid="assessments-feedback-banner"
        >
          <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
            {feedback.title}
          </Typography>
          <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
            {feedback.detail}
          </Typography>
        </Alert>
      ) : null}

      <Card data-testid="assessments-list-card">
        <CardHeader
          title="Assessment Records"
          subheader="Scoped to a single engagement with deterministic Checkpoint A policy outcomes"
          sx={{
            flexDirection: { xs: 'column', sm: 'row' },
            alignItems: { xs: 'flex-start', sm: 'center' },
            gap: '12px',
            '& .MuiCardHeader-action': {
              m: 0,
              alignSelf: { xs: 'flex-start', sm: 'center' },
            },
          }}
          action={<StatusBadge label={countBadgeLabel} tint={countBadgeTint} size="small" />}
        />

        <CardContent sx={{ pt: 0 }}>
          {engagementsLoading ? (
            <Box
              role="status"
              aria-busy="true"
              data-testid="assessments-loading"
              sx={{ py: '32px', textAlign: 'center' }}
            >
              <Typography variant="body2" color="text.secondary">
                Loading engagements and assessments from the local backend...
              </Typography>
            </Box>
          ) : engagementsError ? (
            <Alert
              severity="error"
              role="alert"
              icon={<IconAlertTriangle />}
              data-testid="assessments-error"
              action={
                <Button variant="outlined" size="small" onClick={triggerEngagementsReload}>
                  Retry
                </Button>
              }
            >
              <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                {isBackendUnavailableError(engagementsError.code)
                  ? 'Local backend unavailable'
                  : 'Unable to load engagements'}
              </Typography>
              <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                {engagementsError.message}
              </Typography>
            </Alert>
          ) : engagements.length === 0 ? (
            <Box
              role="status"
              data-testid="assessments-no-engagements"
              sx={(theme) => ({
                py: '32px',
                px: '20px',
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
                <IconClipboardText />
              </Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                No engagements configured yet
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ maxWidth: 480 }}>
                Create an engagement and register at least one authorized target before recording an
                assessment.
              </Typography>
              <Button component={RouterLink} to="/targets" variant="outlined" size="small">
                Manage Engagements &amp; Targets
              </Button>
            </Box>
          ) : (
            <>
              {/* Engagement selector and Status filter bar */}
              <Box
                sx={{
                  display: 'flex',
                  flexDirection: { xs: 'column', md: 'row' },
                  alignItems: { xs: 'stretch', md: 'center' },
                  justifyContent: 'space-between',
                  gap: '16px',
                  mb: '20px',
                }}
              >
                <TextField
                  select
                  size="small"
                  id="assessments-engagement-selector"
                  label="Engagement"
                  value={selectedEngagementId}
                  onChange={(e) => handleEngagementChange(e.target.value)}
                  sx={{ minWidth: { xs: '100%', md: 280 } }}
                  inputProps={{ 'data-testid': 'assessments-engagement-selector' }}
                >
                  {engagements.map((eng) => (
                    <MenuItem key={eng.id} value={eng.id}>
                      {eng.name}
                    </MenuItem>
                  ))}
                </TextField>

                <Box
                  role="group"
                  aria-label="Filter assessments by status"
                  sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}
                >
                  <Chip
                    label="All"
                    data-tint={statusFilter === null ? 'indigo' : 'slate'}
                    variant={statusFilter === null ? 'filled' : 'outlined'}
                    onClick={() => handleStatusFilterChange(null)}
                    data-testid="assessments-filter-all"
                  />
                  {ASSESSMENT_STATUS_OPTIONS.map((status) => {
                    const view = getAssessmentStatusPresentation(status);
                    const active = statusFilter === status;
                    return (
                      <Chip
                        key={status}
                        label={view.shortLabel}
                        data-tint={active ? view.tint : 'slate'}
                        variant={active ? 'filled' : 'outlined'}
                        onClick={() => handleStatusFilterChange(status)}
                        data-testid={`assessments-filter-${status}`}
                      />
                    );
                  })}
                </Box>
              </Box>

              {isInitialLoading ? (
                <Box
                  role="status"
                  aria-busy="true"
                  data-testid="assessments-loading"
                  sx={{ py: '32px', textAlign: 'center' }}
                >
                  <Typography variant="body2" color="text.secondary">
                    Loading assessments for the selected engagement...
                  </Typography>
                </Box>
              ) : listError ? (
                <Alert
                  severity="error"
                  role="alert"
                  icon={<IconAlertTriangle />}
                  data-testid="assessments-error"
                  action={
                    <Button variant="outlined" size="small" onClick={() => triggerListReload(false)}>
                      Retry
                    </Button>
                  }
                >
                  <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                    {isBackendUnavailableError(listError.code)
                      ? 'Local backend unavailable'
                      : 'Unable to load assessments'}
                  </Typography>
                  <Typography
                    variant="caption"
                    sx={{ color: 'inherit', display: 'block', mt: '2px' }}
                  >
                    {listError.message}
                  </Typography>
                </Alert>
              ) : items.length === 0 ? (
                <Box
                  role="status"
                  data-testid="assessments-empty"
                  sx={(theme) => ({
                    py: '32px',
                    px: '20px',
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
                    <IconClipboardText />
                  </Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                    {offset > 0
                      ? 'No assessments on this page'
                      : statusFilter
                        ? `No ${getAssessmentStatusPresentation(statusFilter).shortLabel.toLowerCase()} assessments found`
                        : 'No assessments recorded for this engagement'}
                  </Typography>
                  <Typography variant="body2" color="text.secondary" sx={{ maxWidth: 480 }}>
                    {offset > 0
                      ? 'The requested page offset is past the available records. Return to a previous page to view remaining assessments.'
                      : statusFilter
                        ? 'Try switching the status filter to All or create a new policy-gated assessment.'
                        : 'Create an assessment to evaluate Checkpoint A policy eligibility for a registered target.'}
                  </Typography>
                  {offset > 0 ? (
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', mt: '4px' }}>
                      <Button
                        variant="outlined"
                        size="small"
                        disabled={isRefreshing}
                        onClick={() => {
                          setOffset(Math.max(0, offset - pageSize));
                          setIsRefreshing(true);
                        }}
                        data-testid="assessments-empty-prev-page"
                      >
                        Previous Page
                      </Button>
                      <Button
                        variant="outlined"
                        size="small"
                        disabled={isRefreshing}
                        onClick={() => {
                          setOffset(0);
                          setIsRefreshing(true);
                        }}
                        data-testid="assessments-empty-first-page"
                      >
                        Back to First Page
                      </Button>
                    </Box>
                  ) : null}
                </Box>
              ) : (
                <>
                  <TableContainer>
                    <Table aria-label="Engagement assessments">
                      <TableHead>
                        <TableRow>
                          <TableCell>Assessment</TableCell>
                          <TableCell>Engagement</TableCell>
                          <TableCell>Target</TableCell>
                          <TableCell>Status</TableCell>
                          <TableCell>Policy Outcome</TableCell>
                          <TableCell>Created</TableCell>
                          <TableCell>Updated</TableCell>
                          <TableCell align="right">Actions</TableCell>
                        </TableRow>
                      </TableHead>
                      <TableBody>
                        {items.map((item) => {
                          const statusView = getAssessmentStatusPresentation(item.status);
                          const outcomeView = getPolicyOutcomePresentation(item.checkpointAOutcome);
                          const eng = engagementLookup.get(item.engagementId);
                          const tgt = targetLookup.get(item.targetId);
                          const cancellable = isAssessmentCancellable(item.status);
                          return (
                            <TableRow key={item.id} data-testid="assessment-row">
                              <TableCell sx={{ fontWeight: 600, minWidth: 160 }}>
                                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                  {item.name}
                                </Typography>
                                {!item.allowsExecution ? (
                                  <Typography
                                    variant="caption"
                                    color="text.secondary"
                                    sx={{ display: 'block' }}
                                  >
                                    Execution disabled
                                  </Typography>
                                ) : null}
                              </TableCell>
                              <TableCell>
                                <Typography variant="body2">
                                  {eng ? eng.name : item.engagementId}
                                </Typography>
                              </TableCell>
                              <TableCell>
                                <Typography variant="body2">
                                  {tgt ? tgt.name : item.targetId}
                                </Typography>
                                {tgt ? (
                                  <Typography
                                    variant="caption"
                                    color="text.secondary"
                                    sx={{ fontFamily: 'var(--font-mono)', display: 'block' }}
                                  >
                                    {tgt.value}
                                  </Typography>
                                ) : null}
                              </TableCell>
                              <TableCell sx={{ whiteSpace: 'nowrap' }}>
                                <StatusBadge
                                  label={statusView.shortLabel}
                                  tint={statusView.tint}
                                  size="small"
                                />
                              </TableCell>
                              <TableCell sx={{ whiteSpace: 'nowrap' }}>
                                <StatusBadge
                                  label={outcomeView.label}
                                  tint={outcomeView.tint}
                                  size="small"
                                />
                              </TableCell>
                              <TableCell
                                sx={{
                                  whiteSpace: 'nowrap',
                                  fontFamily: 'var(--font-mono)',
                                  fontSize: 12,
                                }}
                                title={item.createdAt}
                              >
                                {formatUtcTimestamp(item.createdAt)}
                              </TableCell>
                              <TableCell
                                sx={{
                                  whiteSpace: 'nowrap',
                                  fontFamily: 'var(--font-mono)',
                                  fontSize: 12,
                                }}
                                title={item.updatedAt}
                              >
                                {formatUtcTimestamp(item.updatedAt)}
                              </TableCell>
                              <TableCell align="right" sx={{ whiteSpace: 'nowrap' }}>
                                <Box
                                  sx={{
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '8px',
                                  }}
                                >
                                  <Button
                                    variant="outlined"
                                    size="small"
                                    onClick={() => setDetailAssessmentId(item.id)}
                                    data-testid={`assessment-details-${item.id}`}
                                  >
                                    Details
                                  </Button>
                                  {cancellable ? (
                                    <Button
                                      variant="outlined"
                                      color="error"
                                      size="small"
                                      onClick={() => setCancelTarget(item)}
                                      data-testid={`assessment-cancel-${item.id}`}
                                    >
                                      Cancel
                                    </Button>
                                  ) : null}
                                  <Button
                                    variant="outlined"
                                    color="error"
                                    size="small"
                                    disabled={activeExecutionIds.has(item.id)}
                                    onClick={() => setDeleteTarget(item)}
                                    data-testid={`assessment-delete-${item.id}`}
                                  >
                                    Delete
                                  </Button>
                                </Box>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  </TableContainer>

                  {/* Bounded Pagination Controls */}
                  <Box
                    sx={(theme) => ({
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: '12px',
                      pt: '16px',
                      mt: '8px',
                      borderTop: `1px solid ${theme.palette.divider}`,
                    })}
                    data-testid="assessments-pagination"
                  >
                    <Typography variant="caption" color="text.secondary">
                      Showing {rangeStart}–{rangeEnd} of {total} (Page {currentPage} of{' '}
                      {totalPages})
                    </Typography>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <Button
                        variant="outlined"
                        size="small"
                        disabled={!hasPrevious || isRefreshing}
                        onClick={() => {
                          setOffset(Math.max(0, offset - pageSize));
                          setIsRefreshing(true);
                        }}
                        data-testid="assessments-prev-page"
                      >
                        Previous
                      </Button>
                      <Button
                        variant="outlined"
                        size="small"
                        disabled={!hasNext || isRefreshing}
                        onClick={() => {
                          setOffset(offset + pageSize);
                          setIsRefreshing(true);
                        }}
                        data-testid="assessments-next-page"
                      >
                        Next
                      </Button>
                    </Box>
                  </Box>
                </>
              )}
            </>
          )}
        </CardContent>
      </Card>

      <CreateAssessmentDialog
        open={createOpen}
        engagements={engagements}
        engagementsTotal={engagementsTotal}
        engagementsTruncated={engagementsTruncated}
        initialEngagementId={selectedEngagementId}
        engagementsClient={engagementsClient}
        onClose={() => setCreateOpen(false)}
        onCreated={handleCreated}
      />

      <AssessmentDetailDialog
        open={detailAssessmentId !== null}
        assessmentId={detailAssessmentId}
        engagementLookup={engagementLookup}
        targetLookup={targetLookup}
        refreshToken={detailRefreshToken}
        onClose={() => {
          if (detailAssessmentId) {
            handleActiveExecutionChange(detailAssessmentId, false);
          }
          setDetailAssessmentId(null);
        }}
        onRequestCancel={(assessment) => setCancelTarget(assessment)}
        onRequestDelete={(assessment) => setDeleteTarget(assessment)}
        onActiveExecutionChange={handleActiveExecutionChange}
        onViewResults={(assessment) =>
          navigate(
            `/reports?engagementId=${assessment.engagementId}&assessmentId=${assessment.id}`,
          )
        }
      />

      <CancelAssessmentDialog
        open={cancelTarget !== null}
        assessment={cancelTarget}
        onClose={() => setCancelTarget(null)}
        onCancelled={handleCancelled}
        onConflict={handleCancelConflict}
      />

      <DeleteAssessmentDialog
        open={deleteTarget !== null}
        assessment={deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onDeleted={handleDeleted}
        onConflictOrMissing={() => {
          setDetailRefreshToken((n) => n + 1);
          triggerListReload(false);
        }}
      />
    </Box>
  );
}
