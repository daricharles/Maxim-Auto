import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Typography,
} from '@mui/material';
import { useEffect, useState } from 'react';
import { AssessmentIpcError, getAssessment } from '../../lib/assessmentsIpc';
import {
  getAssessmentStatusPresentation,
  getPolicyOutcomePresentation,
  isAssessmentCancellable,
} from '../../lib/assessmentsModel';
import { formatUtcTimestamp, isBackendUnavailableError } from '../../lib/engagementsModel';
import type { AssessmentDto, EngagementDto, TargetDto } from '../../types/ipc';
import { IconAlertTriangle, IconInfoCircle, IconLock, IconRefresh } from '../Icons';
import { StatusBadge } from '../StatusBadge';
import { AssessmentExecutionPanel } from './AssessmentExecutionPanel';
import { MultiToolRunPanel } from './MultiToolRunPanel';

export interface AssessmentDetailDialogProps {
  open: boolean;
  assessmentId: string | null;
  engagementLookup: ReadonlyMap<string, EngagementDto>;
  targetLookup: ReadonlyMap<string, TargetDto>;
  refreshToken: number;
  onClose: () => void;
  onRequestCancel: (assessment: AssessmentDto) => void;
  onRequestDelete?: (assessment: AssessmentDto) => void;
  onActiveExecutionChange?: (assessmentId: string, hasActive: boolean) => void;
  onViewResults?: (assessment: AssessmentDto) => void;
}

interface DetailFieldProps {
  label: string;
  children: React.ReactNode;
}

function DetailField({ label, children }: DetailFieldProps) {
  return (
    <Box>
      <Typography
        variant="caption"
        color="text.secondary"
        sx={{ display: 'block', fontWeight: 600, mb: '4px', textTransform: 'uppercase' }}
      >
        {label}
      </Typography>
      {children}
    </Box>
  );
}

interface AssessmentDetailBodyProps {
  assessmentId: string;
  engagementLookup: ReadonlyMap<string, EngagementDto>;
  targetLookup: ReadonlyMap<string, TargetDto>;
  refreshToken: number;
  onClose: () => void;
  onRequestCancel: (assessment: AssessmentDto) => void;
  onRequestDelete?: (assessment: AssessmentDto) => void;
  onActiveExecutionChange?: (assessmentId: string, hasActive: boolean) => void;
  onViewResults?: (assessment: AssessmentDto) => void;
}

function AssessmentDetailBody({
  assessmentId,
  engagementLookup,
  targetLookup,
  refreshToken,
  onClose,
  onRequestCancel,
  onRequestDelete,
  onActiveExecutionChange,
  onViewResults,
}: AssessmentDetailBodyProps) {
  const [assessment, setAssessment] = useState<AssessmentDto | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<AssessmentIpcError | null>(null);
  const [manualReloadNonce, setManualReloadNonce] = useState(0);
  const [hasActiveExecution, setHasActiveExecution] = useState(false);
  const [hasActiveRun, setHasActiveRun] = useState(false);
  const isDeletionBlocked = hasActiveExecution || hasActiveRun;

  useEffect(() => {
    if (assessment) {
      onActiveExecutionChange?.(assessment.id, isDeletionBlocked);
    }
  }, [assessment, isDeletionBlocked, onActiveExecutionChange]);

  useEffect(() => {
    return () => {
      onActiveExecutionChange?.(assessmentId, false);
    };
  }, [assessmentId, onActiveExecutionChange]);

  useEffect(() => {
    let active = true;
    void getAssessment({ assessmentId })
      .then((data) => {
        if (!active) {
          return;
        }
        setAssessment(data);
        setError(null);
        setIsLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) {
          return;
        }
        setError(
          err instanceof AssessmentIpcError
            ? err
            : new AssessmentIpcError('backend_unavailable', 'Unable to load assessment.'),
        );
        setIsLoading(false);
      });

    return () => {
      active = false;
    };
  }, [assessmentId, refreshToken, manualReloadNonce]);

  function handleRetryOrRefresh() {
    setIsLoading(true);
    setError(null);
    setManualReloadNonce((n) => n + 1);
  }

  const resolvedEngagement = assessment ? engagementLookup.get(assessment.engagementId) : undefined;
  const resolvedTarget = assessment ? targetLookup.get(assessment.targetId) : undefined;
  const statusView = assessment ? getAssessmentStatusPresentation(assessment.status) : null;
  const outcomeView = assessment
    ? getPolicyOutcomePresentation(assessment.checkpointAOutcome)
    : null;
  const canCancel = assessment ? isAssessmentCancellable(assessment.status) : false;

  return (
    <>
      <DialogTitle
        id="assessment-detail-dialog-title"
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '12px',
          flexWrap: 'wrap',
        }}
      >
        <span>Assessment Details</span>
        <Button
          variant="outlined"
          size="small"
          startIcon={<IconRefresh />}
          disabled={isLoading}
          onClick={handleRetryOrRefresh}
        >
          Refresh
        </Button>
      </DialogTitle>

      <DialogContent dividers>
        {isLoading && !assessment ? (
          <Box
            role="status"
            aria-busy="true"
            data-testid="assessment-detail-loading"
            sx={{ py: '32px', textAlign: 'center' }}
          >
            <Typography variant="body2" color="text.secondary">
              Loading authoritative assessment record from the local backend...
            </Typography>
          </Box>
        ) : error ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            data-testid="assessment-detail-error"
            action={
              <Button variant="outlined" size="small" onClick={handleRetryOrRefresh}>
                Retry
              </Button>
            }
          >
            <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
              {isBackendUnavailableError(error.code)
                ? 'Local backend unavailable'
                : 'Unable to load assessment details'}
            </Typography>
            <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
              {error.message}
            </Typography>
          </Alert>
        ) : assessment && statusView && outcomeView ? (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
            <Box
              sx={{
                display: 'flex',
                alignItems: 'flex-start',
                justifyContent: 'space-between',
                gap: '16px',
                flexWrap: 'wrap',
              }}
            >
              <Box>
                <Typography variant="h6" sx={{ fontWeight: 700 }}>
                  {assessment.name}
                </Typography>
                <Typography
                  variant="caption"
                  color="text.secondary"
                  sx={{ fontFamily: 'var(--font-mono)', display: 'block', mt: '2px' }}
                  data-testid="assessment-detail-id"
                >
                  ID: {assessment.id}
                </Typography>
              </Box>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <StatusBadge label={statusView.label} tint={statusView.tint} />
                <StatusBadge label={`Checkpoint A: ${outcomeView.label}`} tint={outcomeView.tint} />
              </Box>
            </Box>

            <Alert
              severity="info"
              icon={<IconLock />}
              data-testid="assessment-detail-execution-indicator"
            >
              <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                Execution Permitted: {assessment.allowsExecution ? 'Yes' : 'No (Disabled)'}
              </Typography>
              <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                {statusView.description}
              </Typography>
            </Alert>

            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, minmax(0, 1fr))' },
                gap: '16px',
              }}
            >
              <DetailField label="Engagement">
                {resolvedEngagement ? (
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {resolvedEngagement.name}
                  </Typography>
                ) : null}
                <Typography
                  variant="caption"
                  color="text.secondary"
                  sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}
                >
                  {assessment.engagementId}
                </Typography>
              </DetailField>

              <DetailField label="Target">
                {resolvedTarget ? (
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {resolvedTarget.name} ({resolvedTarget.value})
                  </Typography>
                ) : null}
                <Typography
                  variant="caption"
                  color="text.secondary"
                  sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}
                >
                  {assessment.targetId}
                </Typography>
              </DetailField>

              <DetailField label="Created">
                <Typography
                  variant="body2"
                  sx={{ fontFamily: 'var(--font-mono)', fontSize: 13 }}
                  title={assessment.createdAt}
                >
                  {formatUtcTimestamp(assessment.createdAt)}
                </Typography>
              </DetailField>

              <DetailField label="Last Updated">
                <Typography
                  variant="body2"
                  sx={{ fontFamily: 'var(--font-mono)', fontSize: 13 }}
                  title={assessment.updatedAt}
                >
                  {formatUtcTimestamp(assessment.updatedAt)}
                </Typography>
              </DetailField>
            </Box>

            <DetailField label="Description">
              <Typography
                variant="body2"
                color={assessment.description ? 'text.primary' : 'text.secondary'}
              >
                {assessment.description ?? 'No description provided.'}
              </Typography>
            </DetailField>

            <Divider />

            <Box sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <DetailField label="Checkpoint A Policy Snapshot Reference">
                {assessment.checkpointASnapshotId ? (
                  <Typography
                    variant="body2"
                    sx={{ fontFamily: 'var(--font-mono)', fontSize: 13, wordBreak: 'break-all' }}
                    data-testid="assessment-detail-snapshot-id"
                  >
                    {assessment.checkpointASnapshotId}
                  </Typography>
                ) : (
                  <Typography
                    variant="body2"
                    color="text.secondary"
                    data-testid="assessment-detail-snapshot-none"
                  >
                    None recorded
                  </Typography>
                )}
              </DetailField>

              <DetailField label="Checkpoint A Policy Reason Codes">
                <Box
                  sx={{ display: 'flex', flexWrap: 'wrap', gap: '8px', mt: '4px' }}
                  data-testid="assessment-detail-reason-codes"
                >
                  {assessment.checkpointAReasonCodes.map((code) => (
                    <Chip
                      key={code}
                      data-tint="slate"
                      size="small"
                      label={code}
                      sx={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
                    />
                  ))}
                </Box>
              </DetailField>
            </Box>

            {assessment.status === 'cancelled' ||
            assessment.cancelledAt !== null ||
            assessment.cancellationReason !== null ? (
              <>
                <Divider />
                <Alert
                  severity="info"
                  icon={<IconInfoCircle />}
                  data-testid="assessment-detail-cancellation-info"
                >
                  <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                    Cancellation Record
                  </Typography>
                  <Typography
                    variant="caption"
                    sx={{ color: 'inherit', display: 'block', mt: '4px' }}
                  >
                    Cancelled At: {formatUtcTimestamp(assessment.cancelledAt)}
                  </Typography>
                  <Typography variant="body2" sx={{ color: 'inherit', mt: '4px' }}>
                    Reason: {assessment.cancellationReason ?? 'Not recorded'}
                  </Typography>
                </Alert>
              </>
            ) : null}

            {assessment.status === 'policy_verified' ? (
              <>
                <Divider />
                <MultiToolRunPanel
                  assessmentId={assessment.id}
                  onActiveRunChange={setHasActiveRun}
                />
                <Divider />
                <AssessmentExecutionPanel
                  assessmentId={assessment.id}
                  onViewResults={onViewResults ? () => onViewResults(assessment) : undefined}
                  onActiveExecutionChange={setHasActiveExecution}
                />
              </>
            ) : null}
          </Box>
        ) : null}
      </DialogContent>

      <DialogActions sx={{ px: '24px', py: '16px', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          {assessment && canCancel ? (
            <Button
              variant="outlined"
              color="error"
              onClick={() => onRequestCancel(assessment)}
              data-testid="assessment-detail-cancel-button"
            >
              Cancel Assessment
            </Button>
          ) : null}
          {assessment && onRequestDelete ? (
            <Button
              variant="outlined"
              color="error"
              disabled={isDeletionBlocked}
              onClick={() => onRequestDelete(assessment)}
              data-testid="assessment-detail-delete-button"
            >
              Delete Assessment
            </Button>
          ) : null}
          {assessment && isDeletionBlocked ? (
            <Typography variant="caption" color="text.secondary" data-testid="assessment-detail-delete-blocked-note">
              Cannot delete while an execution, multi-tool run, or cleanup is active.
            </Typography>
          ) : null}
        </Box>
        <Button variant="contained" onClick={onClose}>
          Close
        </Button>
      </DialogActions>
    </>
  );
}

export function AssessmentDetailDialog({
  open,
  assessmentId,
  engagementLookup,
  targetLookup,
  refreshToken,
  onClose,
  onRequestCancel,
  onRequestDelete,
  onActiveExecutionChange,
  onViewResults,
}: AssessmentDetailDialogProps) {
  return (
    <Dialog
      open={open && assessmentId !== null}
      onClose={onClose}
      maxWidth="md"
      fullWidth
      aria-labelledby="assessment-detail-dialog-title"
      data-testid="assessment-detail-dialog"
    >
      {open && assessmentId ? (
        <AssessmentDetailBody
          key={assessmentId}
          assessmentId={assessmentId}
          engagementLookup={engagementLookup}
          targetLookup={targetLookup}
          refreshToken={refreshToken}
          onClose={onClose}
          onRequestCancel={onRequestCancel}
          onRequestDelete={onRequestDelete}
          onActiveExecutionChange={onActiveExecutionChange}
          onViewResults={onViewResults}
        />
      ) : null}
    </Dialog>
  );
}
