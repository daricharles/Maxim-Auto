import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Typography,
} from '@mui/material';
import { useEffect, useRef, useState } from 'react';
import { AssessmentIpcError, deleteAssessment } from '../../lib/assessmentsIpc';
import { getAssessmentStatusPresentation } from '../../lib/assessmentsModel';
import { isBackendUnavailableError } from '../../lib/engagementsModel';
import type { AssessmentDto } from '../../types/ipc';
import { IconAlertTriangle, IconInfoCircle } from '../Icons';
import { StatusBadge } from '../StatusBadge';

export interface DeleteAssessmentDialogProps {
  open: boolean;
  assessment: AssessmentDto | null;
  onClose: () => void;
  onDeleted: (deleted: AssessmentDto) => void;
  onConflictOrMissing?: () => void;
}

interface DeleteAssessmentBodyProps {
  assessment: AssessmentDto;
  isSubmitting: boolean;
  error: string | null;
  onConfirm: () => void;
  onClose: () => void;
}

function DeleteAssessmentBody({
  assessment,
  isSubmitting,
  error,
  onConfirm,
  onClose,
}: DeleteAssessmentBodyProps) {
  const statusView = getAssessmentStatusPresentation(assessment.status);

  return (
    <>
      <DialogTitle id="delete-assessment-dialog-title">Delete Assessment</DialogTitle>
      <DialogContent>
        <Typography variant="body2" color="text.secondary" sx={{ mb: '12px' }}>
          This performs a <strong>soft deletion</strong>. The assessment will be hidden from
          assessment listings, detail views, runs, executions, findings, logs, and reports, and can
          no longer be queued or executed.
        </Typography>

        <Box
          sx={(theme) => ({
            p: '12px 14px',
            mb: '16px',
            borderRadius: '10px',
            border: `1px solid ${theme.palette.divider}`,
            backgroundColor: theme.palette.crystalline['color-surface-subtle'],
          })}
        >
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '8px',
              flexWrap: 'wrap',
            }}
          >
            <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
              {assessment.name}
            </Typography>
            <StatusBadge label={statusView.shortLabel} tint={statusView.tint} size="small" />
          </Box>
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ fontFamily: 'var(--font-mono)', display: 'block', mt: '4px' }}
          >
            ID: {assessment.id}
          </Typography>
        </Box>

        <Alert severity="info" icon={<IconInfoCircle />} sx={{ mb: error ? '16px' : 0 }}>
          Audit history (including Recent Activity and the Activity Log), underlying execution
          records, findings, stored evidence files, policy snapshots, and shared engagements,
          targets, and authorizations remain preserved. Deletion is blocked while an execution or
          multi-tool run is active, has unprepared tool slots, or has unresolved cleanup.
        </Alert>

        {error ? (
          <>
            <Divider sx={{ my: '12px' }} />
            <Alert
              severity="error"
              role="alert"
              icon={<IconAlertTriangle />}
              data-testid="delete-assessment-error"
            >
              {error}
            </Alert>
          </>
        ) : null}
      </DialogContent>
      <DialogActions sx={{ px: '24px', pb: '20px' }}>
        <Button variant="outlined" onClick={onClose} disabled={isSubmitting}>
          Keep Assessment
        </Button>
        <Button
          variant="contained"
          color="error"
          disabled={isSubmitting}
          onClick={onConfirm}
          data-testid="confirm-delete-assessment-button"
        >
          {isSubmitting ? 'Deleting...' : 'Delete Assessment'}
        </Button>
      </DialogActions>
    </>
  );
}

export function DeleteAssessmentDialog({
  open,
  assessment,
  onClose,
  onDeleted,
  onConflictOrMissing,
}: DeleteAssessmentDialogProps) {
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlightRef = useRef(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    inFlightRef.current = false;
  }, [open, assessment?.id]);

  function handleClose() {
    if (isSubmitting || inFlightRef.current) {
      return;
    }
    setError(null);
    onClose();
  }

  async function handleConfirm() {
    if (!assessment || isSubmitting || inFlightRef.current) {
      return;
    }
    inFlightRef.current = true;
    setIsSubmitting(true);
    setError(null);
    try {
      await deleteAssessment({ assessmentId: assessment.id });
      onDeleted(assessment);
    } catch (err: unknown) {
      const ipcErr =
        err instanceof AssessmentIpcError
          ? err
          : new AssessmentIpcError('backend_unavailable', 'Unable to delete assessment.');
      const message = isBackendUnavailableError(ipcErr.code)
        ? 'Local backend is unavailable. Please try again when ready.'
        : ipcErr.message;
      setError(message);
      if (ipcErr.code === 'conflict' || ipcErr.code === 'not_found') {
        onConflictOrMissing?.();
      }
    } finally {
      inFlightRef.current = false;
      setIsSubmitting(false);
    }
  }

  return (
    <Dialog
      open={open && assessment !== null}
      onClose={(_event, reason) => {
        if (isSubmitting && (reason === 'backdropClick' || reason === 'escapeKeyDown')) {
          return;
        }
        handleClose();
      }}
      maxWidth="sm"
      fullWidth
      aria-labelledby="delete-assessment-dialog-title"
      data-testid="delete-assessment-dialog"
    >
      {open && assessment ? (
        <DeleteAssessmentBody
          key={assessment.id}
          assessment={assessment}
          isSubmitting={isSubmitting}
          error={error}
          onConfirm={() => void handleConfirm()}
          onClose={handleClose}
        />
      ) : null}
    </Dialog>
  );
}
