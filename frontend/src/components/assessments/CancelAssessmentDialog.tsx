import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  TextField,
  Typography,
} from '@mui/material';
import { useEffect, useRef, useState } from 'react';
import {
  AssessmentIpcError,
  MAX_CANCELLATION_REASON_LEN,
  cancelAssessment,
} from '../../lib/assessmentsIpc';
import { isBackendUnavailableError } from '../../lib/engagementsModel';
import type { AssessmentDto } from '../../types/ipc';
import { IconAlertTriangle } from '../Icons';

export interface CancelAssessmentDialogProps {
  open: boolean;
  assessment: AssessmentDto | null;
  onClose: () => void;
  onCancelled: (updated: AssessmentDto) => void;
  onConflict?: () => void;
}

interface CancelAssessmentFormProps {
  assessment: AssessmentDto;
  isSubmitting: boolean;
  onSubmitReason: (reason: string) => Promise<string | null>;
  onClose: () => void;
}

function CancelAssessmentForm({
  assessment,
  isSubmitting,
  onSubmitReason,
  onClose,
}: CancelAssessmentFormProps) {
  const [reason, setReason] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isSubmitting) {
      return;
    }

    setValidationError(null);
    setSubmitError(null);

    const trimmed = reason.trim();
    if (!trimmed) {
      setValidationError('A cancellation reason is required.');
      return;
    }
    if (trimmed.length > MAX_CANCELLATION_REASON_LEN) {
      setValidationError(
        `Cancellation reason must be ${MAX_CANCELLATION_REASON_LEN} characters or fewer.`,
      );
      return;
    }

    const errorMessage = await onSubmitReason(trimmed);
    if (errorMessage) {
      setSubmitError(errorMessage);
    }
  }

  return (
    <form onSubmit={handleSubmit} noValidate>
      <DialogTitle id="cancel-assessment-dialog-title">Confirm Assessment Cancellation</DialogTitle>
      <DialogContent>
        <Typography variant="body2" color="text.secondary" sx={{ mb: '12px' }}>
          Cancelling an assessment transitions it to a terminal <strong>Cancelled</strong> state and
          records an immutable audit event. This action cannot be undone.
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
          <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
            {assessment.name}
          </Typography>
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ fontFamily: 'var(--font-mono)', display: 'block', mt: '2px' }}
          >
            ID: {assessment.id}
          </Typography>
        </Box>

        <Divider sx={{ mb: '16px' }} />

        {validationError ? (
          <Alert
            severity="warning"
            role="alert"
            icon={<IconAlertTriangle />}
            sx={{ mb: '16px' }}
            data-testid="cancel-assessment-validation-error"
          >
            {validationError}
          </Alert>
        ) : null}

        {submitError ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            sx={{ mb: '16px' }}
            data-testid="cancel-assessment-submit-error"
          >
            {submitError}
          </Alert>
        ) : null}

        <TextField
          required
          fullWidth
          multiline
          minRows={3}
          id="cancel-assessment-reason"
          label="Cancellation Reason"
          placeholder="Explain why this policy-verified assessment is being cancelled..."
          value={reason}
          disabled={isSubmitting}
          onChange={(e) => {
            setReason(e.target.value);
            setValidationError(null);
          }}
          inputProps={{
            maxLength: MAX_CANCELLATION_REASON_LEN + 20,
            'data-testid': 'cancel-assessment-reason-input',
          }}
          helperText={`${reason.trim().length}/${MAX_CANCELLATION_REASON_LEN} characters`}
        />
      </DialogContent>
      <DialogActions sx={{ px: '24px', pb: '20px' }}>
        <Button variant="outlined" onClick={onClose} disabled={isSubmitting}>
          Keep Assessment
        </Button>
        <Button
          type="submit"
          variant="contained"
          color="error"
          disabled={isSubmitting}
          data-testid="cancel-assessment-confirm-button"
        >
          {isSubmitting ? 'Cancelling...' : 'Confirm Cancellation'}
        </Button>
      </DialogActions>
    </form>
  );
}

export function CancelAssessmentDialog({
  open,
  assessment,
  onClose,
  onCancelled,
  onConflict,
}: CancelAssessmentDialogProps) {
  const [isSubmitting, setIsSubmitting] = useState(false);
  const submittingRef = useRef(false);
  const openRef = useRef(open && assessment !== null);
  useEffect(() => {
    openRef.current = open && assessment !== null;
  }, [open, assessment]);

  function handleGuardedClose() {
    if (submittingRef.current || isSubmitting) {
      return;
    }
    onClose();
  }

  async function handleSubmitReason(trimmedReason: string): Promise<string | null> {
    if (!assessment || submittingRef.current) {
      return null;
    }
    submittingRef.current = true;
    setIsSubmitting(true);
    try {
      const updated = await cancelAssessment({
        assessmentId: assessment.id,
        reason: trimmedReason,
      });
      if (openRef.current) {
        onCancelled(updated);
      }
      return null;
    } catch (err: unknown) {
      if (!openRef.current) {
        return null;
      }
      if (err instanceof AssessmentIpcError) {
        if (err.code === 'conflict') {
          onConflict?.();
          return 'This assessment can no longer be cancelled because its status has already changed. The latest state has been refreshed.';
        }
        if (isBackendUnavailableError(err.code)) {
          return 'Local backend is currently unavailable. Please retry once ready.';
        }
        return err.message;
      }
      return 'Unable to cancel assessment.';
    } finally {
      submittingRef.current = false;
      setIsSubmitting(false);
    }
  }

  return (
    <Dialog
      open={open && assessment !== null}
      onClose={handleGuardedClose}
      disableEscapeKeyDown={isSubmitting}
      maxWidth="sm"
      fullWidth
      aria-labelledby="cancel-assessment-dialog-title"
    >
      {open && assessment ? (
        <CancelAssessmentForm
          key={assessment.id}
          assessment={assessment}
          isSubmitting={isSubmitting}
          onSubmitReason={handleSubmitReason}
          onClose={handleGuardedClose}
        />
      ) : null}
    </Dialog>
  );
}
