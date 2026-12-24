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
import { formatUtcTimestamp } from '../../lib/engagementsModel';
import type { ExecutionDto } from '../../types/ipc';
import { IconAlertTriangle, IconInfoCircle } from '../Icons';
import { StatusBadge } from '../StatusBadge';

export interface RerunExecutionDialogProps {
  open: boolean;
  /** The finished attempt whose configuration will be reused. */
  execution: ExecutionDto | null;
  isSubmitting: boolean;
  error: string | null;
  onClose: () => void;
  onConfirm: () => void;
}

const MAX_VALUE_LENGTH = 120;

/** Shows only plain values; nested structures are summarised, never dumped. */
export function describeConfigValue(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'string') {
    return value.length > MAX_VALUE_LENGTH ? `${value.slice(0, MAX_VALUE_LENGTH)}…` : value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return `[${value.length} items]`;
  return '{…}';
}

export function RerunExecutionDialog({
  open,
  execution,
  isSubmitting,
  error,
  onClose,
  onConfirm,
}: RerunExecutionDialogProps) {
  const entries = execution ? Object.entries(execution.toolConfig) : [];
  const guardedClose = () => {
    if (!isSubmitting) onClose();
  };

  return (
    <Dialog
      open={open && execution !== null}
      onClose={guardedClose}
      disableEscapeKeyDown={isSubmitting}
      maxWidth="sm"
      fullWidth
      aria-labelledby="rerun-execution-dialog-title"
      data-testid="rerun-execution-dialog"
    >
      {execution ? (
        <>
          <DialogTitle id="rerun-execution-dialog-title">Rerun Assessment</DialogTitle>
          <DialogContent>
            <Alert severity="info" icon={<IconInfoCircle />} sx={{ mb: '16px' }}>
              <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                This starts a new attempt #{execution.attemptNumber + 1}.
              </Typography>
              <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                Attempt #{execution.attemptNumber}, its findings, evidence and any exported reports
                are kept unchanged. Authorization, scope, emergency-stop state and runtime readiness
                are re-verified now; the rerun is blocked if any check fails.
              </Typography>
            </Alert>

            <Typography variant="eyebrow">Configuration to reuse</Typography>
            <Box
              sx={{ display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '6px 16px', my: '12px' }}
              data-testid="rerun-config-summary"
            >
              <Typography variant="caption" color="text.secondary">
                Previous attempt
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <StatusBadge
                  label={execution.status.toUpperCase()}
                  tint={execution.status === 'completed' ? 'mint' : 'slate'}
                  size="small"
                />
                <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                  #{execution.attemptNumber}
                  {execution.finishedAt ? ` · ${formatUtcTimestamp(execution.finishedAt)}` : ''}
                </Typography>
              </Box>
              <Typography variant="caption" color="text.secondary">
                Tool
              </Typography>
              <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                {execution.toolId} {execution.toolVersion}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                Timeout
              </Typography>
              <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                {execution.timeoutSeconds} seconds
              </Typography>
              {entries.length === 0 ? (
                <>
                  <Typography variant="caption" color="text.secondary">
                    Options
                  </Typography>
                  <Typography variant="caption">None</Typography>
                </>
              ) : (
                entries.map(([key, value]) => (
                  <Box key={key} sx={{ display: 'contents' }}>
                    <Typography variant="caption" color="text.secondary">
                      {key}
                    </Typography>
                    <Typography
                      variant="caption"
                      sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}
                    >
                      {describeConfigValue(value)}
                    </Typography>
                  </Box>
                ))
              )}
            </Box>

            <Divider sx={{ mb: '12px' }} />

            <Typography variant="caption" color="text.secondary">
              Starting the rerun is your explicit Checkpoint B approval for this attempt.
            </Typography>

            <Box role="alert" sx={{ mt: error ? '12px' : 0 }}>
              {error ? (
                <Alert
                  severity="error"
                  icon={<IconAlertTriangle />}
                  data-testid="rerun-execution-error"
                >
                  {error}
                </Alert>
              ) : null}
            </Box>
          </DialogContent>
          <DialogActions sx={{ px: '24px', pb: '20px' }}>
            <Button variant="outlined" onClick={guardedClose} disabled={isSubmitting}>
              Cancel
            </Button>
            <Button
              variant="contained"
              onClick={onConfirm}
              disabled={isSubmitting}
              data-testid="rerun-execution-confirm"
            >
              {isSubmitting ? 'Queueing...' : 'Start Rerun'}
            </Button>
          </DialogActions>
        </>
      ) : null}
    </Dialog>
  );
}
