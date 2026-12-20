import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
} from '@mui/material';
import type { ExecutionControl } from '../hooks/useExecutionControl';
import type { StopStatusDto } from '../types/ipc';
import { IconAlertTriangle } from './Icons';

const STOP_MESSAGES: Record<Exclude<StopStatusDto['state'], 'idle'>, string> = {
  stopping: 'Stopping. Work is still being cancelled and verified.',
  stopped: 'Emergency stop complete. New work is blocked until you reset it.',
  stop_unconfirmed:
    'Stop not confirmed. Some work could not be observed and may still be running.',
  stop_failed: 'Stop failed. Some work is still running or could not be removed.',
};

export function EmergencyStopButton({ control }: { control: ExecutionControl }) {
  return (
    <Button
      variant="contained"
      color="error"
      size="small"
      data-testid="global-emergency-stop"
      disabled={control.busy}
      onClick={() => void control.stop()}
      sx={{ whiteSpace: 'nowrap', flexShrink: 0 }}
    >
      Emergency Stop
    </Button>
  );
}

export function ExecutionControlBanner({ control }: { control: ExecutionControl }) {
  const { state, unknownSince, closeBlockedState, actionError } = control;
  const stop = state?.stop;
  const notices: { key: string; severity: 'error' | 'warning' | 'info'; text: string }[] = [];

  if (unknownSince) {
    notices.push({
      key: 'unknown',
      severity: 'warning',
      text: `Execution state unknown since ${unknownSince.toLocaleTimeString('en-GB')}. Work may still be running.`,
    });
  }
  if (state?.stopPending) {
    notices.push({
      key: 'pending',
      severity: 'error',
      text: 'Emergency stop has not reached the backend yet. It will be sent when it reconnects.',
    });
  }
  if (state?.session === 'held_elsewhere') {
    notices.push({
      key: 'session',
      severity: 'info',
      text: 'Another instance controls the backend. This window can only view and stop.',
    });
  }
  if (actionError) {
    notices.push({ key: 'action', severity: 'error', text: actionError });
  }

  return (
    <Box data-testid="execution-control-banner">
      {notices.map((notice) => (
        <Alert key={notice.key} severity={notice.severity} icon={<IconAlertTriangle />} square>
          {notice.text}
        </Alert>
      ))}
      {stop && stop.state !== 'idle' ? (
        <Alert
          severity={stop.state === 'stopped' ? 'info' : 'error'}
          icon={<IconAlertTriangle />}
          square
          data-testid="stop-status"
          action={
            stop.state === 'stopped' ? (
              <Button
                size="small"
                color="inherit"
                disabled={control.busy}
                onClick={() => void control.reset()}
              >
                Reset
              </Button>
            ) : undefined
          }
        >
          {STOP_MESSAGES[stop.state]}
          {stop.items.slice(0, 5).map((item) => (
            <Box key={`${item.kind}-${item.item_id}`} sx={{ fontSize: 12 }}>
              {item.kind} {item.item_id}: {item.detail}
            </Box>
          ))}
        </Alert>
      ) : null}

      <Dialog open={closeBlockedState !== null} onClose={control.dismissClose}>
        <DialogTitle>Work may still be running</DialogTitle>
        <DialogContent>
          <DialogContentText>
            The emergency stop was not confirmed (state: {closeBlockedState}). Closing the window
            does not stop anything that is still running.
          </DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={control.dismissClose}>Keep open</Button>
          <Button color="error" disabled={control.busy} onClick={() => void control.closeAnyway()}>
            Close anyway
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
