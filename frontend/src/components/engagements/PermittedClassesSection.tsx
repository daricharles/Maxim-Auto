import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  Typography,
} from '@mui/material';
import { useCallback, useEffect, useState } from 'react';
import { tauriRealRunIpcClient, type RealRunIpcClient } from '../../lib/realRunIpc';
import { isBackendUnavailableError } from '../../lib/engagementsModel';
import type { IpcError, PermittedClassesDto } from '../../types/ipc';
import { IconAlertTriangle, IconLock } from '../Icons';
import { StatusBadge } from '../StatusBadge';

/** Shown in the confirmation next to the backend's own warning; the wording is fixed. */
export const REAL_RUN_CONFIRMATION =
  'Real runs act on the network within the authorized scope.';

export interface PermittedClassesSectionProps {
  engagementId: string;
  client?: RealRunIpcClient;
}

type Pending = 'permit' | 'withdraw' | null;

export function PermittedClassesSection({
  engagementId,
  client = tauriRealRunIpcClient,
}: PermittedClassesSectionProps) {
  const [current, setCurrent] = useState<PermittedClassesDto | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<IpcError | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pending, setPending] = useState<Pending>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const result = await client.getPermittedClasses({ engagementId });
      if (cancelled) return;
      if (result.ok) {
        setCurrent(result.data);
        setLoadError(null);
      } else {
        setLoadError(result.error);
      }
      setIsLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, [client, engagementId, reloadTick]);

  const reload = useCallback(() => {
    setIsLoading(true);
    setReloadTick((tick) => tick + 1);
  }, []);

  const close = () => {
    if (isSaving) return;
    setPending(null);
    setConfirmed(false);
  };

  const apply = async () => {
    if (pending === null) return;
    setIsSaving(true);
    const permit = pending === 'permit';
    const result = await client.setPermittedClasses({
      engagementId,
      classes: permit ? ['simulation', 'real'] : ['simulation'],
      confirmRealNetworkActions: permit ? confirmed : undefined,
    });
    setIsSaving(false);
    setPending(null);
    setConfirmed(false);
    if (result.ok) {
      setCurrent(result.data);
      setActionError(null);
    } else {
      setActionError(result.error.message);
    }
  };

  const realPermitted = current?.realPermitted === true;

  return (
    <Card sx={{ mb: '24px' }} data-testid="permitted-classes-card">
      <CardHeader
        title="Real Runs"
        subheader="Whether this engagement allows runs that act on the network"
        action={
          current ? (
            <StatusBadge
              label={realPermitted ? 'Real runs permitted' : 'Simulation only'}
              tint={realPermitted ? 'amber' : 'slate'}
              size="small"
            />
          ) : null
        }
      />
      <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <Alert severity="warning" icon={<IconLock />} data-testid="permitted-classes-notice">
          <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
            {REAL_RUN_CONFIRMATION}
          </Typography>
          <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
            Permitting real runs does not start anything. Each run is still checked against the
            scope, the authorization and the safety controls, and is refused if any is not met.
            Changes are recorded in the audit log and are refused while a run is in progress.
          </Typography>
        </Alert>

        {actionError ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            data-testid="permitted-classes-action-error"
          >
            {actionError}
          </Alert>
        ) : null}

        {isLoading ? (
          <Box role="status" aria-busy="true" data-testid="permitted-classes-loading">
            <Typography variant="body2" color="text.secondary">
              Loading permitted run classes...
            </Typography>
          </Box>
        ) : loadError ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            data-testid="permitted-classes-error"
            action={
              <Button variant="outlined" size="small" onClick={reload}>
                Retry
              </Button>
            }
          >
            <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
              {isBackendUnavailableError(loadError.code)
                ? 'Local backend unavailable'
                : 'Unable to load permitted run classes'}
            </Typography>
            <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
              {loadError.message}
            </Typography>
          </Alert>
        ) : current ? (
          <Box sx={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
            <Typography variant="body2" data-testid="permitted-classes-state">
              {realPermitted
                ? 'This engagement permits simulation and real runs.'
                : 'This engagement permits simulation runs only.'}
            </Typography>
            {realPermitted ? (
              <Button
                variant="outlined"
                size="small"
                onClick={() => setPending('withdraw')}
                data-testid="withdraw-real-button"
              >
                Withdraw real runs
              </Button>
            ) : (
              <Button
                variant="contained"
                size="small"
                onClick={() => setPending('permit')}
                data-testid="permit-real-button"
              >
                Permit real runs…
              </Button>
            )}
          </Box>
        ) : null}
      </CardContent>

      <Dialog open={pending !== null} onClose={close} maxWidth="sm" fullWidth>
        {pending === 'permit' ? (
          <>
            <DialogTitle>Permit real runs for this engagement?</DialogTitle>
            <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <Alert severity="warning" icon={<IconLock />}>
                {REAL_RUN_CONFIRMATION} {current?.warning}
              </Alert>
              <FormControlLabel
                control={
                  <Checkbox
                    checked={confirmed}
                    onChange={(e) => setConfirmed(e.target.checked)}
                    disabled={isSaving}
                    inputProps={{ 'aria-label': 'I confirm' }}
                  />
                }
                label="I understand, and I am authorized to test this engagement's targets."
              />
            </DialogContent>
            <DialogActions>
              <Button onClick={close} disabled={isSaving}>
                Cancel
              </Button>
              <Button
                variant="contained"
                onClick={() => void apply()}
                disabled={!confirmed || isSaving}
                data-testid="confirm-permit-real"
              >
                {isSaving ? 'Saving...' : 'Permit real runs'}
              </Button>
            </DialogActions>
          </>
        ) : (
          <>
            <DialogTitle>Withdraw real runs?</DialogTitle>
            <DialogContent>
              <Typography variant="body2">
                New real runs are refused immediately, including any already queued. Runs in
                progress are not changed, and the change is refused while one is in progress.
              </Typography>
            </DialogContent>
            <DialogActions>
              <Button onClick={close} disabled={isSaving}>
                Cancel
              </Button>
              <Button
                variant="contained"
                color="error"
                onClick={() => void apply()}
                disabled={isSaving}
                data-testid="confirm-withdraw-real"
              >
                {isSaving ? 'Saving...' : 'Withdraw'}
              </Button>
            </DialogActions>
          </>
        )}
      </Dialog>
    </Card>
  );
}
