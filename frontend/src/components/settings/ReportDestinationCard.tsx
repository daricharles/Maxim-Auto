import { Alert, Box, Button, Card, CardContent, CardHeader, TextField, Typography } from '@mui/material';
import { useCallback, useEffect, useState } from 'react';
import { getReportDestination, ReportIpcError, updateReportDestination } from '../../lib/reportsIpc';
import type { CrystallineTint } from '../../theme/crystallineMuiTheme.js';
import type { ReportDestinationResponse } from '../../types/ipc';
import { IconAlertTriangle, IconInfoCircle } from '../Icons';
import { StatusBadge } from '../StatusBadge';

type LoadState = 'loading' | 'ready' | 'error';

function describeSource(dest: ReportDestinationResponse): {
  label: string;
  tint: CrystallineTint;
  text: string;
} {
  switch (dest.source) {
    case 'configured':
      return {
        label: 'Custom Folder',
        tint: 'mint',
        text: 'Exported reports are written to the folder you chose.',
      };
    case 'desktop_default':
      return {
        label: 'Desktop Default',
        tint: 'indigo',
        text: 'No folder chosen. Reports go to your Desktop.',
      };
    default:
      return {
        label: 'Unavailable',
        tint: 'amber',
        text: dest.configuredDirectory
          ? 'The chosen folder no longer exists or cannot be written to. Exports are blocked until you choose another or clear it.'
          : 'No folder is chosen and the Desktop could not be found. Choose a folder to enable exports.',
      };
  }
}

export function ReportDestinationCard() {
  const [dest, setDest] = useState<ReportDestinationResponse | null>(null);
  const [state, setState] = useState<LoadState>('loading');
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const [reloadNonce, setReloadNonce] = useState(0);

  const retry = useCallback(() => {
    setState('loading');
    setLoadError(null);
    setReloadNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const resp = await getReportDestination();
        if (cancelled) return;
        setDest(resp);
        setDraft(resp.configuredDirectory ?? '');
        setLoadError(null);
        setState('ready');
      } catch (err) {
        if (cancelled) return;
        setLoadError(
          err instanceof ReportIpcError ? err.message : 'Unable to load the report folder.',
        );
        setState('error');
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [reloadNonce]);

  async function save(directory: string | null) {
    setBusy(true);
    setSaveError(null);
    setSaved(false);
    try {
      const resp = await updateReportDestination(directory);
      setDest(resp);
      setDraft(resp.configuredDirectory ?? '');
      setSaved(true);
    } catch (err) {
      setSaveError(
        err instanceof ReportIpcError ? err.message : 'Unable to save the report folder.',
      );
    } finally {
      setBusy(false);
    }
  }

  const meta = dest ? describeSource(dest) : null;
  const unchanged = dest !== null && draft.trim() === (dest.configuredDirectory ?? '');

  return (
    <Card sx={{ mb: '24px' }} data-testid="settings-report-destination-card">
      <CardHeader
        title="Report Location"
        subheader="Choose the folder where exported assessment reports are saved"
        action={
          meta ? (
            <Box
              role="status"
              aria-live="polite"
              data-testid="report-destination-status"
              sx={{ display: 'inline-flex', alignItems: 'center' }}
            >
              <StatusBadge label={meta.label} tint={meta.tint} size="small" />
            </Box>
          ) : null
        }
      />
      <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        {state === 'loading' ? (
          <Typography variant="caption" color="text.secondary" role="status">
            Loading report folder...
          </Typography>
        ) : null}

        {state === 'error' ? (
          <Alert
            severity="error"
            icon={<IconAlertTriangle />}
            data-testid="report-destination-load-error"
            action={
              <Button size="small" variant="outlined" onClick={retry}>
                Retry
              </Button>
            }
          >
            {loadError}
          </Alert>
        ) : null}

        {state === 'ready' && dest && meta ? (
          <>
            <Alert
              severity={dest.source === 'unavailable' ? 'warning' : 'info'}
              icon={dest.source === 'unavailable' ? <IconAlertTriangle /> : <IconInfoCircle />}
            >
              <Typography variant="body2" sx={{ color: 'inherit' }}>
                {meta.text}
              </Typography>
              {dest.effectiveDirectory ? (
                <Typography
                  variant="caption"
                  sx={{ color: 'inherit', display: 'block', mt: '2px', wordBreak: 'break-all' }}
                  data-testid="report-destination-effective"
                >
                  Currently saving to: {dest.effectiveDirectory}
                </Typography>
              ) : null}
            </Alert>

            {saveError ? (
              <Alert severity="error" icon={<IconAlertTriangle />} data-testid="report-destination-error">
                {saveError}
              </Alert>
            ) : null}
            {saved && !saveError ? (
              <Alert severity="success" data-testid="report-destination-saved">
                Report folder saved.
              </Alert>
            ) : null}

            <TextField
              size="small"
              label="Report Folder"
              placeholder="/home/you/Documents/CyberSentinelReports"
              helperText="Absolute path to an existing, writable folder. System, credential and application-data folders are refused."
              value={draft}
              onChange={(e) => {
                setDraft(e.target.value);
                setSaved(false);
              }}
              disabled={busy}
              fullWidth
              slotProps={{
                htmlInput: { 'data-testid': 'report-destination-input', maxLength: 4096 },
              }}
            />

            <Box sx={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              <Button
                variant="contained"
                size="small"
                disabled={busy || draft.trim() === '' || unchanged}
                onClick={() => void save(draft)}
                data-testid="report-destination-save"
              >
                {busy ? 'Saving...' : 'Save Folder'}
              </Button>
              <Button
                variant="outlined"
                size="small"
                disabled={busy || dest.configuredDirectory === null}
                onClick={() => void save(null)}
                data-testid="report-destination-clear"
              >
                Use Desktop Default
              </Button>
            </Box>
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}
