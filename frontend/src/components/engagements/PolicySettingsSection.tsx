import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Typography,
} from '@mui/material';
import { useCallback, useEffect, useState } from 'react';
import { formatUtcTimestamp } from '../../lib/engagementsModel';
import {
  getEngagementPolicySettings,
  PolicySettingsIpcError,
  updateEngagementPolicySettings,
} from '../../lib/policySettingsIpc';
import type { EngagementPolicySettingsDto } from '../../types/ipc';
import { IconAlertTriangle, IconLock } from '../Icons';
import { StatusBadge } from '../StatusBadge';

export interface PolicySettingsSectionProps {
  engagementId: string;
  onSettingsChanged?: (settings: EngagementPolicySettingsDto) => void;
}

export function PolicySettingsSection({
  engagementId,
  onSettingsChanged,
}: PolicySettingsSectionProps) {
  const [settings, setSettings] = useState<EngagementPolicySettingsDto | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isUpdating, setIsUpdating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmEnableOpen, setConfirmEnableOpen] = useState(false);

  const loadSettings = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const data = await getEngagementPolicySettings({ engagementId });
      setSettings(data);
    } catch (err) {
      setError(
        err instanceof PolicySettingsIpcError
          ? err.message
          : 'Unable to load engagement policy settings.',
      );
    } finally {
      setIsLoading(false);
    }
  }, [engagementId]);

  useEffect(() => {
    let active = true;
    void getEngagementPolicySettings({ engagementId })
      .then((data) => {
        if (!active) {
          return;
        }
        setSettings(data);
        setError(null);
        setIsLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) {
          return;
        }
        setError(
          err instanceof PolicySettingsIpcError
            ? err.message
            : 'Unable to load engagement policy settings.',
        );
        setIsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [engagementId]);

  async function applyPrivateTargetSetting(allowPrivateTargets: boolean) {
    if (isUpdating) {
      return;
    }
    setIsUpdating(true);
    setError(null);
    try {
      const updated = await updateEngagementPolicySettings({
        engagementId,
        allowPrivateTargets,
      });
      setSettings(updated);
      onSettingsChanged?.(updated);
    } catch (err) {
      setError(
        err instanceof PolicySettingsIpcError
          ? err.message
          : 'Unable to update engagement policy settings.',
      );
    } finally {
      setConfirmEnableOpen(false);
      setIsUpdating(false);
    }
  }

  return (
    <>
      <Card sx={{ mb: '24px' }} data-testid="engagement-policy-settings-card">
        <CardHeader
          title="Policy Settings"
          subheader="Engagement-scoped private-network testing opt-in (default deny)"
          action={
            settings ? (
              <StatusBadge
                label={settings.allowPrivateTargets ? 'Enabled' : 'Disabled (Default)'}
                tint={settings.allowPrivateTargets ? 'amber' : 'slate'}
                size="small"
              />
            ) : null
          }
        />
        <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          {isLoading ? (
            <Typography variant="body2" color="text.secondary" data-testid="policy-settings-loading">
              Loading engagement policy settings...
            </Typography>
          ) : null}

          {error ? (
            <Alert
              severity="error"
              icon={<IconAlertTriangle />}
              data-testid="policy-settings-error"
              action={
                !settings ? (
                  <Button size="small" variant="outlined" onClick={() => void loadSettings()}>
                    Retry
                  </Button>
                ) : undefined
              }
            >
              {error}
            </Alert>
          ) : null}

          {settings ? (
            <Box
              sx={{
                display: 'flex',
                alignItems: { xs: 'flex-start', sm: 'center' },
                justifyContent: 'space-between',
                flexDirection: { xs: 'column', sm: 'row' },
                gap: '16px',
              }}
            >
              <Box>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  Private-Network Testing (RFC 1918 Opt-In)
                </Typography>
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: '4px' }}>
                  {settings.allowPrivateTargets
                    ? 'Eligible private-network targets registered in this engagement may be evaluated. Tier 1 destinations (loopback, link-local, metadata) remain denied.'
                    : 'Private-network destinations are denied by default. Enable only for explicitly authorized private-network assessments in this engagement.'}
                </Typography>
                <Typography
                  variant="caption"
                  color="text.disabled"
                  sx={{ fontFamily: 'var(--font-mono)', display: 'block', mt: '4px' }}
                >
                  Last updated: {formatUtcTimestamp(settings.updatedAt)}
                </Typography>
              </Box>

              {settings.allowPrivateTargets ? (
                <Button
                  variant="outlined"
                  color="inherit"
                  disabled={isUpdating}
                  onClick={() => void applyPrivateTargetSetting(false)}
                  data-testid="disable-private-targets-button"
                >
                  {isUpdating ? 'Updating...' : 'Disable Private-Network Testing'}
                </Button>
              ) : (
                <Button
                  variant="outlined"
                  color="warning"
                  startIcon={<IconLock />}
                  disabled={isUpdating}
                  onClick={() => setConfirmEnableOpen(true)}
                  data-testid="enable-private-targets-button"
                >
                  Enable Private-Network Testing
                </Button>
              )}
            </Box>
          ) : null}
        </CardContent>
      </Card>

      <Dialog
        open={confirmEnableOpen}
        onClose={() => {
          if (!isUpdating) {
            setConfirmEnableOpen(false);
          }
        }}
        maxWidth="sm"
        fullWidth
        data-testid="enable-private-targets-dialog"
      >
        <DialogTitle>Enable Private-Network Testing for This Engagement?</DialogTitle>
        <DialogContent dividers>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <Alert severity="warning" icon={<IconAlertTriangle />}>
              This change applies only to this engagement and is recorded in the audit log.
            </Alert>
            <Typography variant="body2">
              Enabling this setting permits policy evaluation to consider eligible private-network
              destinations (RFC 1918) for this engagement. It does not authorize arbitrary targets:
            </Typography>
            <Box component="ul" sx={{ m: 0, pl: '20px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <Typography component="li" variant="body2">
                The target must still be registered in this engagement and covered by valid
                authorization.
              </Typography>
              <Typography component="li" variant="body2">
                Scope exclusions, DNS validation, Checkpoint A, Checkpoint B, and fresh prelaunch
                authorization remain mandatory.
              </Typography>
              <Typography component="li" variant="body2">
                Loopback, link-local, cloud metadata, and other prohibited Tier 1 destinations
                remain denied.
              </Typography>
              <Typography component="li" variant="body2">
                Previously denied assessments are immutable and are not retroactively changed;
                create a new assessment after updating this setting.
              </Typography>
            </Box>
          </Box>
        </DialogContent>
        <DialogActions sx={{ px: '24px', py: '16px' }}>
          <Button
            variant="outlined"
            disabled={isUpdating}
            onClick={() => setConfirmEnableOpen(false)}
            data-testid="cancel-enable-private-targets-button"
          >
            Cancel
          </Button>
          <Button
            variant="contained"
            color="warning"
            disabled={isUpdating}
            onClick={() => void applyPrivateTargetSetting(true)}
            data-testid="confirm-enable-private-targets-button"
          >
            {isUpdating ? 'Enabling...' : 'Confirm Enable'}
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
}
