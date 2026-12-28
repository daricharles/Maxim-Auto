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
  TextField,
  Typography,
} from '@mui/material';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  MAX_ATTESTATION_EVIDENCE_LENGTH,
  MAX_ATTESTATION_HOSTNAMES,
  tauriHostnameAttestationIpcClient,
  type HostnameAttestationIpcClient,
} from '../../lib/engagementsIpc';
import {
  formatUtcTimestamp,
  isBackendUnavailableError,
  utcDateTimeInputToIso,
} from '../../lib/engagementsModel';
import type { HostnameAttestationDto, IpcError } from '../../types/ipc';
import { IconAlertTriangle, IconLock, IconPlus } from '../Icons';
import { StatusBadge } from '../StatusBadge';

/** Standing wording (ADR-020 section 26); the backend sends the same text with every record. */
export const HOSTNAME_SCOPE_NOTICE =
  'HTTPS hostname scope is not technically enforced; IP scope only';

type AttestationState = 'active' | 'expired' | 'not_yet_valid' | 'revoked';

export function classifyAttestation(
  record: Pick<HostnameAttestationDto, 'validFrom' | 'validUntil' | 'revokedAt'>,
  nowMs: number,
): AttestationState {
  if (record.revokedAt !== null) {
    return 'revoked';
  }
  if (nowMs < Date.parse(record.validFrom)) {
    return 'not_yet_valid';
  }
  // The end instant is exclusive, matching the backend evaluator.
  return nowMs >= Date.parse(record.validUntil) ? 'expired' : 'active';
}

const STATE_LABEL: Record<AttestationState, string> = {
  active: 'Active',
  expired: 'Expired',
  not_yet_valid: 'Not yet valid',
  revoked: 'Revoked',
};

const STATE_TINT = {
  active: 'indigo',
  expired: 'slate',
  not_yet_valid: 'slate',
  revoked: 'slate',
} as const;

export interface HostnameAttestationsSectionProps {
  engagementId: string;
  client?: HostnameAttestationIpcClient;
  nowMs?: number;
}

export function HostnameAttestationsSection({
  engagementId,
  client = tauriHostnameAttestationIpcClient,
  nowMs,
}: HostnameAttestationsSectionProps) {
  const [records, setRecords] = useState<readonly HostnameAttestationDto[]>([]);
  const [total, setTotal] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [isMutating, setIsMutating] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [revoking, setRevoking] = useState<HostnameAttestationDto | null>(null);
  const [readAtMs, setReadAtMs] = useState(() => Date.now());
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    const run = async () => {
      const result = await client.listHostnameAttestations({
        engagementId,
        limit: 100,
        offset: 0,
      });
      if (cancelled) {
        return;
      }
      if (result.ok) {
        setRecords(result.data.items);
        setTotal(result.data.total);
        setError(null);
      } else {
        setError(result.error);
      }
      setReadAtMs(Date.now());
      setIsLoading(false);
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [client, engagementId, reloadTick]);

  const reload = useCallback(() => {
    setIsLoading(true);
    setReloadTick((tick) => tick + 1);
  }, []);

  const clock = nowMs ?? readAtMs;

  const confirmRevoke = async () => {
    if (!revoking) return;
    setIsMutating(true);
    const result = await client.revokeHostnameAttestation({
      engagementId,
      attestationId: revoking.id,
    });
    setIsMutating(false);
    if (result.ok) {
      setRevoking(null);
      setActionError(null);
      reload();
    } else {
      setRevoking(null);
      setActionError(result.error.message);
    }
  };

  return (
    <Card sx={{ mb: '24px' }} data-testid="hostname-attestations-card">
      <CardHeader
        title="HTTPS Hostname Attestations"
        subheader="Owner statements that a pinned IP address serves only the listed hostnames"
        sx={{
          flexDirection: { xs: 'column', sm: 'row' },
          alignItems: { xs: 'flex-start', sm: 'center' },
          gap: '12px',
          '& .MuiCardHeader-action': { m: 0, alignSelf: { xs: 'flex-start', sm: 'center' } },
        }}
        action={
          <Box sx={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            <StatusBadge
              label={`${total} ${total === 1 ? 'Attestation' : 'Attestations'}`}
              tint={total > 0 ? 'indigo' : 'slate'}
              size="small"
            />
            <Button
              color="primary"
              size="small"
              startIcon={<IconPlus />}
              onClick={() => setAddOpen(true)}
              disabled={isLoading}
            >
              Add Attestation
            </Button>
          </Box>
        }
      />

      <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <Alert severity="warning" icon={<IconLock />} data-testid="hostname-scope-notice">
          <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
            {HOSTNAME_SCOPE_NOTICE}
          </Typography>
          <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
            Without a valid attestation, HTTPS to a hostname is refused. An attestation does not
            make the hostname enforceable: the network layer only restricts the pinned IP address.
            It expires, can be revoked (final), and is checked again immediately before launch.
          </Typography>
        </Alert>

        {actionError ? (
          <Alert severity="error" role="alert" icon={<IconAlertTriangle />}>
            {actionError}
          </Alert>
        ) : null}

        {isLoading ? (
          <Box
            role="status"
            aria-busy="true"
            data-testid="hostname-attestations-loading"
            sx={{
              py: '28px',
              px: '16px',
              textAlign: 'center',
              borderRadius: '12px',
              border: '1px solid',
              borderColor: 'divider',
            }}
          >
            <Typography variant="body2" color="text.secondary">
              Loading attestations...
            </Typography>
          </Box>
        ) : error ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            data-testid="hostname-attestations-error"
            action={
              <Button variant="outlined" size="small" onClick={reload}>
                Retry
              </Button>
            }
          >
            <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
              {isBackendUnavailableError(error.code)
                ? 'Local backend unavailable'
                : 'Unable to load attestations'}
            </Typography>
            <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
              {error.message}
            </Typography>
          </Alert>
        ) : records.length === 0 ? (
          <Box
            role="status"
            data-testid="hostname-attestations-empty"
            sx={(theme) => ({
              py: '32px',
              px: '20px',
              textAlign: 'center',
              borderRadius: '12px',
              border: `1px solid ${theme.palette.divider}`,
              backgroundColor: theme.palette.crystalline['color-surface-subtle'],
            })}
          >
            <Typography variant="subtitle1" sx={{ fontWeight: 700, color: 'text.primary' }}>
              No attestations yet
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mt: '4px' }}>
              HTTPS assessments that name a hostname stay refused until one is recorded.
            </Typography>
          </Box>
        ) : (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {records.map((record) => {
              const state = classifyAttestation(record, clock);
              return (
                <Box
                  key={record.id}
                  data-testid="hostname-attestation-row"
                  sx={(theme) => ({
                    p: '16px',
                    border: `1px solid ${theme.palette.divider}`,
                    borderRadius: '12px',
                    backgroundColor: theme.palette.crystalline['color-surface-subtle'],
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '10px',
                  })}
                >
                  <Box
                    sx={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '10px',
                      flexWrap: 'wrap',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <Typography
                        variant="subtitle2"
                        sx={{ fontWeight: 700, fontFamily: 'var(--font-mono)' }}
                      >
                        {record.pinnedIp}
                      </Typography>
                      <StatusBadge
                        label={STATE_LABEL[state]}
                        tint={STATE_TINT[state]}
                        size="small"
                      />
                    </Box>
                    <Button
                      variant="outlined"
                      size="small"
                      color="error"
                      disabled={state === 'revoked' || isMutating}
                      onClick={() => setRevoking(record)}
                      aria-label={`Revoke attestation for ${record.pinnedIp}`}
                    >
                      Revoke
                    </Button>
                  </Box>
                  <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)' }}>
                    {record.hostnames.join(', ')}
                  </Typography>
                  <Typography
                    variant="body2"
                    color="text.secondary"
                    sx={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
                  >
                    {record.evidence}
                  </Typography>
                  <Typography variant="caption" color="text.disabled">
                    Attested by {record.attestedBy} · valid {formatUtcTimestamp(record.validFrom)} →{' '}
                    {formatUtcTimestamp(record.validUntil)} (UTC)
                    {record.revokedAt ? ` · revoked ${formatUtcTimestamp(record.revokedAt)}` : ''}
                  </Typography>
                </Box>
              );
            })}
          </Box>
        )}
      </CardContent>

      {addOpen ? (
        <AttestationFormDialog
          engagementId={engagementId}
          client={client}
          onClose={() => setAddOpen(false)}
          onCreated={() => {
            setAddOpen(false);
            setActionError(null);
            reload();
          }}
        />
      ) : null}

      <Dialog open={revoking !== null} onClose={() => (isMutating ? undefined : setRevoking(null))}>
        <DialogTitle>Revoke attestation?</DialogTitle>
        <DialogContent>
          <Typography variant="body2">
            Revocation is final and cannot be undone. HTTPS launches that depend on the attestation
            for {revoking?.pinnedIp} will be refused; record a new attestation to allow them again.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRevoking(null)} disabled={isMutating}>
            Cancel
          </Button>
          <Button color="error" variant="contained" onClick={() => void confirmRevoke()} disabled={isMutating}>
            Revoke
          </Button>
        </DialogActions>
      </Dialog>
    </Card>
  );
}

interface AttestationFormDialogProps {
  engagementId: string;
  client: HostnameAttestationIpcClient;
  onClose: () => void;
  onCreated: () => void;
}

function AttestationFormDialog({
  engagementId,
  client,
  onClose,
  onCreated,
}: AttestationFormDialogProps) {
  const [pinnedIp, setPinnedIp] = useState('');
  const [hostnames, setHostnames] = useState('');
  const [evidence, setEvidence] = useState('');
  const [attestedBy, setAttestedBy] = useState('');
  const [validUntil, setValidUntil] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const names = hostnames
      .split(/[\s,]+/)
      .map((name) => name.trim())
      .filter((name) => name.length > 0);
    const until = utcDateTimeInputToIso(validUntil);
    if (pinnedIp.trim().length === 0) {
      setFormError('A pinned IPv4 address is required.');
    } else if (names.length === 0 || names.length > MAX_ATTESTATION_HOSTNAMES) {
      setFormError(`Enter between 1 and ${MAX_ATTESTATION_HOSTNAMES} hostnames.`);
    } else if (evidence.trim().length === 0) {
      setFormError('Evidence for the attestation is required.');
    } else if (attestedBy.trim().length === 0) {
      setFormError('The name of the person attesting is required.');
    } else if (until === null || until === 'invalid') {
      setFormError('An expiry date and time (UTC) is required.');
    } else if (Date.parse(until) <= Date.now()) {
      setFormError('The expiry must be in the future.');
    } else {
      setFormError(null);
      setIsSubmitting(true);
      const result = await client.createHostnameAttestation({
        engagementId,
        pinnedIp,
        hostnames: names,
        evidence,
        attestedBy,
        validUntil: until,
      });
      setIsSubmitting(false);
      if (result.ok) {
        onCreated();
      } else {
        setFormError(result.error.message);
      }
    }
  };

  return (
    <Dialog open onClose={() => (isSubmitting ? undefined : onClose())} maxWidth="sm" fullWidth>
      <Box component="form" onSubmit={handleSubmit} noValidate>
        <DialogTitle>Add HTTPS Hostname Attestation</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '12px' }}>
          <Alert severity="warning" icon={<IconLock />}>
            {HOSTNAME_SCOPE_NOTICE}. You are stating that this IP address serves only the hostnames
            below. Attestations last at most 90 days and are re-checked before every launch.
          </Alert>
          {formError ? (
            <Alert severity="error" role="alert" icon={<IconAlertTriangle />}>
              {formError}
            </Alert>
          ) : null}
          <TextField
            id="attestation-ip-input"
            label="Pinned IPv4 address"
            value={pinnedIp}
            onChange={(e) => setPinnedIp(e.target.value)}
            placeholder="e.g. 203.0.113.10"
            inputProps={{ maxLength: 15 }}
            disabled={isSubmitting}
            fullWidth
          />
          <TextField
            id="attestation-hostnames-input"
            label="Hostnames served by this IP"
            helperText="Separate with spaces, commas or new lines. No wildcards, ports or schemes."
            value={hostnames}
            onChange={(e) => setHostnames(e.target.value)}
            multiline
            minRows={2}
            disabled={isSubmitting}
            fullWidth
          />
          <TextField
            id="attestation-evidence-input"
            label="Evidence"
            helperText="e.g. change ticket or DNS/hosting record that shows the IP is dedicated"
            value={evidence}
            onChange={(e) => setEvidence(e.target.value)}
            multiline
            minRows={3}
            inputProps={{ maxLength: MAX_ATTESTATION_EVIDENCE_LENGTH }}
            disabled={isSubmitting}
            fullWidth
          />
          <TextField
            id="attestation-by-input"
            label="Attested by"
            value={attestedBy}
            onChange={(e) => setAttestedBy(e.target.value)}
            inputProps={{ maxLength: 256 }}
            disabled={isSubmitting}
            fullWidth
          />
          <TextField
            id="attestation-until-input"
            label="Valid Until (UTC)"
            type="datetime-local"
            value={validUntil}
            onChange={(e) => setValidUntil(e.target.value)}
            InputLabelProps={{ shrink: true }}
            disabled={isSubmitting}
            fullWidth
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button type="submit" variant="contained" disabled={isSubmitting}>
            {isSubmitting ? 'Saving...' : 'Record Attestation'}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}
