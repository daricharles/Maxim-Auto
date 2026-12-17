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
import { useState, type FormEvent } from 'react';
import {
  classifyAuthorizationValidity,
  formatUtcTimestamp,
  isBackendUnavailableError,
  isoToUtcDateTimeInput,
  utcDateTimeInputToIso,
} from '../../lib/engagementsModel';
import type { IpcResult } from '../../lib/engagementsIpc';
import type {
  AuthorizationDto,
  CreateAuthorizationRequest,
  IpcError,
  UpdateAuthorizationRequest,
} from '../../types/ipc';
import { IconAlertTriangle, IconLock, IconPencil, IconPlus } from '../Icons';
import { StatusBadge } from '../StatusBadge';

const MAX_REF_LEN = 256;
const MAX_BY_LEN = 256;
const MAX_NOTES_LEN = 4000;

export interface AuthorizationsSectionProps {
  authorizations: readonly AuthorizationDto[];
  total: number;
  isLoading: boolean;
  isMutating: boolean;
  error: IpcError | null;
  nowMs?: number;
  onRetry: () => void;
  onCreateAuthorization: (
    request: Omit<CreateAuthorizationRequest, 'engagementId'>,
  ) => Promise<IpcResult<AuthorizationDto>>;
  onUpdateAuthorization: (
    request: Omit<UpdateAuthorizationRequest, 'engagementId'>,
  ) => Promise<IpcResult<AuthorizationDto>>;
}

export function AuthorizationsSection({
  authorizations,
  total,
  isLoading,
  isMutating,
  error,
  nowMs,
  onRetry,
  onCreateAuthorization,
  onUpdateAuthorization,
}: AuthorizationsSectionProps) {
  const [addOpen, setAddOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<AuthorizationDto | null>(null);

  return (
    <Card sx={{ mb: '24px' }} data-testid="authorizations-section-card">
      <CardHeader
        title="Authorization Records"
        subheader="Documented approval references and validity periods recorded for this engagement"
        sx={{
          flexDirection: { xs: 'column', sm: 'row' },
          alignItems: { xs: 'flex-start', sm: 'center' },
          gap: '12px',
          '& .MuiCardHeader-action': {
            m: 0,
            alignSelf: { xs: 'flex-start', sm: 'center' },
          },
        }}
        action={
          <Box sx={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            <StatusBadge
              label={`${total} ${total === 1 ? 'Record' : 'Records'}`}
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
              Record Authorization
            </Button>
          </Box>
        }
      />

      <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <Alert severity="warning" icon={<IconLock />}>
          <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
            Documentation only — execution policy engine not yet active
          </Typography>
          <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
            Recording an authorization entry documents written approval metadata only and does NOT
            automatically authorize running a scan. Actual assessment execution remains blocked
            until the deterministic backend scope and authorization policy engine is implemented.
          </Typography>
        </Alert>

        {isLoading ? (
          <Box
            role="status"
            aria-busy="true"
            data-testid="authorizations-loading"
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
              Loading authorization records...
            </Typography>
          </Box>
        ) : error ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            data-testid="authorizations-error"
            action={
              <Button variant="outlined" size="small" onClick={onRetry}>
                Retry
              </Button>
            }
          >
            <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
              {isBackendUnavailableError(error.code)
                ? 'Local backend unavailable'
                : 'Unable to load authorization records'}
            </Typography>
            <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
              {error.message}
            </Typography>
          </Alert>
        ) : authorizations.length === 0 ? (
          <Box
            role="status"
            data-testid="authorizations-empty"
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
              gap: '8px',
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
              <IconLock />
            </Box>
            <Typography variant="subtitle1" sx={{ fontWeight: 700, color: 'text.primary' }}>
              No authorization records yet
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ maxWidth: 480 }}>
              Record signed statement-of-work references, approver names, and authorized testing
              windows to preserve engagement authorization history.
            </Typography>
          </Box>
        ) : (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {authorizations.map((record) => {
              const validity = classifyAuthorizationValidity(
                record.validFrom,
                record.validUntil,
                nowMs,
              );

              return (
                <Box
                  key={record.id}
                  data-testid="authorization-row"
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
                      flexDirection: { xs: 'column', sm: 'row' },
                      alignItems: { xs: 'flex-start', sm: 'center' },
                      justifyContent: 'space-between',
                      gap: '10px',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <Typography variant="subtitle2" sx={{ fontWeight: 700, color: 'text.primary' }}>
                        {record.authorizationReference ?? 'Unreferenced Authorization Record'}
                      </Typography>
                      <StatusBadge
                        label={validity.label}
                        tint={validity.tint}
                        size="small"
                      />
                    </Box>

                    <Button
                      variant="outlined"
                      size="small"
                      startIcon={<IconPencil />}
                      onClick={() => setEditingRecord(record)}
                      aria-label={`Edit authorization ${record.authorizationReference ?? record.id}`}
                    >
                      Edit
                    </Button>
                  </Box>

                  <Box
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, minmax(0, 1fr))' },
                      gap: '12px',
                    }}
                  >
                    <Box>
                      <Typography variant="caption" color="text.disabled" display="block">
                        Authorized By
                      </Typography>
                      <Typography variant="body2" color="text.primary">
                        {record.authorizedBy ?? 'Not specified'}
                      </Typography>
                    </Box>

                    <Box>
                      <Typography variant="caption" color="text.disabled" display="block">
                        Valid From (UTC)
                      </Typography>
                      <Typography
                        variant="caption"
                        sx={{ fontFamily: 'var(--font-mono)', color: 'text.secondary' }}
                      >
                        {formatUtcTimestamp(record.validFrom)}
                      </Typography>
                    </Box>

                    <Box>
                      <Typography variant="caption" color="text.disabled" display="block">
                        Valid Until (UTC)
                      </Typography>
                      <Typography
                        variant="caption"
                        sx={{ fontFamily: 'var(--font-mono)', color: 'text.secondary' }}
                      >
                        {formatUtcTimestamp(record.validUntil)}
                      </Typography>
                    </Box>
                  </Box>

                  {record.notes ? (
                    <Box>
                      <Typography variant="caption" color="text.disabled" display="block">
                        Notes
                      </Typography>
                      <Typography
                        variant="body2"
                        color="text.secondary"
                        sx={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
                      >
                        {record.notes}
                      </Typography>
                    </Box>
                  ) : null}

                  <Typography variant="caption" color="text.disabled">
                    {validity.detail} · Recorded {formatUtcTimestamp(record.createdAt)}
                  </Typography>
                </Box>
              );
            })}
          </Box>
        )}
      </CardContent>

      <AuthorizationFormDialog
        open={addOpen}
        mode="create"
        isSubmitting={isMutating}
        onClose={() => setAddOpen(false)}
        onSubmitCreate={onCreateAuthorization}
      />

      {editingRecord ? (
        <AuthorizationFormDialog
          key={editingRecord.id}
          open
          mode="edit"
          initialRecord={editingRecord}
          isSubmitting={isMutating}
          onClose={() => setEditingRecord(null)}
          onSubmitUpdate={onUpdateAuthorization}
        />
      ) : null}
    </Card>
  );
}

interface AuthorizationFormDialogProps {
  open: boolean;
  mode: 'create' | 'edit';
  initialRecord?: AuthorizationDto;
  isSubmitting: boolean;
  onClose: () => void;
  onSubmitCreate?: (
    request: Omit<CreateAuthorizationRequest, 'engagementId'>,
  ) => Promise<IpcResult<AuthorizationDto>>;
  onSubmitUpdate?: (
    request: Omit<UpdateAuthorizationRequest, 'engagementId'>,
  ) => Promise<IpcResult<AuthorizationDto>>;
}

function AuthorizationFormDialog({
  open,
  mode,
  initialRecord,
  isSubmitting,
  onClose,
  onSubmitCreate,
  onSubmitUpdate,
}: AuthorizationFormDialogProps) {
  const [reference, setReference] = useState(initialRecord?.authorizationReference ?? '');
  const [authorizedBy, setAuthorizedBy] = useState(initialRecord?.authorizedBy ?? '');
  const [validFrom, setValidFrom] = useState(
    isoToUtcDateTimeInput(initialRecord?.validFrom ?? null),
  );
  const [validUntil, setValidUntil] = useState(
    isoToUtcDateTimeInput(initialRecord?.validUntil ?? null),
  );
  const [notes, setNotes] = useState(initialRecord?.notes ?? '');
  const [formError, setFormError] = useState<string | null>(null);

  const handleClose = () => {
    if (isSubmitting) return;
    if (mode === 'create') {
      setReference('');
      setAuthorizedBy('');
      setValidFrom('');
      setValidUntil('');
      setNotes('');
    }
    setFormError(null);
    onClose();
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();

    const parsedFrom = utcDateTimeInputToIso(validFrom);
    const parsedUntil = utcDateTimeInputToIso(validUntil);
    if (parsedFrom === 'invalid' || parsedUntil === 'invalid') {
      setFormError('Validity timestamps must be valid dates and times.');
      return;
    }
    if (parsedFrom && parsedUntil && Date.parse(parsedUntil) <= Date.parse(parsedFrom)) {
      setFormError('Valid Until must be strictly later than Valid From.');
      return;
    }

    const nextRef = reference.trim().length > 0 ? reference.trim() : null;
    const nextBy = authorizedBy.trim().length > 0 ? authorizedBy.trim() : null;
    const nextNotes = notes.trim().length > 0 ? notes.trim() : null;

    setFormError(null);

    if (mode === 'create' && onSubmitCreate) {
      const result = await onSubmitCreate({
        authorizationReference: nextRef,
        authorizedBy: nextBy,
        validFrom: parsedFrom,
        validUntil: parsedUntil,
        notes: nextNotes,
      });
      if (result.ok) {
        setReference('');
        setAuthorizedBy('');
        setValidFrom('');
        setValidUntil('');
        setNotes('');
        onClose();
      } else {
        setFormError(result.error.message);
      }
      return;
    }

    if (mode === 'edit' && initialRecord && onSubmitUpdate) {
      const payload: Omit<UpdateAuthorizationRequest, 'engagementId'> = {
        authorizationId: initialRecord.id,
      };
      let hasChanges = false;

      if (nextRef !== initialRecord.authorizationReference) {
        payload.authorizationReference = nextRef;
        hasChanges = true;
      }
      if (nextBy !== initialRecord.authorizedBy) {
        payload.authorizedBy = nextBy;
        hasChanges = true;
      }
      const prevFromInput = isoToUtcDateTimeInput(initialRecord.validFrom);
      const prevFromIso = prevFromInput ? utcDateTimeInputToIso(prevFromInput) : null;
      const prevUntilInput = isoToUtcDateTimeInput(initialRecord.validUntil);
      const prevUntilIso = prevUntilInput ? utcDateTimeInputToIso(prevUntilInput) : null;

      if (parsedFrom !== prevFromIso) {
        payload.validFrom = parsedFrom;
        hasChanges = true;
      }
      if (parsedUntil !== prevUntilIso) {
        payload.validUntil = parsedUntil;
        hasChanges = true;
      }
      if (nextNotes !== initialRecord.notes) {
        payload.notes = nextNotes;
        hasChanges = true;
      }

      if (!hasChanges) {
        onClose();
        return;
      }

      const result = await onSubmitUpdate(payload);
      if (result.ok) {
        onClose();
      } else {
        setFormError(result.error.message);
      }
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <Box component="form" onSubmit={handleSubmit} noValidate>
        <DialogTitle>
          {mode === 'create' ? 'Record Authorization' : 'Edit Authorization Record'}
        </DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '12px' }}>
          <Typography variant="body2" color="text.secondary">
            Store authorization documentation metadata for this engagement. All timestamps are
            recorded in UTC.
          </Typography>

          {formError ? (
            <Alert severity="error" role="alert" icon={<IconAlertTriangle />}>
              {formError}
            </Alert>
          ) : null}

          <TextField
            id="auth-reference-input"
            label="Authorization Reference"
            fullWidth
            value={reference}
            onChange={(e) => setReference(e.target.value)}
            placeholder="e.g. SOW-2026-042"
            inputProps={{ maxLength: MAX_REF_LEN }}
            disabled={isSubmitting}
          />

          <TextField
            id="auth-by-input"
            label="Authorized By"
            fullWidth
            value={authorizedBy}
            onChange={(e) => setAuthorizedBy(e.target.value)}
            placeholder="e.g. Chief Information Security Officer"
            inputProps={{ maxLength: MAX_BY_LEN }}
            disabled={isSubmitting}
          />

          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, minmax(0, 1fr))' },
              gap: '12px',
            }}
          >
            <TextField
              id="auth-valid-from-input"
              label="Valid From (UTC)"
              type="datetime-local"
              fullWidth
              value={validFrom}
              onChange={(e) => {
                setValidFrom(e.target.value);
                if (formError) setFormError(null);
              }}
              slotProps={{ inputLabel: { shrink: true } }}
              disabled={isSubmitting}
            />

            <TextField
              id="auth-valid-until-input"
              label="Valid Until (UTC)"
              type="datetime-local"
              fullWidth
              value={validUntil}
              onChange={(e) => {
                setValidUntil(e.target.value);
                if (formError) setFormError(null);
              }}
              slotProps={{ inputLabel: { shrink: true } }}
              disabled={isSubmitting}
            />
          </Box>

          <TextField
            id="auth-notes-input"
            label="Notes (optional)"
            fullWidth
            multiline
            minRows={3}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Rules-of-engagement notes, contact window, or approval details"
            inputProps={{ maxLength: MAX_NOTES_LEN }}
            disabled={isSubmitting}
          />
        </DialogContent>
        <DialogActions sx={{ px: '24px', pb: '20px' }}>
          <Button variant="outlined" onClick={handleClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button type="submit" color="primary" disabled={isSubmitting}>
            {isSubmitting
              ? 'Saving...'
              : mode === 'create'
                ? 'Save Authorization'
                : 'Save Changes'}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}
