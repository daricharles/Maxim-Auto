import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  TextField,
} from '@mui/material';
import { useState, type FormEvent } from 'react';
import { isoToUtcDateTimeInput, utcDateTimeInputToIso } from '../../lib/engagementsModel';
import type { IpcResult } from '../../lib/engagementsIpc';
import type { AuthorizationDto, CreateAuthorizationRequest } from '../../types/ipc';
import { IconAlertTriangle } from '../Icons';

export interface InlineAuthorizationDialogProps {
  open: boolean;
  isSubmitting: boolean;
  onClose: () => void;
  onSubmit: (
    request: Omit<CreateAuthorizationRequest, 'engagementId'>,
  ) => Promise<IpcResult<AuthorizationDto>>;
}

function defaultFrom(): string {
  return isoToUtcDateTimeInput(new Date(Date.now() - 5 * 60 * 1000).toISOString());
}

function defaultUntil(): string {
  return isoToUtcDateTimeInput(new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString());
}

export function InlineAuthorizationDialog({
  open,
  isSubmitting,
  onClose,
  onSubmit,
}: InlineAuthorizationDialogProps) {
  const [reference, setReference] = useState('');
  const [authorizedBy, setAuthorizedBy] = useState('');
  const [validFrom, setValidFrom] = useState(defaultFrom);
  const [validUntil, setValidUntil] = useState(defaultUntil);
  const [notes, setNotes] = useState('');
  const [error, setError] = useState<string | null>(null);

  const handleClose = () => {
    if (isSubmitting) return;
    setReference('');
    setAuthorizedBy('');
    setValidFrom(defaultFrom());
    setValidUntil(defaultUntil());
    setNotes('');
    setError(null);
    onClose();
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const fromIso = utcDateTimeInputToIso(validFrom);
    const untilIso = utcDateTimeInputToIso(validUntil);
    if (!reference.trim() || !authorizedBy.trim()) {
      setError('Authorization reference and approver name are required.');
      return;
    }
    if (!fromIso || fromIso === 'invalid' || !untilIso || untilIso === 'invalid') {
      setError('Provide valid UTC start and expiry timestamps.');
      return;
    }
    if (Date.parse(untilIso) <= Date.parse(fromIso)) {
      setError('Valid Until must be later than Valid From.');
      return;
    }
    setError(null);
    const result = await onSubmit({
      authorizationReference: reference.trim(),
      authorizedBy: authorizedBy.trim(),
      validFrom: fromIso,
      validUntil: untilIso,
      notes: notes.trim() || null,
    });
    if (!result.ok) {
      setError(result.error.message);
      return;
    }
    handleClose();
  };

  return (
    <Dialog
      open={open}
      onClose={handleClose}
      fullWidth
      maxWidth="sm"
      data-testid="inline-authorization-dialog"
    >
      <form onSubmit={(e) => void handleSubmit(e)}>
        <DialogTitle>Record Written Authorization</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '12px' }}>
          {error ? (
            <Alert severity="error" icon={<IconAlertTriangle />}>
              {error}
            </Alert>
          ) : null}
          <TextField
            label="Authorization Reference"
            value={reference}
            onChange={(e) => setReference(e.target.value)}
            required
            fullWidth
            autoFocus
            placeholder="e.g. AUTH-2026-001 or Signed ROE PDF"
          />
          <TextField
            label="Authorized By"
            value={authorizedBy}
            onChange={(e) => setAuthorizedBy(e.target.value)}
            required
            fullWidth
            placeholder="e.g. System Owner / Security Lead"
          />
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
              gap: '12px',
            }}
          >
            <TextField
              label="Valid From (UTC)"
              type="datetime-local"
              value={validFrom}
              onChange={(e) => setValidFrom(e.target.value)}
              InputLabelProps={{ shrink: true }}
              required
              fullWidth
            />
            <TextField
              label="Valid Until (UTC)"
              type="datetime-local"
              value={validUntil}
              onChange={(e) => setValidUntil(e.target.value)}
              InputLabelProps={{ shrink: true }}
              required
              fullWidth
            />
          </Box>
          <TextField
            label="Scope / ROE Notes (optional)"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            fullWidth
            multiline
            rows={2}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={handleClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button type="submit" variant="contained" disabled={isSubmitting}>
            {isSubmitting ? 'Saving...' : 'Save Authorization'}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}
