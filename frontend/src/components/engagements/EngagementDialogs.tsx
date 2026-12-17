import {
  Alert,
  Box,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  TextField,
  Typography,
} from '@mui/material';
import { useState, type FormEvent } from 'react';
import {
  ENGAGEMENT_STATUS_OPTIONS,
  getEngagementStatusPresentation,
} from '../../lib/engagementsModel';
import type { IpcResult } from '../../lib/engagementsIpc';
import type {
  CreateEngagementRequest,
  EngagementDto,
  EngagementStatus,
  UpdateEngagementRequest,
} from '../../types/ipc';
import { IconAlertTriangle } from '../Icons';

const MAX_NAME_LEN = 128;
const MAX_DESCRIPTION_LEN = 2000;

export interface CreateEngagementDialogProps {
  open: boolean;
  isSubmitting: boolean;
  onClose: () => void;
  onSubmit: (request: CreateEngagementRequest) => Promise<IpcResult<EngagementDto>>;
}

export function CreateEngagementDialog({
  open,
  isSubmitting,
  onClose,
  onSubmit,
}: CreateEngagementDialogProps) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const handleClose = () => {
    if (isSubmitting) {
      return;
    }
    setName('');
    setDescription('');
    setFormError(null);
    onClose();
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setFormError('Engagement name is required.');
      return;
    }
    if (trimmedName.length > MAX_NAME_LEN) {
      setFormError(`Engagement name must be at most ${MAX_NAME_LEN} characters.`);
      return;
    }
    if (description.trim().length > MAX_DESCRIPTION_LEN) {
      setFormError(`Description must be at most ${MAX_DESCRIPTION_LEN} characters.`);
      return;
    }

    setFormError(null);
    const trimmedDesc = description.trim();
    const result = await onSubmit({
      name: trimmedName,
      description: trimmedDesc.length > 0 ? trimmedDesc : null,
      status: 'draft',
    });

    if (result.ok) {
      setName('');
      setDescription('');
      setFormError(null);
      onClose();
    } else {
      setFormError(result.error.message);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <Box component="form" onSubmit={handleSubmit} noValidate>
        <DialogTitle>Create Engagement</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '12px' }}>
          <Typography variant="body2" color="text.secondary">
            Create an engagement record to organize intended targets and authorization
            documentation. New engagements start in Draft status.
          </Typography>

          {formError ? (
            <Alert severity="error" role="alert" icon={<IconAlertTriangle />}>
              {formError}
            </Alert>
          ) : null}

          <TextField
            id="create-engagement-name"
            label="Engagement Name"
            required
            fullWidth
            autoFocus
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              if (formError) setFormError(null);
            }}
            placeholder="e.g. Q4 Staging Web Application Review"
            inputProps={{ maxLength: MAX_NAME_LEN }}
            disabled={isSubmitting}
          />

          <TextField
            id="create-engagement-description"
            label="Description (optional)"
            fullWidth
            multiline
            minRows={3}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Scope summary, environment notes, or business context"
            inputProps={{ maxLength: MAX_DESCRIPTION_LEN }}
            disabled={isSubmitting}
          />
        </DialogContent>
        <DialogActions sx={{ px: '24px', pb: '20px' }}>
          <Button variant="outlined" onClick={handleClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button type="submit" color="primary" disabled={isSubmitting}>
            {isSubmitting ? 'Creating...' : 'Create Engagement'}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}

export interface EditEngagementDialogProps {
  open: boolean;
  engagement: EngagementDto;
  isSubmitting: boolean;
  onClose: () => void;
  onSubmit: (
    request: Omit<UpdateEngagementRequest, 'engagementId'>,
  ) => Promise<IpcResult<EngagementDto>>;
}

export function EditEngagementDialog({
  open,
  engagement,
  isSubmitting,
  onClose,
  onSubmit,
}: EditEngagementDialogProps) {
  const [name, setName] = useState(engagement.name);
  const [description, setDescription] = useState(engagement.description ?? '');
  const [status, setStatus] = useState<EngagementStatus>(engagement.status);
  const [confirmedStatusChange, setConfirmedStatusChange] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const isConsequentialStatusChange =
    status !== engagement.status && (status === 'archived' || status === 'completed');

  const handleClose = () => {
    if (isSubmitting) {
      return;
    }
    onClose();
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setFormError('Engagement name is required.');
      return;
    }
    if (trimmedName.length > MAX_NAME_LEN) {
      setFormError(`Engagement name must be at most ${MAX_NAME_LEN} characters.`);
      return;
    }
    if (description.trim().length > MAX_DESCRIPTION_LEN) {
      setFormError(`Description must be at most ${MAX_DESCRIPTION_LEN} characters.`);
      return;
    }
    if (isConsequentialStatusChange && !confirmedStatusChange) {
      setFormError(
        `Please confirm changing engagement status to ${getEngagementStatusPresentation(status).label}.`,
      );
      return;
    }

    const nextDesc = description.trim().length > 0 ? description.trim() : null;
    const payload: Omit<UpdateEngagementRequest, 'engagementId'> = {};
    let hasChanges = false;

    if (trimmedName !== engagement.name) {
      payload.name = trimmedName;
      hasChanges = true;
    }
    if (nextDesc !== engagement.description) {
      payload.description = nextDesc;
      hasChanges = true;
    }
    if (status !== engagement.status) {
      payload.status = status;
      hasChanges = true;
    }

    if (!hasChanges) {
      onClose();
      return;
    }

    setFormError(null);
    const result = await onSubmit(payload);
    if (result.ok) {
      onClose();
    } else {
      setFormError(result.error.message);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <Box component="form" onSubmit={handleSubmit} noValidate>
        <DialogTitle>Edit Engagement</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '12px' }}>
          {formError ? (
            <Alert severity="error" role="alert" icon={<IconAlertTriangle />}>
              {formError}
            </Alert>
          ) : null}

          <TextField
            id="edit-engagement-name"
            label="Engagement Name"
            required
            fullWidth
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              if (formError) setFormError(null);
            }}
            inputProps={{ maxLength: MAX_NAME_LEN }}
            disabled={isSubmitting}
          />

          <TextField
            id="edit-engagement-description"
            label="Description (optional)"
            fullWidth
            multiline
            minRows={3}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            helperText="Leave empty to clear the saved description."
            inputProps={{ maxLength: MAX_DESCRIPTION_LEN }}
            disabled={isSubmitting}
          />

          <FormControl fullWidth size="small">
            <InputLabel id="edit-engagement-status-label">Engagement Status</InputLabel>
            <Select
              labelId="edit-engagement-status-label"
              id="edit-engagement-status"
              label="Engagement Status"
              value={status}
              onChange={(e) => {
                const nextStatus = e.target.value as EngagementStatus;
                setStatus(nextStatus);
                setConfirmedStatusChange(false);
                if (formError) setFormError(null);
              }}
              disabled={isSubmitting}
            >
              {ENGAGEMENT_STATUS_OPTIONS.map((opt) => (
                <MenuItem key={opt} value={opt}>
                  {getEngagementStatusPresentation(opt).label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          {isConsequentialStatusChange ? (
            <Alert severity="warning" icon={<IconAlertTriangle />}>
              <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                {status === 'archived'
                  ? 'Confirm archiving this engagement'
                  : 'Confirm marking this engagement completed'}
              </Typography>
              <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                {status === 'archived'
                  ? 'Archiving marks this engagement as historical. Existing targets, authorization records, and audit history remain preserved.'
                  : 'Marking this engagement completed indicates assessment work is finished. Records remain preserved for reporting and audit.'}
              </Typography>
              <FormControlLabel
                sx={{ mt: '6px' }}
                control={
                  <Checkbox
                    size="small"
                    checked={confirmedStatusChange}
                    onChange={(e) => {
                      setConfirmedStatusChange(e.target.checked);
                      if (formError) setFormError(null);
                    }}
                  />
                }
                label={
                  <Typography variant="caption" sx={{ fontWeight: 600 }}>
                    {status === 'archived'
                      ? 'I confirm archiving this engagement'
                      : 'I confirm marking this engagement completed'}
                  </Typography>
                }
              />
            </Alert>
          ) : null}
        </DialogContent>
        <DialogActions sx={{ px: '24px', pb: '20px' }}>
          <Button variant="outlined" onClick={handleClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button
            type="submit"
            color="primary"
            disabled={isSubmitting || (isConsequentialStatusChange && !confirmedStatusChange)}
          >
            {isSubmitting ? 'Saving...' : 'Save Changes'}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}
