import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  TextField,
} from '@mui/material';
import { useState, type FormEvent } from 'react';
import {
  getTargetTypePresentation,
  TARGET_TYPE_OPTIONS,
} from '../../lib/engagementsModel';
import type { IpcResult } from '../../lib/engagementsIpc';
import type { CreateTargetRequest, TargetDto, TargetType } from '../../types/ipc';
import { IconAlertTriangle } from '../Icons';

export interface InlineTargetDialogProps {
  open: boolean;
  isSubmitting: boolean;
  onClose: () => void;
  onSubmit: (
    request: Omit<CreateTargetRequest, 'engagementId'>,
  ) => Promise<IpcResult<TargetDto>>;
}

export function InlineTargetDialog({
  open,
  isSubmitting,
  onClose,
  onSubmit,
}: InlineTargetDialogProps) {
  const [name, setName] = useState('');
  const [targetType, setTargetType] = useState<TargetType>('url');
  const [value, setValue] = useState('');
  const [description, setDescription] = useState('');
  const [error, setError] = useState<string | null>(null);

  const handleClose = () => {
    if (isSubmitting) return;
    setName('');
    setValue('');
    setDescription('');
    setError(null);
    onClose();
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmedName = name.trim();
    const trimmedValue = value.trim();
    if (!trimmedName) {
      setError('Target name is required.');
      return;
    }
    if (!trimmedValue) {
      setError('Target value is required.');
      return;
    }
    setError(null);
    const result = await onSubmit({
      name: trimmedName,
      targetType,
      value: trimmedValue,
      description: description.trim() || null,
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
      data-testid="inline-target-dialog"
    >
      <form onSubmit={(e) => void handleSubmit(e)}>
        <DialogTitle>Add Authorized Target</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '12px' }}>
          {error ? (
            <Alert severity="error" icon={<IconAlertTriangle />}>
              {error}
            </Alert>
          ) : null}
          <TextField
            label="Target Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            fullWidth
            autoFocus
            placeholder="e.g. Staging Web Application"
          />
          <FormControl fullWidth>
            <InputLabel id="inline-target-type-label">Target Type</InputLabel>
            <Select
              labelId="inline-target-type-label"
              label="Target Type"
              value={targetType}
              onChange={(e) => setTargetType(e.target.value as TargetType)}
            >
              {TARGET_TYPE_OPTIONS.map((opt) => (
                <MenuItem key={opt} value={opt}>
                  {getTargetTypePresentation(opt).label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <TextField
            label="Target Value"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            required
            fullWidth
            placeholder={
              targetType === 'url'
                ? 'https://staging.example.com/'
                : targetType === 'hostname'
                  ? 'staging.example.com'
                  : targetType === 'ip'
                    ? '93.184.216.34'
                    : '203.0.113.0/24'
            }
          />
          <TextField
            label="Description (optional)"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            fullWidth
            multiline
            rows={2}
          />
          <Box sx={{ fontSize: 12, color: 'text.secondary' }}>
            Target values are canonicalized offline by the backend. Adding a target does not
            trigger DNS lookups or scans.
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={handleClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button type="submit" variant="contained" disabled={isSubmitting}>
            {isSubmitting ? 'Adding...' : 'Add Target'}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}
