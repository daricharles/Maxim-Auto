import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Collapse,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  TextField,
  Typography,
} from '@mui/material';
import { useState, type FormEvent } from 'react';
import {
  formatUtcTimestamp,
  getTargetTypePresentation,
  isBackendUnavailableError,
  TARGET_TYPE_OPTIONS,
} from '../../lib/engagementsModel';
import type { IpcResult } from '../../lib/engagementsIpc';
import type {
  CreateTargetRequest,
  IpcError,
  TargetDto,
  TargetType,
  UpdateTargetRequest,
} from '../../types/ipc';
import {
  IconAlertTriangle,
  IconChevronDown,
  IconInfoCircle,
  IconPencil,
  IconPlus,
  IconTargetScope,
} from '../Icons';
import { StatusBadge } from '../StatusBadge';

const MAX_NAME_LEN = 128;
const MAX_VALUE_LEN = 2048;
const MAX_DESCRIPTION_LEN = 2000;

export interface TargetsSectionProps {
  targets: readonly TargetDto[];
  total: number;
  isLoading: boolean;
  isMutating: boolean;
  error: IpcError | null;
  onRetry: () => void;
  onCreateTarget: (
    request: Omit<CreateTargetRequest, 'engagementId'>,
  ) => Promise<IpcResult<TargetDto>>;
  onUpdateTarget: (
    request: Omit<UpdateTargetRequest, 'engagementId'>,
  ) => Promise<IpcResult<TargetDto>>;
}

export function TargetsSection({
  targets,
  total,
  isLoading,
  isMutating,
  error,
  onRetry,
  onCreateTarget,
  onUpdateTarget,
}: TargetsSectionProps) {
  const [addOpen, setAddOpen] = useState(false);
  const [editingTarget, setEditingTarget] = useState<TargetDto | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  return (
    <Card sx={{ mb: '24px' }} data-testid="targets-section-card">
      <CardHeader
        title="Registered Targets"
        subheader="Engagement-scoped assets validated and canonicalized offline by the local backend"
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
              label={`${total} ${total === 1 ? 'Target' : 'Targets'}`}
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
              Add Target
            </Button>
          </Box>
        }
      />

      <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <Alert severity="info" icon={<IconInfoCircle />}>
          <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
            Target registration is not authorization to scan
          </Typography>
          <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
            Adding a target records an intended asset only. CyberSentinelAI does not resolve DNS,
            probe hosts, or contact targets here. Target type and canonical value remain immutable
            once recorded to preserve audit integrity.
          </Typography>
        </Alert>

        {isLoading ? (
          <Box
            role="status"
            aria-busy="true"
            data-testid="targets-loading"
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
              Loading targets for this engagement...
            </Typography>
          </Box>
        ) : error ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            data-testid="targets-error"
            action={
              <Button variant="outlined" size="small" onClick={onRetry}>
                Retry
              </Button>
            }
          >
            <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
              {isBackendUnavailableError(error.code)
                ? 'Local backend unavailable'
                : 'Unable to load targets'}
            </Typography>
            <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
              {error.message}
            </Typography>
          </Alert>
        ) : targets.length === 0 ? (
          <Box
            role="status"
            data-testid="targets-empty"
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
              <IconTargetScope />
            </Box>
            <Typography variant="subtitle1" sx={{ fontWeight: 700, color: 'text.primary' }}>
              No targets registered yet
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ maxWidth: 460 }}>
              Add a hostname, IP address, CIDR range, or HTTP/HTTPS URL to document the assets
              associated with this engagement.
            </Typography>
          </Box>
        ) : (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {targets.map((target) => {
              const typeMeta = getTargetTypePresentation(target.targetType);
              const isExpanded = expandedId === target.id;

              return (
                <Box
                  key={target.id}
                  data-testid="target-row"
                  sx={(theme) => ({
                    border: `1px solid ${theme.palette.divider}`,
                    borderRadius: '12px',
                    backgroundColor: theme.palette.crystalline['color-surface-subtle'],
                    overflow: 'hidden',
                  })}
                >
                  <Box
                    sx={{
                      p: '14px 16px',
                      display: 'flex',
                      flexDirection: { xs: 'column', sm: 'row' },
                      alignItems: { xs: 'flex-start', sm: 'center' },
                      justifyContent: 'space-between',
                      gap: '12px',
                    }}
                  >
                    <Box sx={{ minWidth: 0, flex: 1 }}>
                      <Box
                        sx={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: '8px',
                          flexWrap: 'wrap',
                          mb: '4px',
                        }}
                      >
                        <Typography
                          variant="subtitle2"
                          sx={{ fontWeight: 700, color: 'text.primary' }}
                        >
                          {target.name}
                        </Typography>
                        <StatusBadge label={typeMeta.label} tint={typeMeta.tint} size="small" />
                      </Box>
                      <Typography
                        component="div"
                        sx={{
                          fontFamily: 'var(--font-mono)',
                          fontSize: 13,
                          color: 'text.secondary',
                          wordBreak: 'break-all',
                        }}
                      >
                        {target.value}
                      </Typography>
                    </Box>

                    <Box sx={{ display: 'flex', alignItems: 'center', gap: '8px', flexShrink: 0 }}>
                      <Button
                        variant="outlined"
                        size="small"
                        startIcon={<IconPencil />}
                        onClick={() => setEditingTarget(target)}
                        aria-label={`Edit target ${target.name}`}
                      >
                        Edit
                      </Button>
                      <Button
                        variant="text"
                        size="small"
                        endIcon={
                          <Box
                            component="span"
                            sx={{
                              display: 'inline-flex',
                              transform: isExpanded ? 'rotate(180deg)' : 'none',
                              transition: 'transform 0.15s ease',
                              '& svg': { width: 16, height: 16 },
                            }}
                          >
                            <IconChevronDown />
                          </Box>
                        }
                        aria-expanded={isExpanded}
                        onClick={() => setExpandedId(isExpanded ? null : target.id)}
                      >
                        {isExpanded ? 'Hide Details' : 'Details'}
                      </Button>
                    </Box>
                  </Box>

                  <Collapse in={isExpanded} unmountOnExit>
                    <Box
                      sx={(theme) => ({
                        px: '16px',
                        py: '12px',
                        borderTop: `1px solid ${theme.palette.divider}`,
                        display: 'grid',
                        gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, minmax(0, 1fr))' },
                        gap: '12px',
                      })}
                    >
                      <Box sx={{ gridColumn: { xs: '1', sm: '1 / -1' } }}>
                        <Typography variant="caption" color="text.disabled" display="block">
                          Description
                        </Typography>
                        <Typography variant="body2" color="text.primary">
                          {target.description ?? 'No description recorded.'}
                        </Typography>
                      </Box>
                      <Box>
                        <Typography variant="caption" color="text.disabled" display="block">
                          Created
                        </Typography>
                        <Typography
                          variant="caption"
                          sx={{ fontFamily: 'var(--font-mono)', color: 'text.secondary' }}
                        >
                          {formatUtcTimestamp(target.createdAt)}
                        </Typography>
                      </Box>
                      <Box>
                        <Typography variant="caption" color="text.disabled" display="block">
                          Updated
                        </Typography>
                        <Typography
                          variant="caption"
                          sx={{ fontFamily: 'var(--font-mono)', color: 'text.secondary' }}
                        >
                          {formatUtcTimestamp(target.updatedAt)}
                        </Typography>
                      </Box>
                    </Box>
                  </Collapse>
                </Box>
              );
            })}
          </Box>
        )}
      </CardContent>

      <AddTargetDialog
        open={addOpen}
        isSubmitting={isMutating}
        onClose={() => setAddOpen(false)}
        onSubmit={onCreateTarget}
      />

      {editingTarget ? (
        <EditTargetDialog
          key={editingTarget.id}
          open
          target={editingTarget}
          isSubmitting={isMutating}
          onClose={() => setEditingTarget(null)}
          onSubmit={onUpdateTarget}
        />
      ) : null}
    </Card>
  );
}

interface AddTargetDialogProps {
  open: boolean;
  isSubmitting: boolean;
  onClose: () => void;
  onSubmit: (
    request: Omit<CreateTargetRequest, 'engagementId'>,
  ) => Promise<IpcResult<TargetDto>>;
}

function AddTargetDialog({ open, isSubmitting, onClose, onSubmit }: AddTargetDialogProps) {
  const [name, setName] = useState('');
  const [targetType, setTargetType] = useState<TargetType>('hostname');
  const [value, setValue] = useState('');
  const [description, setDescription] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const typeMeta = getTargetTypePresentation(targetType);

  const handleClose = () => {
    if (isSubmitting) return;
    setName('');
    setTargetType('hostname');
    setValue('');
    setDescription('');
    setFormError(null);
    onClose();
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedName = name.trim();
    const trimmedValue = value.trim();

    if (!trimmedName) {
      setFormError('Target name is required.');
      return;
    }
    if (!trimmedValue) {
      setFormError('Target value is required.');
      return;
    }

    setFormError(null);
    const trimmedDesc = description.trim();
    const result = await onSubmit({
      name: trimmedName,
      targetType,
      value: trimmedValue,
      description: trimmedDesc.length > 0 ? trimmedDesc : null,
    });

    if (result.ok) {
      setName('');
      setTargetType('hostname');
      setValue('');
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
        <DialogTitle>Add Target</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '12px' }}>
          <Typography variant="body2" color="text.secondary">
            Values are validated and canonicalized offline by the local backend without DNS
            resolution or network contact.
          </Typography>

          {formError ? (
            <Alert severity="error" role="alert" icon={<IconAlertTriangle />}>
              {formError}
            </Alert>
          ) : null}

          <TextField
            id="add-target-name"
            label="Target Name"
            required
            fullWidth
            autoFocus
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              if (formError) setFormError(null);
            }}
            placeholder="e.g. Public Staging Portal"
            inputProps={{ maxLength: MAX_NAME_LEN }}
            disabled={isSubmitting}
          />

          <FormControl fullWidth size="small">
            <InputLabel id="add-target-type-label">Target Type</InputLabel>
            <Select
              labelId="add-target-type-label"
              id="add-target-type"
              label="Target Type"
              value={targetType}
              onChange={(e) => {
                setTargetType(e.target.value as TargetType);
                if (formError) setFormError(null);
              }}
              disabled={isSubmitting}
            >
              {TARGET_TYPE_OPTIONS.map((opt) => (
                <MenuItem key={opt} value={opt}>
                  {getTargetTypePresentation(opt).label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          <TextField
            id="add-target-value"
            label="Target Value"
            required
            fullWidth
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              if (formError) setFormError(null);
            }}
            placeholder={typeMeta.placeholder}
            helperText={typeMeta.hint}
            inputProps={{ maxLength: MAX_VALUE_LEN }}
            disabled={isSubmitting}
          />

          <TextField
            id="add-target-description"
            label="Description (optional)"
            fullWidth
            multiline
            minRows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Notes about this target asset"
            inputProps={{ maxLength: MAX_DESCRIPTION_LEN }}
            disabled={isSubmitting}
          />
        </DialogContent>
        <DialogActions sx={{ px: '24px', pb: '20px' }}>
          <Button variant="outlined" onClick={handleClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button type="submit" color="primary" disabled={isSubmitting}>
            {isSubmitting ? 'Adding...' : 'Add Target'}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}

interface EditTargetDialogProps {
  open: boolean;
  target: TargetDto;
  isSubmitting: boolean;
  onClose: () => void;
  onSubmit: (
    request: Omit<UpdateTargetRequest, 'engagementId'>,
  ) => Promise<IpcResult<TargetDto>>;
}

function EditTargetDialog({
  open,
  target,
  isSubmitting,
  onClose,
  onSubmit,
}: EditTargetDialogProps) {
  const [name, setName] = useState(target.name);
  const [description, setDescription] = useState(target.description ?? '');
  const [formError, setFormError] = useState<string | null>(null);

  const typeMeta = getTargetTypePresentation(target.targetType);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setFormError('Target name is required.');
      return;
    }

    const nextDesc = description.trim().length > 0 ? description.trim() : null;
    const payload: Omit<UpdateTargetRequest, 'engagementId'> = {
      targetId: target.id,
    };
    let hasChanges = false;
    if (trimmedName !== target.name) {
      payload.name = trimmedName;
      hasChanges = true;
    }
    if (nextDesc !== target.description) {
      payload.description = nextDesc;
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
    <Dialog open={open} onClose={isSubmitting ? undefined : onClose} maxWidth="sm" fullWidth>
      <Box component="form" onSubmit={handleSubmit} noValidate>
        <DialogTitle>Edit Target Metadata</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '12px' }}>
          <Alert severity="info" icon={<IconInfoCircle />}>
            Target type ({typeMeta.label}) and canonical value are immutable and cannot be modified
            after registration.
          </Alert>

          {formError ? (
            <Alert severity="error" role="alert" icon={<IconAlertTriangle />}>
              {formError}
            </Alert>
          ) : null}

          <TextField
            id="edit-target-canonical-value"
            label="Canonical Value (Immutable)"
            fullWidth
            value={target.value}
            slotProps={{ input: { readOnly: true } }}
            disabled
          />

          <TextField
            id="edit-target-name"
            label="Target Name"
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
            id="edit-target-description"
            label="Description (optional)"
            fullWidth
            multiline
            minRows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            helperText="Leave empty to clear the saved description."
            inputProps={{ maxLength: MAX_DESCRIPTION_LEN }}
            disabled={isSubmitting}
          />
        </DialogContent>
        <DialogActions sx={{ px: '24px', pb: '20px' }}>
          <Button variant="outlined" onClick={onClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button type="submit" color="primary" disabled={isSubmitting}>
            {isSubmitting ? 'Saving...' : 'Save Changes'}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}
