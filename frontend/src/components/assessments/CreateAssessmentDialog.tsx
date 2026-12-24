import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  TextField,
  Typography,
} from '@mui/material';
import { useEffect, useRef, useState } from 'react';
import {
  AssessmentIpcError,
  MAX_ASSESSMENT_DESCRIPTION_LEN,
  MAX_ASSESSMENT_NAME_LEN,
  createAssessment,
} from '../../lib/assessmentsIpc';
import { loadAllTargetsBounded } from '../../lib/assessmentsModel';
import { tauriEngagementsIpcClient, type EngagementsIpcClient } from '../../lib/engagementsIpc';
import { isBackendUnavailableError } from '../../lib/engagementsModel';
import type { AssessmentDto, EngagementDto, TargetDto } from '../../types/ipc';
import { IconAlertTriangle, IconInfoCircle } from '../Icons';

export interface CreateAssessmentDialogProps {
  open: boolean;
  engagements: EngagementDto[];
  engagementsTotal?: number;
  engagementsTruncated?: boolean;
  initialEngagementId: string;
  engagementsClient?: EngagementsIpcClient;
  onClose: () => void;
  onCreated: (assessment: AssessmentDto) => void;
}

interface TargetsState {
  engagementId: string;
  items: TargetDto[];
  total: number;
  truncated: boolean;
  loading: boolean;
  error: string | null;
}

interface CreateAssessmentFormProps {
  engagements: EngagementDto[];
  engagementsTotal: number;
  engagementsTruncated: boolean;
  initialEngagementId: string;
  engagementsClient: EngagementsIpcClient;
  isSubmitting: boolean;
  onSubmitPayload: (payload: {
    engagementId: string;
    targetId: string;
    name: string;
    description?: string;
  }) => Promise<string | null>;
  onClose: () => void;
}

function CreateAssessmentForm({
  engagements,
  engagementsTotal,
  engagementsTruncated,
  initialEngagementId,
  engagementsClient,
  isSubmitting,
  onSubmitPayload,
  onClose,
}: CreateAssessmentFormProps) {
  const defaultEngagementId =
    initialEngagementId || (engagements.length > 0 ? (engagements[0]?.id ?? '') : '');

  const [engagementId, setEngagementId] = useState(defaultEngagementId);
  const [targetId, setTargetId] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [targetsReloadNonce, setTargetsReloadNonce] = useState(0);

  const [targetsState, setTargetsState] = useState<TargetsState>({
    engagementId: defaultEngagementId,
    items: [],
    total: 0,
    truncated: false,
    loading: Boolean(defaultEngagementId),
    error: null,
  });

  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const targetFetchSeqRef = useRef(0);

  // Load all targets scoped strictly to the selected engagement using bounded pagination.
  useEffect(() => {
    if (!engagementId) {
      return;
    }

    const seq = ++targetFetchSeqRef.current;
    let active = true;
    const isCancelled = () => !active || seq !== targetFetchSeqRef.current;

    void loadAllTargetsBounded(engagementsClient, engagementId, isCancelled)
      .then((res) => {
        if (isCancelled()) {
          return;
        }
        if (res.ok) {
          setTargetsState({
            engagementId,
            items: res.items,
            total: res.total,
            truncated: res.truncated,
            loading: false,
            error: null,
          });
        } else {
          setTargetsState({
            engagementId,
            items: [],
            total: 0,
            truncated: false,
            loading: false,
            error: res.error.message,
          });
        }
      })
      .catch(() => {
        if (isCancelled()) {
          return;
        }
        setTargetsState({
          engagementId,
          items: [],
          total: 0,
          truncated: false,
          loading: false,
          error: 'Unable to load registered targets for the selected engagement.',
        });
      });

    return () => {
      active = false;
    };
  }, [engagementId, engagementsClient, targetsReloadNonce]);

  const targets = targetsState.engagementId === engagementId ? targetsState.items : [];
  const targetsTotal = targetsState.engagementId === engagementId ? targetsState.total : 0;
  const targetsTruncated =
    targetsState.engagementId === engagementId ? targetsState.truncated : false;
  const targetsLoading =
    Boolean(engagementId) &&
    (targetsState.engagementId !== engagementId || targetsState.loading);
  const targetsError = targetsState.engagementId === engagementId ? targetsState.error : null;

  function handleEngagementChange(nextEngagementId: string) {
    setEngagementId(nextEngagementId);
    // Always clear the selected target when the engagement changes.
    setTargetId('');
    setValidationError(null);
    setSubmitError(null);
    setTargetsState({
      engagementId: nextEngagementId,
      items: [],
      total: 0,
      truncated: false,
      loading: Boolean(nextEngagementId),
      error: null,
    });
  }

  function handleRetryTargets() {
    if (!engagementId) {
      return;
    }
    setTargetsState({
      engagementId,
      items: [],
      total: 0,
      truncated: false,
      loading: true,
      error: null,
    });
    setTargetsReloadNonce((n) => n + 1);
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isSubmitting || targetsLoading) {
      return;
    }

    setValidationError(null);
    setSubmitError(null);

    if (!engagementId) {
      setValidationError('Select an engagement before creating an assessment.');
      return;
    }
    if (!targetId) {
      setValidationError('Select a registered target belonging to this engagement.');
      return;
    }
    const trimmedName = name.trim();
    if (!trimmedName) {
      setValidationError('Assessment name is required.');
      return;
    }
    if (trimmedName.length > MAX_ASSESSMENT_NAME_LEN) {
      setValidationError(
        `Assessment name must be ${MAX_ASSESSMENT_NAME_LEN} characters or fewer.`,
      );
      return;
    }
    const trimmedDesc = description.trim();
    if (trimmedDesc.length > MAX_ASSESSMENT_DESCRIPTION_LEN) {
      setValidationError(
        `Description must be ${MAX_ASSESSMENT_DESCRIPTION_LEN} characters or fewer.`,
      );
      return;
    }

    const errorMessage = await onSubmitPayload({
      engagementId,
      targetId,
      name: trimmedName,
      ...(trimmedDesc ? { description: trimmedDesc } : {}),
    });
    if (errorMessage) {
      setSubmitError(errorMessage);
    }
  }

  return (
    <form onSubmit={handleSubmit} noValidate>
      <DialogTitle id="create-assessment-dialog-title">Create Assessment</DialogTitle>
      <DialogContent>
        <Alert severity="info" icon={<IconInfoCircle />} sx={{ mb: '16px' }}>
          <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
            Policy validation only — does not start a scan
          </Typography>
          <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
            Creating an assessment evaluates Checkpoint A authorization, scope, and DNS policy for
            the selected target and persists the outcome. Tool execution remains disabled.
          </Typography>
        </Alert>

        {engagementsTruncated ? (
          <Alert
            severity="warning"
            icon={<IconAlertTriangle />}
            sx={{ mb: '16px' }}
            data-testid="create-assessment-engagements-truncated"
          >
            Showing the first {engagements.length} of {engagementsTotal} engagements (selector
            safety limit reached).
          </Alert>
        ) : null}

        {targetsTruncated ? (
          <Alert
            severity="warning"
            icon={<IconAlertTriangle />}
            sx={{ mb: '16px' }}
            data-testid="create-assessment-targets-truncated"
          >
            Showing the first {targets.length} of {targetsTotal} registered targets for this
            engagement (selector safety limit reached).
          </Alert>
        ) : null}

        {targetsError ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            sx={{ mb: '16px' }}
            data-testid="create-assessment-targets-error"
            action={
              <Button
                variant="outlined"
                size="small"
                disabled={isSubmitting}
                onClick={handleRetryTargets}
              >
                Retry Targets
              </Button>
            }
          >
            {targetsError}
          </Alert>
        ) : null}

        {validationError ? (
          <Alert
            severity="warning"
            role="alert"
            icon={<IconAlertTriangle />}
            sx={{ mb: '16px' }}
            data-testid="create-assessment-validation-error"
          >
            {validationError}
          </Alert>
        ) : null}

        {submitError ? (
          <Alert
            severity="error"
            role="alert"
            icon={<IconAlertTriangle />}
            sx={{ mb: '16px' }}
            data-testid="create-assessment-submit-error"
          >
            {submitError}
          </Alert>
        ) : null}

        <Box sx={{ display: 'flex', flexDirection: 'column', gap: '16px', pt: '4px' }}>
          <TextField
            select
            required
            fullWidth
            id="create-assessment-engagement"
            label="Engagement"
            value={engagementId}
            disabled={isSubmitting || engagements.length === 0}
            onChange={(e) => handleEngagementChange(e.target.value)}
            helperText="Assessments are strictly scoped to one engagement."
            inputProps={{ 'data-testid': 'create-assessment-engagement-input' }}
          >
            {engagements.map((eng) => (
              <MenuItem key={eng.id} value={eng.id}>
                {eng.name} ({eng.status})
              </MenuItem>
            ))}
          </TextField>

          <TextField
            select
            required
            fullWidth
            id="create-assessment-target"
            label="Registered Target"
            value={targetId}
            disabled={isSubmitting || !engagementId || targetsLoading || targets.length === 0}
            onChange={(e) => {
              setTargetId(e.target.value);
              setValidationError(null);
            }}
            error={Boolean(targetsError)}
            helperText={
              targetsLoading
                ? 'Loading registered targets for selected engagement...'
                : targetsError
                  ? 'Failed to load targets. Use Retry Targets above.'
                  : targets.length === 0
                    ? 'No registered targets found for this engagement. Register a target under Targets first.'
                    : 'Only targets registered under the selected engagement can be assessed.'
            }
            inputProps={{ 'data-testid': 'create-assessment-target-input' }}
          >
            {targets.map((target) => (
              <MenuItem key={target.id} value={target.id}>
                {target.name} — {target.value} ({target.targetType})
              </MenuItem>
            ))}
          </TextField>

          <TextField
            required
            fullWidth
            id="create-assessment-name"
            label="Assessment Name"
            placeholder="e.g. Q4 Staging API Policy Check"
            value={name}
            disabled={isSubmitting}
            onChange={(e) => {
              setName(e.target.value);
              setValidationError(null);
            }}
            inputProps={{
              maxLength: MAX_ASSESSMENT_NAME_LEN + 20,
              'data-testid': 'create-assessment-name-input',
            }}
            helperText={`${name.trim().length}/${MAX_ASSESSMENT_NAME_LEN} characters`}
          />

          <TextField
            fullWidth
            multiline
            minRows={3}
            id="create-assessment-description"
            label="Description (optional)"
            placeholder="Scope notes or assessment context..."
            value={description}
            disabled={isSubmitting}
            onChange={(e) => {
              setDescription(e.target.value);
              setValidationError(null);
            }}
            inputProps={{
              maxLength: MAX_ASSESSMENT_DESCRIPTION_LEN + 20,
              'data-testid': 'create-assessment-description-input',
            }}
            helperText={`${description.trim().length}/${MAX_ASSESSMENT_DESCRIPTION_LEN} characters`}
          />
        </Box>
      </DialogContent>
      <DialogActions sx={{ px: '24px', pb: '20px' }}>
        <Button variant="outlined" onClick={onClose} disabled={isSubmitting}>
          Cancel
        </Button>
        <Button
          type="submit"
          variant="contained"
          disabled={isSubmitting || engagements.length === 0 || targetsLoading}
          data-testid="create-assessment-submit-button"
        >
          {isSubmitting
            ? 'Validating Policy...'
            : targetsLoading
              ? 'Loading Targets...'
              : 'Create Assessment'}
        </Button>
      </DialogActions>
    </form>
  );
}

export function CreateAssessmentDialog({
  open,
  engagements,
  engagementsTotal,
  engagementsTruncated = false,
  initialEngagementId,
  engagementsClient = tauriEngagementsIpcClient,
  onClose,
  onCreated,
}: CreateAssessmentDialogProps) {
  const [isSubmitting, setIsSubmitting] = useState(false);
  const submittingRef = useRef(false);
  const openRef = useRef(open);
  useEffect(() => {
    openRef.current = open;
  }, [open]);

  function handleGuardedClose() {
    if (submittingRef.current || isSubmitting) {
      return;
    }
    onClose();
  }

  async function handleSubmitPayload(payload: {
    engagementId: string;
    targetId: string;
    name: string;
    description?: string;
  }): Promise<string | null> {
    if (submittingRef.current) {
      return null;
    }
    submittingRef.current = true;
    setIsSubmitting(true);
    try {
      const created = await createAssessment(payload);
      if (openRef.current) {
        onCreated(created);
      }
      return null;
    } catch (err: unknown) {
      if (!openRef.current) {
        return null;
      }
      if (err instanceof AssessmentIpcError) {
        if (isBackendUnavailableError(err.code)) {
          return 'Local backend is currently unavailable. Please retry once ready.';
        }
        if (err.code === 'not_found') {
          return 'The selected engagement or target could not be found in the local backend.';
        }
        return err.message;
      }
      return 'Unable to create assessment.';
    } finally {
      submittingRef.current = false;
      setIsSubmitting(false);
    }
  }

  return (
    <Dialog
      open={open}
      onClose={handleGuardedClose}
      disableEscapeKeyDown={isSubmitting}
      maxWidth="sm"
      fullWidth
      aria-labelledby="create-assessment-dialog-title"
    >
      {open ? (
        <CreateAssessmentForm
          key={initialEngagementId}
          engagements={engagements}
          engagementsTotal={engagementsTotal ?? engagements.length}
          engagementsTruncated={engagementsTruncated}
          initialEngagementId={initialEngagementId}
          engagementsClient={engagementsClient}
          isSubmitting={isSubmitting}
          onSubmitPayload={handleSubmitPayload}
          onClose={handleGuardedClose}
        />
      ) : null}
    </Dialog>
  );
}
