import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  TextField,
  Typography,
} from '@mui/material';
import { useState } from 'react';
import { importToolRepository, ToolsIpcError } from '../../lib/toolsIpc';
import type { DuplicateImportStrategy, ToolProfileDto } from '../../types/ipc';
import { IconAlertTriangle, IconLock } from '../Icons';

export interface ImportRepositoryDialogProps {
  open: boolean;
  onClose: () => void;
  onImported: (profile: ToolProfileDto) => void;
}

export function ImportRepositoryDialog({
  open,
  onClose,
  onImported,
}: ImportRepositoryDialogProps) {
  const [repositoryUrl, setRepositoryUrl] = useState('');
  const [requestedRef, setRequestedRef] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [duplicateConflict, setDuplicateConflict] = useState<string | null>(null);

  function resetAndClose() {
    if (isSubmitting) {
      return;
    }
    setRepositoryUrl('');
    setRequestedRef('');
    setError(null);
    setDuplicateConflict(null);
    onClose();
  }

  async function submitImport(strategy: DuplicateImportStrategy) {
    const trimmedUrl = repositoryUrl.trim();
    if (!trimmedUrl) {
      setError('Enter an HTTPS Git repository URL.');
      return;
    }
    if (!trimmedUrl.startsWith('https://')) {
      setError('Only HTTPS Git repository URLs are permitted (e.g. https://github.com/owner/repo).');
      return;
    }

    setIsSubmitting(true);
    setError(null);
    setDuplicateConflict(null);
    try {
      const profile = await importToolRepository({
        repositoryUrl: trimmedUrl,
        requestedRef: requestedRef.trim() || undefined,
        duplicateStrategy: strategy,
        runAsync: true,
      });
      setRepositoryUrl('');
      setRequestedRef('');
      onImported(profile);
      onClose();
    } catch (err) {
      if (err instanceof ToolsIpcError && err.code === 'conflict') {
        setDuplicateConflict(err.message);
      } else {
        setError(
          err instanceof ToolsIpcError
            ? err.message
            : 'Unable to import repository. Verify the URL and backend status.',
        );
      }
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <Dialog
      open={open}
      onClose={resetAndClose}
      maxWidth="sm"
      fullWidth
      data-testid="import-repository-dialog"
    >
      <DialogTitle>Import Penetration-Testing Tool Repository</DialogTitle>
      <DialogContent dividers>
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <Alert severity="info" icon={<IconLock />}>
            CyberSentinelAI clones repositories over HTTPS with hooks, symlinks, and submodules
            disabled, pins the exact commit SHA, and performs read-only static analysis without
            executing any repository code. Static analysis does not mark a tool ready for execution.
          </Alert>

          <TextField
            label="HTTPS Git Repository URL"
            placeholder="https://github.com/owner/repository"
            value={repositoryUrl}
            onChange={(e) => {
              setRepositoryUrl(e.target.value);
              setDuplicateConflict(null);
            }}
            disabled={isSubmitting}
            fullWidth
            required
            inputProps={{ 'data-testid': 'import-repo-url-input' }}
          />

          <TextField
            label="Branch or Tag (Optional)"
            placeholder="main"
            value={requestedRef}
            onChange={(e) => setRequestedRef(e.target.value)}
            disabled={isSubmitting}
            fullWidth
            helperText="Leave blank to clone the repository default branch and pin its HEAD commit."
            inputProps={{ 'data-testid': 'import-repo-ref-input' }}
          />

          {error ? (
            <Alert severity="error" icon={<IconAlertTriangle />} data-testid="import-repo-error">
              {error}
            </Alert>
          ) : null}

          {duplicateConflict ? (
            <Alert
              severity="warning"
              icon={<IconAlertTriangle />}
              data-testid="import-repo-duplicate-alert"
            >
              <Typography variant="body2" sx={{ mb: '8px' }}>
                {duplicateConflict}
              </Typography>
              <Box sx={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                <Button
                  size="small"
                  variant="outlined"
                  disabled={isSubmitting}
                  onClick={() => void submitImport('reuse')}
                  data-testid="duplicate-reuse-button"
                >
                  Reuse Existing Profile
                </Button>
                <Button
                  size="small"
                  variant="contained"
                  disabled={isSubmitting}
                  onClick={() => void submitImport('new_version')}
                  data-testid="duplicate-new-version-button"
                >
                  Import Controlled New Version
                </Button>
              </Box>
            </Alert>
          ) : null}
        </Box>
      </DialogContent>
      <DialogActions sx={{ px: '24px', py: '16px' }}>
        <Button variant="outlined" onClick={resetAndClose} disabled={isSubmitting}>
          Cancel
        </Button>
        <Button
          variant="contained"
          onClick={() => void submitImport('reject')}
          disabled={isSubmitting}
          data-testid="submit-import-repo-button"
        >
          {isSubmitting ? 'Starting Import...' : 'Import & Analyze'}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
