import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  Divider,
  Drawer,
  FormControlLabel,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import { useEffect, useState } from 'react';
import {
  cancelToolImport,
  disableTool,
  enableTool,
  removeTool,
  retryToolImport,
  ToolsIpcError,
  updateToolMetadata,
} from '../../lib/toolsIpc';
import type { CrystallineTint } from '../../theme/crystallineMuiTheme';
import type { ToolProfileDto, ToolReadinessStatus } from '../../types/ipc';
import { IconAlertTriangle, IconLock } from '../Icons';
import { StatusBadge } from '../StatusBadge';
import { ToolPreparationSection } from './ToolPreparationSection';

export interface ToolDetailDrawerProps {
  tool: ToolProfileDto | null;
  onClose: () => void;
  onUpdated: (updated: ToolProfileDto) => void;
}

export function statusLabelAndTint(status: ToolReadinessStatus): {
  label: string;
  tint: CrystallineTint;
} {
  switch (status) {
    case 'imported':
      return { label: 'Imported', tint: 'indigo' };
    case 'analyzing':
      return { label: 'Analyzing...', tint: 'indigo' };
    case 'analysis_completed':
      return { label: 'Analysis Completed', tint: 'mint' };
    case 'configuration_required':
      return { label: 'Configuration Required', tint: 'amber' };
    case 'needs_attention':
      return { label: 'Needs Attention', tint: 'high' };
    case 'failed':
      return { label: 'Failed', tint: 'critical' };
    case 'disabled':
      return { label: 'Disabled', tint: 'slate' };
    case 'removed':
      return { label: 'Removed', tint: 'locked' };
    case 'preparing_environment':
      return { label: 'Preparing Env', tint: 'purple' };
    case 'validating_environment':
      return { label: 'Validating Env', tint: 'purple' };
    case 'ready':
      return { label: 'Ready', tint: 'mint' };
  }
}

export function ToolDetailDrawer({ tool, onClose, onUpdated }: ToolDetailDrawerProps) {
  const [displayName, setDisplayName] = useState('');
  const [description, setDescription] = useState('');
  const [operatorNotes, setOperatorNotes] = useState('');
  const [markedForReview, setMarkedForReview] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  useEffect(() => {
    if (!tool) {
      return;
    }
    setDisplayName(tool.manualOverrides.displayName ?? '');
    setDescription(tool.manualOverrides.description ?? '');
    setOperatorNotes(tool.manualOverrides.operatorNotes ?? '');
    setMarkedForReview(tool.manualOverrides.markedForManualReview);
    setActionError(null);
    setActionSuccess(null);
  }, [tool]);

  if (!tool) {
    return null;
  }

  const badge = statusLabelAndTint(tool.status);
  const analysis = tool.analysis ?? {};
  const capabilities = analysis.purpose_and_capabilities?.categories ?? [];
  const runtime = analysis.runtime_and_dependencies ?? {};
  const llm = analysis.llm_requirements ?? {};
  const io = analysis.inputs_and_outputs ?? {};
  const risks = analysis.security_risks ?? [];
  const evidence = analysis.evidence ?? [];
  const unknowns = analysis.unknowns ?? [];

  async function runAction(fn: () => Promise<ToolProfileDto>, successMsg: string) {
    setBusy(true);
    setActionError(null);
    setActionSuccess(null);
    try {
      const updated = await fn();
      onUpdated(updated);
      setActionSuccess(successMsg);
    } catch (err) {
      setActionError(
        err instanceof ToolsIpcError ? err.message : 'Unable to complete tool action.',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <Drawer
      anchor="right"
      open={Boolean(tool)}
      onClose={onClose}
      PaperProps={{
        sx: { width: { xs: '100%', md: 680 }, p: '24px' },
        'data-testid': 'tool-detail-drawer',
      }}
    >
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '12px' }}>
          <Box>
            <Typography variant="h5" sx={{ fontWeight: 700 }}>
              {tool.effectiveName}
            </Typography>
            <Typography variant="caption" color="text.secondary" sx={{ fontFamily: 'var(--font-mono)' }}>
              {tool.canonicalRepoUrl}
            </Typography>
          </Box>
          <Box sx={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
            <StatusBadge label={badge.label} tint={badge.tint} size="small" />
            <Button size="small" variant="outlined" onClick={onClose}>
              Close
            </Button>
          </Box>
        </Box>

        <Alert severity="info" icon={<IconLock />} data-testid="tool-not-executable-banner">
          {tool.status === 'ready' ? (
            <>
              <strong>Environment Ready (Assessment Execution in Milestone 3):</strong> Isolated
              environment preparation and validation passed. Multi-tool assessment execution will be
              enabled in Milestone 3.
            </>
          ) : (
            <>
              <strong>Not Ready for Assessment:</strong> Static analysis alone does not prepare an
              isolated container environment or authorize execution. Review configuration and
              approve environment preparation below.
            </>
          )}
        </Alert>

        {tool.errorMessage ? (
          <Alert severity="error" icon={<IconAlertTriangle />}>
            {tool.errorMessage}
          </Alert>
        ) : null}

        {actionError ? <Alert severity="error">{actionError}</Alert> : null}
        {actionSuccess ? <Alert severity="success">{actionSuccess}</Alert> : null}

        {/* Lifecycle Action Bar */}
        <Box sx={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          {(tool.status === 'imported' || tool.status === 'analyzing') ? (
            <Button
              size="small"
              variant="outlined"
              color="warning"
              disabled={busy}
              onClick={() =>
                void runAction(() => cancelToolImport({ toolId: tool.id }), 'Import cancellation requested.')
              }
              data-testid="cancel-tool-import-button"
            >
              Cancel Import
            </Button>
          ) : null}

          {tool.status === 'failed' ? (
            <Button
              size="small"
              variant="contained"
              disabled={busy}
              onClick={() =>
                void runAction(() => retryToolImport({ toolId: tool.id }), 'Retry started.')
              }
              data-testid="retry-tool-button"
            >
              Retry Import & Analysis
            </Button>
          ) : null}

          {tool.status === 'disabled' ? (
            <Button
              size="small"
              variant="outlined"
              disabled={busy}
              onClick={() =>
                void runAction(() => enableTool({ toolId: tool.id }), 'Tool re-enabled.')
              }
              data-testid="enable-tool-button"
            >
              Re-enable Tool
            </Button>
          ) : tool.status !== 'removed' ? (
            <Button
              size="small"
              variant="outlined"
              disabled={busy}
              onClick={() =>
                void runAction(() => disableTool({ toolId: tool.id }), 'Tool disabled.')
              }
              data-testid="disable-tool-button"
            >
              Disable Tool
            </Button>
          ) : null}

          {tool.status !== 'removed' ? (
            <Button
              size="small"
              variant="outlined"
              color="error"
              disabled={busy}
              onClick={() =>
                void runAction(
                  () => removeTool({ toolId: tool.id }),
                  'Tool removed and workspace cleaned up.',
                )
              }
              data-testid="remove-tool-button"
            >
              Remove Tool
            </Button>
          ) : null}
        </Box>

        <Divider />

        {/* Identity & Provenance */}
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: '6px' }}>
            Repository Identity & Commit Provenance
          </Typography>
          <Typography variant="body2" color="text.secondary">
            <strong>Pinned Commit SHA:</strong>{' '}
            <code data-testid="tool-pinned-commit">{tool.pinnedCommitSha ?? 'Pending'}</code>
          </Typography>
          <Typography variant="body2" color="text.secondary">
            <strong>Detected Version:</strong> {tool.detectedVersion ?? 'Unknown'} |{' '}
            <strong>License:</strong> {tool.licenseSpdx ?? 'Unknown'} |{' '}
            <strong>Operating Model:</strong>{' '}
            {analysis.purpose_and_capabilities?.operating_model ?? 'unknown'}
          </Typography>
          {tool.effectiveDescription ? (
            <Typography variant="body2" sx={{ mt: '6px' }}>
              {tool.effectiveDescription}
            </Typography>
          ) : null}
        </Box>

        {/* Capabilities & Target Types */}
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: '6px' }}>
            Capabilities & Supported Target Types
          </Typography>
          <Box sx={{ display: 'flex', gap: '6px', flexWrap: 'wrap', mb: '6px' }}>
            {capabilities.length > 0 ? (
              capabilities.map((cap) => <Chip key={cap} label={cap} size="small" variant="outlined" />)
            ) : (
              <Typography variant="caption" color="text.secondary">
                No capabilities conclusively established statically.
              </Typography>
            )}
          </Box>
          <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
            Target Types: {(io.supported_target_types ?? []).join(', ') || 'Unknown'} | Testing
            Approach: {analysis.testing_approach?.approach ?? 'unknown'}
          </Typography>
        </Box>

        {/* Runtime & LLM Requirements */}
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: '6px' }}>
            Runtime, Dependencies & LLM Requirements
          </Typography>
          <Typography variant="body2" color="text.secondary">
            <strong>Docker:</strong> {runtime.docker_detected ? 'Detected' : 'Not detected'} |{' '}
            <strong>Compose:</strong> {runtime.docker_compose_detected ? 'Detected' : 'Not detected'} |{' '}
            <strong>Languages:</strong> {(runtime.languages ?? []).join(', ') || 'Unknown'}
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: '4px' }}>
            <strong>LLM Requirement:</strong> {llm.requirement_level ?? 'unknown'}
            {(llm.providers_detected ?? []).length > 0
              ? ` (${(llm.providers_detected ?? []).join(', ')})`
              : ''}
          </Typography>
          {llm.broker_integration_notes ? (
            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: '2px' }}>
              {llm.broker_integration_notes}
            </Typography>
          ) : null}
          {(runtime.environment_variables ?? []).length > 0 ? (
            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: '4px' }}>
              Env Vars ({(runtime.environment_variables ?? []).length}):{' '}
              {(runtime.environment_variables ?? []).slice(0, 12).join(', ')}
            </Typography>
          ) : null}
        </Box>

        {/* Security Warnings */}
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: '6px' }}>
            Security Warnings ({risks.length})
          </Typography>
          {risks.length === 0 ? (
            <Typography variant="caption" color="text.secondary">
              No high-signal static risk patterns flagged. Static analysis does not prove safety.
            </Typography>
          ) : (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {risks.map((risk) => (
                <Alert
                  key={`${risk.code}-${risk.file_path}`}
                  severity={
                    risk.severity === 'critical' || risk.severity === 'high' ? 'error' : 'warning'
                  }
                >
                  <strong>
                    [{risk.severity.toUpperCase()}] {risk.title}
                  </strong>{' '}
                  — {risk.description} (<code>{risk.file_path}</code>)
                </Alert>
              ))}
            </Box>
          )}
        </Box>

        {/* Unknowns */}
        {unknowns.length > 0 ? (
          <Box>
            <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: '6px' }}>
              Unknown / Unverified Requirements ({unknowns.length})
            </Typography>
            <Box component="ul" sx={{ m: 0, pl: '18px' }}>
              {unknowns.map((u) => (
                <Typography component="li" key={u} variant="caption" color="text.secondary">
                  {u}
                </Typography>
              ))}
            </Box>
          </Box>
        ) : null}

        {/* Analysis Evidence Table */}
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: '6px' }}>
            Static Analysis Evidence ({evidence.length})
          </Typography>
          {evidence.length === 0 ? (
            <Typography variant="caption" color="text.secondary">
              No evidence entries recorded yet.
            </Typography>
          ) : (
            <Table size="small" data-testid="tool-evidence-table">
              <TableHead>
                <TableRow>
                  <TableCell>Provenance</TableCell>
                  <TableCell>Summary</TableCell>
                  <TableCell>File</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {evidence.slice(0, 20).map((ev, idx) => (
                  <TableRow key={`${ev.file_path}-${idx}`}>
                    <TableCell>
                      <Chip label={ev.provenance} size="small" variant="outlined" />
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption">{ev.summary}</Typography>
                    </TableCell>
                    <TableCell>
                      <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                        {ev.file_path}
                      </Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Box>

        <Divider />

        {/* Environment Preparation & Validation (Milestone 2) */}
        <ToolPreparationSection
          tool={tool}
          onRefreshTool={() => {
            onUpdated(tool);
          }}
        />

        <Divider />

        {/* Manual Overrides (Hybrid Management) */}
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
            Manual Operator Overrides (Stored Separately From Analyzer Findings)
          </Typography>
          <TextField
            size="small"
            label="Override Display Name"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            disabled={busy || tool.status === 'removed'}
            fullWidth
          />
          <TextField
            size="small"
            label="Override Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            disabled={busy || tool.status === 'removed'}
            multiline
            rows={2}
            fullWidth
          />
          <TextField
            size="small"
            label="Operator Notes"
            value={operatorNotes}
            onChange={(e) => setOperatorNotes(e.target.value)}
            disabled={busy || tool.status === 'removed'}
            multiline
            rows={2}
            fullWidth
          />
          <FormControlLabel
            control={
              <Checkbox
                checked={markedForReview}
                onChange={(e) => setMarkedForReview(e.target.checked)}
                disabled={busy || tool.status === 'removed'}
              />
            }
            label="Mark uncertain findings for manual review (sets status to Needs Attention)"
          />
          <Box>
            <Button
              variant="contained"
              size="small"
              disabled={busy || tool.status === 'removed'}
              onClick={() =>
                void runAction(
                  () =>
                    updateToolMetadata({
                      toolId: tool.id,
                      displayName: displayName.trim() || undefined,
                      description: description.trim() || undefined,
                      operatorNotes: operatorNotes.trim() || undefined,
                      markedForManualReview: markedForReview,
                    }),
                  'Manual metadata overrides saved.',
                )
              }
              data-testid="save-tool-metadata-button"
            >
              Save Manual Overrides
            </Button>
          </Box>
        </Box>
      </Box>
    </Drawer>
  );
}
