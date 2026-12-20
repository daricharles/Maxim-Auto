import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  Divider,
  FormControlLabel,
  MenuItem,
  TextField,
  Typography,
} from '@mui/material';
import { useCallback, useEffect, useState } from 'react';
import {
  EnvironmentsIpcError,
  getToolConfiguration,
  getToolPreparationPlan,
  listLLMProviders,
  listToolEnvironments,
  prepareToolEnvironment,
  saveToolConfiguration,
} from '../../lib/environmentsIpc';
import type {
  LLMProviderDto,
  PreparationPlanDto,
  ToolConfigurationDto,
  ToolEnvironmentDto,
  ToolProfileDto,
} from '../../types/ipc';
import { IconAlertTriangle, IconLock } from '../Icons';
import { StatusBadge } from '../StatusBadge';

export interface ToolPreparationSectionProps {
  tool: ToolProfileDto;
  onRefreshTool: () => void;
}

const PREPARATION_POLL_INTERVAL_MS = 2000;
const BUILDING_STATUSES: ReadonlySet<string> = new Set(['pending', 'preparing', 'validating']);

function preparationNotice(status: string): string {
  if (status === 'ready') {
    return 'Environment built, validated, and marked Ready.';
  }
  return BUILDING_STATUSES.has(status)
    ? 'Environment preparation is running.'
    : `Environment preparation ended with status: ${status}.`;
}

export function ToolPreparationSection({ tool, onRefreshTool }: ToolPreparationSectionProps) {
  const [plan, setPlan] = useState<PreparationPlanDto | null>(null);
  const [config, setConfig] = useState<ToolConfigurationDto | null>(null);
  const [environments, setEnvironments] = useState<ToolEnvironmentDto[]>([]);
  const [providers, setProviders] = useState<LLMProviderDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [nonSecretValues, setNonSecretValues] = useState<Record<string, string>>({});
  const [secretInputs, setSecretInputs] = useState<Record<string, string>>({});
  const [selectedProviderId, setSelectedProviderId] = useState<string>('');
  const [llmModel, setLlmModel] = useState<string>('');
  const [operatorApproved, setOperatorApproved] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [p, cfg, envs, provs] = await Promise.all([
        getToolPreparationPlan(tool.id),
        getToolConfiguration(tool.id),
        listToolEnvironments(tool.id),
        listLLMProviders(),
      ]);
      setPlan(p);
      setConfig(cfg);
      setEnvironments(envs.items);
      setProviders(provs.items);
      if (cfg) {
        setNonSecretValues(cfg.nonSecretValues ?? {});
        setSelectedProviderId(cfg.llmProviderId ?? '');
        setLlmModel(cfg.llmModel ?? '');
        setOperatorApproved(cfg.operatorApproved);
      }
    } catch (err) {
      setError(
        err instanceof EnvironmentsIpcError
          ? err.message
          : 'Unable to load environment preparation details.',
      );
    } finally {
      setLoading(false);
    }
  }, [tool.id]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // Preparation runs in the backend after the request returns, so follow it.
  const latest = environments[0];
  const building = latest !== undefined && BUILDING_STATUSES.has(latest.status);
  useEffect(() => {
    if (!building) {
      return;
    }
    const timer = window.setInterval(async () => {
      try {
        const envs = await listToolEnvironments(tool.id);
        setEnvironments(envs.items);
        setError(null);
        const next = envs.items[0];
        if (next && !BUILDING_STATUSES.has(next.status)) {
          setNotice(preparationNotice(next.status));
          onRefreshTool();
        }
      } catch {
        setError('Preparation status unknown. The build may still be running.');
      }
    }, PREPARATION_POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [building, tool.id, onRefreshTool]);

  async function handleSaveConfig() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const saved = await saveToolConfiguration({
        toolId: tool.id,
        nonSecretValues,
        secretValues: secretInputs,
        llmProviderId: selectedProviderId || undefined,
        llmModel: llmModel.trim() || undefined,
        operatorApproved,
      });
      setConfig(saved);
      setSecretInputs({});
      setNotice('Configuration saved (secrets stored write-only in OS keyring).');
      onRefreshTool();
    } catch (err) {
      setError(err instanceof EnvironmentsIpcError ? err.message : 'Failed to save config.');
    } finally {
      setBusy(false);
    }
  }

  async function handlePrepare() {
    if (!operatorApproved) {
      setError('Explicit operator approval is required before preparing the environment.');
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const env = await prepareToolEnvironment(tool.id, true);
      setEnvironments((prev) => [env, ...prev]);
      setNotice(preparationNotice(env.status));
      onRefreshTool();
    } catch (err) {
      setError(
        err instanceof EnvironmentsIpcError ? err.message : 'Environment preparation failed.',
      );
    } finally {
      setBusy(false);
    }
  }

  if (loading) {
    return (
      <Typography variant="caption" color="text.secondary" data-testid="tool-prep-loading">
        Loading environment preparation plan...
      </Typography>
    );
  }

  const latestEnv = environments[0] ?? null;

  return (
    <Box
      sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}
      data-testid="tool-preparation-section"
    >
      <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
        Environment Preparation & Validation (Milestone 2)
      </Typography>

      {error ? (
        <Alert severity="error" icon={<IconAlertTriangle />} data-testid="tool-prep-error">
          {error}
        </Alert>
      ) : null}
      {notice ? (
        <Alert severity="info" data-testid="tool-prep-notice">
          {notice}
        </Alert>
      ) : null}

      {plan ? (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
          <Typography variant="body2" color="text.secondary">
            <strong>Compatibility:</strong>{' '}
            {plan.compatible ? 'Compatible' : 'Not Compatible'} — {plan.compatibilityReason}
          </Typography>
          <Typography variant="body2" color="text.secondary">
            <strong>Proposed Build Method:</strong> <code>{plan.buildMethod}</code> |{' '}
            <strong>Builder Isolation:</strong> <code>{plan.builderIsolationMode}</code>
          </Typography>
          <Alert
            severity={
              plan.builderIsolationMode === 'rootless_docker'
                ? 'info'
                : 'warning'
            }
            icon={<IconLock />}
            data-testid="builder-isolation-note"
          >
            {plan.builderIsolationMode === 'rootful_docker_constrained' && plan.canPrepare ? (
              <strong>Rootful Constrained Exception (Not Equivalent to Rootless): </strong>
            ) : null}
            {plan.builderIsolationNote}
          </Alert>

          {plan.blockingSecurityFindings.length > 0 ? (
            <Alert severity="error">
              <strong>Blocking Security Findings:</strong>{' '}
              {plan.blockingSecurityFindings.join(' | ')}
            </Alert>
          ) : null}

          {plan.mutableDependencyRisks.length > 0 ? (
            <Alert severity="warning">
              <strong>Unpinned / Mutable Dependency Risks:</strong>{' '}
              {plan.mutableDependencyRisks.slice(0, 3).join(' | ')}
            </Alert>
          ) : null}

          {/* Tool-specific configuration fields */}
          {plan.configFields.length > 0 ? (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: '8px', mt: '4px' }}>
              <Typography variant="caption" sx={{ fontWeight: 700 }}>
                Detected Configuration Fields ({plan.configFields.length})
              </Typography>
              {plan.configFields.slice(0, 8).map((field) => {
                const isSecretStored =
                  config?.secretFieldsConfigured.includes(field.name) ?? false;
                return (
                  <Box key={field.name} sx={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <TextField
                      size="small"
                      type={field.isSecret ? 'password' : 'text'}
                      label={`${field.name}${field.isSecret ? ' (Secret)' : ''}`}
                      placeholder={
                        field.isSecret && isSecretStored
                          ? 'Configured in OS keyring (leave blank to keep)'
                          : field.defaultValue ?? ''
                      }
                      value={
                        field.isSecret
                          ? (secretInputs[field.name] ?? '')
                          : (nonSecretValues[field.name] ?? '')
                      }
                      onChange={(e) => {
                        const val = e.target.value;
                        if (field.isSecret) {
                          setSecretInputs((prev) => ({ ...prev, [field.name]: val }));
                        } else {
                          setNonSecretValues((prev) => ({ ...prev, [field.name]: val }));
                        }
                      }}
                      disabled={busy}
                      fullWidth
                    />
                    {field.isSecret && isSecretStored ? (
                      <Chip label="Stored" size="small" color="success" variant="outlined" />
                    ) : null}
                  </Box>
                );
              })}
            </Box>
          ) : null}

          {/* LLM Provider Binding */}
          <Box sx={{ display: 'flex', gap: '8px', mt: '4px', flexWrap: 'wrap' }}>
            <TextField
              select
              size="small"
              label={plan.llmRequired ? 'LLM Provider (Required)' : 'LLM Provider (Optional)'}
              value={selectedProviderId}
              onChange={(e) => setSelectedProviderId(e.target.value)}
              disabled={busy}
              sx={{ minWidth: 220, flex: 1 }}
            >
              <MenuItem value="">None</MenuItem>
              {providers.map((p) => (
                <MenuItem key={p.id} value={p.id}>
                  {p.name} ({p.locality})
                </MenuItem>
              ))}
            </TextField>
            <TextField
              size="small"
              label="Model Override (Optional)"
              value={llmModel}
              onChange={(e) => setLlmModel(e.target.value)}
              disabled={busy}
              sx={{ minWidth: 180, flex: 1 }}
            />
          </Box>

          <FormControlLabel
            control={
              <Checkbox
                checked={operatorApproved}
                onChange={(e) => setOperatorApproved(e.target.checked)}
                disabled={busy}
                inputProps={{ 'data-testid': 'approve-preparation-checkbox' } as Record<string, string>}
              />
            }
            label="I have reviewed the Dockerfile, risks, and configuration and approve isolated environment preparation."
          />

          <Box sx={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            <Button
              size="small"
              variant="outlined"
              disabled={busy}
              onClick={() => void handleSaveConfig()}
              data-testid="save-tool-config-button"
            >
              Save Configuration
            </Button>
            <Button
              size="small"
              variant="contained"
              disabled={busy || !operatorApproved || !plan.compatible}
              onClick={() => void handlePrepare()}
              data-testid="prepare-environment-button"
            >
              {busy ? 'Preparing...' : latestEnv ? 'Re-Prepare Environment' : 'Prepare Environment'}
            </Button>
          </Box>
        </Box>
      ) : null}

      {latestEnv ? (
        <>
          <Divider />
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: '6px' }} data-testid="latest-environment-card">
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <Typography variant="caption" sx={{ fontWeight: 700 }}>
                Latest Preparation Attempt
              </Typography>
              <StatusBadge
                label={latestEnv.status}
                tint={
                  latestEnv.status === 'ready'
                    ? 'mint'
                    : latestEnv.status === 'failed'
                      ? 'critical'
                      : 'amber'
                }
                size="small"
              />
            </Box>
            <Typography variant="caption" color="text.secondary">
              <strong>Image Digest:</strong>{' '}
              <code data-testid="env-image-digest">{latestEnv.imageDigest ?? 'None'}</code>
            </Typography>
            <Typography variant="caption" color="text.secondary">
              <strong>Health Check:</strong>{' '}
              {latestEnv.healthCheckPassed ? 'Passed' : 'Not Passed'} |{' '}
              <strong>Cleanup Verified:</strong> {latestEnv.cleanupVerified ? 'Yes' : 'No'}
            </Typography>
            {latestEnv.errorMessage ? (
              <Alert severity="error">{latestEnv.errorMessage}</Alert>
            ) : null}
            {latestEnv.troubleshootingAdvice ? (
              <Alert severity="warning" data-testid="env-troubleshooting-advice">
                {latestEnv.troubleshootingAdvice}
              </Alert>
            ) : null}
          </Box>
        </>
      ) : null}
    </Box>
  );
}
