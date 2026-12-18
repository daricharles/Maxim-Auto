import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  MenuItem,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import { useCallback, useEffect, useState } from 'react';
import {
  createLLMProvider,
  deleteLLMProvider,
  EnvironmentsIpcError,
  listLLMProviders,
  testLLMProvider,
} from '../../lib/environmentsIpc';
import type { LLMProviderDto, LLMProviderKind } from '../../types/ipc';
import { IconAlertTriangle, IconLock } from '../Icons';
import { StatusBadge } from '../StatusBadge';

export function LLMProvidersCard() {
  const [providers, setProviders] = useState<LLMProviderDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [name, setName] = useState('');
  const [providerKind, setProviderKind] = useState<LLMProviderKind>('openai_compatible');
  const [baseUrl, setBaseUrl] = useState('http://127.0.0.1:1234/v1');
  const [defaultModel, setDefaultModel] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [testResult, setTestResult] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await listLLMProviders();
      setProviders(res.items);
    } catch (err) {
      setError(
        err instanceof EnvironmentsIpcError ? err.message : 'Unable to load LLM providers.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate() {
    if (!name.trim() || !baseUrl.trim() || !defaultModel.trim()) {
      setError('Name, Base URL, and Default Model are required.');
      return;
    }
    setBusy(true);
    setError(null);
    setTestResult(null);
    try {
      await createLLMProvider({
        name: name.trim(),
        providerKind,
        baseUrl: baseUrl.trim(),
        defaultModel: defaultModel.trim(),
        apiKey: apiKey.trim() || undefined,
      });
      setName('');
      setDefaultModel('');
      setApiKey('');
      await load();
    } catch (err) {
      setError(err instanceof EnvironmentsIpcError ? err.message : 'Failed to create provider.');
    } finally {
      setBusy(false);
    }
  }

  async function handleTest(p: LLMProviderDto) {
    setBusy(true);
    setError(null);
    setTestResult(null);
    try {
      const res = await testLLMProvider(p.id, p.externalConsentRequired);
      setTestResult(`${p.name}: [${res.status}] ${res.detail}`);
      await load();
    } catch (err) {
      setError(err instanceof EnvironmentsIpcError ? err.message : 'Connectivity test failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(providerId: string) {
    setBusy(true);
    setError(null);
    try {
      await deleteLLMProvider(providerId);
      await load();
    } catch (err) {
      setError(err instanceof EnvironmentsIpcError ? err.message : 'Failed to delete provider.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card sx={{ mb: '24px' }} data-testid="settings-llm-providers-card">
      <CardHeader
        title="LLM Providers"
        subheader="Configure local (LM Studio, Ollama) or external providers. API keys are stored write-only in the OS keyring and never passed into tool containers."
      />
      <CardContent sx={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <Alert severity="info" icon={<IconLock />}>
          Local loopback providers (e.g. LM Studio at <code>http://127.0.0.1:1234/v1</code>) work
          without external cloud egress. External cloud providers require explicit consent (ADR-005).
        </Alert>

        {error ? (
          <Alert severity="error" icon={<IconAlertTriangle />} data-testid="llm-providers-error">
            {error}
          </Alert>
        ) : null}
        {testResult ? (
          <Alert severity="info" data-testid="llm-provider-test-result">
            {testResult}
          </Alert>
        ) : null}

        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', md: 'repeat(2, minmax(0, 1fr))' },
            gap: '12px',
          }}
        >
          <TextField
            size="small"
            label="Provider Name"
            placeholder="LM Studio Local"
            value={name}
            onChange={(e) => setName(e.target.value)}
            disabled={busy}
            inputProps={{ 'data-testid': 'llm-provider-name-input' }}
          />
          <TextField
            select
            size="small"
            label="Provider Type"
            value={providerKind}
            onChange={(e) => setProviderKind(e.target.value as LLMProviderKind)}
            disabled={busy}
          >
            <MenuItem value="openai_compatible">OpenAI-Compatible (LM Studio / Ollama / OpenAI)</MenuItem>
            <MenuItem value="gemini">Google Gemini</MenuItem>
            <MenuItem value="claude_proxy">Hardened Loopback Claude Proxy</MenuItem>
          </TextField>
          <TextField
            size="small"
            label="Base URL"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            disabled={busy}
            inputProps={{ 'data-testid': 'llm-provider-url-input' }}
          />
          <TextField
            size="small"
            label="Default Model"
            placeholder="qwen2.5-coder-14b-instruct"
            value={defaultModel}
            onChange={(e) => setDefaultModel(e.target.value)}
            disabled={busy}
            inputProps={{ 'data-testid': 'llm-provider-model-input' }}
          />
          <TextField
            size="small"
            type="password"
            label="API Key (Optional for Local, Write-Only)"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            disabled={busy}
            fullWidth
            sx={{ gridColumn: { md: '1 / -1' } }}
            inputProps={{ 'data-testid': 'llm-provider-key-input' }}
          />
        </Box>

        <Box>
          <Button
            variant="contained"
            size="small"
            disabled={busy}
            onClick={() => void handleCreate()}
            data-testid="add-llm-provider-button"
          >
            Add LLM Provider
          </Button>
        </Box>

        {loading ? (
          <Typography variant="caption" color="text.secondary">
            Loading configured LLM providers...
          </Typography>
        ) : providers.length === 0 ? (
          <Typography variant="caption" color="text.secondary" data-testid="llm-providers-empty">
            No LLM providers configured yet.
          </Typography>
        ) : (
          <Table size="small" data-testid="llm-providers-table">
            <TableHead>
              <TableRow>
                <TableCell>Provider</TableCell>
                <TableCell>Locality & Auth</TableCell>
                <TableCell>Model</TableCell>
                <TableCell>Health</TableCell>
                <TableCell align="right">Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {providers.map((p) => (
                <TableRow key={p.id}>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {p.name}
                    </Typography>
                    <Typography variant="caption" color="text.secondary">
                      {p.baseUrl}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <StatusBadge
                      label={p.locality === 'local' ? 'Local' : 'External Cloud'}
                      tint={p.locality === 'local' ? 'mint' : 'amber'}
                      size="small"
                    />
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
                      {p.credentialConfigured ? 'Key Stored (Keyring)' : 'No Key Stored'}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                      {p.defaultModel}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <StatusBadge
                      label={p.lastHealthStatus}
                      tint={
                        p.lastHealthStatus === 'ok'
                          ? 'mint'
                          : p.lastHealthStatus === 'unknown'
                            ? 'slate'
                            : 'high'
                      }
                      size="small"
                    />
                  </TableCell>
                  <TableCell align="right">
                    <Box sx={{ display: 'flex', gap: '6px', justifyContent: 'flex-end' }}>
                      <Button
                        size="small"
                        variant="outlined"
                        disabled={busy}
                        onClick={() => void handleTest(p)}
                        data-testid={`test-llm-provider-${p.id}`}
                      >
                        Test
                      </Button>
                      <Button
                        size="small"
                        variant="outlined"
                        color="error"
                        disabled={busy}
                        onClick={() => void handleDelete(p.id)}
                      >
                        Remove
                      </Button>
                    </Box>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
