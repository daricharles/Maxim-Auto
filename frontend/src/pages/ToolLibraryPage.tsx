import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Tabs,
  Typography,
} from '@mui/material';
import { useCallback, useEffect, useState } from 'react';
import { IconAlertTriangle, IconPlus, IconRefresh } from '../components/Icons';
import { PageHeader } from '../components/PageHeader';
import { StatusBadge } from '../components/StatusBadge';
import { ImportRepositoryDialog } from '../components/tools/ImportRepositoryDialog';
import { statusLabelAndTint, ToolDetailDrawer } from '../components/tools/ToolDetailDrawer';
import { listTools, ToolsIpcError } from '../lib/toolsIpc';
import type { ToolProfileDto, ToolReadinessStatus } from '../types/ipc';

type FilterTab = 'all' | 'active' | 'needs_attention' | 'failed' | 'disabled';

export function ToolLibraryPage() {
  const [tools, setTools] = useState<ToolProfileDto[]>([]);
  const [total, setTotal] = useState(0);
  const [filterTab, setFilterTab] = useState<FilterTab>('all');
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [selectedTool, setSelectedTool] = useState<ToolProfileDto | null>(null);

  const loadTools = useCallback(
    async (silent = false) => {
      if (!silent) {
        setIsLoading(true);
      }
      setError(null);
      const statusParam: ToolReadinessStatus | undefined =
        filterTab === 'needs_attention'
          ? 'needs_attention'
          : filterTab === 'failed'
            ? 'failed'
            : filterTab === 'disabled'
              ? 'disabled'
              : undefined;
      try {
        const res = await listTools({ status: statusParam, limit: 50, offset: 0 });
        const filtered =
          filterTab === 'active'
            ? res.items.filter((t) =>
                ['imported', 'analyzing', 'analysis_completed', 'configuration_required'].includes(
                  t.status,
                ),
              )
            : res.items;
        setTools(filtered);
        setTotal(filterTab === 'active' ? filtered.length : res.total);
        setSelectedTool((prev) =>
          prev ? res.items.find((item) => item.id === prev.id) ?? prev : null,
        );
      } catch (err) {
        setError(
          err instanceof ToolsIpcError
            ? err.message
            : 'Unable to load Tool Library from local backend.',
        );
      } finally {
        if (!silent) {
          setIsLoading(false);
        }
      }
    },
    [filterTab],
  );

  useEffect(() => {
    void loadTools(false);
  }, [loadTools]);

  // Poll automatically while any tool is actively importing or analyzing
  const hasInFlight = tools.some((t) => t.status === 'imported' || t.status === 'analyzing');
  useEffect(() => {
    if (!hasInFlight) {
      return;
    }
    const timer = window.setInterval(() => {
      void loadTools(true);
    }, 2000);
    return () => window.clearInterval(timer);
  }, [hasInFlight, loadTools]);

  return (
    <Box data-testid="tool-library-page">
      <PageHeader
        title="Tool Library"
        description="Import, statically analyze, and manage third-party penetration-testing tool repositories. Tools require environment preparation in Milestone 2 before execution."
        action={
          <Box sx={{ display: 'flex', gap: '8px' }}>
            <Button
              variant="outlined"
              startIcon={<IconRefresh />}
              onClick={() => void loadTools(false)}
              disabled={isLoading}
            >
              Refresh
            </Button>
            <Button
              variant="contained"
              startIcon={<IconPlus />}
              onClick={() => setImportOpen(true)}
              data-testid="open-import-repository-button"
            >
              Import Repository
            </Button>
          </Box>
        }
      />

      <Card>
        <Box sx={{ borderBottom: 1, borderColor: 'divider', px: '16px' }}>
          <Tabs
            value={filterTab}
            onChange={(_, val: FilterTab) => setFilterTab(val)}
            aria-label="Tool Library status filters"
          >
            <Tab label={`All (${total})`} value="all" />
            <Tab label="Analyzed / In Progress" value="active" />
            <Tab label="Needs Attention" value="needs_attention" />
            <Tab label="Failed" value="failed" />
            <Tab label="Disabled" value="disabled" />
          </Tabs>
        </Box>

        <CardContent>
          {error ? (
            <Alert
              severity="error"
              icon={<IconAlertTriangle />}
              data-testid="tool-library-error"
              action={
                <Button size="small" variant="outlined" onClick={() => void loadTools(false)}>
                  Retry
                </Button>
              }
              sx={{ mb: '16px' }}
            >
              {error}
            </Alert>
          ) : null}

          {isLoading ? (
            <Typography variant="body2" color="text.secondary" data-testid="tool-library-loading">
              Loading Tool Library...
            </Typography>
          ) : tools.length === 0 ? (
            <Box
              sx={{ py: '32px', textAlign: 'center' }}
              data-testid="tool-library-empty"
            >
              <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: '6px' }}>
                No tools imported yet
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: '16px' }}>
                Import a Git HTTPS repository to pin its commit and run read-only static analysis.
              </Typography>
              <Button variant="contained" onClick={() => setImportOpen(true)}>
                Import Repository
              </Button>
            </Box>
          ) : (
            <Table size="small" data-testid="tool-library-table">
              <TableHead>
                <TableRow>
                  <TableCell>Tool</TableCell>
                  <TableCell>Readiness</TableCell>
                  <TableCell>Capabilities & Targets</TableCell>
                  <TableCell>Runtime & LLM</TableCell>
                  <TableCell>Risks</TableCell>
                  <TableCell>Commit</TableCell>
                  <TableCell align="right">Details</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {tools.map((tool) => {
                  const badge = statusLabelAndTint(tool.status);
                  const caps = tool.analysis?.purpose_and_capabilities?.categories ?? [];
                  const langs = tool.analysis?.runtime_and_dependencies?.languages ?? [];
                  const llmLevel = tool.analysis?.llm_requirements?.requirement_level ?? 'unknown';
                  const riskCount = (tool.analysis?.security_risks ?? []).length;

                  return (
                    <TableRow key={tool.id} hover data-testid={`tool-row-${tool.id}`}>
                      <TableCell>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                          {tool.effectiveName}
                        </Typography>
                        <Typography
                          variant="caption"
                          color="text.secondary"
                          sx={{ display: 'block', fontFamily: 'var(--font-mono)' }}
                        >
                          {tool.repoOwner}/{tool.repoName}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <StatusBadge label={badge.label} tint={badge.tint} size="small" />
                        <Typography
                          variant="caption"
                          color="text.disabled"
                          sx={{ display: 'block', mt: '2px' }}
                        >
                          {tool.isExecutable ? 'Ready' : 'Env Not Prepared'}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Box sx={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                          {caps.length > 0 ? (
                            caps.slice(0, 3).map((c) => (
                              <Chip key={c} label={c} size="small" variant="outlined" />
                            ))
                          ) : (
                            <Typography variant="caption" color="text.secondary">
                              Unverified
                            </Typography>
                          )}
                        </Box>
                      </TableCell>
                      <TableCell>
                        <Typography variant="caption" sx={{ display: 'block' }}>
                          {langs.join(', ') || 'Unknown'}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          LLM: {llmLevel}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <StatusBadge
                          label={riskCount > 0 ? `${riskCount} Warning(s)` : 'None Flagged'}
                          tint={riskCount > 0 ? 'amber' : 'slate'}
                          size="small"
                        />
                      </TableCell>
                      <TableCell>
                        <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                          {tool.pinnedCommitSha ? tool.pinnedCommitSha.slice(0, 8) : '—'}
                        </Typography>
                      </TableCell>
                      <TableCell align="right">
                        <Button
                          size="small"
                          variant="outlined"
                          onClick={() => setSelectedTool(tool)}
                          data-testid={`inspect-tool-${tool.id}`}
                        >
                          Inspect
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <ImportRepositoryDialog
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={(profile) => {
          setSelectedTool(profile);
          void loadTools(false);
        }}
      />

      <ToolDetailDrawer
        tool={selectedTool}
        onClose={() => setSelectedTool(null)}
        onUpdated={(updated) => {
          setSelectedTool(updated);
          void loadTools(true);
        }}
      />
    </Box>
  );
}
