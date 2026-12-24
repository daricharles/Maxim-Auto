import { useEffect, useState } from 'react';
import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Chip from '@mui/material/Chip';
import Divider from '@mui/material/Divider';
import MenuItem from '@mui/material/MenuItem';
import Select from '@mui/material/Select';
import Stack from '@mui/material/Stack';
import Typography from '@mui/material/Typography';
import {
  cancelAssessmentRun,
  cancelRunChildExecution,
  createAssessmentRun,
  getAssessmentRun,
  listAssessmentRuns,
  listRunFindings,
  type AssessmentRunDetailDto,
  type RunFindingsDto,
  type RunStatus,
  type ToolSlotInput,
} from '../../lib/runsIpc';

interface MultiToolRunPanelProps {
  assessmentId: string;
  onActiveRunChange?: (hasActive: boolean) => void;
}

const ACTIVE_RUN_STATUSES: ReadonlySet<RunStatus> = new Set([
  'queued',
  'running',
  'cancelling',
]);

function runStatusTint(status: RunStatus): string {
  switch (status) {
    case 'completed':
      return 'emerald';
    case 'partial_success':
      return 'amber';
    case 'failed':
    case 'cancelled':
      return 'rose';
    case 'running':
    case 'cancelling':
      return 'sky';
    default:
      return 'slate';
  }
}

export function MultiToolRunPanel({ assessmentId, onActiveRunChange }: MultiToolRunPanelProps) {
  const [slots, setSlots] = useState<ToolSlotInput[]>([
    {
      toolId: 'mock-scanner',
      toolVersion: '1.0.0',
      toolConfig: { scenario: 'baseline', finding_count: 2 },
      timeoutSeconds: 60,
    },
    {
      toolId: 'mock-scanner',
      toolVersion: '1.0.0',
      toolConfig: { scenario: 'empty', finding_count: 0 },
      timeoutSeconds: 60,
    },
  ]);
  const [activeDetail, setActiveDetail] = useState<AssessmentRunDetailDto | null>(null);
  const [findings, setFindings] = useState<RunFindingsDto | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [unknownSince, setUnknownSince] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const list = await listAssessmentRuns(assessmentId, 1, 0);
        const firstRun = list.items[0];
        if (!firstRun || cancelled) return;
        const detail = await getAssessmentRun(firstRun.id);
        if (cancelled) return;
        setActiveDetail(detail);
        const f = await listRunFindings(detail.run.id);
        if (cancelled) return;
        setFindings(f);
      } catch {
        // Non-desktop or initial empty state.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [assessmentId]);

  const hasActiveRun = activeDetail !== null && ACTIVE_RUN_STATUSES.has(activeDetail.run.status);

  useEffect(() => {
    onActiveRunChange?.(hasActiveRun);
  }, [hasActiveRun, onActiveRunChange]);

  useEffect(() => {
    if (!activeDetail || !ACTIVE_RUN_STATUSES.has(activeDetail.run.status)) {
      return;
    }
    const timer = window.setInterval(async () => {
      try {
        const updated = await getAssessmentRun(activeDetail.run.id);
        setActiveDetail(updated);
        setUnknownSince(null);
        if (!ACTIVE_RUN_STATUSES.has(updated.run.status)) {
          const f = await listRunFindings(updated.run.id);
          setFindings(f);
        }
      } catch {
        // Keep polling, but never let the last status read as current.
        setUnknownSince((since) => since ?? new Date().toLocaleTimeString('en-GB'));
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [activeDetail]);

  const handleLaunchRun = async () => {
    setBusy(true);
    setError(null);
    try {
      const detail = await createAssessmentRun({
        assessmentId,
        toolSlots: slots,
        executionMode: 'sequential',
        maxConcurrency: 1,
      });
      setActiveDetail(detail);
      setFindings(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to launch multi-tool run.');
    } finally {
      setBusy(false);
    }
  };

  const handleCancelRun = async () => {
    if (!activeDetail) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await cancelAssessmentRun(
        activeDetail.run.id,
        'Operator triggered Emergency Stop from Assessment detail panel.',
      );
      setActiveDetail(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel multi-tool run.');
    } finally {
      setBusy(false);
    }
  };

  const handleCancelChild = async (executionId: string) => {
    if (!activeDetail) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await cancelRunChildExecution(
        activeDetail.run.id,
        executionId,
        'Operator cancelled individual child execution.',
      );
      setActiveDetail(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel child execution.');
    } finally {
      setBusy(false);
    }
  };

  const handleAddSlot = () => {
    if (slots.length >= 8) return;
    setSlots((prev) => [
      ...prev,
      {
        toolId: 'mock-scanner',
        toolVersion: '1.0.0',
        toolConfig: { scenario: 'baseline', finding_count: 1 },
        timeoutSeconds: 60,
      },
    ]);
  };

  const handleScenarioChange = (index: number, scenario: string) => {
    setSlots((prev) =>
      prev.map((slot, i) =>
        i === index
          ? {
              ...slot,
              toolConfig: {
                scenario,
                finding_count: scenario === 'baseline' ? 2 : 0,
              },
            }
          : slot,
      ),
    );
  };

  return (
    <Box
      sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }}
      data-testid="multi-tool-run-panel"
    >
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            Multi-Tool Assessment Run (Sequential · Concurrency 1)
          </Typography>
          <Typography variant="caption" color="text.secondary">
            Each selected tool runs in its own isolated container with independent Checkpoint B
            and prelaunch authorization.
          </Typography>
        </Box>
        <Chip data-tint="slate" size="small" label={`${slots.length} tool(s)`} />
      </Box>

      {unknownSince ? (
        <Alert severity="warning" data-testid="multi-tool-run-unknown">
          Run status unknown since {unknownSince}. Work may still be running.
        </Alert>
      ) : null}

      {error ? (
        <Alert severity="error" data-testid="multi-tool-run-error">
          {error}
        </Alert>
      ) : null}

      <Stack spacing={1}>
        {slots.map((slot, idx) => (
          <Box
            key={idx}
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '8px',
              p: '8px 12px',
              borderRadius: '8px',
              border: '1px solid',
              borderColor: 'divider',
            }}
            data-testid={`multi-tool-slot-${idx}`}
          >
            <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>
              Slot #{idx + 1}: {slot.toolId}@{slot.toolVersion}
            </Typography>
            <Select
              size="small"
              value={String(slot.toolConfig?.scenario ?? 'baseline')}
              onChange={(e) => handleScenarioChange(idx, String(e.target.value))}
              sx={{ minWidth: 140, fontSize: 12 }}
              aria-label={`Scenario for slot ${idx + 1}`}
            >
              <MenuItem value="baseline">baseline (simulated)</MenuItem>
              <MenuItem value="empty">empty</MenuItem>
              <MenuItem value="fail">fail (partial-success test)</MenuItem>
            </Select>
          </Box>
        ))}
      </Stack>

      <Box sx={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
        <Button
          variant="contained"
          size="small"
          disabled={busy || (activeDetail !== null && ACTIVE_RUN_STATUSES.has(activeDetail.run.status))}
          onClick={handleLaunchRun}
          data-testid="launch-multi-tool-run-button"
        >
          Launch Multi-Tool Run
        </Button>
        <Button
          variant="outlined"
          size="small"
          disabled={busy || slots.length >= 8}
          onClick={handleAddSlot}
          data-testid="add-tool-slot-button"
        >
          Add Tool Slot
        </Button>
        {activeDetail && ACTIVE_RUN_STATUSES.has(activeDetail.run.status) ? (
          <Button
            variant="outlined"
            color="error"
            size="small"
            disabled={busy}
            onClick={handleCancelRun}
            data-testid="emergency-stop-run-button"
          >
            Emergency Stop Run
          </Button>
        ) : null}
      </Box>

      {activeDetail ? (
        <Box
          sx={{
            p: '12px',
            borderRadius: '8px',
            border: '1px solid',
            borderColor: 'divider',
            display: 'flex',
            flexDirection: 'column',
            gap: '8px',
          }}
          data-testid="active-multi-tool-run"
        >
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Typography variant="body2" sx={{ fontWeight: 600 }}>
              Run {activeDetail.run.id.slice(0, 8)}
            </Typography>
            <Chip
              data-tint={runStatusTint(activeDetail.run.status)}
              size="small"
              label={activeDetail.run.status.replace('_', ' ')}
              data-testid="multi-tool-run-status"
            />
          </Box>
          <Typography variant="caption" color="text.secondary">
            Completed: {activeDetail.run.completedChildren} · Failed:{' '}
            {activeDetail.run.failedChildren} · Cancelled: {activeDetail.run.cancelledChildren} ·
            Blocked: {activeDetail.run.blockedChildren} / {activeDetail.run.totalChildren}
          </Typography>
          <Divider />
          <Stack spacing={1}>
            {activeDetail.children.map((child, idx) => (
              <Box
                key={child.id}
                sx={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: '8px',
                }}
                data-testid={`run-child-${idx}`}
              >
                <Box>
                  <Typography variant="body2" sx={{ fontSize: 12, fontWeight: 500 }}>
                    #{idx + 1} {child.toolId}@{child.toolVersion}
                  </Typography>
                  <Typography variant="caption" color="text.secondary">
                    Status: {child.status} · Cleanup: {child.cleanupStatus}
                  </Typography>
                </Box>
                {child.status === 'queued' || child.status === 'running' || child.status === 'preparing' ? (
                  <Button
                    size="small"
                    variant="text"
                    color="error"
                    disabled={busy}
                    onClick={() => handleCancelChild(child.id)}
                    data-testid={`cancel-child-${idx}`}
                  >
                    Cancel Child
                  </Button>
                ) : null}
              </Box>
            ))}
          </Stack>
          {findings && findings.total > 0 ? (
            <>
              <Divider />
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                Consolidated Findings ({findings.total})
                {Object.keys(findings.overlapGroups).length > 0
                  ? ` · ${Object.keys(findings.overlapGroups).length} cross-tool overlap(s) (not auto-verified)`
                  : ''}
              </Typography>
            </>
          ) : null}
        </Box>
      ) : null}
    </Box>
  );
}
