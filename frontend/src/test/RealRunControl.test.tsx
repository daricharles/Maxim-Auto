import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AssessmentExecutionPanel } from '../components/assessments/AssessmentExecutionPanel';
import {
  describeLaunchError,
  isActiveRealRun,
  RealRunControl,
} from '../components/assessments/RealRunControl';
import type { ExecutionDto } from '../types/ipc';

const mockInvoke = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const ASSESSMENT_ID = '11111111-1111-4111-8111-111111111111';
const EXECUTION_ID = '22222222-2222-4222-8222-222222222222';
const UUID = '33333333-3333-4333-8333-333333333333';

function makeExecution(over: Partial<ExecutionDto> = {}): ExecutionDto {
  return {
    id: EXECUTION_ID,
    assessmentId: ASSESSMENT_ID,
    engagementId: UUID,
    targetId: UUID,
    attemptNumber: 1,
    checkpointASnapshotId: UUID,
    checkpointBSnapshotId: UUID,
    checkpointBOutcome: 'allow',
    checkpointBReasonCodes: [],
    allowsExecution: false,
    toolId: 'cs-http-probe',
    toolVersion: '1.0.0',
    toolImageDigest: null,
    toolConfig: {},
    status: 'queued',
    workerId: null,
    containerId: null,
    exitCode: null,
    cleanupStatus: 'not_started',
    timeoutSeconds: 60,
    cancellationRequestedAt: null,
    cancellationReason: null,
    startedAt: null,
    finishedAt: null,
    createdAt: '2026-12-25T12:00:00+00:00',
    updatedAt: '2026-12-25T12:00:00+00:00',
    runId: null,
    toolSlotIndex: null,
    runtimeKind: 'rootless',
    daemonId: null,
    executionClass: 'real',
    networkMode: 'internal_only',
    ...over,
  };
}

function renderControl(execution: ExecutionDto, over: Partial<{ launching: boolean; error: string | null }> = {}) {
  const onLaunch = vi.fn(async () => undefined);
  render(
    <RealRunControl
      execution={execution}
      onLaunch={onLaunch}
      isLaunching={over.launching ?? false}
      launchError={over.error ?? null}
    />,
  );
  return onLaunch;
}

describe('RealRunControl', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('shows a queued real run with nothing started and a launch button', () => {
    const onLaunch = renderControl(makeExecution());
    expect(screen.getByText('REAL RUN')).toBeInTheDocument();
    expect(screen.getByTestId('real-run-stage')).toHaveTextContent('Nothing has been created or started');
    expect(screen.getByTestId('real-run-mode')).toHaveTextContent('network: internal_only');
    fireEvent.click(screen.getByTestId('real-run-launch-button'));
    expect(onLaunch).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId('real-run-stop-guidance')).toBeNull();
  });

  it('disables the launch button while a launch is in flight', () => {
    renderControl(makeExecution(), { launching: true });
    expect(screen.getByTestId('real-run-launch-button')).toBeDisabled();
  });

  it('offers no launch for a run that is not queued', () => {
    renderControl(makeExecution({ status: 'running', startedAt: '2026-12-25T12:00:01+00:00' }));
    expect(screen.queryByTestId('real-run-launch-button')).toBeNull();
  });

  it('points a running run at the emergency stop and does not claim a per-run stop', () => {
    renderControl(makeExecution({ status: 'running', startedAt: '2026-12-25T12:00:01+00:00' }));
    expect(screen.getByTestId('real-run-stop-guidance')).toHaveTextContent('Emergency Stop');
    expect(screen.queryByRole('button', { name: /cancel|stop run/i })).toBeNull();
  });

  it('never reports a stopping run as stopped', () => {
    renderControl(makeExecution({ status: 'cancelling', startedAt: '2026-12-25T12:00:01+00:00' }));
    expect(screen.getByTestId('real-run-stage')).toHaveTextContent('Termination has not been confirmed');
    expect(screen.getByTestId('real-run-stage')).not.toHaveTextContent('Stopped and confirmed');
  });

  it('ticks the elapsed time while the run is active', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-25T12:00:11+00:00'));
    renderControl(makeExecution({ status: 'running', startedAt: '2026-12-25T12:00:01+00:00' }));
    expect(screen.getByTestId('real-run-stage')).toHaveTextContent('Elapsed 00:10');
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(screen.getByTestId('real-run-stage')).toHaveTextContent('Elapsed 00:15');
  });

  it('freezes the elapsed time once the run has finished', () => {
    renderControl(
      makeExecution({
        status: 'completed',
        cleanupStatus: 'pending',
        startedAt: '2026-12-25T12:00:01+00:00',
        finishedAt: '2026-12-25T12:01:06+00:00',
      }),
    );
    expect(screen.getByTestId('real-run-stage')).toHaveTextContent('Elapsed 01:05');
  });

  it.each([
    ['pending', 'waiting for the reaper'],
    ['verified', 'verified by the reaper'],
    ['failed', 'an operator must check the host'],
    ['not_started', 'not started'],
  ] as const)('states the cleanup %s in words', (cleanupStatus, text) => {
    renderControl(makeExecution({ status: 'completed', cleanupStatus }));
    expect(screen.getByText(new RegExp(text, 'i'))).toBeInTheDocument();
  });

  it.each([
    ['pending', 'waiting for the reaper'],
    ['verified', 'verified by the reaper'],
  ] as const)(
    'shows a run that failed at a backend restart with the cleanup the reaper reports (%s)',
    (cleanupStatus, text) => {
      // The backend presents the cleanup task, not the immutable execution row, so a failed run can
      // honestly read "cleanup verified" once the reaper's attestation has been projected.
      renderControl(
        makeExecution({
          status: 'failed',
          cleanupStatus,
          startedAt: '2026-12-25T12:00:01+00:00',
          finishedAt: '2026-12-25T12:00:30+00:00',
        }),
      );
      expect(screen.getByTestId('real-run-stage')).toHaveTextContent('Failed');
      expect(screen.getByText(new RegExp(text, 'i'))).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: /launch/i })).toBeNull();
    },
  );

  it('shows a launch error as an alert', () => {
    renderControl(makeExecution(), { error: 'The backend refused to launch this run.' });
    expect(screen.getByTestId('real-run-launch-error')).toHaveTextContent('refused');
  });

  it('classifies only real runs in flight as not cancellable per run', () => {
    expect(isActiveRealRun(makeExecution({ status: 'running' }))).toBe(true);
    expect(isActiveRealRun(makeExecution({ status: 'preparing' }))).toBe(true);
    expect(isActiveRealRun(makeExecution({ status: 'queued' }))).toBe(false);
    expect(isActiveRealRun(makeExecution({ status: 'running', executionClass: 'simulation' }))).toBe(false);
    expect(isActiveRealRun(makeExecution({ status: 'running', executionClass: null }))).toBe(false);
  });

  it('maps error codes to safe sentences that never echo a backend body', () => {
    for (const code of ['conflict', 'backend_unavailable', 'emergency_stop_active', 'outcome_unknown', 'weird']) {
      expect(describeLaunchError(code)).toMatch(/^[A-Z]/);
    }
    expect(describeLaunchError('conflict')).toContain('audit log');
    expect(describeLaunchError('outcome_unknown')).toContain('Refresh');
  });
});

describe('AssessmentExecutionPanel with a real run', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  function backend(execution: () => ExecutionDto, launch?: () => unknown) {
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_assessment_executions') {
        return { items: [execution()], total: 1, limit: 1, offset: 0 };
      }
      if (cmd === 'request_real_launch') {
        const result = launch?.();
        if (result instanceof Error) throw result;
        return result;
      }
      return execution();
    });
  }

  it('launches a queued real run through the backend and then shows the recorded state', async () => {
    let current = makeExecution();
    backend(
      () => current,
      () => {
        current = makeExecution({ status: 'preparing' });
        return { executionId: EXECUTION_ID, status: 'preparing' };
      },
    );
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(await screen.findByTestId('real-run-launch-button'));
    await waitFor(() => {
      expect(screen.getByTestId('real-run-stage')).toHaveTextContent('Preparing');
    });
    expect(mockInvoke).toHaveBeenCalledWith('request_real_launch', {
      request: { executionId: EXECUTION_ID },
    });
    expect(screen.queryByTestId('real-run-launch-error')).toBeNull();
  });

  it('shows a refusal and leaves the run queued, never started', async () => {
    backend(
      () => makeExecution(),
      () => Object.assign(new Error('x'), { code: 'conflict', message: 'refused' }),
    );
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(await screen.findByTestId('real-run-launch-button'));
    expect(await screen.findByTestId('real-run-launch-error')).toHaveTextContent('refused to launch');
    expect(screen.getByTestId('real-run-stage')).toHaveTextContent('Nothing has been created');
  });

  it('offers cancellation for a queued real run but not for one in flight', async () => {
    backend(() => makeExecution());
    const first = render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    expect(await screen.findByTestId('request-cancel-execution-button')).toBeInTheDocument();
    first.unmount();

    backend(() => makeExecution({ status: 'running', startedAt: '2026-12-25T12:00:01+00:00' }));
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    expect(await screen.findByTestId('real-run-stop-guidance')).toBeInTheDocument();
    expect(screen.queryByTestId('request-cancel-execution-button')).toBeNull();
  });

  it('does not show the real-run card for a simulation execution', async () => {
    backend(() => makeExecution({ executionClass: 'simulation', networkMode: 'none' }));
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    expect(await screen.findByTestId('execution-status-card')).toBeInTheDocument();
    expect(screen.queryByTestId('real-run-card')).toBeNull();
  });
});
