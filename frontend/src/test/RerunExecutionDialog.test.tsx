import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AssessmentExecutionPanel } from '../components/assessments/AssessmentExecutionPanel';
import { describeConfigValue } from '../components/assessments/RerunExecutionDialog';

const mockInvoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const ASSESSMENT_ID = '11111111-1111-4111-8111-111111111111';
const EXEC_1 = '22222222-2222-4222-8222-222222222222';
const EXEC_2 = '99999999-9999-4999-8999-999999999999';
const SNAP = '55555555-5555-4555-8555-555555555555';

function execution(id: string, attempt: number, status: string) {
  return {
    id,
    assessmentId: ASSESSMENT_ID,
    engagementId: '33333333-3333-4333-8333-333333333333',
    targetId: '44444444-4444-4444-8444-444444444444',
    attemptNumber: attempt,
    checkpointASnapshotId: SNAP,
    checkpointBSnapshotId: SNAP,
    checkpointBOutcome: 'allow',
    checkpointBReasonCodes: [],
    allowsExecution: false,
    toolId: 'mock-scanner',
    toolVersion: '1.0.0',
    toolImageDigest: null,
    toolConfig: { scenario: 'empty', finding_count: 0 },
    status,
    workerId: null,
    containerId: null,
    exitCode: status === 'completed' ? 0 : null,
    cleanupStatus: status === 'completed' ? 'verified' : 'not_started',
    timeoutSeconds: 45,
    cancellationRequestedAt: null,
    cancellationReason: null,
    startedAt: null,
    finishedAt: status === 'completed' ? '2026-12-18T12:00:03+00:00' : null,
    createdAt: '2026-12-18T12:00:00+00:00',
    updatedAt: '2026-12-18T12:00:03+00:00',
    runId: null,
    toolSlotIndex: null,
    runtimeKind: 'rootful',
    daemonId: 'd',
  };
}

function backend(prepare: () => unknown, latest = execution(EXEC_1, 1, 'completed')) {
  mockInvoke.mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case 'list_assessment_executions':
        return { items: [latest], total: 1, limit: 1, offset: 0 };
      case 'get_execution':
        return latest;
      case 'list_execution_findings':
      case 'list_execution_evidence':
        return { items: [], total: 0, limit: 100, offset: 0 };
      case 'get_execution_logs':
        return { executionId: EXEC_1, streams: [] };
      case 'prepare_execution':
        return prepare();
      default:
        throw new Error(`Unexpected invoke: ${cmd}`);
    }
  });
}

describe('rerun popup', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it('summarises the previous configuration and starts a new attempt with it', async () => {
    backend(() => ({
      checkpointOutcome: 'allow',
      checkpointSnapshotId: SNAP,
      reasonCodes: [],
      explanation: 'Allowed',
      queuedForFutureWorker: true,
      allowsRuntimeLaunch: false,
      execution: execution(EXEC_2, 2, 'queued'),
    }));
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(await screen.findByTestId('rerun-execution-button'));

    const dialog = await screen.findByTestId('rerun-execution-dialog');
    expect(dialog).toHaveTextContent('new attempt #2');
    const summary = within(dialog).getByTestId('rerun-config-summary');
    expect(summary).toHaveTextContent('mock-scanner 1.0.0');
    expect(summary).toHaveTextContent('45 seconds');
    expect(summary).toHaveTextContent('scenario');
    expect(summary).toHaveTextContent('empty');
    expect(mockInvoke).not.toHaveBeenCalledWith('prepare_execution', expect.anything());

    fireEvent.click(within(dialog).getByTestId('rerun-execution-confirm'));
    await waitFor(() =>
      expect(mockInvoke).toHaveBeenCalledWith('prepare_execution', {
        request: {
          assessmentId: ASSESSMENT_ID,
          toolId: 'mock-scanner',
          toolVersion: '1.0.0',
          toolConfig: { scenario: 'empty', finding_count: 0 },
          timeoutSeconds: 45,
        },
      }),
    );
    await waitFor(() =>
      expect(screen.queryByTestId('rerun-execution-dialog')).not.toBeInTheDocument(),
    );
    expect(screen.getByTestId('execution-status-card')).toHaveTextContent('Attempt #2');
  });

  it('cancelling the popup never queues anything', async () => {
    backend(() => {
      throw new Error('must not be called');
    });
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(await screen.findByTestId('rerun-execution-button'));
    const dialog = await screen.findByTestId('rerun-execution-dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() =>
      expect(screen.queryByTestId('rerun-execution-dialog')).not.toBeInTheDocument(),
    );
    expect(mockInvoke).not.toHaveBeenCalledWith('prepare_execution', expect.anything());
  });

  it('keeps the popup open and shows the reason when the policy refuses the rerun', async () => {
    backend(() => ({
      checkpointOutcome: 'deny',
      checkpointSnapshotId: null,
      reasonCodes: ['AUTHORIZATION_EXPIRED'],
      explanation: 'Authorization has expired.',
      queuedForFutureWorker: false,
      allowsRuntimeLaunch: false,
      execution: null,
    }));
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(await screen.findByTestId('rerun-execution-button'));
    fireEvent.click(await screen.findByTestId('rerun-execution-confirm'));
    expect(await screen.findByTestId('rerun-execution-error')).toHaveTextContent(
      'Authorization has expired.',
    );
    expect(screen.getByTestId('rerun-execution-dialog')).toBeInTheDocument();
    expect(screen.getByTestId('rerun-execution-confirm')).toBeEnabled();
  });

  it('offers no rerun while an attempt is still active', async () => {
    backend(() => null, execution(EXEC_1, 1, 'running'));
    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    await screen.findByTestId('execution-status-card');
    expect(screen.queryByTestId('rerun-execution-button')).not.toBeInTheDocument();
  });

  it('summarises nested or long config values instead of dumping them', () => {
    expect(describeConfigValue({ a: 1 })).toBe('{…}');
    expect(describeConfigValue([1, 2])).toBe('[2 items]');
    expect(describeConfigValue('x'.repeat(500)).length).toBeLessThan(130);
    expect(describeConfigValue(null)).toBe('null');
  });
});
