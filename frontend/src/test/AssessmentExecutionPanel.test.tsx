import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AssessmentExecutionPanel } from '../components/assessments/AssessmentExecutionPanel';

const mockInvoke = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const ASSESSMENT_ID = '11111111-1111-4111-8111-111111111111';
const EXECUTION_ID = '22222222-2222-4222-8222-222222222222';
const ENGAGEMENT_ID = '33333333-3333-4333-8333-333333333333';
const TARGET_ID = '44444444-4444-4444-8444-444444444444';
const SNAP_A = '55555555-5555-4555-8555-555555555555';
const SNAP_B = '66666666-6666-4666-8666-666666666666';
const EVIDENCE_ID = '77777777-7777-4777-8777-777777777777';
const FINDING_ID = '88888888-8888-4888-8888-888888888888';

function makeExecution(status: string) {
  return {
    id: EXECUTION_ID,
    assessmentId: ASSESSMENT_ID,
    engagementId: ENGAGEMENT_ID,
    targetId: TARGET_ID,
    attemptNumber: 1,
    checkpointASnapshotId: SNAP_A,
    checkpointBSnapshotId: SNAP_B,
    checkpointBOutcome: 'allow',
    checkpointBReasonCodes: ['SCOPE_MATCHED_OFFLINE'],
    allowsExecution: false,
    toolId: 'mock-scanner',
    toolVersion: '1.0.0',
    toolImageDigest: null,
    toolConfig: { scenario: 'baseline', finding_count: 2 },
    status,
    workerId: status === 'queued' ? null : 'local-worker-1',
    containerId: status === 'queued' ? null : `cs-exec-${EXECUTION_ID}`,
    exitCode: status === 'completed' ? 0 : null,
    cleanupStatus: status === 'completed' ? 'verified' : 'not_started',
    timeoutSeconds: 60,
    cancellationRequestedAt: null,
    cancellationReason: null,
    startedAt: status === 'queued' ? null : '2026-12-18T12:00:01+00:00',
    finishedAt: status === 'completed' ? '2026-12-18T12:00:03+00:00' : null,
    createdAt: '2026-12-18T12:00:00+00:00',
    updatedAt: '2026-12-18T12:00:03+00:00',
    runId: null,
    toolSlotIndex: null,
    runtimeKind: 'rootful',
    daemonId: 'test-daemon-id',
  };
}

describe('AssessmentExecutionPanel', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it('queues mock-scanner execution, refreshes to completed, and displays simulated findings & evidence', async () => {
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'prepare_execution') {
        return {
          checkpointOutcome: 'allow',
          checkpointSnapshotId: SNAP_B,
          reasonCodes: ['SCOPE_MATCHED_OFFLINE'],
          explanation: 'Allowed',
          queuedForFutureWorker: true,
          allowsRuntimeLaunch: false,
          execution: makeExecution('queued'),
        };
      }
      if (cmd === 'get_execution') {
        return makeExecution('completed');
      }
      if (cmd === 'list_execution_findings') {
        return {
          items: [
            {
              id: FINDING_ID,
              stableKey: 'sim-key-1',
              executionId: EXECUTION_ID,
              assessmentId: ASSESSMENT_ID,
              engagementId: ENGAGEMENT_ID,
              targetId: TARGET_ID,
              scannerId: 'mock-scanner',
              scannerVersion: '1.0.0',
              title: '[SIMULATED] Missing Security Header Baseline',
              description: 'Simulated finding description.',
              severity: 'medium',
              affectedAsset: 'app.example.com',
              isSimulated: true,
              evidenceId: EVIDENCE_ID,
              metadata: {},
              createdAt: '2026-12-18T12:00:03+00:00',
            },
          ],
          total: 1,
          limit: 100,
          offset: 0,
        };
      }
      if (cmd === 'list_execution_evidence') {
        return {
          items: [
            {
              id: EVIDENCE_ID,
              executionId: EXECUTION_ID,
              assessmentId: ASSESSMENT_ID,
              engagementId: ENGAGEMENT_ID,
              artifactKind: 'structured_output',
              contentType: 'application/json',
              sizeBytes: 512,
              hashAlgorithm: 'sha256',
              sha256Digest: 'a'.repeat(64),
              createdAt: '2026-12-18T12:00:03+00:00',
            },
          ],
          total: 1,
          limit: 50,
          offset: 0,
        };
      }
      throw new Error(`Unexpected invoke: ${cmd}`);
    });

    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(screen.getByTestId('start-execution-button'));

    await waitFor(() => {
      expect(screen.getByTestId('execution-status-card')).toBeInTheDocument();
    });
    expect(screen.getByText('QUEUED')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('refresh-execution-button'));
    await waitFor(() => {
      expect(screen.getByText('COMPLETED')).toBeInTheDocument();
    });
    expect(screen.getByTestId('execution-findings-list')).toHaveTextContent(
      '[SIMULATED] Missing Security Header Baseline',
    );
    expect(screen.getByText('SIMULATED')).toBeInTheDocument();
    expect(screen.getByTestId('execution-evidence-list')).toHaveTextContent('a'.repeat(64));
  });

  it('requires confirmation before cancelling an active execution', async () => {
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'prepare_execution') {
        return {
          checkpointOutcome: 'allow',
          checkpointSnapshotId: SNAP_B,
          reasonCodes: ['SCOPE_MATCHED_OFFLINE'],
          explanation: 'Allowed',
          queuedForFutureWorker: true,
          allowsRuntimeLaunch: false,
          execution: makeExecution('queued'),
        };
      }
      if (cmd === 'cancel_execution') {
        return makeExecution('cancelled');
      }
      return makeExecution('queued');
    });

    render(<AssessmentExecutionPanel assessmentId={ASSESSMENT_ID} />);
    fireEvent.click(screen.getByTestId('start-execution-button'));
    await waitFor(() => {
      expect(screen.getByTestId('request-cancel-execution-button')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('request-cancel-execution-button'));
    fireEvent.click(screen.getByTestId('confirm-cancel-execution-button'));

    await waitFor(() => {
      expect(screen.getByText('CANCELLED')).toBeInTheDocument();
    });
    expect(mockInvoke).toHaveBeenCalledWith(
      'cancel_execution',
      expect.objectContaining({
        request: expect.objectContaining({ executionId: EXECUTION_ID }),
      }),
    );
  });
});
