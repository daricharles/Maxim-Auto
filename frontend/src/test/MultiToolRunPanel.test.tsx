import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppThemeProvider } from '../theme/ThemeProvider';
import { MultiToolRunPanel } from '../components/assessments/MultiToolRunPanel';
import * as runsIpc from '../lib/runsIpc';

vi.mock('../lib/runsIpc', async () => {
  const actual = await vi.importActual<typeof runsIpc>('../lib/runsIpc');
  return {
    ...actual,
    listAssessmentRuns: vi.fn(),
    createAssessmentRun: vi.fn(),
    getAssessmentRun: vi.fn(),
    cancelAssessmentRun: vi.fn(),
    cancelRunChildExecution: vi.fn(),
    listRunFindings: vi.fn(),
  };
});

describe('MultiToolRunPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(runsIpc.listAssessmentRuns).mockResolvedValue({
      items: [],
      total: 0,
      limit: 1,
      offset: 0,
    });
    vi.mocked(runsIpc.listRunFindings).mockResolvedValue({
      runId: '11111111-1111-4111-8111-111111111111',
      items: [],
      total: 0,
      overlapGroups: {},
    });
  });

  it('launches a sequential multi-tool run and displays partial-success children', async () => {
    vi.mocked(runsIpc.createAssessmentRun).mockResolvedValue({
      run: {
        id: '11111111-1111-4111-8111-111111111111',
        assessmentId: '22222222-2222-4222-8222-222222222222',
        engagementId: '33333333-3333-4333-8333-333333333333',
        targetId: '44444444-4444-4444-8444-444444444444',
        executionMode: 'sequential',
        maxConcurrency: 1,
        status: 'partial_success',
        selectedTools: [],
        totalChildren: 2,
        completedChildren: 1,
        failedChildren: 1,
        cancelledChildren: 0,
        blockedChildren: 0,
        cancellationRequestedAt: null,
        cancellationReason: null,
        startedAt: '2026-12-18T16:00:00Z',
        finishedAt: '2026-12-18T16:01:00Z',
        createdAt: '2026-12-18T16:00:00Z',
        updatedAt: '2026-12-18T16:01:00Z',
      },
      children: [
        {
          id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
          assessmentId: '22222222-2222-4222-8222-222222222222',
          engagementId: '33333333-3333-4333-8333-333333333333',
          targetId: '44444444-4444-4444-8444-444444444444',
          attemptNumber: 1,
          checkpointASnapshotId: '55555555-5555-4555-8555-555555555555',
          checkpointBSnapshotId: '66666666-6666-4666-8666-666666666666',
          checkpointBOutcome: 'allow',
          checkpointBReasonCodes: [],
          allowsExecution: false,
          toolId: 'mock-scanner',
          toolVersion: '1.0.0',
          toolImageDigest: null,
          toolConfig: { scenario: 'baseline' },
          status: 'completed',
          workerId: 'worker-1',
          containerId: 'ctr-1',
          exitCode: 0,
          cleanupStatus: 'verified',
          timeoutSeconds: 60,
          cancellationRequestedAt: null,
          cancellationReason: null,
          startedAt: '2026-12-18T16:00:00Z',
          finishedAt: '2026-12-18T16:00:20Z',
          createdAt: '2026-12-18T16:00:00Z',
          updatedAt: '2026-12-18T16:00:20Z',
          runId: null,
          toolSlotIndex: null,
          runtimeKind: 'rootful',
          daemonId: 'test-daemon-id',
        },
        {
          id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
          assessmentId: '22222222-2222-4222-8222-222222222222',
          engagementId: '33333333-3333-4333-8333-333333333333',
          targetId: '44444444-4444-4444-8444-444444444444',
          attemptNumber: 2,
          checkpointASnapshotId: '55555555-5555-4555-8555-555555555555',
          checkpointBSnapshotId: '77777777-7777-4777-8777-777777777777',
          checkpointBOutcome: 'allow',
          checkpointBReasonCodes: [],
          allowsExecution: false,
          toolId: 'mock-scanner',
          toolVersion: '1.0.0',
          toolImageDigest: null,
          toolConfig: { scenario: 'fail' },
          status: 'failed',
          workerId: 'worker-1',
          containerId: 'ctr-2',
          exitCode: 2,
          cleanupStatus: 'verified',
          timeoutSeconds: 60,
          cancellationRequestedAt: null,
          cancellationReason: null,
          startedAt: '2026-12-18T16:00:25Z',
          finishedAt: '2026-12-18T16:00:40Z',
          createdAt: '2026-12-18T16:00:00Z',
          updatedAt: '2026-12-18T16:00:40Z',
          runId: null,
          toolSlotIndex: null,
          runtimeKind: 'rootful',
          daemonId: 'test-daemon-id',
        },
      ],
    });

    render(
      <AppThemeProvider>
        <MultiToolRunPanel assessmentId="22222222-2222-4222-8222-222222222222" />
      </AppThemeProvider>,
    );

    fireEvent.click(screen.getByTestId('launch-multi-tool-run-button'));

    await waitFor(() => {
      expect(screen.getByTestId('multi-tool-run-status')).toHaveTextContent('partial success');
    });
    expect(screen.getByTestId('run-child-0')).toHaveTextContent('completed');
    expect(screen.getByTestId('run-child-1')).toHaveTextContent('failed');
  });
});
