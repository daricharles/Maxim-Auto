import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { EngagementsIpcClient } from '../lib/engagementsIpc';
import { ComparisonPage } from '../pages/ComparisonPage';
import { AppThemeProvider } from '../theme/ThemeProvider';

const mockInvoke = vi.fn();
vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

const ENG = '33333333-3333-4333-8333-333333333333';
const ASSESS = '11111111-1111-4111-8111-111111111111';
const TARGET = '44444444-4444-4444-8444-444444444444';
const EXEC_1 = '22222222-2222-4222-8222-222222222222';
const EXEC_2 = '99999999-9999-4999-8999-999999999999';

const engagementsClient = {
  listEngagements: async () => ({
    ok: true,
    data: {
      items: [
        {
          id: ENG,
          name: 'Acme Engagement',
          description: null,
          status: 'active',
          createdAt: '2026-12-18T12:00:00+00:00',
          updatedAt: '2026-12-18T12:00:00+00:00',
        },
      ],
      total: 1,
      limit: 100,
      offset: 0,
    },
  }),
} as unknown as EngagementsIpcClient;

const assessment = {
  id: ASSESS,
  engagementId: ENG,
  targetId: TARGET,
  name: 'Baseline Scan',
  description: null,
  status: 'policy_verified',
  checkpointAOutcome: 'allow',
  checkpointAReasonCodes: [],
  checkpointASnapshotId: null,
  allowsExecution: false,
  cancelledAt: null,
  cancellationReason: null,
  createdAt: '2026-12-18T12:00:00+00:00',
  updatedAt: '2026-12-18T12:00:00+00:00',
};

function execution(id: string, attempt: number, status = 'completed') {
  return {
    id,
    assessmentId: ASSESS,
    engagementId: ENG,
    targetId: TARGET,
    attemptNumber: attempt,
    allowsExecution: false,
    toolId: 'mock-scanner',
    toolVersion: '1.0.0',
    status,
    timeoutSeconds: 60,
    startedAt: '2026-12-24T10:00:00+00:00',
    finishedAt: '2026-12-24T10:00:30+00:00',
    createdAt: `2026-12-24T10:0${attempt}:00+00:00`,
    cleanupStatus: 'verified',
    toolConfig: {},
  };
}

function finding(key: string, severity: string, title: string) {
  return {
    id: `f-${key}-${severity}`,
    stableKey: key,
    executionId: EXEC_1,
    assessmentId: ASSESS,
    engagementId: ENG,
    targetId: TARGET,
    scannerId: 'mock-scanner',
    scannerVersion: '1.0.0',
    title,
    description: '',
    severity,
    affectedAsset: 'app.example.com',
    isSimulated: true,
    evidenceId: null,
    metadata: {},
    createdAt: '2026-12-24T10:00:30+00:00',
  };
}

function backend(
  perExecution: Record<string, unknown[]>,
  executions = [execution(EXEC_2, 2), execution(EXEC_1, 1)],
) {
  mockInvoke.mockImplementation(async (cmd: string, args?: { request?: { executionId?: string } }) => {
    switch (cmd) {
      case 'list_assessments':
        return { items: [assessment], total: 1, limit: 100, offset: 0 };
      case 'list_assessment_executions':
        return { items: executions, total: executions.length, limit: 100, offset: 0 };
      case 'list_execution_findings': {
        const items = perExecution[args?.request?.executionId ?? ''] ?? [];
        return { items, total: items.length, limit: 200, offset: 0 };
      }
      default:
        throw new Error(`Unexpected invoke: ${cmd}`);
    }
  });
}

function renderPage(search: string) {
  return render(
    <AppThemeProvider>
      <MemoryRouter initialEntries={[`/compare${search}`]}>
        <ComparisonPage engagementsClient={engagementsClient} />
      </MemoryRouter>
    </AppThemeProvider>,
  );
}

const DEEP = `?engagementId=${ENG}&assessmentId=${ASSESS}`;

describe('ComparisonPage', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it('asks for a selection before comparing anything', () => {
    backend({});
    renderPage('');
    expect(screen.getByTestId('compare-empty')).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith('list_execution_findings', expect.anything());
  });

  it('preselects the two newest attempts from a report link and diffs their findings', async () => {
    backend({
      [EXEC_1]: [finding('a', 'high', 'Open admin panel'), finding('b', 'low', 'Verbose banner'), finding('c', 'medium', 'Weak header')],
      [EXEC_2]: [finding('b', 'low', 'Verbose banner'), finding('c', 'critical', 'Weak header'), finding('d', 'info', 'New note')],
    });
    renderPage(DEEP);

    const summary = await screen.findByTestId('compare-summary');
    expect(summary).toHaveTextContent('1 added');
    expect(summary).toHaveTextContent('1 removed');
    expect(summary).toHaveTextContent('1 severity changed');
    expect(summary).toHaveTextContent('1 unchanged');

    expect(screen.getByTestId('compare-added')).toHaveTextContent('New note');
    expect(screen.getByTestId('compare-removed')).toHaveTextContent('Open admin panel');
    const changed = screen.getByTestId('compare-changed');
    expect(changed).toHaveTextContent('Weak header');
    expect(changed).toHaveTextContent('MEDIUM');
    expect(changed).toHaveTextContent('CRITICAL');
    expect(changed).toHaveTextContent('worse');

    const base = screen.getByTestId('stats-baseline');
    expect(base).toHaveTextContent('Attempt #1');
    expect(within(base).getByTestId('stats-baseline-total')).toHaveTextContent('3 finding(s)');
    expect(screen.getByTestId('stats-other')).toHaveTextContent('Attempt #2');
    expect(screen.getByTestId('stats-other')).toHaveTextContent('took 30s');
    expect(screen.queryByTestId('compare-caveat-other_incomplete')).not.toBeInTheDocument();
  });

  it('warns that removed findings are not proof of a fix when the later attempt did not complete', async () => {
    backend({ [EXEC_1]: [finding('a', 'high', 'Open admin panel')], [EXEC_2]: [] }, [
      execution(EXEC_2, 2, 'cancelled'),
      execution(EXEC_1, 1),
    ]);
    renderPage(DEEP);
    expect(await screen.findByTestId('compare-caveat-other_incomplete')).toHaveTextContent(
      /cannot be read as fixed/i,
    );
  });

  it('shows an error with retry when findings cannot be loaded', async () => {
    let fail = true;
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_assessments') return { items: [assessment], total: 1, limit: 100, offset: 0 };
      if (cmd === 'list_assessment_executions') {
        return { items: [execution(EXEC_2, 2), execution(EXEC_1, 1)], total: 2, limit: 100, offset: 0 };
      }
      if (fail) throw { code: 'backend_unavailable', message: 'Backend offline' };
      return { items: [], total: 0, limit: 200, offset: 0 };
    });
    renderPage(DEEP);
    expect(await screen.findByTestId('compare-error')).toHaveTextContent('Backend offline');
    fail = false;
    screen.getByRole('button', { name: /retry/i }).click();
    await waitFor(() => expect(screen.getByTestId('compare-summary')).toBeInTheDocument());
  });
});
