import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CreateAssessmentDialog } from '../components/assessments/CreateAssessmentDialog';
import { BackendHealthProvider } from '../hooks/useBackendHealth';
import type { AuditIpcClient } from '../lib/auditIpc';
import type { BackendIpcClient } from '../lib/backendIpc';
import { AssessmentsPage } from '../pages/AssessmentsPage';
import { OverviewPage } from '../pages/OverviewPage';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type { AssessmentDto, EngagementDto, TargetDto } from '../types/ipc';

const invokeMock = vi.fn();

// Mock ONLY the Tauri IPC boundary so real `assessmentsIpc.ts` and `engagementsIpc.ts`
// validation (UUIDs, bounds, exact keys, `allowsExecution === false`) always runs.
vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

const ENG_A_ID = '11111111-2222-4333-8444-555555555555';
const ENG_B_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const TGT_A1_ID = '22222222-3333-4444-8555-666666666666';
const TGT_B1_ID = 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff';
const SNAP_1_ID = '33333333-4444-4555-8666-777777777777';
const ASSESS_VERIFIED_ID = '44444444-5555-4666-8777-888888888888';
const ASSESS_DENIED_ID = '55555555-6666-4777-8888-999999999999';
const ASSESS_INDET_ID = '66666666-7777-4888-8999-aaaaaaaaaaaa';
const ASSESS_CANCELLED_ID = '77777777-8888-4999-8aaa-bbbbbbbbbbbb';

const ENG_A: EngagementDto = {
  id: ENG_A_ID,
  name: 'Alpha Web Engagement',
  description: 'Primary authorized scope',
  status: 'active',
  createdAt: '2026-12-18T10:00:00Z',
  updatedAt: '2026-12-18T10:00:00Z',
};

const ENG_B: EngagementDto = {
  id: ENG_B_ID,
  name: 'Beta API Engagement',
  description: null,
  status: 'draft',
  createdAt: '2026-12-18T11:00:00Z',
  updatedAt: '2026-12-18T11:00:00Z',
};

const TGT_A1: TargetDto = {
  id: TGT_A1_ID,
  engagementId: ENG_A_ID,
  name: 'Alpha Staging API',
  targetType: 'url',
  value: 'https://staging.alpha.example.com',
  description: null,
  createdAt: '2026-12-18T10:05:00Z',
  updatedAt: '2026-12-18T10:05:00Z',
};

const TGT_B1: TargetDto = {
  id: TGT_B1_ID,
  engagementId: ENG_B_ID,
  name: 'Beta Gateway',
  targetType: 'hostname',
  value: 'api.beta.example.com',
  description: null,
  createdAt: '2026-12-18T11:05:00Z',
  updatedAt: '2026-12-18T11:05:00Z',
};

function makeAssessment(overrides: Partial<AssessmentDto> = {}): AssessmentDto {
  return {
    id: ASSESS_VERIFIED_ID,
    engagementId: ENG_A_ID,
    targetId: TGT_A1_ID,
    name: 'Alpha Baseline Check',
    description: 'Initial policy verification',
    status: 'policy_verified',
    checkpointAOutcome: 'allow',
    checkpointAReasonCodes: ['SCOPE_MATCHED_OFFLINE', 'CHECKPOINT_EXECUTION_DISABLED'],
    checkpointASnapshotId: SNAP_1_ID,
    allowsExecution: false,
    cancelledAt: null,
    cancellationReason: null,
    createdAt: '2026-12-18T12:00:00Z',
    updatedAt: '2026-12-18T12:00:00Z',
    ...overrides,
  };
}

const mockHealthClient: BackendIpcClient = {
  getBackendStatus: async () => ({
    state: 'ready',
    ready: true,
    database: 'ok',
    checkedAt: '2026-12-18T12:00:00Z',
    error: null,
  }),
  getBackendInfo: async () => ({
    ok: true,
    data: {
      service: 'cybersentinel-backend',
      version: '0.1.0',
      timestamp: '2026-12-18T12:00:00Z',
    },
  }),
};

const mockAuditClient: AuditIpcClient = {
  listAuditEvents: async () => ({
    ok: true,
    data: { items: [], total: 0, limit: 5, offset: 0 },
  }),
};

function renderAssessments(initialPath = '/assessments', pageSize = 20) {
  return render(
    <AppThemeProvider>
      <BackendHealthProvider client={mockHealthClient} pollIntervalMs={0}>
        <MemoryRouter initialEntries={[initialPath]}>
          <Routes>
            <Route path="/" element={<OverviewPage auditClient={mockAuditClient} />} />
            <Route path="/assessments" element={<AssessmentsPage pageSize={pageSize} />} />
            <Route path="/targets" element={<div>Targets Page</div>} />
          </Routes>
        </MemoryRouter>
      </BackendHealthProvider>
    </AppThemeProvider>,
  );
}

describe('Phase 3C.4 Crystalline Assessments UI', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('renders loading state, all four assessment statuses, policy outcomes, cancellation visibility, and allowsExecution=false', async () => {
    const allItems: AssessmentDto[] = [
      makeAssessment(),
      makeAssessment({
        id: ASSESS_DENIED_ID,
        name: 'Denied Out-of-Scope Check',
        status: 'policy_denied',
        checkpointAOutcome: 'deny',
        checkpointAReasonCodes: ['AUTHORIZATION_MISSING'],
        checkpointASnapshotId: null,
      }),
      makeAssessment({
        id: ASSESS_INDET_ID,
        name: 'Indeterminate DNS Check',
        status: 'policy_indeterminate',
        checkpointAOutcome: 'indeterminate',
        checkpointAReasonCodes: ['DNS_RESOLUTION_FAILED'],
        checkpointASnapshotId: null,
      }),
      makeAssessment({
        id: ASSESS_CANCELLED_ID,
        name: 'Cancelled Window Check',
        status: 'cancelled',
        checkpointAOutcome: 'allow',
        cancelledAt: '2026-12-18T12:30:00Z',
        cancellationReason: 'Maintenance window moved',
      }),
    ];

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_engagements') {
        return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_targets') {
        return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_assessments') {
        return { items: allItems, total: allItems.length, limit: 20, offset: 0 };
      }
      throw new Error(`Unexpected command ${cmd}`);
    });

    renderAssessments();

    expect(screen.getByTestId('assessments-loading')).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getAllByTestId('assessment-row')).toHaveLength(4);
    });

    expect(screen.getByText('Alpha Baseline Check')).toBeInTheDocument();
    expect(screen.getByText('Denied Out-of-Scope Check')).toBeInTheDocument();
    expect(screen.getByText('Indeterminate DNS Check')).toBeInTheDocument();
    expect(screen.getByText('Cancelled Window Check')).toBeInTheDocument();
    expect(screen.getAllByText('Execution disabled')).toHaveLength(4);
    expect(screen.getAllByText('ALLOW').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('DENY')).toBeInTheDocument();
    expect(screen.getByText('INDETERMINATE')).toBeInTheDocument();

    // Cancel action is ONLY visible for POLICY_VERIFIED assessments
    expect(screen.getByTestId(`assessment-cancel-${ASSESS_VERIFIED_ID}`)).toBeInTheDocument();
    expect(screen.queryByTestId(`assessment-cancel-${ASSESS_DENIED_ID}`)).not.toBeInTheDocument();
    expect(screen.queryByTestId(`assessment-cancel-${ASSESS_INDET_ID}`)).not.toBeInTheDocument();
    expect(
      screen.queryByTestId(`assessment-cancel-${ASSESS_CANCELLED_ID}`),
    ).not.toBeInTheDocument();
  });

  it('renders empty state and error state with retry, and fails closed if backend returns allowsExecution=true', async () => {
    let callCount = 0;
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_engagements') {
        return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_targets') {
        return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_assessments') {
        callCount += 1;
        if (callCount === 1) {
          return {
            items: [{ ...makeAssessment(), allowsExecution: true }],
            total: 1,
            limit: 20,
            offset: 0,
          };
        }
        return { items: [], total: 0, limit: 20, offset: 0 };
      }
      throw new Error(`Unexpected command ${cmd}`);
    });

    renderAssessments();

    // Real assessmentsIpc.ts wrapper rejects allowsExecution=true fail-closed
    await waitFor(() => {
      expect(screen.getByTestId('assessments-error')).toBeInTheDocument();
    });
    expect(screen.queryByTestId('assessment-row')).not.toBeInTheDocument();

    // Retry -> empty state with zero fabricated rows
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => {
      expect(screen.getByTestId('assessments-empty')).toBeInTheDocument();
    });
    expect(screen.getByText(/No assessments recorded for this engagement/i)).toBeInTheDocument();
  });

  it('supports status filtering and bounded pagination via list_assessments IPC', async () => {
    invokeMock.mockImplementation(async (cmd: string, args?: { request?: Record<string, unknown> }) => {
      if (cmd === 'list_engagements') {
        return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_targets') {
        return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_assessments') {
        const req = args?.request ?? {};
        if (req.status === 'policy_denied') {
          return {
            items: [
              makeAssessment({
                id: ASSESS_DENIED_ID,
                name: 'Filtered Denied Item',
                status: 'policy_denied',
                checkpointAOutcome: 'deny',
              }),
            ],
            total: 1,
            limit: 2,
            offset: 0,
          };
        }
        if (req.offset === 2) {
          return {
            items: [makeAssessment({ id: ASSESS_INDET_ID, name: 'Page 2 Item' })],
            total: 3,
            limit: 2,
            offset: 2,
          };
        }
        return {
          items: [
            makeAssessment({ id: ASSESS_VERIFIED_ID, name: 'Page 1 Item A' }),
            makeAssessment({ id: ASSESS_CANCELLED_ID, name: 'Page 1 Item B' }),
          ],
          total: 3,
          limit: 2,
          offset: 0,
        };
      }
      throw new Error(`Unexpected command ${cmd}`);
    });

    renderAssessments('/assessments', 2);

    await waitFor(() => {
      expect(screen.getByText('Page 1 Item A')).toBeInTheDocument();
    });
    expect(screen.getByText(/Showing 1–2 of 3 \(Page 1 of 2\)/i)).toBeInTheDocument();

    // Next page
    fireEvent.click(screen.getByTestId('assessments-next-page'));
    await waitFor(() => {
      expect(screen.getByText('Page 2 Item')).toBeInTheDocument();
    });
    expect(invokeMock).toHaveBeenCalledWith('list_assessments', {
      request: { engagementId: ENG_A_ID, limit: 2, offset: 2 },
    });

    // Status filter resets offset to 0 and sends status
    fireEvent.click(screen.getByTestId('assessments-filter-policy_denied'));
    await waitFor(() => {
      expect(screen.getByText('Filtered Denied Item')).toBeInTheDocument();
    });
    expect(invokeMock).toHaveBeenCalledWith('list_assessments', {
      request: { engagementId: ENG_A_ID, limit: 2, offset: 0, status: 'policy_denied' },
    });
  });

  it('constrains targets by engagement, resets target on engagement change, validates form, prevents duplicate submit, and handles verified/denied/indeterminate creation', async () => {
    let resolveCreate!: (value: AssessmentDto) => void;
    let createCallCount = 0;

    invokeMock.mockImplementation(async (cmd: string, args?: { request?: Record<string, unknown> }) => {
      if (cmd === 'list_engagements') {
        return { items: [ENG_A, ENG_B], total: 2, limit: 100, offset: 0 };
      }
      if (cmd === 'list_targets') {
        const engId = args?.request?.engagementId;
        if (engId === ENG_A_ID) {
          return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
        }
        return { items: [TGT_B1], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_assessments') {
        return { items: [], total: 0, limit: 20, offset: 0 };
      }
      if (cmd === 'create_assessment') {
        createCallCount += 1;
        if (createCallCount === 1) {
          return new Promise<AssessmentDto>((res) => {
            resolveCreate = res;
          });
        }
        if (createCallCount === 2) {
          return makeAssessment({
            id: ASSESS_DENIED_ID,
            engagementId: ENG_B_ID,
            targetId: TGT_B1_ID,
            name: 'Denied Assessment',
            status: 'policy_denied',
            checkpointAOutcome: 'deny',
            checkpointASnapshotId: null,
          });
        }
        return makeAssessment({
          id: ASSESS_INDET_ID,
          engagementId: ENG_B_ID,
          targetId: TGT_B1_ID,
          name: 'Indeterminate Assessment',
          status: 'policy_indeterminate',
          checkpointAOutcome: 'indeterminate',
          checkpointASnapshotId: null,
        });
      }
      throw new Error(`Unexpected command ${cmd}`);
    });

    renderAssessments();

    await waitFor(() => {
      expect(screen.getByTestId('assessments-create-button')).not.toBeDisabled();
    });

    fireEvent.click(screen.getByTestId('assessments-create-button'));
    const dialog = await screen.findByRole('dialog');

    // Validation: missing target rejected before IPC
    fireEvent.change(within(dialog).getByTestId('create-assessment-name-input'), {
      target: { value: '   ' },
    });
    fireEvent.click(within(dialog).getByTestId('create-assessment-submit-button'));
    expect(within(dialog).getByTestId('create-assessment-validation-error')).toHaveTextContent(
      /Select a registered target/i,
    );

    // Select target under ENG_A
    const targetSelect = within(dialog).getByLabelText(/Registered Target/i);
    await waitFor(() => {
      expect(targetSelect).not.toHaveAttribute('aria-disabled', 'true');
    });
    fireEvent.mouseDown(targetSelect);
    fireEvent.click(await screen.findByRole('option', { name: /Alpha Staging API/i }));

    // Switch engagement to ENG_B -> target must reset and reload ENG_B targets
    const engSelect = within(dialog).getByLabelText(/Engagement/i);
    fireEvent.mouseDown(engSelect);
    fireEvent.click(await screen.findByRole('option', { name: /Beta API Engagement/i }));

    await waitFor(() => {
      expect(within(dialog).getByTestId('create-assessment-target-input')).toHaveValue('');
    });

    // Select ENG_B target and validate blank name
    fireEvent.mouseDown(within(dialog).getByLabelText(/Registered Target/i));
    fireEvent.click(await screen.findByRole('option', { name: /Beta Gateway/i }));
    fireEvent.click(within(dialog).getByTestId('create-assessment-submit-button'));
    expect(within(dialog).getByTestId('create-assessment-validation-error')).toHaveTextContent(
      /Assessment name is required/i,
    );

    // Fill valid name and double-click submit -> duplicate submission prevented
    fireEvent.change(within(dialog).getByTestId('create-assessment-name-input'), {
      target: { value: 'Verified Beta Check' },
    });
    const submitBtn = within(dialog).getByTestId('create-assessment-submit-button');
    fireEvent.click(submitBtn);
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(createCallCount).toBe(1);
    });
    expect(submitBtn).toBeDisabled();

    // Resolve #1 (POLICY_VERIFIED)
    resolveCreate(
      makeAssessment({
        engagementId: ENG_B_ID,
        targetId: TGT_B1_ID,
        name: 'Verified Beta Check',
        status: 'policy_verified',
        checkpointAOutcome: 'allow',
      }),
    );

    await waitFor(() => {
      expect(screen.getByTestId('assessments-feedback-banner')).toHaveTextContent(
        /Policy Verified \(not executing\)/i,
      );
    });

    // Create #2 (POLICY_DENIED treated as valid creation result, not generic failure)
    fireEvent.click(screen.getByTestId('assessments-create-button'));
    const dialog2 = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog2).getByLabelText(/Registered Target/i)).not.toHaveAttribute(
        'aria-disabled',
        'true',
      );
    });
    fireEvent.mouseDown(within(dialog2).getByLabelText(/Registered Target/i));
    fireEvent.click(await screen.findByRole('option', { name: /Beta Gateway/i }));
    fireEvent.change(within(dialog2).getByTestId('create-assessment-name-input'), {
      target: { value: 'Denied Assessment' },
    });
    fireEvent.click(within(dialog2).getByTestId('create-assessment-submit-button'));

    await waitFor(() => {
      expect(screen.getByTestId('assessments-feedback-banner')).toHaveTextContent(/Policy Denied/i);
    });

    // Create #3 (POLICY_INDETERMINATE treated as valid creation result)
    fireEvent.click(screen.getByTestId('assessments-create-button'));
    const dialog3 = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog3).getByLabelText(/Registered Target/i)).not.toHaveAttribute(
        'aria-disabled',
        'true',
      );
    });
    fireEvent.mouseDown(within(dialog3).getByLabelText(/Registered Target/i));
    fireEvent.click(await screen.findByRole('option', { name: /Beta Gateway/i }));
    fireEvent.change(within(dialog3).getByTestId('create-assessment-name-input'), {
      target: { value: 'Indeterminate Assessment' },
    });
    fireEvent.click(within(dialog3).getByTestId('create-assessment-submit-button'));

    await waitFor(() => {
      expect(screen.getByTestId('assessments-feedback-banner')).toHaveTextContent(
        /Policy Indeterminate/i,
      );
    });
  });

  it('displays authoritative detail view via get_assessment and supports cancellation confirmation, validation, conflict handling, and success', async () => {
    let currentAssessment = makeAssessment();
    let cancelAttempt = 0;

    invokeMock.mockImplementation(async (cmd: string, args?: { request?: Record<string, unknown> }) => {
      if (cmd === 'list_engagements') {
        return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_targets') {
        return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_assessments') {
        return { items: [currentAssessment], total: 1, limit: 20, offset: 0 };
      }
      if (cmd === 'get_assessment') {
        return currentAssessment;
      }
      if (cmd === 'cancel_assessment') {
        cancelAttempt += 1;
        if (cancelAttempt === 1) {
          throw { code: 'conflict', message: 'Assessment cannot be cancelled.' };
        }
        currentAssessment = makeAssessment({
          status: 'cancelled',
          cancelledAt: '2026-12-18T13:00:00Z',
          cancellationReason: String(args?.request?.reason ?? ''),
        });
        return currentAssessment;
      }
      throw new Error(`Unexpected command ${cmd}`);
    });

    renderAssessments();

    await waitFor(() => {
      expect(screen.getByTestId(`assessment-details-${ASSESS_VERIFIED_ID}`)).toBeInTheDocument();
    });

    // Open detail view -> calls get_assessment
    fireEvent.click(screen.getByTestId(`assessment-details-${ASSESS_VERIFIED_ID}`));
    await waitFor(() => {
      expect(screen.getByTestId('assessment-detail-id')).toHaveTextContent(ASSESS_VERIFIED_ID);
    });
    expect(screen.getByTestId('assessment-detail-execution-indicator')).toHaveTextContent(
      /Execution Permitted: No \(Disabled\)/i,
    );
    expect(screen.getByTestId('assessment-detail-snapshot-id')).toHaveTextContent(SNAP_1_ID);
    expect(screen.getByTestId('assessment-detail-reason-codes')).toHaveTextContent(
      'SCOPE_MATCHED_OFFLINE',
    );

    // Click Cancel inside detail view
    fireEvent.click(screen.getByTestId('assessment-detail-cancel-button'));
    const confirmBtn = await screen.findByTestId('cancel-assessment-confirm-button');

    // Blank reason rejected
    fireEvent.click(confirmBtn);
    expect(screen.getByTestId('cancel-assessment-validation-error')).toHaveTextContent(
      /cancellation reason is required/i,
    );

    // >512 chars rejected
    fireEvent.change(screen.getByTestId('cancel-assessment-reason-input'), {
      target: { value: 'x'.repeat(513) },
    });
    fireEvent.click(confirmBtn);
    expect(screen.getByTestId('cancel-assessment-validation-error')).toHaveTextContent(/512/i);

    // Valid reason -> first attempt hits backend conflict
    fireEvent.change(screen.getByTestId('cancel-assessment-reason-input'), {
      target: { value: 'Window rescheduled by operator' },
    });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(screen.getByTestId('cancel-assessment-submit-error')).toHaveTextContent(
        /can no longer be cancelled/i,
      );
    });

    // Retry -> succeeds and refreshes detail view with cancellation record
    fireEvent.click(confirmBtn);
    await waitFor(() => {
      expect(screen.getByTestId('assessment-detail-cancellation-info')).toHaveTextContent(
        /Window rescheduled by operator/i,
      );
    });
    // Cancel button disappears once status is CANCELLED
    expect(screen.queryByTestId('assessment-detail-cancel-button')).not.toBeInTheDocument();
  });

  it('connects Overview Create Assessment button directly to /assessments?create=1 workflow', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_engagements') {
        return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_targets') {
        return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_assessments') {
        return { items: [], total: 0, limit: 20, offset: 0 };
      }
      throw new Error(`Unexpected command ${cmd}`);
    });

    renderAssessments('/');

    const createBtn = screen.getByRole('button', { name: /Create Assessment/i });
    fireEvent.click(createBtn);

    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent(/Policy validation only/i);
    expect(
      screen.getByRole('heading', { level: 1, name: 'Assessments', hidden: true }),
    ).toBeInTheDocument();
  });

  // -------------------------------------------------------------------------
  // Phase 3C.4.1 Targeted Remediation Regression Tests (M-1, M-2, L-1, L-2)
  // -------------------------------------------------------------------------

  it('discovers more than 100 engagements and more than 100 targets via bounded pagination (M-1)', async () => {
    const makeUuid = (prefix: string, idx: number) =>
      `${prefix}-2222-4333-8444-${String(idx).padStart(12, '0')}`;

    const engPage1: EngagementDto[] = Array.from({ length: 100 }, (_, i) => ({
      id: makeUuid('10000000', i + 1),
      name: `Engagement ${i + 1}`,
      description: null,
      status: 'active',
      createdAt: '2026-12-18T10:00:00Z',
      updatedAt: '2026-12-18T10:00:00Z',
    }));
    const engPage2: EngagementDto[] = Array.from({ length: 5 }, (_, i) => ({
      id: makeUuid('10000000', 101 + i),
      name: `Engagement ${101 + i}`,
      description: null,
      status: 'active',
      createdAt: '2026-12-18T10:00:00Z',
      updatedAt: '2026-12-18T10:00:00Z',
    }));

    const firstEngId = engPage1[0]!.id;
    const tgtPage1: TargetDto[] = Array.from({ length: 100 }, (_, i) => ({
      id: makeUuid('20000000', i + 1),
      engagementId: firstEngId,
      name: `Target ${i + 1}`,
      targetType: 'hostname',
      value: `host-${i + 1}.example.com`,
      description: null,
      createdAt: '2026-12-18T10:05:00Z',
      updatedAt: '2026-12-18T10:05:00Z',
    }));
    const tgtPage2: TargetDto[] = Array.from({ length: 3 }, (_, i) => ({
      id: makeUuid('20000000', 101 + i),
      engagementId: firstEngId,
      name: `Target ${101 + i}`,
      targetType: 'hostname',
      value: `host-${101 + i}.example.com`,
      description: null,
      createdAt: '2026-12-18T10:05:00Z',
      updatedAt: '2026-12-18T10:05:00Z',
    }));

    invokeMock.mockImplementation(
      async (cmd: string, args?: { request?: Record<string, unknown> }) => {
        if (cmd === 'list_engagements') {
          const offset = Number(args?.request?.offset ?? 0);
          return {
            items: offset === 0 ? engPage1 : engPage2,
            total: 105,
            limit: 100,
            offset,
          };
        }
        if (cmd === 'list_targets') {
          const offset = Number(args?.request?.offset ?? 0);
          return {
            items: offset === 0 ? tgtPage1 : tgtPage2,
            total: 103,
            limit: 100,
            offset,
          };
        }
        if (cmd === 'list_assessments') {
          return { items: [], total: 0, limit: 20, offset: 0 };
        }
        throw new Error(`Unexpected command ${cmd}`);
      },
    );

    renderAssessments();

    await waitFor(() => {
      expect(screen.getByTestId('assessments-create-button')).not.toBeDisabled();
    });

    // Engagement #105 is discoverable in the page Engagement selector
    fireEvent.mouseDown(screen.getByLabelText(/^Engagement$/i));
    expect(await screen.findByRole('option', { name: 'Engagement 105' })).toBeInTheDocument();
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });

    // Open Create Assessment dialog and verify Target #103 is discoverable
    fireEvent.click(screen.getByTestId('assessments-create-button'));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(dialog).getByLabelText(/Registered Target/i)).not.toHaveAttribute(
        'aria-disabled',
        'true',
      );
    });
    fireEvent.mouseDown(within(dialog).getByLabelText(/Registered Target/i));
    expect(await screen.findByRole('option', { name: /Target 103/i })).toBeInTheDocument();
  });

  it('handles failed target selector pagination with retry and disables submission while targets load (M-1, M-2)', async () => {
    let resolveTargets!: (value: unknown) => void;
    let targetCall = 0;

    invokeMock.mockImplementation(
      async (cmd: string, args?: { request?: Record<string, unknown> }) => {
        if (cmd === 'list_engagements') {
          return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
        }
        if (cmd === 'list_targets') {
          targetCall += 1;
          // Page-level lookup succeeds on call 1; dialog calls start at call 2
          if (targetCall === 1) {
            return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
          }
          if (targetCall === 2) {
            return new Promise((res) => {
              resolveTargets = res;
            });
          }
          if (targetCall === 3) {
            throw { code: 'backend_unavailable', message: 'Temporary target load failure.' };
          }
          const offset = Number(args?.request?.offset ?? 0);
          return { items: offset === 0 ? [TGT_A1] : [], total: 1, limit: 100, offset };
        }
        if (cmd === 'list_assessments') {
          return { items: [], total: 0, limit: 20, offset: 0 };
        }
        throw new Error(`Unexpected command ${cmd}`);
      },
    );

    renderAssessments();

    await waitFor(() => {
      expect(screen.getByTestId('assessments-create-button')).not.toBeDisabled();
    });

    fireEvent.click(screen.getByTestId('assessments-create-button'));
    const dialog = await screen.findByRole('dialog');

    // Submit button must be disabled while targets are still loading
    const submitBtn = within(dialog).getByTestId('create-assessment-submit-button');
    expect(submitBtn).toBeDisabled();
    expect(submitBtn).toHaveTextContent(/Loading Targets/i);

    // Resolve first page of 100 out of 101 so page 2 triggers the simulated failure (call 3)
    const fake100 = Array.from({ length: 100 }, (_, i) => ({
      ...TGT_A1,
      id: `22222222-3333-4444-8555-${String(i + 1).padStart(12, '0')}`,
      name: `Page1 Target ${i + 1}`,
    }));
    resolveTargets({ items: fake100, total: 101, limit: 100, offset: 0 });

    await waitFor(() => {
      expect(within(dialog).getByTestId('create-assessment-targets-error')).toBeInTheDocument();
    });

    // Retry Targets recovers cleanly
    fireEvent.click(within(dialog).getByRole('button', { name: /Retry Targets/i }));
    await waitFor(() => {
      expect(
        within(dialog).queryByTestId('create-assessment-targets-error'),
      ).not.toBeInTheDocument();
    });
    expect(submitBtn).not.toBeDisabled();
  });

  it('ignores stale target-list responses after changing engagement and stale assessment-list responses after changing filter (M-1, L-3)', async () => {
    let resolveEngATargets!: (v: unknown) => void;
    let resolveEngBTargets!: (v: unknown) => void;
    let resolveAllAssessments!: (v: unknown) => void;
    let resolveDeniedAssessments!: (v: unknown) => void;
    let engATargetCalls = 0;

    invokeMock.mockImplementation(
      async (cmd: string, args?: { request?: Record<string, unknown> }) => {
        if (cmd === 'list_engagements') {
          return { items: [ENG_A, ENG_B], total: 2, limit: 100, offset: 0 };
        }
        if (cmd === 'list_targets') {
          if (args?.request?.engagementId === ENG_A_ID) {
            engATargetCalls += 1;
            if (engATargetCalls === 1) {
              return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
            }
            return new Promise((res) => {
              resolveEngATargets = res;
            });
          }
          return new Promise((res) => {
            resolveEngBTargets = res;
          });
        }
        if (cmd === 'list_assessments') {
          if (args?.request?.status === 'policy_denied') {
            return new Promise((res) => {
              resolveDeniedAssessments = res;
            });
          }
          return new Promise((res) => {
            resolveAllAssessments = res;
          });
        }
        throw new Error(`Unexpected command ${cmd}`);
      },
    );

    renderAssessments();

    await waitFor(() => {
      expect(screen.getByTestId('assessments-filter-policy_denied')).toBeInTheDocument();
    });

    // Switch filter to policy_denied while initial "All" list is still pending
    fireEvent.click(screen.getByTestId('assessments-filter-policy_denied'));

    // Resolve newer "policy_denied" response first
    resolveDeniedAssessments({
      items: [
        makeAssessment({
          id: ASSESS_DENIED_ID,
          name: 'Fresh Denied Record',
          status: 'policy_denied',
          checkpointAOutcome: 'deny',
        }),
      ],
      total: 1,
      limit: 20,
      offset: 0,
    });

    await waitFor(() => {
      expect(screen.getByText('Fresh Denied Record')).toBeInTheDocument();
    });

    // Now resolve the older stale "All" response -> must NOT overwrite "Fresh Denied Record"
    resolveAllAssessments({
      items: [makeAssessment({ id: ASSESS_VERIFIED_ID, name: 'Stale All Record' })],
      total: 1,
      limit: 20,
      offset: 0,
    });

    await waitFor(() => {
      expect(screen.getByText('Fresh Denied Record')).toBeInTheDocument();
    });
    expect(screen.queryByText('Stale All Record')).not.toBeInTheDocument();

    // Now test stale target-list response inside CreateAssessmentDialog
    fireEvent.click(screen.getByTestId('assessments-create-button'));
    const dialog = await screen.findByRole('dialog');

    // Switch from ENG_A to ENG_B while ENG_A's target list is still pending
    fireEvent.mouseDown(within(dialog).getByLabelText(/Engagement/i));
    fireEvent.click(await screen.findByRole('option', { name: /Beta API Engagement/i }));

    // Resolve ENG_B first, then stale ENG_A
    resolveEngBTargets({ items: [TGT_B1], total: 1, limit: 100, offset: 0 });
    await waitFor(() => {
      expect(within(dialog).getByLabelText(/Registered Target/i)).not.toHaveAttribute(
        'aria-disabled',
        'true',
      );
    });
    resolveEngATargets({ items: [TGT_A1], total: 1, limit: 100, offset: 0 });

    fireEvent.mouseDown(within(dialog).getByLabelText(/Registered Target/i));
    expect(await screen.findByRole('option', { name: /Beta Gateway/i })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /Alpha Staging API/i })).not.toBeInTheDocument();
  });

  it('blocks Escape and backdrop dismissal during in-flight create and cancel submissions (M-2)', async () => {
    let resolveCreate!: (value: AssessmentDto) => void;
    let resolveCancel!: (value: AssessmentDto) => void;
    const verifiedItem = makeAssessment();

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_engagements') {
        return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_targets') {
        return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_assessments') {
        return { items: [verifiedItem], total: 1, limit: 20, offset: 0 };
      }
      if (cmd === 'create_assessment') {
        return new Promise<AssessmentDto>((res) => {
          resolveCreate = res;
        });
      }
      if (cmd === 'cancel_assessment') {
        return new Promise<AssessmentDto>((res) => {
          resolveCancel = res;
        });
      }
      throw new Error(`Unexpected command ${cmd}`);
    });

    renderAssessments();

    await waitFor(() => {
      expect(screen.getByTestId('assessments-create-button')).not.toBeDisabled();
    });

    // 1. Create dialog in-flight protection
    fireEvent.click(screen.getByTestId('assessments-create-button'));
    const createDialog = await screen.findByRole('dialog');
    await waitFor(() => {
      expect(within(createDialog).getByLabelText(/Registered Target/i)).not.toHaveAttribute(
        'aria-disabled',
        'true',
      );
    });
    fireEvent.mouseDown(within(createDialog).getByLabelText(/Registered Target/i));
    fireEvent.click(await screen.findByRole('option', { name: /Alpha Staging API/i }));
    fireEvent.change(within(createDialog).getByTestId('create-assessment-name-input'), {
      target: { value: 'In-flight Protected' },
    });
    fireEvent.click(within(createDialog).getByTestId('create-assessment-submit-button'));

    await waitFor(() => {
      expect(within(createDialog).getByTestId('create-assessment-submit-button')).toBeDisabled();
    });

    // Press Escape and click backdrop while in flight -> dialog MUST stay open
    fireEvent.keyDown(createDialog, { key: 'Escape', code: 'Escape' });
    const backdrop1 = document.querySelector('.MuiBackdrop-root');
    if (backdrop1) {
      fireEvent.click(backdrop1);
    }
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    resolveCreate(makeAssessment({ name: 'In-flight Protected' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    // 2. Cancel dialog in-flight protection
    fireEvent.click(screen.getByTestId(`assessment-cancel-${ASSESS_VERIFIED_ID}`));
    const cancelDialog = await screen.findByRole('dialog');
    fireEvent.change(within(cancelDialog).getByTestId('cancel-assessment-reason-input'), {
      target: { value: 'Protected cancellation' },
    });
    fireEvent.click(within(cancelDialog).getByTestId('cancel-assessment-confirm-button'));

    await waitFor(() => {
      expect(within(cancelDialog).getByTestId('cancel-assessment-confirm-button')).toBeDisabled();
    });

    fireEvent.keyDown(cancelDialog, { key: 'Escape', code: 'Escape' });
    const backdrop2 = document.querySelector('.MuiBackdrop-root');
    if (backdrop2) {
      fireEvent.click(backdrop2);
    }
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    resolveCancel(
      makeAssessment({
        status: 'cancelled',
        cancelledAt: '2026-12-18T14:00:00Z',
        cancellationReason: 'Protected cancellation',
      }),
    );
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
  });

  it('does not stick isRefreshing on same-status click, recovers from empty page at non-zero offset, and refreshes detail/list on cancel conflict (L-1)', async () => {
    let page2Call = 0;
    let detailStatus: 'policy_verified' | 'cancelled' = 'policy_verified';

    invokeMock.mockImplementation(
      async (cmd: string, args?: { request?: Record<string, unknown> }) => {
        if (cmd === 'list_engagements') {
          return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
        }
        if (cmd === 'list_targets') {
          return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
        }
        if (cmd === 'list_assessments') {
          const offset = Number(args?.request?.offset ?? 0);
          if (offset === 2) {
            page2Call += 1;
            return { items: [], total: 2, limit: 2, offset: 2 };
          }
          return {
            items: [
              makeAssessment({ id: ASSESS_VERIFIED_ID, name: 'Row 1', status: detailStatus }),
              makeAssessment({
                id: ASSESS_DENIED_ID,
                name: 'Row 2',
                status: 'policy_denied',
                checkpointAOutcome: 'deny',
              }),
            ],
            total: page2Call === 0 ? 3 : 2,
            limit: 2,
            offset: 0,
          };
        }
        if (cmd === 'get_assessment') {
          return makeAssessment({
            id: ASSESS_VERIFIED_ID,
            name: 'Row 1',
            status: detailStatus,
            ...(detailStatus === 'cancelled'
              ? { cancelledAt: '2026-12-18T14:15:00Z', cancellationReason: 'Cancelled elsewhere' }
              : {}),
          });
        }
        if (cmd === 'cancel_assessment') {
          detailStatus = 'cancelled';
          throw { code: 'conflict', message: 'Already cancelled.' };
        }
        throw new Error(`Unexpected command ${cmd}`);
      },
    );

    renderAssessments('/assessments', 2);

    await waitFor(() => {
      expect(screen.getByText('Row 1')).toBeInTheDocument();
    });

    // L-1A: Clicking already-active "All" chip must NOT leave Refresh stuck disabled
    fireEvent.click(screen.getByTestId('assessments-filter-all'));
    expect(screen.getByRole('button', { name: 'Refresh' })).not.toBeDisabled();

    // L-1C: Navigate to page 2 which returns empty items -> Previous Page recovery button works
    fireEvent.click(screen.getByTestId('assessments-next-page'));
    await waitFor(() => {
      expect(screen.getByTestId('assessments-empty-prev-page')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByTestId('assessments-empty-prev-page'));
    await waitFor(() => {
      expect(screen.getByText('Row 1')).toBeInTheDocument();
    });

    // L-1D: Cancellation conflict automatically refreshes detail view and list
    fireEvent.click(screen.getByTestId(`assessment-details-${ASSESS_VERIFIED_ID}`));
    await waitFor(() => {
      expect(screen.getByTestId('assessment-detail-cancel-button')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByTestId('assessment-detail-cancel-button'));
    fireEvent.change(await screen.findByTestId('cancel-assessment-reason-input'), {
      target: { value: 'Attempt cancel' },
    });
    fireEvent.click(screen.getByTestId('cancel-assessment-confirm-button'));

    await waitFor(() => {
      expect(screen.getByTestId('cancel-assessment-submit-error')).toHaveTextContent(
        /latest state has been refreshed/i,
      );
    });
    // Close cancel dialog -> underlying detail view already refreshed to CANCELLED (no Cancel button)
    fireEvent.click(screen.getByRole('button', { name: /Keep Assessment/i }));
    await waitFor(() => {
      expect(screen.getByTestId('assessment-detail-cancellation-info')).toHaveTextContent(
        /Cancelled elsewhere/i,
      );
    });
    expect(screen.queryByTestId('assessment-detail-cancel-button')).not.toBeInTheDocument();
  });

  it('retains CreateAssessmentDialog form input when additional engagements load (L-2) and cleans ?create=1 URL state (L-3)', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_engagements') {
        return { items: [ENG_A], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_targets') {
        return { items: [TGT_A1], total: 1, limit: 100, offset: 0 };
      }
      if (cmd === 'list_assessments') {
        return { items: [], total: 0, limit: 20, offset: 0 };
      }
      throw new Error(`Unexpected command ${cmd}`);
    });

    // L-2: Form keeps typed input when engagements list grows
    const { rerender } = render(
      <AppThemeProvider>
        <CreateAssessmentDialog
          open
          engagements={[ENG_A]}
          initialEngagementId={ENG_A_ID}
          onClose={() => undefined}
          onCreated={() => undefined}
        />
      </AppThemeProvider>,
    );

    const nameInput = await screen.findByTestId('create-assessment-name-input');
    fireEvent.change(nameInput, { target: { value: 'Unsaved Operator Input' } });
    expect(nameInput).toHaveValue('Unsaved Operator Input');

    rerender(
      <AppThemeProvider>
        <CreateAssessmentDialog
          open
          engagements={[ENG_A, ENG_B]}
          initialEngagementId={ENG_A_ID}
          onClose={() => undefined}
          onCreated={() => undefined}
        />
      </AppThemeProvider>,
    );
    expect(screen.getByTestId('create-assessment-name-input')).toHaveValue(
      'Unsaved Operator Input',
    );

    // L-3: Verify ?create=1 query param is stripped cleanly from router location
    function LocationProbe() {
      const loc = useLocation();
      return <div data-testid="location-search">{loc.search}</div>;
    }

    render(
      <AppThemeProvider>
        <BackendHealthProvider client={mockHealthClient} pollIntervalMs={0}>
          <MemoryRouter initialEntries={['/assessments?create=1']}>
            <LocationProbe />
            <Routes>
              <Route path="/assessments" element={<AssessmentsPage />} />
            </Routes>
          </MemoryRouter>
        </BackendHealthProvider>
      </AppThemeProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('location-search')).toHaveTextContent('');
    });
  });
});
