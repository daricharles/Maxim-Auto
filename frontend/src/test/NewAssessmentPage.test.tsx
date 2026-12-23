import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NewAssessmentPage } from '../pages/NewAssessmentPage';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type {
  AssessmentDto,
  AuthorizationDto,
  EngagementDto,
  ExecutionAdapterListResponse,
  PolicyDecisionDto,
  ScopeExclusionListResponse,
  TargetDto,
  ToolProfileDto,
} from '../types/ipc';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

const ENG_ID = '11111111-2222-4333-8444-555555555555';
const TGT_ID = '22222222-3333-4444-8555-666666666666';
const AUTH_ID = '33333333-4444-4555-8666-777777777777';
const SNAP_ID = '44444444-5555-4666-8777-888888888888';
const ASSESS_ID = '55555555-6666-4777-8888-999999999999';
const RUN_ID = '66666666-7777-4888-8999-aaaaaaaaaaaa';
const TOOL_ID = '77777777-8888-4999-8aaa-bbbbbbbbbbbb';

const ACTIVE_ENG: EngagementDto = {
  id: ENG_ID,
  name: 'Staging Security Review',
  description: 'Authorized staging review',
  status: 'active',
  createdAt: '2026-12-18T10:00:00Z',
  updatedAt: '2026-12-18T10:00:00Z',
};

const DRAFT_ENG: EngagementDto = {
  ...ACTIVE_ENG,
  status: 'draft',
};

const TARGET_1: TargetDto = {
  id: TGT_ID,
  engagementId: ENG_ID,
  name: 'Staging Web App',
  targetType: 'url',
  value: 'https://staging.example.com/',
  description: null,
  createdAt: '2026-12-18T10:05:00Z',
  updatedAt: '2026-12-18T10:05:00Z',
};

const ACTIVE_AUTH: AuthorizationDto = {
  id: AUTH_ID,
  engagementId: ENG_ID,
  authorizationReference: 'AUTH-2026-001',
  authorizedBy: 'Security Lead',
  validFrom: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
  validUntil: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
  notes: null,
  createdAt: '2026-12-18T10:10:00Z',
  updatedAt: '2026-12-18T10:10:00Z',
};

const EXCLUSIONS_RES: ScopeExclusionListResponse = {
  items: [
    {
      id: '88888888-9999-4aaa-8bbb-cccccccccccc',
      engagementId: ENG_ID,
      exclusionType: 'hostname',
      submittedValue: 'admin.staging.example.com',
      canonicalValue: 'admin.staging.example.com',
      includeSubdomains: false,
      description: 'Do not scan admin console',
      createdAt: '2026-12-18T10:15:00Z',
      updatedAt: '2026-12-18T10:15:00Z',
    },
  ],
  total: 1,
  limit: 100,
  offset: 0,
};

const ALLOW_DECISION: PolicyDecisionDto = {
  decisionId: '99999999-aaaa-4bbb-8ccc-dddddddddddd',
  outcome: 'allow',
  allowsExecution: false,
  engagementId: ENG_ID,
  targetId: TGT_ID,
  assessmentId: null,
  checkpoint: 'assessment_create',
  evaluatedAt: '2026-12-18T12:00:00Z',
  policyVersion: '1.0',
  reasonCodes: ['SCOPE_MATCHED_OFFLINE', 'CHECKPOINT_EXECUTION_DISABLED'],
  explanation: 'Target matches engagement scope offline. Live DNS check runs on submit.',
  matchedAuthorizationIds: [AUTH_ID],
  retryable: false,
  scopeStatus: 'in_scope',
  addressTier: 'public',
  addressCategory: 'global',
  dnsVerified: false,
  matcherVersion: '1.0',
  classifierVersion: '1.0',
};

const DENY_DECISION: PolicyDecisionDto = {
  ...ALLOW_DECISION,
  outcome: 'deny',
  reasonCodes: ['DESTINATION_PRIVATE_OPT_IN_REQUIRED'],
  explanation: 'Private network destination requires explicit engagement opt-in.',
  addressTier: 'tier2_private',
};

const INDET_DECISION: PolicyDecisionDto = {
  ...ALLOW_DECISION,
  outcome: 'indeterminate',
  reasonCodes: ['DNS_RESOLUTION_UNAVAILABLE'],
  explanation: 'Offline check could not classify destination without DNS.',
  retryable: true,
};

const ADAPTERS_RES: ExecutionAdapterListResponse = {
  builderIsolationMode: 'rootful_docker_constrained',
  builderIsolationNote: 'Rootless Docker is unavailable on this host.',
  items: [
    {
      toolId: 'mock-scanner',
      toolVersion: '1.0.0',
      displayName: 'Baseline Mock Scanner',
      pinnedCommitSha: null,
      supportedTargetTypes: ['url', 'hostname', 'ip', 'cidr'],
      requiresLlmBroker: false,
      requiresTemporalSidecar: false,
      requiresSourceMountRo: false,
      networkMode: 'none',
      outputFormats: ['json'],
      isSimulated: true,
      defaultTimeoutSeconds: 30,
      maxTimeoutSeconds: 120,
      ready: true,
      readinessReasonCode: 'READY',
      readinessDetail: 'Local mock-scanner image is available with --network=none.',
    },
    {
      toolId: 'shannon',
      toolVersion: '0.1.0',
      displayName: 'Shannon',
      pinnedCommitSha: 'ccd96a286f635c6d1d7ccab1e353f7146ed81fc0',
      supportedTargetTypes: ['url'],
      requiresLlmBroker: true,
      requiresTemporalSidecar: true,
      requiresSourceMountRo: true,
      networkMode: 'restricted_egress',
      outputFormats: ['sarif'],
      isSimulated: false,
      defaultTimeoutSeconds: 300,
      maxTimeoutSeconds: 900,
      ready: false,
      readinessReasonCode: 'ROOTLESS_DOCKER_REQUIRED',
      readinessDetail: 'Rootless Docker is required before preparing or running Shannon.',
    },
  ],
};

const LIB_TOOL: ToolProfileDto = {
  id: TOOL_ID,
  name: 'PentAGI',
  effectiveName: 'PentAGI',
  description: 'Autonomous pentest tool',
  effectiveDescription: 'Autonomous pentest tool',
  canonicalRepoUrl: 'https://github.com/vxcontrol/pentagi',
  originalRepoUrl: 'https://github.com/vxcontrol/pentagi',
  repoHost: 'github.com',
  repoOwner: 'vxcontrol',
  repoName: 'pentagi',
  requestedRef: null,
  pinnedCommitSha: 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
  detectedVersion: '0.1.0',
  licenseSpdx: 'MIT',
  status: 'configuration_required',
  isExecutable: false,
  errorMessage: null,
  analysis: {},
  manualOverrides: {
    displayName: null,
    description: null,
    operatorNotes: null,
    markedForManualReview: false,
    updatedAt: null,
  },
  importedAt: '2026-12-18T09:00:00Z',
  analyzedAt: '2026-12-18T09:05:00Z',
  createdAt: '2026-12-18T09:00:00Z',
  updatedAt: '2026-12-18T09:05:00Z',
  disabledAt: null,
  removedAt: null,
};

function makeAssessment(overrides: Partial<AssessmentDto> = {}): AssessmentDto {
  return {
    id: ASSESS_ID,
    engagementId: ENG_ID,
    targetId: TGT_ID,
    name: 'Staging Web App Assessment',
    description: null,
    status: 'policy_verified',
    checkpointAOutcome: 'allow',
    checkpointAReasonCodes: ['SCOPE_MATCHED_OFFLINE', 'CHECKPOINT_EXECUTION_DISABLED'],
    checkpointASnapshotId: SNAP_ID,
    allowsExecution: false,
    cancelledAt: null,
    cancellationReason: null,
    createdAt: '2026-12-18T12:00:00Z',
    updatedAt: '2026-12-18T12:00:00Z',
    ...overrides,
  };
}

function renderWizard() {
  return render(
    <AppThemeProvider>
      <MemoryRouter initialEntries={['/new-assessment']}>
        <Routes>
          <Route path="/new-assessment" element={<NewAssessmentPage />} />
          <Route path="/assessments" element={<div>Assessments Target Page</div>} />
          <Route path="/tools" element={<div>Tool Library Target Page</div>} />
        </Routes>
      </MemoryRouter>
    </AppThemeProvider>,
  );
}

describe('NewAssessmentPage', () => {
  beforeEach(() => {
    invokeMock.mockReset();
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it('shows empty state when no engagements exist and supports inline engagement creation', async () => {
    let created = false;
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === 'list_engagements') {
        return Promise.resolve({
          items: created ? [DRAFT_ENG] : [],
          total: created ? 1 : 0,
          limit: 100,
          offset: 0,
        });
      }
      if (cmd === 'create_engagement') {
        created = true;
        return Promise.resolve(DRAFT_ENG);
      }
      if (cmd === 'list_targets') {
        return Promise.resolve({ items: [], total: 0, limit: 100, offset: 0 });
      }
      if (cmd === 'list_authorizations') {
        return Promise.resolve({ items: [], total: 0, limit: 100, offset: 0 });
      }
      if (cmd === 'list_scope_exclusions') {
        return Promise.resolve({ items: [], total: 0, limit: 100, offset: 0 });
      }
      if (cmd === 'list_execution_adapters') {
        return Promise.resolve(ADAPTERS_RES);
      }
      if (cmd === 'list_tools') {
        return Promise.resolve({ items: [], total: 0, limit: 100, offset: 0 });
      }
      return Promise.reject({ code: 'invalid_request', message: `Unexpected ${cmd}` });
    });

    renderWizard();
    expect(await screen.findByTestId('no-engagements-alert')).toBeTruthy();

    fireEvent.click(screen.getByTestId('inline-new-engagement-button'));
    const nameInput = await screen.findByLabelText(/Engagement Name/i);
    fireEvent.change(nameInput, { target: { value: 'Staging Security Review' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create Engagement' }));

    expect(await screen.findByTestId('draft-engagement-alert')).toBeTruthy();
  });

  it('shows backend error state with retry and activates a draft engagement', async () => {
    let engCallCount = 0;
    let activated = false;
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === 'list_engagements') {
        engCallCount += 1;
        if (engCallCount === 1) {
          return Promise.reject({ code: 'backend_unavailable', message: 'Backend offline' });
        }
        return Promise.resolve({
          items: [activated ? ACTIVE_ENG : DRAFT_ENG],
          total: 1,
          limit: 100,
          offset: 0,
        });
      }
      if (cmd === 'update_engagement') {
        activated = true;
        return Promise.resolve(ACTIVE_ENG);
      }
      if (cmd === 'list_targets') {
        return Promise.resolve({ items: [TARGET_1], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_authorizations') {
        return Promise.resolve({ items: [ACTIVE_AUTH], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_scope_exclusions') {
        return Promise.resolve(EXCLUSIONS_RES);
      }
      if (cmd === 'evaluate_engagement_policy') {
        return Promise.resolve(ALLOW_DECISION);
      }
      if (cmd === 'list_execution_adapters') {
        return Promise.resolve(ADAPTERS_RES);
      }
      if (cmd === 'list_tools') {
        return Promise.resolve({ items: [LIB_TOOL], total: 1, limit: 100, offset: 0 });
      }
      return Promise.reject({ code: 'invalid_request', message: `Unexpected ${cmd}` });
    });

    renderWizard();
    const errAlert = await screen.findByTestId('engagements-load-error');
    expect(within(errAlert).getByText('Backend offline')).toBeTruthy();

    fireEvent.click(within(errAlert).getByRole('button', { name: /Retry/i }));
    expect(await screen.findByTestId('draft-engagement-alert')).toBeTruthy();

    fireEvent.click(screen.getByTestId('activate-engagement-button'));
    await waitFor(() => {
      expect(screen.queryByTestId('draft-engagement-alert')).toBeNull();
    });
    expect(invokeMock).toHaveBeenCalledWith(
      'update_engagement',
      expect.objectContaining({
        request: expect.objectContaining({ engagementId: ENG_ID, status: 'active' }),
      }),
    );
  });

  it('supports inline target and authorization dialogs and displays exclusions and deny/indeterminate pre-checks', async () => {
    let targets: TargetDto[] = [];
    let auths: AuthorizationDto[] = [];
    let decision: PolicyDecisionDto = DENY_DECISION;

    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === 'list_engagements') {
        return Promise.resolve({ items: [ACTIVE_ENG], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_targets') {
        return Promise.resolve({ items: targets, total: targets.length, limit: 100, offset: 0 });
      }
      if (cmd === 'create_target') {
        targets = [TARGET_1];
        return Promise.resolve(TARGET_1);
      }
      if (cmd === 'list_authorizations') {
        return Promise.resolve({ items: auths, total: auths.length, limit: 100, offset: 0 });
      }
      if (cmd === 'create_authorization') {
        auths = [ACTIVE_AUTH];
        return Promise.resolve(ACTIVE_AUTH);
      }
      if (cmd === 'list_scope_exclusions') {
        return Promise.resolve(EXCLUSIONS_RES);
      }
      if (cmd === 'get_engagement_policy_settings') {
        return Promise.resolve({
          engagementId: ENG_ID,
          allowPrivateTargets: false,
          redirectPolicy: 'deny',
          updatedAt: '2026-12-18T10:00:00Z',
        });
      }
      if (cmd === 'evaluate_engagement_policy') {
        return Promise.resolve(decision);
      }
      if (cmd === 'list_execution_adapters') {
        return Promise.resolve(ADAPTERS_RES);
      }
      if (cmd === 'list_tools') {
        return Promise.resolve({ items: [LIB_TOOL], total: 1, limit: 100, offset: 0 });
      }
      return Promise.reject({ code: 'invalid_request', message: `Unexpected ${cmd}` });
    });

    renderWizard();
    await waitFor(() => expect(screen.getByTestId('inline-add-target-button')).toBeEnabled());

    // Add target inline
    fireEvent.click(screen.getByTestId('inline-add-target-button'));
    const tgtDialog = await screen.findByTestId('inline-target-dialog');
    fireEvent.change(within(tgtDialog).getByLabelText(/Target Name/i), {
      target: { value: 'Staging Web App' },
    });
    fireEvent.change(within(tgtDialog).getByLabelText(/Target Value/i), {
      target: { value: 'https://staging.example.com/' },
    });
    fireEvent.click(within(tgtDialog).getByRole('button', { name: 'Add Target' }));
    await waitFor(() => expect(screen.queryByTestId('inline-target-dialog')).toBeNull());

    // Step 2: check exclusion & DENY decision
    fireEvent.click(screen.getByTestId('wizard-step-1'));
    expect(await screen.findByText('admin.staging.example.com')).toBeTruthy();
    const policyCard = screen.getByTestId('policy-precheck-card');
    expect(
      await within(policyCard).findByText(/Private network destination requires explicit/i),
    ).toBeTruthy();

    // Add authorization inline
    fireEvent.click(screen.getByTestId('inline-add-auth-button'));
    const authDialog = await screen.findByTestId('inline-authorization-dialog');
    fireEvent.change(within(authDialog).getByLabelText(/Authorization Reference/i), {
      target: { value: 'AUTH-2026-001' },
    });
    fireEvent.change(within(authDialog).getByLabelText(/Authorized By/i), {
      target: { value: 'Security Lead' },
    });
    fireEvent.click(within(authDialog).getByRole('button', { name: 'Save Authorization' }));
    await waitFor(() => expect(screen.queryByTestId('inline-authorization-dialog')).toBeNull());

    // Re-run policy pre-check with INDETERMINATE outcome
    decision = INDET_DECISION;
    fireEvent.click(screen.getByTestId('rerun-policy-precheck-button'));
    expect(
      await within(screen.getByTestId('policy-precheck-card')).findByText(
        /Offline check could not classify destination without DNS/i,
      ),
    ).toBeTruthy();
  });

  it('creates policy_verified assessment without auto-executing, and queues Checkpoint B only on explicit click', async () => {
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === 'list_engagements') {
        return Promise.resolve({ items: [ACTIVE_ENG], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_targets') {
        return Promise.resolve({ items: [TARGET_1], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_authorizations') {
        return Promise.resolve({ items: [ACTIVE_AUTH], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_scope_exclusions') {
        return Promise.resolve(EXCLUSIONS_RES);
      }
      if (cmd === 'evaluate_engagement_policy') {
        return Promise.resolve(ALLOW_DECISION);
      }
      if (cmd === 'list_execution_adapters') {
        return Promise.resolve(ADAPTERS_RES);
      }
      if (cmd === 'list_tools') {
        return Promise.resolve({ items: [LIB_TOOL], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'create_assessment') {
        return Promise.resolve(makeAssessment());
      }
      if (cmd === 'create_assessment_run') {
        return Promise.resolve({
          run: {
            id: RUN_ID,
            assessmentId: ASSESS_ID,
            engagementId: ENG_ID,
            targetId: TGT_ID,
            executionMode: 'sequential',
            maxConcurrency: 1,
            status: 'queued',
            selectedTools: [{ toolId: 'mock-scanner' }],
            totalChildren: 1,
            completedChildren: 0,
            failedChildren: 0,
            cancelledChildren: 0,
            blockedChildren: 0,
            cancellationRequestedAt: null,
            cancellationReason: null,
            startedAt: null,
            finishedAt: null,
            createdAt: '2026-12-18T12:01:00Z',
            updatedAt: '2026-12-18T12:01:00Z',
          },
          children: [
            {
              id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
              assessmentId: ASSESS_ID,
              engagementId: ENG_ID,
              targetId: TGT_ID,
              toolId: 'mock-scanner',
              toolVersion: '1.0.0',
              status: 'queued',
              allowsExecution: false,
            },
          ],
        });
      }
      return Promise.reject({ code: 'invalid_request', message: `Unexpected ${cmd}` });
    });

    renderWizard();
    // Wait for target load & go to Step 3 (Security Tools)
    await waitFor(() => expect(screen.getByTestId('wizard-step-2')).toBeTruthy());
    fireEvent.click(screen.getByTestId('wizard-step-2'));

    // Verify honest adapter badges
    const shannonCard = await screen.findByTestId('adapter-card-shannon');
    expect(within(shannonCard).getByText(/ROOTLESS_DOCKER_REQUIRED/i)).toBeTruthy();
    expect(screen.getByText('PentAGI')).toBeTruthy();
    expect(screen.getByText(/configuration required/i)).toBeTruthy();

    // Add ready mock-scanner
    fireEvent.click(screen.getByTestId('add-adapter-mock-scanner'));

    // Go to Step 5 (Review & Create)
    fireEvent.click(screen.getByTestId('wizard-step-4'));
    await waitFor(() =>
      expect(screen.getByTestId('submit-create-assessment-button')).toBeEnabled(),
    );
    fireEvent.click(screen.getByTestId('submit-create-assessment-button'));

    // Outcome appears; verify NO auto-execution occurred
    expect(await screen.findByTestId('new-assessment-outcome')).toBeTruthy();
    expect(invokeMock).not.toHaveBeenCalledWith('create_assessment_run', expect.anything());
    expect(invokeMock).not.toHaveBeenCalledWith('prepare_execution', expect.anything());

    // Explicit separate operator action queues Checkpoint B
    fireEvent.click(screen.getByTestId('queue-run-button'));
    expect(await screen.findByTestId('created-run-banner')).toBeTruthy();
    expect(invokeMock).toHaveBeenCalledWith(
      'create_assessment_run',
      expect.objectContaining({
        request: expect.objectContaining({
          assessmentId: ASSESS_ID,
          executionMode: 'sequential',
          maxConcurrency: 1,
        }),
      }),
    );
  });

  it('shows Awaiting Tool Preparation when a blocked tool is selected alongside a ready tool', async () => {
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === 'list_engagements') {
        return Promise.resolve({ items: [ACTIVE_ENG], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_targets') {
        return Promise.resolve({ items: [TARGET_1], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_authorizations') {
        return Promise.resolve({ items: [ACTIVE_AUTH], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_scope_exclusions') {
        return Promise.resolve(EXCLUSIONS_RES);
      }
      if (cmd === 'evaluate_engagement_policy') {
        return Promise.resolve(ALLOW_DECISION);
      }
      if (cmd === 'list_execution_adapters') {
        return Promise.resolve(ADAPTERS_RES);
      }
      if (cmd === 'list_tools') {
        return Promise.resolve({ items: [], total: 0, limit: 100, offset: 0 });
      }
      if (cmd === 'create_assessment') {
        return Promise.resolve(makeAssessment());
      }
      return Promise.reject({ code: 'invalid_request', message: `Unexpected ${cmd}` });
    });

    renderWizard();
    fireEvent.click(await screen.findByTestId('wizard-step-2'));
    fireEvent.click(await screen.findByTestId('add-adapter-mock-scanner'));
    fireEvent.click(screen.getByTestId('add-adapter-shannon'));

    fireEvent.click(screen.getByTestId('wizard-step-4'));
    await waitFor(() =>
      expect(screen.getByTestId('submit-create-assessment-button')).toBeEnabled(),
    );
    fireEvent.click(screen.getByTestId('submit-create-assessment-button'));

    expect(
      await screen.findByText(/Policy Verified — Awaiting Tool Preparation/i),
    ).toBeTruthy();
    expect(screen.getByTestId('queue-ready-tools-button')).toBeTruthy();
  });

  it('displays policy_denied outcome clearly and offers navigation back to Step 2', async () => {
    invokeMock.mockImplementation((cmd: string) => {
      if (cmd === 'list_engagements') {
        return Promise.resolve({ items: [ACTIVE_ENG], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_targets') {
        return Promise.resolve({ items: [TARGET_1], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_authorizations') {
        return Promise.resolve({ items: [ACTIVE_AUTH], total: 1, limit: 100, offset: 0 });
      }
      if (cmd === 'list_scope_exclusions') {
        return Promise.resolve(EXCLUSIONS_RES);
      }
      if (cmd === 'get_engagement_policy_settings') {
        return Promise.resolve({
          engagementId: ENG_ID,
          allowPrivateTargets: false,
          redirectPolicy: 'deny',
          updatedAt: '2026-12-18T10:00:00Z',
        });
      }
      if (cmd === 'evaluate_engagement_policy') {
        return Promise.resolve(DENY_DECISION);
      }
      if (cmd === 'list_execution_adapters') {
        return Promise.resolve(ADAPTERS_RES);
      }
      if (cmd === 'list_tools') {
        return Promise.resolve({ items: [], total: 0, limit: 100, offset: 0 });
      }
      if (cmd === 'create_assessment') {
        return Promise.resolve(
          makeAssessment({
            status: 'policy_denied',
            checkpointAOutcome: 'deny',
            checkpointAReasonCodes: ['DESTINATION_PRIVATE_OPT_IN_REQUIRED'],
            checkpointASnapshotId: null,
          }),
        );
      }
      return Promise.reject({ code: 'invalid_request', message: `Unexpected ${cmd}` });
    });

    renderWizard();
    fireEvent.click(await screen.findByTestId('wizard-step-4'));
    await waitFor(() =>
      expect(screen.getByTestId('submit-create-assessment-button')).toBeEnabled(),
    );
    fireEvent.click(screen.getByTestId('submit-create-assessment-button'));

    expect(await screen.findByText(/Checkpoint A denied this assessment/i)).toBeTruthy();
    expect(screen.getByText('DESTINATION_PRIVATE_OPT_IN_REQUIRED')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Adjust Authorization \/ Scope/i }));
    expect(await screen.findByTestId('wizard-panel-1')).toBeTruthy();
  });
});
