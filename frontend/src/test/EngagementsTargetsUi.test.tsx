import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { EngagementsIpcClient, IpcResult } from '../lib/engagementsIpc';
import { classifyAuthorizationValidity } from '../lib/engagementsModel';
import { EngagementsTargetsPage } from '../pages/EngagementsTargetsPage';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type {
  AuthorizationDto,
  EngagementDto,
  TargetDto,
} from '../types/ipc';

const ENG_A_ID = '11111111-2222-4333-8444-555555555555';
const ENG_B_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const TARGET_A_ID = '22222222-3333-4444-8555-666666666666';
const AUTH_A_ID = '33333333-4444-4555-8666-777777777777';

const FIXED_NOW_MS = Date.parse('2026-12-20T12:00:00Z');

const ENG_A: EngagementDto = {
  id: ENG_A_ID,
  name: 'Q4 Staging Web Assessment',
  description: 'Authorized staging application review',
  status: 'draft',
  createdAt: '2026-12-17T20:00:00Z',
  updatedAt: '2026-12-17T21:00:00Z',
};

const ENG_B: EngagementDto = {
  id: ENG_B_ID,
  name: 'Internal API Audit',
  description: 'Partner API endpoints',
  status: 'active',
  createdAt: '2026-12-18T10:00:00Z',
  updatedAt: '2026-12-18T11:00:00Z',
};

const TARGET_A: TargetDto = {
  id: TARGET_A_ID,
  engagementId: ENG_A_ID,
  name: 'Staging Portal',
  targetType: 'url',
  value: 'https://staging.example.com/',
  description: 'Primary login endpoint',
  createdAt: '2026-12-17T20:10:00Z',
  updatedAt: '2026-12-17T20:10:00Z',
};

const AUTH_ACTIVE: AuthorizationDto = {
  id: AUTH_A_ID,
  engagementId: ENG_A_ID,
  authorizationReference: 'SOW-2026-ACTIVE',
  authorizedBy: 'CISO Office',
  validFrom: '2026-12-18T00:00:00Z',
  validUntil: '2026-12-25T00:00:00Z',
  notes: 'Standard business hours only',
  createdAt: '2026-12-17T20:15:00Z',
  updatedAt: '2026-12-17T20:15:00Z',
};

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

function createMockClient(overrides: Partial<EngagementsIpcClient> = {}): EngagementsIpcClient {
  return {
    createEngagement: vi.fn(async () => ({ ok: true as const, data: ENG_A })),
    listEngagements: vi.fn(async () => ({
      ok: true as const,
      data: { items: [ENG_A], total: 1, limit: 25, offset: 0 },
    })),
    getEngagement: vi.fn(async ({ engagementId }) => ({
      ok: true as const,
      data: engagementId === ENG_B_ID ? ENG_B : ENG_A,
    })),
    updateEngagement: vi.fn(async () => ({
      ok: true as const,
      data: { ...ENG_A, status: 'active' as const },
    })),
    createTarget: vi.fn(async () => ({ ok: true as const, data: TARGET_A })),
    listTargets: vi.fn(async ({ engagementId }) => ({
      ok: true as const,
      data: {
        items: engagementId === ENG_A_ID ? [TARGET_A] : [],
        total: engagementId === ENG_A_ID ? 1 : 0,
        limit: 100,
        offset: 0,
      },
    })),
    getTarget: vi.fn(async () => ({ ok: true as const, data: TARGET_A })),
    updateTarget: vi.fn(async () => ({
      ok: true as const,
      data: { ...TARGET_A, name: 'Renamed Portal' },
    })),
    createAuthorization: vi.fn(async () => ({ ok: true as const, data: AUTH_ACTIVE })),
    listAuthorizations: vi.fn(async ({ engagementId }) => ({
      ok: true as const,
      data: {
        items: engagementId === ENG_A_ID ? [AUTH_ACTIVE] : [],
        total: engagementId === ENG_A_ID ? 1 : 0,
        limit: 100,
        offset: 0,
      },
    })),
    updateAuthorization: vi.fn(async () => ({
      ok: true as const,
      data: { ...AUTH_ACTIVE, authorizedBy: 'VP Security' },
    })),
    ...overrides,
  };
}

function renderWorkspace(client: EngagementsIpcClient, initialPath = '/targets') {
  return render(
    <AppThemeProvider>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route
            path="/targets"
            element={<EngagementsTargetsPage client={client} nowMs={FIXED_NOW_MS} />}
          />
          <Route
            path="/targets/:engagementId"
            element={<EngagementsTargetsPage client={client} nowMs={FIXED_NOW_MS} />}
          />
        </Routes>
      </MemoryRouter>
    </AppThemeProvider>,
  );
}

describe('Phase 3A.3 Engagement, Target, and Authorization Management UI', () => {
  describe('Engagements list, creation, validation, and error recovery', () => {
    it('shows loading state then renders persisted engagements and supports status filtering', async () => {
      const deferred = createDeferred<IpcResult<{ items: EngagementDto[]; total: number; limit: number; offset: number }>>();
      const listMock = vi.fn().mockReturnValueOnce(deferred.promise).mockResolvedValueOnce({
        ok: true,
        data: { items: [ENG_B], total: 1, limit: 25, offset: 0 },
      });
      const client = createMockClient({ listEngagements: listMock });

      renderWorkspace(client);

      expect(screen.getByTestId('engagements-loading')).toBeInTheDocument();

      deferred.resolve({
        ok: true,
        data: { items: [ENG_A, ENG_B], total: 2, limit: 25, offset: 0 },
      });

      await waitFor(() => {
        expect(screen.getAllByTestId('engagement-row')).toHaveLength(2);
      });
      expect(screen.getByText('Q4 Staging Web Assessment')).toBeInTheDocument();
      expect(screen.getByText('Internal API Audit')).toBeInTheDocument();

      // Filter by Active status
      const filterGroup = screen.getByRole('group', { name: 'Filter engagements by status' });
      fireEvent.click(within(filterGroup).getByRole('button', { name: 'Active' }));

      await waitFor(() => {
        expect(listMock).toHaveBeenLastCalledWith({ limit: 25, offset: 0, status: 'active' });
      });
    });

    it('renders empty state when no engagements exist', async () => {
      const client = createMockClient({
        listEngagements: vi.fn(async () => ({
          ok: true as const,
          data: { items: [], total: 0, limit: 25, offset: 0 },
        })),
      });

      renderWorkspace(client);

      await waitFor(() => {
        expect(screen.getByTestId('engagements-empty')).toBeInTheDocument();
      });
      expect(screen.getByText('No engagements created yet')).toBeInTheDocument();
    });

    it('creates an engagement and validates empty names and sanitized backend failures', async () => {
      const createMock = vi
        .fn()
        .mockResolvedValueOnce({
          ok: false,
          error: { code: 'invalid_request', message: 'The submitted request parameters are invalid.' },
        })
        .mockResolvedValueOnce({ ok: true, data: ENG_A });

      const client = createMockClient({ createEngagement: createMock });

      renderWorkspace(client);
      await waitFor(() => {
        expect(screen.getAllByTestId('engagement-row')).toHaveLength(1);
      });

      fireEvent.click(screen.getByRole('button', { name: /Create Engagement/i }));
      const dialog = screen.getByRole('dialog');

      // Empty name blocked client-side
      fireEvent.click(within(dialog).getByRole('button', { name: 'Create Engagement' }));
      expect(within(dialog).getByText('Engagement name is required.')).toBeInTheDocument();
      expect(createMock).not.toHaveBeenCalled();

      // Backend validation error displayed cleanly
      fireEvent.change(within(dialog).getByLabelText(/Engagement Name/i), {
        target: { value: 'New Review' },
      });
      fireEvent.change(within(dialog).getByLabelText(/Description/i), {
        target: { value: 'Authorized scope notes' },
      });
      fireEvent.click(within(dialog).getByRole('button', { name: 'Create Engagement' }));

      await waitFor(() => {
        expect(
          within(dialog).getByText('The submitted request parameters are invalid.'),
        ).toBeInTheDocument();
      });

      // Retry succeeds and closes dialog
      fireEvent.click(within(dialog).getByRole('button', { name: 'Create Engagement' }));
      await waitFor(() => {
        expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
      });
      expect(createMock).toHaveBeenLastCalledWith({
        name: 'New Review',
        description: 'Authorized scope notes',
        status: 'draft',
      });
    });

    it('displays backend unavailable error and supports retry recovery', async () => {
      const listMock = vi
        .fn()
        .mockResolvedValueOnce({
          ok: false,
          error: { code: 'backend_unavailable', message: 'Local backend is currently unavailable.' },
        })
        .mockResolvedValueOnce({
          ok: true,
          data: { items: [ENG_A], total: 1, limit: 25, offset: 0 },
        });
      const client = createMockClient({ listEngagements: listMock });

      renderWorkspace(client);

      await waitFor(() => {
        expect(screen.getByTestId('engagements-error')).toBeInTheDocument();
      });
      expect(screen.getByText('Local backend unavailable')).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
      await waitFor(() => {
        expect(screen.getAllByTestId('engagement-row')).toHaveLength(1);
      });
    });
  });

  describe('Engagement detail, metadata updates, and consequential status confirmation', () => {
    it('edits engagement metadata and requires explicit confirmation before archiving', async () => {
      const updateMock = vi.fn(async () => ({
        ok: true as const,
        data: { ...ENG_A, name: 'Q4 Archived Review', status: 'archived' as const },
      }));
      const client = createMockClient({ updateEngagement: updateMock });

      renderWorkspace(client, `/targets/${ENG_A_ID}`);

      await waitFor(() => {
        expect(screen.getByTestId('engagement-metadata-card')).toBeInTheDocument();
      });

      // Start Assessment remains strictly disabled; no delete controls exist
      expect(screen.getByRole('button', { name: /Start Assessment \(Disabled\)/i })).toBeDisabled();
      expect(screen.queryByRole('button', { name: /Delete/i })).not.toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Edit Engagement' }));
      const dialog = screen.getByRole('dialog');

      fireEvent.change(within(dialog).getByLabelText(/Engagement Name/i), {
        target: { value: 'Q4 Archived Review' },
      });

      // Change status to Archived -> Save button disabled until confirmation checkbox is checked
      fireEvent.mouseDown(within(dialog).getByLabelText('Engagement Status'));
      fireEvent.click(screen.getByRole('option', { name: 'Archived' }));

      expect(within(dialog).getByText('Confirm archiving this engagement')).toBeInTheDocument();
      const saveBtn = within(dialog).getByRole('button', { name: 'Save Changes' });
      expect(saveBtn).toBeDisabled();

      fireEvent.click(within(dialog).getByLabelText('I confirm archiving this engagement'));
      expect(saveBtn).toBeEnabled();
      fireEvent.click(saveBtn);

      await waitFor(() => {
        expect(updateMock).toHaveBeenCalledWith({
          engagementId: ENG_A_ID,
          name: 'Q4 Archived Review',
          status: 'archived',
        });
      });
    });
  });

  describe('Target management and strict cross-engagement isolation', () => {
    it('renders targets, supports expandable details, adds targets, displays backend validation errors, and edits metadata only', async () => {
      const createTargetMock = vi
        .fn()
        .mockResolvedValueOnce({
          ok: false,
          error: { code: 'conflict', message: 'The request conflicts with an existing resource.' },
        })
        .mockResolvedValueOnce({
          ok: true,
          data: {
            ...TARGET_A,
            id: '99999999-3333-4444-8555-666666666666',
            name: 'Corp Range',
            targetType: 'cidr' as const,
            value: '192.0.2.0/24',
          },
        });
      const updateTargetMock = vi.fn(async () => ({
        ok: true as const,
        data: { ...TARGET_A, name: 'Staging Portal Renamed' },
      }));

      const client = createMockClient({
        createTarget: createTargetMock,
        updateTarget: updateTargetMock,
      });

      renderWorkspace(client, `/targets/${ENG_A_ID}`);

      await waitFor(() => {
        expect(screen.getByText('Staging Portal')).toBeInTheDocument();
      });
      expect(screen.getByText('Target registration is not authorization to scan')).toBeInTheDocument();

      // Expand target details
      fireEvent.click(screen.getByRole('button', { name: 'Details' }));
      expect(screen.getByText('Primary login endpoint')).toBeInTheDocument();

      // Add a CIDR target -> first hits conflict error, then succeeds
      fireEvent.click(screen.getByRole('button', { name: 'Add Target' }));
      const addDialog = screen.getByRole('dialog');

      fireEvent.change(within(addDialog).getByLabelText(/Target Name/i), {
        target: { value: 'Corp Range' },
      });
      fireEvent.mouseDown(within(addDialog).getByLabelText('Target Type'));
      fireEvent.click(screen.getByRole('option', { name: 'CIDR Range' }));
      fireEvent.change(within(addDialog).getByLabelText(/Target Value/i), {
        target: { value: '192.0.2.0/24' },
      });

      fireEvent.click(within(addDialog).getByRole('button', { name: 'Add Target' }));
      await waitFor(() => {
        expect(
          within(addDialog).getByText('The request conflicts with an existing resource.'),
        ).toBeInTheDocument();
      });

      fireEvent.click(within(addDialog).getByRole('button', { name: 'Add Target' }));
      await waitFor(() => {
        expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
      });
      expect(createTargetMock).toHaveBeenLastCalledWith({
        engagementId: ENG_A_ID,
        name: 'Corp Range',
        targetType: 'cidr',
        value: '192.0.2.0/24',
        description: null,
      });

      // Edit Target metadata: canonical value is immutable/disabled
      fireEvent.click(screen.getByRole('button', { name: 'Edit target Staging Portal' }));
      const editDialog = screen.getByRole('dialog');
      expect(within(editDialog).getByLabelText(/Canonical Value \(Immutable\)/i)).toBeDisabled();

      fireEvent.change(within(editDialog).getByLabelText(/Target Name/i), {
        target: { value: 'Staging Portal Renamed' },
      });
      fireEvent.click(within(editDialog).getByRole('button', { name: 'Save Changes' }));

      await waitFor(() => {
        expect(updateTargetMock).toHaveBeenCalledWith({
          engagementId: ENG_A_ID,
          targetId: TARGET_A_ID,
          name: 'Staging Portal Renamed',
        });
      });
    });

    it('immediately clears previous engagement targets and authorizations when switching engagements', async () => {
      const engBDeferred = createDeferred<IpcResult<EngagementDto>>();
      const targetsBDeferred = createDeferred<
        IpcResult<{ items: TargetDto[]; total: number; limit: number; offset: number }>
      >();
      const authsBDeferred = createDeferred<
        IpcResult<{ items: AuthorizationDto[]; total: number; limit: number; offset: number }>
      >();

      const client = createMockClient({
        getEngagement: vi.fn(({ engagementId }) =>
          engagementId === ENG_A_ID
            ? Promise.resolve({ ok: true as const, data: ENG_A })
            : engBDeferred.promise,
        ),
        listTargets: vi.fn(({ engagementId }) =>
          engagementId === ENG_A_ID
            ? Promise.resolve({
                ok: true as const,
                data: { items: [TARGET_A], total: 1, limit: 100, offset: 0 },
              })
            : targetsBDeferred.promise,
        ),
        listAuthorizations: vi.fn(({ engagementId }) =>
          engagementId === ENG_A_ID
            ? Promise.resolve({
                ok: true as const,
                data: { items: [AUTH_ACTIVE], total: 1, limit: 100, offset: 0 },
              })
            : authsBDeferred.promise,
        ),
      });

      function SwitcherWrapper() {
        const navigate = useNavigate();
        return (
          <>
            <button type="button" onClick={() => navigate(`/targets/${ENG_B_ID}`)}>
              Switch to B
            </button>
            <Routes>
              <Route
                path="/targets/:engagementId"
                element={<EngagementsTargetsPage client={client} nowMs={FIXED_NOW_MS} />}
              />
            </Routes>
          </>
        );
      }

      render(
        <AppThemeProvider>
          <MemoryRouter initialEntries={[`/targets/${ENG_A_ID}`]}>
            <SwitcherWrapper />
          </MemoryRouter>
        </AppThemeProvider>,
      );

      await waitFor(() => {
        expect(screen.getByText('Staging Portal')).toBeInTheDocument();
        expect(screen.getByText('SOW-2026-ACTIVE')).toBeInTheDocument();
      });

      // Switch to Engagement B while B's IPC calls are still pending
      fireEvent.click(screen.getByRole('button', { name: 'Switch to B' }));

      // Engagement A's target and authorization must disappear immediately
      expect(screen.queryByText('Staging Portal')).not.toBeInTheDocument();
      expect(screen.queryByText('SOW-2026-ACTIVE')).not.toBeInTheDocument();
      expect(screen.getByTestId('engagement-detail-loading')).toBeInTheDocument();

      // Resolve Engagement B (empty targets & auths)
      engBDeferred.resolve({ ok: true, data: ENG_B });
      targetsBDeferred.resolve({
        ok: true,
        data: { items: [], total: 0, limit: 100, offset: 0 },
      });
      authsBDeferred.resolve({
        ok: true,
        data: { items: [], total: 0, limit: 100, offset: 0 },
      });

      await waitFor(() => {
        expect(screen.getByRole('heading', { level: 1, name: 'Internal API Audit' })).toBeInTheDocument();
      });
      expect(screen.getByTestId('targets-empty')).toBeInTheDocument();
      expect(screen.getByTestId('authorizations-empty')).toBeInTheDocument();
      expect(screen.queryByText('Staging Portal')).not.toBeInTheDocument();
    });
  });

  describe('Authorization record management and date classification', () => {
    it('classifies within-window, upcoming, expired, unscheduled, and invalid dates safely', () => {
      expect(
        classifyAuthorizationValidity(
          '2026-12-18T00:00:00Z',
          '2026-12-25T00:00:00Z',
          FIXED_NOW_MS,
        ).kind,
      ).toBe('within_window');

      expect(
        classifyAuthorizationValidity(
          '2026-12-22T00:00:00Z',
          '2026-12-25T00:00:00Z',
          FIXED_NOW_MS,
        ).kind,
      ).toBe('upcoming');

      expect(
        classifyAuthorizationValidity(
          '2026-12-01T00:00:00Z',
          '2026-12-19T00:00:00Z',
          FIXED_NOW_MS,
        ).kind,
      ).toBe('expired');

      expect(classifyAuthorizationValidity(null, null, FIXED_NOW_MS).kind).toBe('unscheduled');
      expect(classifyAuthorizationValidity('not-a-date', null, FIXED_NOW_MS).kind).toBe('invalid');
      expect(
        classifyAuthorizationValidity(
          '2026-12-25T00:00:00Z',
          '2026-12-18T00:00:00Z',
          FIXED_NOW_MS,
        ).kind,
      ).toBe('invalid');
    });

    it('renders expired, upcoming, valid, and malformed date states and creates/updates authorization records', async () => {
      const authUpcoming: AuthorizationDto = {
        ...AUTH_ACTIVE,
        id: '44444444-4444-4555-8666-777777777777',
        authorizationReference: 'SOW-2026-UPCOMING',
        validFrom: '2026-12-22T00:00:00Z',
        validUntil: '2026-12-28T00:00:00Z',
      };
      const authExpired: AuthorizationDto = {
        ...AUTH_ACTIVE,
        id: '55555555-4444-4555-8666-777777777777',
        authorizationReference: 'SOW-2026-EXPIRED',
        validFrom: '2026-12-01T00:00:00Z',
        validUntil: '2026-12-15T00:00:00Z',
      };
      const authInvalidDate: AuthorizationDto = {
        ...AUTH_ACTIVE,
        id: '66666666-4444-4555-8666-777777777777',
        authorizationReference: 'SOW-2026-BADDATE',
        validFrom: 'corrupt-timestamp',
        validUntil: null,
      };

      const createAuthMock = vi.fn(async () => ({ ok: true as const, data: AUTH_ACTIVE }));
      const updateAuthMock = vi.fn(async () => ({
        ok: true as const,
        data: { ...AUTH_ACTIVE, authorizedBy: 'VP Security' },
      }));

      const client = createMockClient({
        listAuthorizations: vi.fn(async () => ({
          ok: true as const,
          data: {
            items: [AUTH_ACTIVE, authUpcoming, authExpired, authInvalidDate],
            total: 4,
            limit: 100,
            offset: 0,
          },
        })),
        createAuthorization: createAuthMock,
        updateAuthorization: updateAuthMock,
      });

      renderWorkspace(client, `/targets/${ENG_A_ID}`);

      await waitFor(() => {
        expect(screen.getAllByTestId('authorization-row')).toHaveLength(4);
      });

      expect(screen.getByText('Within Recorded Window')).toBeInTheDocument();
      expect(screen.getByText('Not Yet Valid')).toBeInTheDocument();
      expect(screen.getByText('Expired')).toBeInTheDocument();
      expect(screen.getByText('Invalid Dates')).toBeInTheDocument();
      expect(
        screen.getByText(/Documentation only — execution policy engine not yet active/i),
      ).toBeInTheDocument();

      // Create authorization with invalid date order rejected client-side, then valid submitted
      fireEvent.click(screen.getByRole('button', { name: 'Record Authorization' }));
      const addDialog = screen.getByRole('dialog');
      fireEvent.change(within(addDialog).getByLabelText('Authorization Reference'), {
        target: { value: 'SOW-2026-NEW' },
      });
      fireEvent.change(within(addDialog).getByLabelText('Authorized By'), {
        target: { value: 'Security Director' },
      });
      fireEvent.change(within(addDialog).getByLabelText('Valid From (UTC)'), {
        target: { value: '2026-12-25T09:00' },
      });
      fireEvent.change(within(addDialog).getByLabelText('Valid Until (UTC)'), {
        target: { value: '2026-12-20T09:00' },
      });
      fireEvent.click(within(addDialog).getByRole('button', { name: 'Save Authorization' }));
      expect(
        within(addDialog).getByText('Valid Until must be strictly later than Valid From.'),
      ).toBeInTheDocument();
      expect(createAuthMock).not.toHaveBeenCalled();

      fireEvent.change(within(addDialog).getByLabelText('Valid Until (UTC)'), {
        target: { value: '2026-12-30T17:00' },
      });
      fireEvent.click(within(addDialog).getByRole('button', { name: 'Save Authorization' }));
      await waitFor(() => {
        expect(createAuthMock).toHaveBeenCalledWith({
          engagementId: ENG_A_ID,
          authorizationReference: 'SOW-2026-NEW',
          authorizedBy: 'Security Director',
          validFrom: '2026-12-25T09:00:00.000Z',
          validUntil: '2026-12-30T17:00:00.000Z',
          notes: null,
        });
        expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
      });

      // Edit existing authorization
      fireEvent.click(screen.getByRole('button', { name: 'Edit authorization SOW-2026-ACTIVE' }));
      const editDialog = screen.getByRole('dialog');
      fireEvent.change(within(editDialog).getByLabelText('Authorized By'), {
        target: { value: 'VP Security' },
      });
      fireEvent.click(within(editDialog).getByRole('button', { name: 'Save Changes' }));
      await waitFor(() => {
        expect(updateAuthMock).toHaveBeenCalledWith({
          engagementId: ENG_A_ID,
          authorizationId: AUTH_A_ID,
          authorizedBy: 'VP Security',
        });
      });
    });
  });
});
