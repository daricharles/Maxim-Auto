import { beforeEach, describe, expect, it, vi } from 'vitest';

const { invokeMock } = vi.hoisted(() => ({
  invokeMock: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({
  invoke: invokeMock,
}));

import {
  parseAuthorizationDto,
  parseEngagementDto,
  parseEngagementListResponse,
  parseTargetDto,
  parseTargetListResponse,
  tauriEngagementsIpcClient,
} from '../lib/backendIpc';

const ENG_ID = '11111111-2222-4333-8444-555555555555';
const OTHER_ENG_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const TARGET_ID = '22222222-3333-4444-8555-666666666666';
const AUTH_ID = '33333333-4444-4555-8666-777777777777';

const VALID_ENGAGEMENT = {
  id: ENG_ID,
  name: 'Q4 Web Assessment',
  description: 'Authorized staging scope',
  status: 'draft',
  createdAt: '2026-12-17T21:00:00Z',
  updatedAt: '2026-12-17T21:00:00Z',
};

const VALID_TARGET = {
  id: TARGET_ID,
  engagementId: ENG_ID,
  name: 'Staging Portal',
  targetType: 'url',
  value: 'https://staging.example.com/',
  description: null,
  createdAt: '2026-12-17T21:00:00Z',
  updatedAt: '2026-12-17T21:00:00Z',
};

const VALID_AUTH = {
  id: AUTH_ID,
  engagementId: ENG_ID,
  authorizationReference: 'SOW-2026-001',
  authorizedBy: 'CISO Office',
  validFrom: '2026-12-18T00:00:00Z',
  validUntil: '2026-12-25T00:00:00Z',
  notes: 'Approved window',
  createdAt: '2026-12-17T21:00:00Z',
  updatedAt: '2026-12-17T21:00:00Z',
};

describe('Phase 3A.2 Engagements, Targets, and Authorizations Frontend IPC', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('invokes all 11 Tauri commands with exact command names and parameter serialization', async () => {
    // 1. create_engagement
    invokeMock.mockResolvedValueOnce(VALID_ENGAGEMENT);
    const createdEng = await tauriEngagementsIpcClient.createEngagement({
      name: 'Q4 Web Assessment',
      description: 'Authorized staging scope',
      status: 'draft',
    });
    expect(createdEng).toEqual({ ok: true, data: VALID_ENGAGEMENT });
    expect(invokeMock).toHaveBeenLastCalledWith('create_engagement', {
      request: {
        name: 'Q4 Web Assessment',
        description: 'Authorized staging scope',
        status: 'draft',
      },
    });

    // 2. list_engagements
    invokeMock.mockResolvedValueOnce({
      items: [VALID_ENGAGEMENT],
      total: 1,
      limit: 20,
      offset: 0,
    });
    const listedEngs = await tauriEngagementsIpcClient.listEngagements({
      limit: 20,
      offset: 0,
      status: 'draft',
    });
    expect(listedEngs.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('list_engagements', {
      request: { limit: 20, offset: 0, status: 'draft' },
    });

    // 3. get_engagement
    invokeMock.mockResolvedValueOnce(VALID_ENGAGEMENT);
    const fetchedEng = await tauriEngagementsIpcClient.getEngagement({ engagementId: ENG_ID });
    expect(fetchedEng).toEqual({ ok: true, data: VALID_ENGAGEMENT });
    expect(invokeMock).toHaveBeenLastCalledWith('get_engagement', {
      request: { engagementId: ENG_ID },
    });

    // 4. update_engagement (explicit null clears description; status omitted)
    invokeMock.mockResolvedValueOnce({ ...VALID_ENGAGEMENT, description: null, name: 'Updated' });
    const updatedEng = await tauriEngagementsIpcClient.updateEngagement({
      engagementId: ENG_ID,
      name: 'Updated',
      description: null,
    });
    expect(updatedEng.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('update_engagement', {
      request: { engagementId: ENG_ID, name: 'Updated', description: null },
    });

    // 5. create_target
    invokeMock.mockResolvedValueOnce(VALID_TARGET);
    const createdTarget = await tauriEngagementsIpcClient.createTarget({
      engagementId: ENG_ID,
      name: 'Staging Portal',
      targetType: 'url',
      value: 'https://staging.example.com/',
    });
    expect(createdTarget).toEqual({ ok: true, data: VALID_TARGET });
    expect(invokeMock).toHaveBeenLastCalledWith('create_target', {
      request: {
        engagementId: ENG_ID,
        name: 'Staging Portal',
        targetType: 'url',
        value: 'https://staging.example.com/',
      },
    });

    // 6. list_targets
    invokeMock.mockResolvedValueOnce({
      items: [VALID_TARGET],
      total: 1,
      limit: 50,
      offset: 0,
    });
    const listedTargets = await tauriEngagementsIpcClient.listTargets({ engagementId: ENG_ID });
    expect(listedTargets.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('list_targets', {
      request: { engagementId: ENG_ID, limit: 50, offset: 0 },
    });

    // 7. get_target
    invokeMock.mockResolvedValueOnce(VALID_TARGET);
    const fetchedTarget = await tauriEngagementsIpcClient.getTarget({
      engagementId: ENG_ID,
      targetId: TARGET_ID,
    });
    expect(fetchedTarget).toEqual({ ok: true, data: VALID_TARGET });
    expect(invokeMock).toHaveBeenLastCalledWith('get_target', {
      request: { engagementId: ENG_ID, targetId: TARGET_ID },
    });

    // 8. update_target
    invokeMock.mockResolvedValueOnce({ ...VALID_TARGET, name: 'Renamed Portal' });
    const updatedTarget = await tauriEngagementsIpcClient.updateTarget({
      engagementId: ENG_ID,
      targetId: TARGET_ID,
      name: 'Renamed Portal',
    });
    expect(updatedTarget.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('update_target', {
      request: { engagementId: ENG_ID, targetId: TARGET_ID, name: 'Renamed Portal' },
    });

    // 9. create_authorization
    invokeMock.mockResolvedValueOnce(VALID_AUTH);
    const createdAuth = await tauriEngagementsIpcClient.createAuthorization({
      engagementId: ENG_ID,
      authorizationReference: 'SOW-2026-001',
      authorizedBy: 'CISO Office',
    });
    expect(createdAuth).toEqual({ ok: true, data: VALID_AUTH });
    expect(invokeMock).toHaveBeenLastCalledWith('create_authorization', {
      request: {
        engagementId: ENG_ID,
        authorizationReference: 'SOW-2026-001',
        authorizedBy: 'CISO Office',
      },
    });

    // 10. list_authorizations
    invokeMock.mockResolvedValueOnce({
      items: [VALID_AUTH],
      total: 1,
      limit: 10,
      offset: 0,
    });
    const listedAuths = await tauriEngagementsIpcClient.listAuthorizations({
      engagementId: ENG_ID,
      limit: 10,
      offset: 0,
    });
    expect(listedAuths.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('list_authorizations', {
      request: { engagementId: ENG_ID, limit: 10, offset: 0 },
    });

    // 11. update_authorization (explicit null clearing)
    invokeMock.mockResolvedValueOnce({ ...VALID_AUTH, notes: null });
    const updatedAuth = await tauriEngagementsIpcClient.updateAuthorization({
      engagementId: ENG_ID,
      authorizationId: AUTH_ID,
      notes: null,
    });
    expect(updatedAuth.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('update_authorization', {
      request: { engagementId: ENG_ID, authorizationId: AUTH_ID, notes: null },
    });
  });

  it('rejects malformed UUIDs, invalid pagination, and empty updates without calling invoke', async () => {
    const badUuid = await tauriEngagementsIpcClient.getEngagement({
      engagementId: '../health',
    });
    expect(badUuid.ok).toBe(false);
    if (!badUuid.ok) {
      expect(badUuid.error.code).toBe('invalid_request');
    }

    const badPage = await tauriEngagementsIpcClient.listEngagements({ limit: 101, offset: 0 });
    expect(badPage.ok).toBe(false);
    if (!badPage.ok) {
      expect(badPage.error.code).toBe('invalid_request');
    }

    const emptyUpdate = await tauriEngagementsIpcClient.updateTarget({
      engagementId: ENG_ID,
      targetId: TARGET_ID,
    });
    expect(emptyUpdate.ok).toBe(false);
    if (!emptyUpdate.ok) {
      expect(emptyUpdate.error.code).toBe('invalid_request');
    }

    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('rejects malformed, incomplete, unexpected-key, and mismatched-owner responses at runtime', async () => {
    expect(parseEngagementDto(null)).toBeNull();
    expect(parseEngagementDto({ ...VALID_ENGAGEMENT, extraField: true })).toBeNull();
    expect(parseEngagementDto({ ...VALID_ENGAGEMENT, status: 'running' })).toBeNull();
    expect(parseEngagementDto({ ...VALID_ENGAGEMENT, id: 'not-a-uuid' })).toBeNull();

    expect(
      parseEngagementListResponse({
        items: [VALID_ENGAGEMENT],
        total: 0, // items.length > total invariant broken
        limit: 50,
        offset: 0,
      }),
    ).toBeNull();

    expect(parseTargetDto({ ...VALID_TARGET, targetType: 'local_path' })).toBeNull();
    expect(parseTargetDto({ ...VALID_TARGET, engagementId: OTHER_ENG_ID }, ENG_ID)).toBeNull();
    expect(
      parseTargetListResponse(
        { items: [VALID_TARGET], total: 1, limit: 10, offset: 0, leaked: 'x' },
        ENG_ID,
      ),
    ).toBeNull();

    expect(
      parseAuthorizationDto({ ...VALID_AUTH, engagementId: OTHER_ENG_ID }, ENG_ID),
    ).toBeNull();

    // Wrapper converts malformed IPC payload into sanitized invalid_backend_response
    invokeMock.mockResolvedValueOnce({ ...VALID_ENGAGEMENT, internalToken: 'secret' });
    const res = await tauriEngagementsIpcClient.getEngagement({ engagementId: ENG_ID });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('invalid_backend_response');
      expect(res.error.message).not.toContain('secret');
    }
  });

  it('preserves recognized sanitized IpcErrors and sanitizes raw unexpected rejections', async () => {
    invokeMock.mockRejectedValueOnce({
      code: 'conflict',
      message: 'The request conflicts with an existing resource.',
    });
    const conflictRes = await tauriEngagementsIpcClient.createTarget({
      engagementId: ENG_ID,
      name: 'Duplicate',
      targetType: 'ip',
      value: '192.0.2.1',
    });
    expect(conflictRes).toEqual({
      ok: false,
      error: {
        code: 'conflict',
        message: 'The request conflicts with an existing resource.',
      },
    });

    invokeMock.mockRejectedValueOnce({
      code: 'not_found',
      message: 'The requested resource was not found.',
    });
    const notFoundRes = await tauriEngagementsIpcClient.getEngagement({ engagementId: ENG_ID });
    expect(notFoundRes).toEqual({
      ok: false,
      error: {
        code: 'not_found',
        message: 'The requested resource was not found.',
      },
    });

    // Raw JS error containing sensitive details must be scrubbed completely
    invokeMock.mockRejectedValueOnce(new Error('Bearer super-secret-token-value failed'));
    const rawErrRes = await tauriEngagementsIpcClient.listEngagements();
    expect(rawErrRes.ok).toBe(false);
    if (!rawErrRes.ok) {
      expect(rawErrRes.error.code).toBe('backend_unavailable');
      expect(rawErrRes.error.message).not.toContain('super-secret-token-value');
    }
  });
});
