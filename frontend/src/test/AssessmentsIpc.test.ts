import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AssessmentIpcError,
  cancelAssessment,
  createAssessment,
  deleteAssessment,
  getAssessment,
  listAssessments,
} from '../lib/assessmentsIpc';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

const ENG_ID = '11111111-2222-4333-8444-555555555555';
const TGT_ID = '22222222-3333-4444-8555-666666666666';
const SNAP_ID = '33333333-4444-4555-8666-777777777777';
const ASSESS_ID = '44444444-5555-4666-8777-888888888888';

const SAMPLE_DTO = {
  id: ASSESS_ID,
  engagementId: ENG_ID,
  targetId: TGT_ID,
  name: 'API Surface Check',
  description: 'Initial check',
  status: 'policy_verified',
  checkpointAOutcome: 'allow',
  checkpointAReasonCodes: ['SCOPE_MATCHED_OFFLINE', 'CHECKPOINT_EXECUTION_DISABLED'],
  checkpointASnapshotId: SNAP_ID,
  allowsExecution: false,
  cancelledAt: null,
  cancellationReason: null,
  createdAt: '2026-12-20T12:00:00+00:00',
  updatedAt: '2026-12-20T12:00:00+00:00',
};

describe('assessmentsIpc', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('invokes create_assessment with validated camelCase payload and enforces allowsExecution=false', async () => {
    invokeMock.mockResolvedValueOnce(SAMPLE_DTO);
    const res = await createAssessment({
      engagementId: ENG_ID,
      targetId: TGT_ID,
      name: '  API Surface Check  ',
      description: 'Initial check',
    });
    expect(invokeMock).toHaveBeenCalledWith('create_assessment', {
      request: {
        engagementId: ENG_ID,
        targetId: TGT_ID,
        name: 'API Surface Check',
        description: 'Initial check',
      },
    });
    expect(res.allowsExecution).toBe(false);
    expect(res.status).toBe('policy_verified');
  });

  it('rejects invalid UUIDs, blank names/reasons, and out-of-bounds pagination before invoke', async () => {
    await expect(
      createAssessment({ engagementId: 'bad', targetId: TGT_ID, name: 'Valid' }),
    ).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(
      createAssessment({ engagementId: ENG_ID, targetId: TGT_ID, name: '   ' }),
    ).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(
      listAssessments({ engagementId: ENG_ID, limit: 101 }),
    ).rejects.toMatchObject({ code: 'invalid_request' });
    await expect(
      cancelAssessment({ assessmentId: ASSESS_ID, reason: '   ' }),
    ).rejects.toMatchObject({ code: 'invalid_request' });
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('invokes list_assessments, get_assessment, and cancel_assessment cleanly', async () => {
    invokeMock.mockResolvedValueOnce({
      items: [SAMPLE_DTO],
      total: 1,
      limit: 25,
      offset: 0,
    });
    const list = await listAssessments({
      engagementId: ENG_ID,
      limit: 25,
      offset: 0,
      status: 'policy_verified',
    });
    expect(list.total).toBe(1);
    expect(list.items[0]?.allowsExecution).toBe(false);

    invokeMock.mockResolvedValueOnce(SAMPLE_DTO);
    const got = await getAssessment({ assessmentId: ASSESS_ID });
    expect(got.id).toBe(ASSESS_ID);

    invokeMock.mockResolvedValueOnce({
      ...SAMPLE_DTO,
      status: 'cancelled',
      cancelledAt: '2026-12-20T12:05:00+00:00',
      cancellationReason: 'Done',
    });
    const cancelled = await cancelAssessment({ assessmentId: ASSESS_ID, reason: 'Done' });
    expect(cancelled.status).toBe('cancelled');
    expect(cancelled.allowsExecution).toBe(false);
  });

  it('rejects allowsExecution=true, unknown statuses, and maps IpcError cleanly', async () => {
    invokeMock.mockResolvedValueOnce({ ...SAMPLE_DTO, allowsExecution: true });
    await expect(getAssessment({ assessmentId: ASSESS_ID })).rejects.toBeInstanceOf(
      AssessmentIpcError,
    );

    invokeMock.mockResolvedValueOnce({ ...SAMPLE_DTO, status: 'running' });
    await expect(getAssessment({ assessmentId: ASSESS_ID })).rejects.toMatchObject({
      code: 'invalid_backend_response',
    });

    invokeMock.mockRejectedValueOnce({ code: 'conflict', message: 'Already cancelled.' });
    await expect(
      cancelAssessment({ assessmentId: ASSESS_ID, reason: 'Retry' }),
    ).rejects.toMatchObject({ code: 'conflict', message: 'Already cancelled.' });
  });

  it('validates and invokes delete_assessment and propagates conflict/not_found errors', async () => {
    await expect(deleteAssessment({ assessmentId: 'not-a-uuid' })).rejects.toMatchObject({
      code: 'invalid_request',
    });
    expect(invokeMock).not.toHaveBeenCalled();

    invokeMock.mockResolvedValueOnce(undefined);
    await deleteAssessment({ assessmentId: ASSESS_ID });
    expect(invokeMock).toHaveBeenCalledWith('delete_assessment', {
      request: { assessmentId: ASSESS_ID },
    });

    invokeMock.mockRejectedValueOnce({
      code: 'conflict',
      message: 'Assessment cannot be deleted while execution is running.',
    });
    await expect(deleteAssessment({ assessmentId: ASSESS_ID })).rejects.toMatchObject({
      code: 'conflict',
      message: 'Assessment cannot be deleted while execution is running.',
    });
  });
});
