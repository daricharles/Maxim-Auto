import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  classifyAttestation,
  HostnameAttestationsSection,
  HOSTNAME_SCOPE_NOTICE,
} from '../components/engagements/HostnameAttestationsSection';
import {
  parseHostnameAttestationDto,
  parseHostnameAttestationListResponse,
  tauriHostnameAttestationIpcClient,
  type HostnameAttestationIpcClient,
  type IpcResult,
} from '../lib/engagementsIpc';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type { HostnameAttestationDto } from '../types/ipc';

const invokeMock = vi.hoisted(() => vi.fn());
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

const ENG = '11111111-2222-4333-8444-555555555555';
const OTHER_ENG = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const ATT = '33333333-4444-4555-8666-777777777777';
const NOW = Date.parse('2026-12-28T12:00:00Z');

const RECORD: HostnameAttestationDto = {
  id: ATT,
  engagementId: ENG,
  pinnedIp: '203.0.113.10',
  hostnames: ['app.lab.test', 'www.lab.test'],
  evidence: 'Change ticket 4711',
  attestedBy: 'owner',
  validFrom: '2026-12-27T00:00:00Z',
  validUntil: '2026-12-30T00:00:00Z',
  contentHash: 'c'.repeat(64),
  revokedAt: null,
  createdAt: '2026-12-27T00:00:00Z',
  notice: HOSTNAME_SCOPE_NOTICE,
};

const ok = <T,>(data: T): IpcResult<T> => ({ ok: true, data });

function fakeClient(
  items: HostnameAttestationDto[] = [],
  overrides: Partial<HostnameAttestationIpcClient> = {},
): HostnameAttestationIpcClient {
  return {
    listHostnameAttestations: vi
      .fn()
      .mockResolvedValue(ok({ items, total: items.length, limit: 100, offset: 0 })),
    createHostnameAttestation: vi.fn().mockResolvedValue(ok(RECORD)),
    revokeHostnameAttestation: vi
      .fn()
      .mockResolvedValue(ok({ ...RECORD, revokedAt: '2026-12-28T12:00:00Z' })),
    ...overrides,
  };
}

function mount(client: HostnameAttestationIpcClient) {
  return render(
    <AppThemeProvider>
      <HostnameAttestationsSection engagementId={ENG} client={client} nowMs={NOW} />
    </AppThemeProvider>,
  );
}

afterEach(() => {
  cleanup();
  invokeMock.mockReset();
});

describe('hostname attestation state', () => {
  it('classifies with an exclusive end and a final revocation', () => {
    expect(classifyAttestation(RECORD, NOW)).toBe('active');
    expect(classifyAttestation(RECORD, Date.parse(RECORD.validUntil))).toBe('expired');
    expect(classifyAttestation(RECORD, Date.parse(RECORD.validFrom) - 1)).toBe('not_yet_valid');
    expect(classifyAttestation({ ...RECORD, revokedAt: '2026-12-28T00:00:00Z' }, NOW)).toBe(
      'revoked',
    );
  });
});

describe('hostname attestation IPC parsing and client', () => {
  it('accepts a well-formed record and rejects extra keys, bad ids and other engagements', () => {
    expect(parseHostnameAttestationDto(RECORD, ENG)).toEqual(RECORD);
    expect(parseHostnameAttestationDto({ ...RECORD, extra: 1 })).toBeNull();
    expect(parseHostnameAttestationDto({ ...RECORD, id: 'nope' })).toBeNull();
    expect(parseHostnameAttestationDto({ ...RECORD, hostnames: [] })).toBeNull();
    expect(parseHostnameAttestationDto(RECORD, OTHER_ENG)).toBeNull();
    const list = { items: [RECORD], total: 1, limit: 100, offset: 0 };
    expect(parseHostnameAttestationListResponse(list, ENG)?.items).toHaveLength(1);
    expect(parseHostnameAttestationListResponse({ ...list, total: 0 }, ENG)).toBeNull();
  });

  it('invokes only the three attestation commands with validated payloads', async () => {
    invokeMock.mockResolvedValueOnce(RECORD);
    const created = await tauriHostnameAttestationIpcClient.createHostnameAttestation({
      engagementId: ENG,
      pinnedIp: ' 203.0.113.10 ',
      hostnames: [' app.lab.test '],
      evidence: ' ticket ',
      attestedBy: ' owner ',
      validUntil: '2026-12-30T00:00:00.000Z',
    });
    expect(created.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('create_hostname_attestation', {
      request: {
        engagementId: ENG,
        pinnedIp: '203.0.113.10',
        hostnames: ['app.lab.test'],
        evidence: 'ticket',
        attestedBy: 'owner',
        validUntil: '2026-12-30T00:00:00.000Z',
      },
    });
    invokeMock.mockResolvedValueOnce({ ...RECORD, revokedAt: '2026-12-28T12:00:00Z' });
    const revoked = await tauriHostnameAttestationIpcClient.revokeHostnameAttestation({
      engagementId: ENG,
      attestationId: ATT,
    });
    expect(revoked.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('revoke_hostname_attestation', {
      request: { engagementId: ENG, attestationId: ATT },
    });
    invokeMock.mockResolvedValueOnce({ items: [RECORD], total: 1, limit: 100, offset: 0 });
    const listed = await tauriHostnameAttestationIpcClient.listHostnameAttestations({
      engagementId: ENG,
      limit: 100,
      offset: 0,
    });
    expect(listed.ok).toBe(true);
    expect(invokeMock).toHaveBeenLastCalledWith('list_hostname_attestations', {
      request: { engagementId: ENG, limit: 100, offset: 0 },
    });
  });

  it('refuses invalid requests before invoking and flags malformed responses', async () => {
    const bad = await tauriHostnameAttestationIpcClient.createHostnameAttestation({
      engagementId: ENG,
      pinnedIp: '203.0.113.10',
      hostnames: [],
      evidence: 'x',
      attestedBy: 'o',
      validUntil: '2026-12-30T00:00:00.000Z',
    });
    expect(bad.ok).toBe(false);
    expect(invokeMock).not.toHaveBeenCalled();
    invokeMock.mockResolvedValueOnce({ unexpected: true });
    const malformed = await tauriHostnameAttestationIpcClient.revokeHostnameAttestation({
      engagementId: ENG,
      attestationId: ATT,
    });
    expect(malformed.ok).toBe(false);
  });
});

describe('HostnameAttestationsSection', () => {
  it('always shows the not-enforced wording, and an empty state with no records', async () => {
    mount(fakeClient([]));
    expect(screen.getByTestId('hostname-scope-notice')).toHaveTextContent(HOSTNAME_SCOPE_NOTICE);
    expect(screen.getByTestId('hostname-attestations-loading')).toBeInTheDocument();
    expect(await screen.findByTestId('hostname-attestations-empty')).toBeInTheDocument();
  });

  it('lists records with their state as text, not colour alone', async () => {
    mount(fakeClient([RECORD]));
    const row = await screen.findByTestId('hostname-attestation-row');
    expect(row).toHaveTextContent('203.0.113.10');
    expect(row).toHaveTextContent('app.lab.test, www.lab.test');
    expect(row).toHaveTextContent('Active');
  });

  it('shows an error with retry when loading fails', async () => {
    const listHostnameAttestations = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        error: { code: 'backend_unavailable', message: 'down' },
      })
      .mockResolvedValueOnce(ok({ items: [], total: 0, limit: 100, offset: 0 }));
    mount(fakeClient([], { listHostnameAttestations }));
    expect(await screen.findByTestId('hostname-attestations-error')).toHaveTextContent('down');
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByTestId('hostname-attestations-empty')).toBeInTheDocument();
  });

  it('validates the form locally and submits a normalised request', async () => {
    const client = fakeClient([]);
    mount(client);
    await screen.findByTestId('hostname-attestations-empty');
    fireEvent.click(screen.getByRole('button', { name: /Add Attestation/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Record Attestation' }));
    expect(await screen.findByText('A pinned IPv4 address is required.')).toBeInTheDocument();
    expect(client.createHostnameAttestation).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText('Pinned IPv4 address'), {
      target: { value: '203.0.113.10' },
    });
    fireEvent.change(screen.getByLabelText('Hostnames served by this IP'), {
      target: { value: 'app.lab.test, www.lab.test' },
    });
    fireEvent.change(screen.getByLabelText('Evidence'), { target: { value: 'ticket' } });
    fireEvent.change(screen.getByLabelText('Attested by'), { target: { value: 'owner' } });
    fireEvent.change(screen.getByLabelText('Valid Until (UTC)'), {
      target: { value: '2999-01-01T00:00' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Record Attestation' }));
    await waitFor(() => expect(client.createHostnameAttestation).toHaveBeenCalledTimes(1));
    expect(client.createHostnameAttestation).toHaveBeenCalledWith(
      expect.objectContaining({
        engagementId: ENG,
        pinnedIp: '203.0.113.10',
        hostnames: ['app.lab.test', 'www.lab.test'],
        validUntil: '2999-01-01T00:00:00.000Z',
      }),
    );
  });

  it('rejects an expiry in the past', async () => {
    const client = fakeClient([]);
    mount(client);
    await screen.findByTestId('hostname-attestations-empty');
    fireEvent.click(screen.getByRole('button', { name: /Add Attestation/ }));
    fireEvent.change(screen.getByLabelText('Pinned IPv4 address'), { target: { value: '1.2.3.4' } });
    fireEvent.change(screen.getByLabelText('Hostnames served by this IP'), {
      target: { value: 'a.lab.test' },
    });
    fireEvent.change(screen.getByLabelText('Evidence'), { target: { value: 'e' } });
    fireEvent.change(screen.getByLabelText('Attested by'), { target: { value: 'o' } });
    fireEvent.change(screen.getByLabelText('Valid Until (UTC)'), {
      target: { value: '2001-01-01T00:00' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Record Attestation' }));
    expect(await screen.findByText('The expiry must be in the future.')).toBeInTheDocument();
    expect(client.createHostnameAttestation).not.toHaveBeenCalled();
  });

  it('shows the backend refusal in the form and keeps it open', async () => {
    const createHostnameAttestation = vi.fn().mockResolvedValue({
      ok: false,
      error: { code: 'invalid_request', message: 'Hostname must not be an IP literal' },
    });
    mount(fakeClient([], { createHostnameAttestation }));
    await screen.findByTestId('hostname-attestations-empty');
    fireEvent.click(screen.getByRole('button', { name: /Add Attestation/ }));
    fireEvent.change(screen.getByLabelText('Pinned IPv4 address'), { target: { value: '1.2.3.4' } });
    fireEvent.change(screen.getByLabelText('Hostnames served by this IP'), {
      target: { value: '1.2.3.4' },
    });
    fireEvent.change(screen.getByLabelText('Evidence'), { target: { value: 'e' } });
    fireEvent.change(screen.getByLabelText('Attested by'), { target: { value: 'o' } });
    fireEvent.change(screen.getByLabelText('Valid Until (UTC)'), {
      target: { value: '2999-01-01T00:00' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Record Attestation' }));
    expect(await screen.findByText('Hostname must not be an IP literal')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Record Attestation' })).toBeInTheDocument();
  });

  it('confirms before revoking, warns it is final, and reloads', async () => {
    const client = fakeClient([RECORD]);
    mount(client);
    fireEvent.click(await screen.findByRole('button', { name: /Revoke attestation for 203/ }));
    expect(screen.getByText(/Revocation is final and cannot be undone/)).toBeInTheDocument();
    expect(client.revokeHostnameAttestation).not.toHaveBeenCalled();
    fireEvent.click(screen.getAllByRole('button', { name: 'Revoke' }).at(-1) as HTMLElement);
    await waitFor(() =>
      expect(client.revokeHostnameAttestation).toHaveBeenCalledWith({
        engagementId: ENG,
        attestationId: ATT,
      }),
    );
    await waitFor(() => expect(client.listHostnameAttestations).toHaveBeenCalledTimes(2));
  });

  it('disables revoke for a revoked record', async () => {
    mount(fakeClient([{ ...RECORD, revokedAt: '2026-12-28T00:00:00Z' }]));
    const button = await screen.findByRole('button', { name: /Revoke attestation for 203/ });
    expect(button).toBeDisabled();
    expect(screen.getByTestId('hostname-attestation-row')).toHaveTextContent('Revoked');
  });
});
