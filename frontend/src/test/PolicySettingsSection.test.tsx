import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PolicySettingsSection } from '../components/engagements/PolicySettingsSection';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type { EngagementPolicySettingsDto } from '../types/ipc';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

const ENGAGEMENT_ID = '11111111-2222-4333-8444-555555555555';

const DISABLED_SETTINGS: EngagementPolicySettingsDto = {
  engagementId: ENGAGEMENT_ID,
  allowPrivateTargets: false,
  redirectPolicy: 'deny',
  updatedAt: '2026-12-18T12:00:00Z',
};

const ENABLED_SETTINGS: EngagementPolicySettingsDto = {
  engagementId: ENGAGEMENT_ID,
  allowPrivateTargets: true,
  redirectPolicy: 'deny',
  updatedAt: '2026-12-18T12:05:00Z',
};

function renderSection() {
  return render(
    <AppThemeProvider>
      <PolicySettingsSection engagementId={ENGAGEMENT_ID} />
    </AppThemeProvider>,
  );
}

describe('PolicySettingsSection', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('displays Disabled (Default) when allowPrivateTargets is false', async () => {
    invokeMock.mockResolvedValueOnce(DISABLED_SETTINGS);
    renderSection();

    await waitFor(() => {
      expect(screen.getByText('Disabled (Default)')).toBeInTheDocument();
    });
    expect(screen.getByTestId('enable-private-targets-button')).toBeInTheDocument();
    expect(invokeMock).toHaveBeenCalledWith('get_engagement_policy_settings', {
      request: { engagementId: ENGAGEMENT_ID },
    });
  });

  it('displays Enabled when allowPrivateTargets is true', async () => {
    invokeMock.mockResolvedValueOnce(ENABLED_SETTINGS);
    renderSection();

    await waitFor(() => {
      expect(screen.getByText('Enabled')).toBeInTheDocument();
    });
    expect(screen.getByTestId('disable-private-targets-button')).toBeInTheDocument();
  });

  it('requires explicit confirmation before enabling and cancels without calling update IPC', async () => {
    invokeMock.mockResolvedValueOnce(DISABLED_SETTINGS);
    renderSection();

    await waitFor(() => {
      expect(screen.getByTestId('enable-private-targets-button')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('enable-private-targets-button'));

    const dialog = await screen.findByTestId('enable-private-targets-dialog');
    expect(dialog).toHaveTextContent(/applies only to this engagement/i);
    expect(dialog).toHaveTextContent(/audit log/i);
    expect(dialog).toHaveTextContent(/RFC 1918/i);
    expect(dialog).toHaveTextContent(/registered in this engagement/i);
    expect(dialog).toHaveTextContent(/Scope exclusions, DNS validation, Checkpoint A, Checkpoint B/i);
    expect(dialog).toHaveTextContent(/Loopback, link-local, cloud metadata/i);
    expect(dialog).toHaveTextContent(/Previously denied assessments are immutable/i);

    fireEvent.click(screen.getByTestId('cancel-enable-private-targets-button'));

    await waitFor(() => {
      expect(screen.queryByTestId('enable-private-targets-dialog')).not.toBeInTheDocument();
    });
    expect(invokeMock).toHaveBeenCalledTimes(1);
    expect(screen.getByText('Disabled (Default)')).toBeInTheDocument();
  });

  it('enables private-network testing via authenticated IPC after explicit confirmation', async () => {
    invokeMock
      .mockResolvedValueOnce(DISABLED_SETTINGS)
      .mockResolvedValueOnce(ENABLED_SETTINGS);
    renderSection();

    await waitFor(() => {
      expect(screen.getByTestId('enable-private-targets-button')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('enable-private-targets-button'));
    await screen.findByTestId('enable-private-targets-dialog');
    fireEvent.click(screen.getByTestId('confirm-enable-private-targets-button'));

    await waitFor(() => {
      expect(screen.getByText('Enabled')).toBeInTheDocument();
    });
    expect(invokeMock).toHaveBeenNthCalledWith(2, 'update_engagement_policy_settings', {
      request: {
        engagementId: ENGAGEMENT_ID,
        allowPrivateTargets: true,
      },
    });
    expect(screen.getByTestId('disable-private-targets-button')).toBeInTheDocument();
  });

  it('disables private-network testing via authenticated IPC', async () => {
    invokeMock
      .mockResolvedValueOnce(ENABLED_SETTINGS)
      .mockResolvedValueOnce(DISABLED_SETTINGS);
    renderSection();

    await waitFor(() => {
      expect(screen.getByTestId('disable-private-targets-button')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('disable-private-targets-button'));

    await waitFor(() => {
      expect(screen.getByText('Disabled (Default)')).toBeInTheDocument();
    });
    expect(invokeMock).toHaveBeenNthCalledWith(2, 'update_engagement_policy_settings', {
      request: {
        engagementId: ENGAGEMENT_ID,
        allowPrivateTargets: false,
      },
    });
  });

  it('surfaces backend update errors without falsely changing displayed state', async () => {
    invokeMock
      .mockResolvedValueOnce(DISABLED_SETTINGS)
      .mockRejectedValueOnce({ code: 'backend_unavailable', message: 'Backend is unavailable.' });
    renderSection();

    await waitFor(() => {
      expect(screen.getByTestId('enable-private-targets-button')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('enable-private-targets-button'));
    await screen.findByTestId('enable-private-targets-dialog');
    fireEvent.click(screen.getByTestId('confirm-enable-private-targets-button'));

    await waitFor(() => {
      expect(screen.getByTestId('policy-settings-error')).toHaveTextContent(
        'Backend is unavailable.',
      );
    });
    expect(screen.getByText('Disabled (Default)')).toBeInTheDocument();
    expect(screen.queryByText('Enabled')).not.toBeInTheDocument();
  });

  it('prevents duplicate submissions while an update is in flight', async () => {
    let resolveUpdate!: (value: EngagementPolicySettingsDto) => void;
    const pendingUpdate = new Promise<EngagementPolicySettingsDto>((resolve) => {
      resolveUpdate = resolve;
    });

    invokeMock
      .mockResolvedValueOnce(ENABLED_SETTINGS)
      .mockReturnValueOnce(pendingUpdate);
    renderSection();

    const disableBtn = await screen.findByTestId('disable-private-targets-button');
    fireEvent.click(disableBtn);
    fireEvent.click(disableBtn);

    expect(disableBtn).toBeDisabled();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    resolveUpdate(DISABLED_SETTINGS);
    await waitFor(() => {
      expect(screen.getByText('Disabled (Default)')).toBeInTheDocument();
    });
  });
});
