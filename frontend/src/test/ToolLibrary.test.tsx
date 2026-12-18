import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToolLibraryPage } from '../pages/ToolLibraryPage';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type { ToolProfileDto } from '../types/ipc';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

const TOOL_1: ToolProfileDto = {
  id: '11111111-2222-4333-8444-555555555555',
  name: 'artex-candidate',
  effectiveName: 'artex-candidate',
  description: 'Autonomous web/API testing candidate.',
  effectiveDescription: 'Autonomous web/API testing candidate.',
  canonicalRepoUrl: 'https://github.com/org/artex-candidate',
  originalRepoUrl: 'https://github.com/org/artex-candidate',
  repoHost: 'github.com',
  repoOwner: 'org',
  repoName: 'artex-candidate',
  requestedRef: null,
  pinnedCommitSha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  detectedVersion: '1.2.0',
  licenseSpdx: 'MIT',
  status: 'configuration_required',
  isExecutable: false,
  errorMessage: null,
  analysis: {
    purpose_and_capabilities: {
      categories: ['web_application', 'api'],
      operating_model: 'autonomous_ai',
    },
    runtime_and_dependencies: {
      docker_detected: true,
      docker_compose_detected: false,
      languages: ['python'],
      environment_variables: ['OPENAI_API_KEY'],
    },
    llm_requirements: {
      requirement_level: 'required',
      providers_detected: ['openai'],
      broker_integration_notes: 'Must route through Tool LLM Broker.',
    },
    inputs_and_outputs: {
      supported_target_types: ['url', 'api'],
    },
    security_risks: [
      {
        code: 'dockerfile_root_user',
        severity: 'medium',
        title: 'Dockerfile Root User',
        description: 'Sets USER root',
        file_path: 'Dockerfile',
        provenance: 'observed_fact',
      },
    ],
    evidence: [
      {
        category: 'runtime',
        summary: 'Parsed pyproject.toml',
        file_path: 'pyproject.toml',
        provenance: 'observed_fact',
        confidence: 'high',
      },
    ],
    unknowns: ['Output format unverified.'],
  },
  manualOverrides: {
    displayName: null,
    description: null,
    operatorNotes: null,
    markedForManualReview: false,
    updatedAt: null,
  },
  importedAt: '2026-12-18T14:00:00Z',
  analyzedAt: '2026-12-18T14:01:00Z',
  createdAt: '2026-12-18T14:00:00Z',
  updatedAt: '2026-12-18T14:01:00Z',
  disabledAt: null,
  removedAt: null,
};

function renderPage() {
  return render(
    <AppThemeProvider>
      <ToolLibraryPage />
    </AppThemeProvider>,
  );
}

describe('ToolLibraryPage (Milestone 1)', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('renders empty state and handles backend error with retry', async () => {
    invokeMock.mockRejectedValueOnce({ code: 'backend_unavailable', message: 'Backend offline.' });
    renderPage();

    await waitFor(() => {
      expect(screen.getByTestId('tool-library-error')).toHaveTextContent('Backend offline.');
    });

    invokeMock.mockResolvedValueOnce({ items: [], total: 0, limit: 50, offset: 0 });
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));

    await waitFor(() => {
      expect(screen.getByTestId('tool-library-empty')).toBeInTheDocument();
    });
  });

  it('renders imported tools, opens detail drawer with evidence/commit, and saves manual override', async () => {
    invokeMock.mockResolvedValueOnce({ items: [TOOL_1], total: 1, limit: 50, offset: 0 });
    renderPage();

    await waitFor(() => {
      expect(screen.getByTestId(`tool-row-${TOOL_1.id}`)).toBeInTheDocument();
    });
    expect(screen.getByText('Env Not Prepared')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId(`inspect-tool-${TOOL_1.id}`));

    const drawer = await screen.findByTestId('tool-detail-drawer');
    expect(drawer).toHaveTextContent('Not Ready for Assessment');
    expect(screen.getByTestId('tool-pinned-commit')).toHaveTextContent(TOOL_1.pinnedCommitSha!);
    expect(screen.getByTestId('tool-evidence-table')).toHaveTextContent('pyproject.toml');

    const updatedTool: ToolProfileDto = {
      ...TOOL_1,
      effectiveName: 'Reviewed Tool',
      manualOverrides: { ...TOOL_1.manualOverrides, displayName: 'Reviewed Tool' },
    };
    invokeMock
      .mockResolvedValueOnce(updatedTool)
      .mockResolvedValueOnce({ items: [updatedTool], total: 1, limit: 50, offset: 0 });

    fireEvent.change(screen.getByLabelText('Override Display Name'), {
      target: { value: 'Reviewed Tool' },
    });
    fireEvent.click(screen.getByTestId('save-tool-metadata-button'));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('update_tool_metadata', {
        request: expect.objectContaining({
          toolId: TOOL_1.id,
          displayName: 'Reviewed Tool',
        }),
      });
    });
  });

  it('validates HTTPS URL in Import Repository dialog and handles duplicate conflict choices', async () => {
    invokeMock.mockResolvedValueOnce({ items: [], total: 0, limit: 50, offset: 0 });
    renderPage();

    await waitFor(() => {
      expect(screen.getByTestId('open-import-repository-button')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('open-import-repository-button'));
    await screen.findByTestId('import-repository-dialog');

    fireEvent.change(screen.getByTestId('import-repo-url-input'), {
      target: { value: 'file:///etc/passwd' },
    });
    fireEvent.click(screen.getByTestId('submit-import-repo-button'));
    expect(await screen.findByTestId('import-repo-error')).toHaveTextContent(/Only HTTPS/i);

    // Duplicate conflict flow
    invokeMock.mockRejectedValueOnce({
      code: 'conflict',
      message: 'Repository already imported.',
    });
    fireEvent.change(screen.getByTestId('import-repo-url-input'), {
      target: { value: 'https://github.com/org/artex-candidate' },
    });
    fireEvent.click(screen.getByTestId('submit-import-repo-button'));

    expect(await screen.findByTestId('import-repo-duplicate-alert')).toHaveTextContent(
      'Repository already imported.',
    );

    invokeMock
      .mockResolvedValueOnce(TOOL_1)
      .mockResolvedValueOnce({ items: [TOOL_1], total: 1, limit: 50, offset: 0 });
    fireEvent.click(screen.getByTestId('duplicate-reuse-button'));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('import_tool_repository', {
        request: expect.objectContaining({
          repositoryUrl: 'https://github.com/org/artex-candidate',
          duplicateStrategy: 'reuse',
        }),
      });
    });
  });
});
