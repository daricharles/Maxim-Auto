import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { LLMProvidersCard } from '../components/settings/LLMProvidersCard';
import { ToolPreparationSection } from '../components/tools/ToolPreparationSection';
import { AppThemeProvider } from '../theme/ThemeProvider';
import type { ToolProfileDto } from '../types/ipc';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

const TOOL: ToolProfileDto = {
  id: '11111111-2222-4333-8444-555555555555',
  name: 'demo-tool',
  effectiveName: 'demo-tool',
  description: 'Demo tool',
  effectiveDescription: 'Demo tool',
  canonicalRepoUrl: 'https://github.com/org/demo-tool',
  originalRepoUrl: 'https://github.com/org/demo-tool',
  repoHost: 'github.com',
  repoOwner: 'org',
  repoName: 'demo-tool',
  requestedRef: null,
  pinnedCommitSha: 'a'.repeat(40),
  detectedVersion: '1.0.0',
  licenseSpdx: 'MIT',
  status: 'analysis_completed',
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
  importedAt: '2026-12-18T14:00:00Z',
  analyzedAt: '2026-12-18T14:01:00Z',
  createdAt: '2026-12-18T14:00:00Z',
  updatedAt: '2026-12-18T14:01:00Z',
  disabledAt: null,
  removedAt: null,
};

describe('Milestone 2 UI: LLM Providers & Tool Environment Preparation', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('adds and tests a local LM Studio LLM provider in Settings', async () => {
    const provider = {
      id: '22222222-3333-4444-8555-666666666666',
      name: 'LM Studio Local',
      providerKind: 'openai_compatible',
      locality: 'local',
      baseUrl: 'http://127.0.0.1:1234/v1',
      defaultModel: 'qwen2.5-coder',
      credentialConfigured: false,
      externalConsentRequired: false,
      isEnabled: true,
      lastHealthStatus: 'unknown',
      lastHealthError: null,
      lastCheckedAt: null,
      createdAt: '2026-12-18T15:00:00Z',
      updatedAt: '2026-12-18T15:00:00Z',
    };

    invokeMock
      .mockResolvedValueOnce({ items: [] })
      .mockResolvedValueOnce(provider)
      .mockResolvedValueOnce({ items: [provider] })
      .mockResolvedValueOnce({
        providerId: provider.id,
        status: 'ok',
        detail: 'Provider reachable and validated (1 model(s) discovered).',
        availableModels: ['qwen2.5-coder'],
        checkedAt: '2026-12-18T15:01:00Z',
      })
      .mockResolvedValueOnce({ items: [{ ...provider, lastHealthStatus: 'ok' }] });

    render(
      <AppThemeProvider>
        <LLMProvidersCard />
      </AppThemeProvider>,
    );

    await screen.findByTestId('llm-providers-empty');

    fireEvent.change(screen.getByTestId('llm-provider-name-input'), {
      target: { value: 'LM Studio Local' },
    });
    fireEvent.change(screen.getByTestId('llm-provider-model-input'), {
      target: { value: 'qwen2.5-coder' },
    });
    fireEvent.click(screen.getByTestId('add-llm-provider-button'));

    const testBtn = await screen.findByTestId(`test-llm-provider-${provider.id}`);
    fireEvent.click(testBtn);

    expect(await screen.findByTestId('llm-provider-test-result')).toHaveTextContent('[ok]');
  });

  it('requires operator approval before triggering environment preparation and shows digest on ready', async () => {
    invokeMock
      .mockResolvedValueOnce({
        toolProfileId: TOOL.id,
        pinnedCommitSha: TOOL.pinnedCommitSha,
        compatible: true,
        compatibilityReason: 'Dockerfile detected with no blocking directives.',
        buildMethod: 'isolated_docker_build',
        dockerfilePath: 'Dockerfile',
        baseImages: ['python:3.13-slim'],
        mutableDependencyRisks: [],
        blockingSecurityFindings: [],
        configFields: [],
        llmRequired: false,
        llmProvidersDetected: [],
        builderIsolationMode: 'rootless_docker',
        builderIsolationNote: 'Rootless Docker verified.',
        canPrepare: true,
      })
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce({ items: [] })
      .mockResolvedValueOnce({ items: [] })
      .mockResolvedValueOnce({
        id: '33333333-4444-4555-8666-777777777777',
        toolProfileId: TOOL.id,
        pinnedCommitSha: TOOL.pinnedCommitSha,
        buildMethod: 'isolated_docker_build',
        builderIsolationMode: 'rootless_docker',
        status: 'ready',
        operatorApproved: true,
        baseImages: ['python:3.13-slim'],
        mutableDependencyRisks: [],
        imageRef: 'cybersentinel-tool-11111111:33333333',
        imageDigest: `sha256:${'b'.repeat(64)}`,
        healthCheckPassed: true,
        healthCheckDetail: 'Passed',
        cleanupVerified: true,
        buildLogsExcerpt: 'Built',
        troubleshootingAdvice: null,
        errorMessage: null,
        startedAt: '2026-12-18T15:00:00Z',
        finishedAt: '2026-12-18T15:01:00Z',
        createdAt: '2026-12-18T15:00:00Z',
        updatedAt: '2026-12-18T15:01:00Z',
      });

    const onRefresh = vi.fn();
    render(
      <AppThemeProvider>
        <ToolPreparationSection tool={TOOL} onRefreshTool={onRefresh} />
      </AppThemeProvider>,
    );

    const prepBtn = await screen.findByTestId('prepare-environment-button');
    expect(prepBtn).toBeDisabled();

    fireEvent.click(screen.getByTestId('approve-preparation-checkbox'));
    expect(prepBtn).not.toBeDisabled();

    fireEvent.click(prepBtn);

    await waitFor(() => {
      expect(screen.getByTestId('env-image-digest')).toHaveTextContent(`sha256:${'b'.repeat(64)}`);
    });
    expect(onRefresh).toHaveBeenCalled();
  });
});
