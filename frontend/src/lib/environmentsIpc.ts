import { invoke } from '@tauri-apps/api/core';
import type {
  CreateLLMProviderRequest,
  LLMHealthCheckDto,
  LLMProviderDto,
  LLMProviderListResponse,
  PreparationPlanDto,
  SaveToolConfigurationRequest,
  ToolConfigurationDto,
  ToolEnvironmentDto,
  ToolEnvironmentListResponse,
} from '../types/ipc';

export class EnvironmentsIpcError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'EnvironmentsIpcError';
    this.code = code;
  }
}

function normalizeErr(err: unknown, fallback: string): EnvironmentsIpcError {
  if (err instanceof EnvironmentsIpcError) {
    return err;
  }
  if (typeof err === 'object' && err !== null) {
    const rec = err as Record<string, unknown>;
    const code = typeof rec.code === 'string' ? rec.code : 'internal_error';
    const message = typeof rec.message === 'string' && rec.message.trim() ? rec.message : fallback;
    return new EnvironmentsIpcError(code, message);
  }
  return new EnvironmentsIpcError('internal_error', fallback);
}

export async function createLLMProvider(
  request: CreateLLMProviderRequest,
): Promise<LLMProviderDto> {
  try {
    return await invoke<LLMProviderDto>('create_llm_provider', { request });
  } catch (err) {
    throw normalizeErr(err, 'Failed to create LLM provider.');
  }
}

export async function listLLMProviders(): Promise<LLMProviderListResponse> {
  try {
    return await invoke<LLMProviderListResponse>('list_llm_providers');
  } catch (err) {
    throw normalizeErr(err, 'Failed to load LLM providers.');
  }
}

export async function testLLMProvider(
  providerId: string,
  allowExternalProbe = false,
): Promise<LLMHealthCheckDto> {
  try {
    return await invoke<LLMHealthCheckDto>('test_llm_provider', {
      request: { providerId, allowExternalProbe },
    });
  } catch (err) {
    throw normalizeErr(err, 'Failed to test LLM provider connectivity.');
  }
}

export async function deleteLLMProvider(providerId: string): Promise<void> {
  try {
    await invoke<void>('delete_llm_provider', { request: { providerId } });
  } catch (err) {
    throw normalizeErr(err, 'Failed to delete LLM provider.');
  }
}

export async function getToolPreparationPlan(toolId: string): Promise<PreparationPlanDto> {
  try {
    return await invoke<PreparationPlanDto>('get_tool_preparation_plan', {
      request: { toolId },
    });
  } catch (err) {
    throw normalizeErr(err, 'Failed to load environment preparation plan.');
  }
}

export async function getToolConfiguration(toolId: string): Promise<ToolConfigurationDto | null> {
  try {
    return await invoke<ToolConfigurationDto | null>('get_tool_configuration', {
      request: { toolId },
    });
  } catch (err) {
    throw normalizeErr(err, 'Failed to load saved tool configuration.');
  }
}

export async function saveToolConfiguration(
  request: SaveToolConfigurationRequest,
): Promise<ToolConfigurationDto> {
  try {
    return await invoke<ToolConfigurationDto>('save_tool_configuration', { request });
  } catch (err) {
    throw normalizeErr(err, 'Failed to save tool configuration.');
  }
}

export async function prepareToolEnvironment(
  toolId: string,
  operatorApproved: boolean,
): Promise<ToolEnvironmentDto> {
  try {
    return await invoke<ToolEnvironmentDto>('prepare_tool_environment', {
      request: { toolId, operatorApproved },
    });
  } catch (err) {
    throw normalizeErr(err, 'Environment preparation failed.');
  }
}

export async function listToolEnvironments(toolId: string): Promise<ToolEnvironmentListResponse> {
  try {
    return await invoke<ToolEnvironmentListResponse>('list_tool_environments', {
      request: { toolId },
    });
  } catch (err) {
    throw normalizeErr(err, 'Failed to load tool environments.');
  }
}
