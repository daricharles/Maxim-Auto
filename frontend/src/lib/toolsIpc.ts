import { invoke } from '@tauri-apps/api/core';
import type {
  ImportToolRepositoryRequest,
  ListToolsRequest,
  ToolIdRequest,
  ToolProfileDto,
  ToolProfileListResponse,
  UpdateToolMetadataRequest,
} from '../types/ipc';

export class ToolsIpcError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ToolsIpcError';
    this.code = code;
  }
}

function normalizeToolsError(err: unknown, fallback: string): ToolsIpcError {
  if (err instanceof ToolsIpcError) {
    return err;
  }
  if (typeof err === 'object' && err !== null) {
    const rec = err as Record<string, unknown>;
    const code = typeof rec.code === 'string' ? rec.code : 'internal_error';
    const message = typeof rec.message === 'string' && rec.message.trim() ? rec.message : fallback;
    return new ToolsIpcError(code, message);
  }
  if (typeof err === 'string' && err.trim()) {
    return new ToolsIpcError('internal_error', err);
  }
  return new ToolsIpcError('internal_error', fallback);
}

export async function importToolRepository(
  request: ImportToolRepositoryRequest,
): Promise<ToolProfileDto> {
  try {
    return await invoke<ToolProfileDto>('import_tool_repository', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to import tool repository.');
  }
}

export async function listTools(
  request: ListToolsRequest = {},
): Promise<ToolProfileListResponse> {
  try {
    return await invoke<ToolProfileListResponse>('list_tools', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to load Tool Library.');
  }
}

export async function getTool(request: ToolIdRequest): Promise<ToolProfileDto> {
  try {
    return await invoke<ToolProfileDto>('get_tool', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to load tool profile details.');
  }
}

export async function updateToolMetadata(
  request: UpdateToolMetadataRequest,
): Promise<ToolProfileDto> {
  try {
    return await invoke<ToolProfileDto>('update_tool_metadata', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to update tool metadata.');
  }
}

export async function retryToolImport(request: ToolIdRequest): Promise<ToolProfileDto> {
  try {
    return await invoke<ToolProfileDto>('retry_tool_import', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to retry tool import.');
  }
}

export async function cancelToolImport(request: ToolIdRequest): Promise<ToolProfileDto> {
  try {
    return await invoke<ToolProfileDto>('cancel_tool_import', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to cancel tool import.');
  }
}

export async function disableTool(request: ToolIdRequest): Promise<ToolProfileDto> {
  try {
    return await invoke<ToolProfileDto>('disable_tool', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to disable tool.');
  }
}

export async function enableTool(request: ToolIdRequest): Promise<ToolProfileDto> {
  try {
    return await invoke<ToolProfileDto>('enable_tool', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to enable tool.');
  }
}

export async function removeTool(request: ToolIdRequest): Promise<ToolProfileDto> {
  try {
    return await invoke<ToolProfileDto>('remove_tool', { request });
  } catch (err) {
    throw normalizeToolsError(err, 'Failed to remove tool.');
  }
}
