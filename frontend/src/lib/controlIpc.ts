import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import type { ControlStateDto } from '../types/ipc';

/** Emergency stop, controlling session and close handling. All of it is decided in Rust. */
export interface ControlIpcClient {
  getControlState(): Promise<ControlStateDto>;
  emergencyStop(): Promise<void>;
  resetEmergencyStop(): Promise<void>;
  closeAnyway(): Promise<void>;
  /** Called when closing could not confirm that work stopped. Returns an unsubscribe. */
  onCloseBlocked(handler: (state: string) => void): () => void;
}

export const tauriControlIpcClient: ControlIpcClient = {
  getControlState: () => invoke<ControlStateDto>('get_control_state'),
  emergencyStop: async () => {
    await invoke('emergency_stop');
  },
  resetEmergencyStop: async () => {
    await invoke('reset_emergency_stop');
  },
  closeAnyway: async () => {
    await invoke('close_anyway');
  },
  onCloseBlocked(handler) {
    let stopListening: (() => void) | null = null;
    let cancelled = false;
    // Outside the desktop shell there is no event bridge.
    void Promise.resolve()
      .then(() =>
        listen<{ state: string }>('close-blocked', (event) => handler(event.payload.state)),
      )
      .then((unlisten) => {
        if (cancelled) unlisten();
        else stopListening = unlisten;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      stopListening?.();
    };
  },
};
