import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { EmergencyStopButton, ExecutionControlBanner } from '../components/ExecutionControl';
import { useExecutionControl } from '../hooks/useExecutionControl';
import type { ControlIpcClient } from '../lib/controlIpc';
import type { ControlStateDto, StopStatusDto } from '../types/ipc';

function stateWith(state: StopStatusDto['state']): ControlStateDto {
  return {
    session: 'held',
    stopPending: false,
    stop: { state, latched: state !== 'idle', items: [], active_work: 0 },
    error: null,
  };
}

function mockClient(overrides: Partial<ControlIpcClient> = {}): ControlIpcClient {
  return {
    getControlState: vi.fn(async () => stateWith('idle')),
    emergencyStop: vi.fn(async () => undefined),
    resetEmergencyStop: vi.fn(async () => undefined),
    closeAnyway: vi.fn(async () => undefined),
    onCloseBlocked: () => () => undefined,
    ...overrides,
  };
}

function Harness({ client }: { client: ControlIpcClient }) {
  const control = useExecutionControl(client);
  return (
    <>
      <EmergencyStopButton control={control} />
      <ExecutionControlBanner control={control} />
    </>
  );
}

describe('execution control', () => {
  it('sends the stop and offers reset only once everything is confirmed stopped', async () => {
    let current = stateWith('idle');
    const client = mockClient({
      getControlState: vi.fn(async () => current),
      emergencyStop: vi.fn(async () => {
        current = stateWith('stop_unconfirmed');
      }),
    });
    render(<Harness client={client} />);

    fireEvent.click(screen.getByTestId('global-emergency-stop'));

    await waitFor(() => expect(screen.getByTestId('stop-status')).toHaveTextContent('not confirmed'));
    expect(client.emergencyStop).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('button', { name: 'Reset' })).not.toBeInTheDocument();
  });

  it('allows reset from the stopped state', async () => {
    const client = mockClient({ getControlState: vi.fn(async () => stateWith('stopped')) });
    render(<Harness client={client} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Reset' }));

    await waitFor(() => expect(client.resetEmergencyStop).toHaveBeenCalledTimes(1));
  });

  it('says the state is unknown when the backend cannot be asked', async () => {
    const client = mockClient({
      getControlState: vi.fn(async () => {
        throw new Error('unreachable');
      }),
    });
    render(<Harness client={client} />);

    expect(await screen.findByText(/Execution state unknown since/)).toHaveTextContent(
      'Work may still be running.',
    );
  });

  it('shows the unconfirmed state before closing anyway', async () => {
    let block: (state: string) => void = () => undefined;
    const client = mockClient({
      onCloseBlocked: (handler) => {
        block = handler;
        return () => undefined;
      },
    });
    render(<Harness client={client} />);

    act(() => block('stop_failed'));

    expect(await screen.findByRole('dialog')).toHaveTextContent('state: stop_failed');
    fireEvent.click(screen.getByRole('button', { name: 'Close anyway' }));
    await waitFor(() => expect(client.closeAnyway).toHaveBeenCalledTimes(1));
  });
});
