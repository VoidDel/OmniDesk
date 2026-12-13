import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from './api';
import { watchReconnect } from './reconnect';

vi.mock('./api', () => ({
  api: {
    onSessionClosed: vi.fn(),
    beginReconnect: vi.fn(),
    connectingWindowState: vi.fn(),
    attachSessionWindow: vi.fn(),
    closeRemoteSession: vi.fn(),
    failSessionWindow: vi.fn(),
  },
}));

let fire: Parameters<typeof api.onSessionClosed>[0];
const lost = { sessionId: 'old', reason: 'timeout', retryable: true };
beforeEach(() => {
  vi.useFakeTimers();
  vi.resetAllMocks();
  vi.mocked(api.onSessionClosed).mockImplementation(async (cb) => {
    fire = cb;
    return vi.fn();
  });
  vi.mocked(api.beginReconnect).mockResolvedValue(true);
  vi.mocked(api.connectingWindowState).mockResolvedValue({ kind: 'connecting' });
  vi.mocked(api.failSessionWindow).mockResolvedValue();
  vi.mocked(api.closeRemoteSession).mockResolvedValue();
});
afterEach(() => { vi.useRealTimers(); });

it('deduplicates close notifications and backs off before reattaching', async () => {
  const dial = vi.fn().mockRejectedValueOnce('PEER_OFFLINE').mockResolvedValue('new');
  await watchReconnect('window', 'old', dial);
  fire(lost);
  fire(lost);
  await vi.advanceTimersByTimeAsync(999);
  expect(dial).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(2000);
  expect(dial).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(1);
  expect(api.attachSessionWindow).toHaveBeenCalledWith('window', 'new');
  expect(api.beginReconnect).toHaveBeenCalledTimes(1);
});

it('ignores unrelated and intentional closes', async () => {
  await watchReconnect('window', 'old', vi.fn());
  fire({ ...lost, sessionId: 'other' });
  fire({ ...lost, retryable: false });
  fire(lost);
  expect(api.beginReconnect).not.toHaveBeenCalled();
});

it.each([['AUTH_REJECTED: timeout', 1], ['CONTROL_DISABLED: offline', 1], ['PEER_OFFLINE', 3]])(
  'limits retries for %s', async (message, attempts) => {
    const dial = vi.fn().mockRejectedValue(message);
    await watchReconnect('window', 'old', dial);
    fire(lost);
    await vi.runAllTimersAsync();
    expect(dial).toHaveBeenCalledTimes(attempts);
    expect(api.failSessionWindow).toHaveBeenCalledWith('window', message);
  },
);

it('cancels during backoff if the window is gone', async () => {
  vi.mocked(api.connectingWindowState).mockResolvedValue(null);
  const dial = vi.fn();
  await watchReconnect('window', 'old', dial);
  fire(lost);
  await vi.runAllTimersAsync();
  expect(dial).not.toHaveBeenCalled();
});

it('releases the new session if the window closes during dialing', async () => {
  vi.mocked(api.attachSessionWindow).mockRejectedValue('WINDOW_CLOSED');
  await watchReconnect('window', 'old', async () => 'new');
  fire(lost);
  await vi.runAllTimersAsync();
  expect(api.closeRemoteSession).toHaveBeenCalledWith('new');
});

it('bounds repeated flapping but resets after a stable minute', async () => {
  const dial = vi.fn().mockResolvedValue('new');
  await watchReconnect('window', 'old', dial, 3);
  fire(lost);
  await vi.runAllTimersAsync();
  expect(dial).not.toHaveBeenCalled();
  await watchReconnect('window', 'old', dial, 3);
  await vi.advanceTimersByTimeAsync(60_000);
  fire(lost);
  await vi.runAllTimersAsync();
  expect(dial).toHaveBeenCalledOnce();
});
