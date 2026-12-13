import { api } from './api';

const delays = [1000, 2000, 4000];
const stableMs = 60_000;

// Only retry known transport failures. Consent, authentication and policy failures
// must return to the user, even when the device was reachable a moment ago.
function transient(message: string) {
  return !/AUTH_|DENIED|REJECTED|CONTROL_DISABLED|拒绝|不允许|密码|验证码/i.test(message)
    && /PEER_OFFLINE|timed? ?out|network|unreachable|connection (reset|refused|lost)|offline|网络|离线|超时|无法连接/i.test(message);
}

/** Owned by the main window so a session window closed mid-dial cannot orphan a connection. */
export async function watchReconnect(
  connectingId: string,
  sessionId: string,
  dial: () => Promise<string>,
  failures = 0,
): Promise<() => void> {
  const connectedAt = Date.now();
  let handled = false;
  const stop = await api.onSessionClosed((event) => {
    if (handled || event.sessionId !== sessionId) return;
    handled = true;
    stop();
    if (!event.retryable) return;
    const used = Date.now() - connectedAt >= stableMs ? 0 : failures;
    if (used >= delays.length) return;
    void recover(used).catch((err) =>
      api.failSessionWindow(connectingId, err instanceof Error ? err.message : String(err)).catch(() => {}),
    );
  });
  return stop;

  async function recover(used: number) {
    if (!(await api.beginReconnect(connectingId, sessionId))) return;
    for (let i = used; i < delays.length; i++) {
      await new Promise((resolve) => setTimeout(resolve, delays[i]));
      if ((await api.connectingWindowState(connectingId))?.kind !== 'connecting') return;
      let next: string;
      try {
        next = await dial();
      } catch (err) {
        if (i + 1 === delays.length || !transient(String(err))) throw err;
        continue;
      }
      let unwatch: (() => void) | undefined;
      try {
        unwatch = await watchReconnect(connectingId, next, dial, i + 1);
        await api.attachSessionWindow(connectingId, next);
      } catch (err) {
        unwatch?.();
        await api.closeRemoteSession(next).catch(() => {});
        throw err;
      }
      return;
    }
  }
}
