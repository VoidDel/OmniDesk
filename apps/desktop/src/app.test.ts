import { formatDeviceId } from '@omnidesk/ui-shared';
import { describe, expect, it, vi } from 'vitest';

import { accountServerApi } from './lib/consoleClient';
import { SESSION_INACTIVITY_LIMIT_MS, useApp } from './store/app';

describe('desktop shell bootstrap & URI routing', () => {
  it('formats nine-digit IDs consistently', () => {
    expect(formatDeviceId('301992104')).toBe('301 992 104');
  });

  it('routes ssh:// targets to standalone terminal with sanitized ssh command and blocks metacharacters', async () => {
    await useApp.getState().connectTo('ssh://devops@192.168.1.10:2222');
    expect(useApp.getState().section).toBe('remote');
    expect(useApp.getState().consumePendingSshCommand()).toBe('ssh -p 2222 devops@192.168.1.10\r');

    await useApp.getState().connectTo('ssh://bad;rm -rf /@192.168.1.10');
    expect(useApp.getState().consumePendingSshCommand()).toBeNull();
  });

  it('rejects browser auth callbacks with an unrecognized state nonce', async () => {
    useApp.setState({ pendingBrowserAuthStates: ['valid_state_123456'], accountToken: null });
    await useApp.getState().completeBrowserAuth('od_hand_dummy', 'forged_state_999999');
    expect(useApp.getState().accountToken).toBeNull();
  });

  it('deduplicates concurrent token refreshes into a single server call', async () => {
    const spy = vi.spyOn(accountServerApi, 'refresh').mockResolvedValue({
      accessToken: 'new_access_tok',
      refreshToken: 'new_refresh_tok',
      sessionId: 'sess-1',
      user: {
        id: 'u1',
        customerUid: 'U-10000001',
        serverDeployKey: 'U-10000001.sec',
        username: 'alice',
        email: 'alice@example.com',
        displayName: 'Alice',
        groupHashHex: 'a'.repeat(64),
      },
    });
    useApp.setState({
      accountToken: 'old_access_tok',
      accountRefreshToken: 'old_refresh_tok',
      lastActivityAt: Date.now(),
      activeSession: null,
    });
    const [t1, t2, t3] = await Promise.all([
      useApp.getState().refreshAccountToken({ silent: true }),
      useApp.getState().refreshAccountToken({ silent: true }),
      useApp.getState().refreshAccountToken({ silent: true }),
    ]);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(t1).toBe('new_access_tok');
    expect(t2).toBe('new_access_tok');
    expect(t3).toBe('new_access_tok');
    spy.mockRestore();
  });

  it('auto signs out when inactive for 7 consecutive days', async () => {
    const spy = vi.spyOn(accountServerApi, 'refresh');
    useApp.setState({
      accountToken: 'stale_access_tok',
      accountRefreshToken: 'stale_refresh_tok',
      lastActivityAt: Date.now() - SESSION_INACTIVITY_LIMIT_MS - 60_000,
      activeSession: null,
    });
    const res = await useApp.getState().refreshAccountToken({ silent: true });
    expect(res).toBeNull();
    expect(spy).not.toHaveBeenCalled();
    expect(useApp.getState().accountToken).toBeNull();
    spy.mockRestore();
  });

  it('deduplicates duplicate browser auth deep-link callbacks for the same code', async () => {
    const exSpy = vi.spyOn(accountServerApi, 'exchangeDesktopAuth').mockResolvedValue({
      accessToken: 'handoff_tok',
      refreshToken: 'handoff_rt',
      sessionId: 'sess-handoff',
      user: {
        id: 'u-handoff',
        customerUid: 'U-20000001',
        serverDeployKey: 'U-20000001.sec',
        username: 'bob',
        email: 'bob@example.com',
        displayName: 'Bob',
        groupHashHex: 'b'.repeat(64),
      },
    });
    const nmSpy = vi.spyOn(accountServerApi, 'getAccountNetMap').mockResolvedValue({
      payload: { revision: 1, issued_at_unix: 0, expires_at_unix: 9999999999, signal_nodes: [] },
      signature: [],
    });
    const srvSpy = vi.spyOn(accountServerApi, 'listMyServers').mockResolvedValue([]);
    const vaultSpy = vi.spyOn(accountServerApi, 'getCloudVault').mockResolvedValue({
      revision: 0,
      ciphertextB64: '',
      blake3Hex: '',
      updatedAt: 0,
    });
    useApp.setState({
      pendingBrowserAuthStates: ['dedup_state_123456'],
      accountToken: null,
      toasts: [],
    });
    await Promise.all([
      useApp.getState().completeBrowserAuth('od_hand_once_only', 'dedup_state_123456'),
      useApp.getState().completeBrowserAuth('od_hand_once_only', 'dedup_state_123456'),
    ]);
    expect(exSpy).toHaveBeenCalledTimes(1);
    expect(useApp.getState().accountToken).toBe('handoff_tok');
    expect(useApp.getState().toasts.some((t) => t.tone === 'error')).toBe(false);
    exSpy.mockRestore();
    nmSpy.mockRestore();
    srvSpy.mockRestore();
    vaultSpy.mockRestore();
  });
});
