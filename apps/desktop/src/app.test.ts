import { formatDeviceId } from '@omnidesk/ui-shared';
import { describe, expect, it, vi } from 'vitest';

import { api, decodeBinarySessionFrame } from './lib/api';
import { accountServerApi, type AccountUserProfile } from './lib/consoleClient';
import { explainHostDenied } from './lib/hostDenied';
import { fingerprintCommand, parseSshHostKeyError } from './lib/sshHostKey';
import { parseRdpCertError, SESSION_INACTIVITY_LIMIT_MS, useApp } from './store/app';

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

  it('sends the RDP password again only after the changed certificate is accepted', async () => {
    const presented = 'a'.repeat(64);
    const expected = 'b'.repeat(64);
    const launch = vi
      .spyOn(api, 'launchRdpSession')
      .mockRejectedValue(`RDP_CERT_UNTRUSTED:${presented}|${expected}|nla`);
    useApp.setState({ pendingRdp: { target: 'srv.lan' } });
    const opts = { username: 'admin', password: 'pw' };

    await useApp.getState().submitRdpConnect(opts);
    expect(useApp.getState().pendingRdp?.cert).toEqual({ presented, expected, nla: true });
    expect(useApp.getState().pendingRdp?.error).toBeUndefined();

    // Pressing Enter again does not accept it.
    await useApp.getState().submitRdpConnect(opts);
    expect(launch.mock.calls[1][1]?.acceptedCertSha256).toBeUndefined();

    launch.mockRejectedValue(new Error('wrong password'));
    await useApp.getState().submitRdpConnect({ ...opts, trustCert: true });
    expect(launch.mock.calls[2][1]?.acceptedCertSha256).toBe(presented);
    expect(useApp.getState().pendingRdp).toMatchObject({
      error: 'wrong password',
      acceptedCertSha256: presented,
    });
    useApp.setState({ pendingRdp: null });
    launch.mockRestore();

    expect(parseRdpCertError(`RDP_CERT_UNTRUSTED:${presented}||tls`)).toEqual({
      presented,
      expected: undefined,
      nla: false,
    });
    expect(parseRdpCertError('IronRDP connection failed')).toBeUndefined();
  });

  it('reads which SSH host key has to be accepted', () => {
    const presented = `SHA256:${'aB3+/'.repeat(8)}abc`;
    const expected = `SHA256:${'zY9+/'.repeat(8)}abc`;
    expect(parseSshHostKeyError(`SSH_HOST_KEY_UNTRUSTED:ssh-ed25519|${presented}|`)).toEqual({
      keyType: 'ssh-ed25519',
      presented,
      expected: undefined,
    });
    expect(
      parseSshHostKeyError(`SSH_HOST_KEY_UNTRUSTED:ecdsa-sha2-nistp256|${presented}|${expected}`),
    ).toMatchObject({ presented, expected });
    expect(parseSshHostKeyError(new Error('SSH TCP connect failed'))).toBeUndefined();
    expect(fingerprintCommand('ecdsa-sha2-nistp256')).toContain('ssh_host_ecdsa_key.pub');
    expect(fingerprintCommand('ssh-rsa')).toContain('ssh_host_rsa_key.pub');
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
    const devSpy = vi.spyOn(accountServerApi, 'listDevices').mockResolvedValue([]);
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
    devSpy.mockRestore();
    vaultSpy.mockRestore();
  });

  it('syncs bound account devices, auto-registers current PC if missing, and clears on sign-out', async () => {
    const remoteDev = {
      deviceId: '715779457',
      userId: 'u-sync',
      groupId: null,
      identityPubkeyHex: 'aa'.repeat(32),
      alias: 'Workstation-715',
      hostname: 'omni-host-715',
      platform: 'linux',
      osVersion: 'Ubuntu 22.04',
      arch: 'x86_64',
      clientVersion: '0.1.0',
      lanIp: '192.168.1.50',
      publicIp: null,
      tags: [],
      favorite: true,
      sameAccountOnly: false,
      unattendedActive: true,
      peerRelayAssist: true,
      connectedNodeId: null,
      rttMs: 12,
      natKind: 'full_cone',
      activeSessions: 0,
      presence: 'online' as const,
      lastSeenAt: 1796570000,
      revoked: false,
      createdAt: 1796480000,
    };
    const selfDev = {
      ...remoteDev,
      deviceId: '254302511',
      identityPubkeyHex: 'cc'.repeat(32),
      alias: 'DESKTOP-LOCAL',
      hostname: 'DESKTOP-LOCAL',
      platform: 'windows',
      favorite: false,
    };
    const listSpy = vi.spyOn(accountServerApi, 'listDevices').mockResolvedValue([remoteDev]);
    const regSpy = vi.spyOn(accountServerApi, 'registerDevice').mockResolvedValue(selfDev);
    const pubNmSpy = vi.spyOn(accountServerApi, 'getPublicNetMap').mockResolvedValue({
      payload: { revision: 1, issued_at_unix: 0, expires_at_unix: 9999999999, signal_nodes: [] },
      signature: [],
    });

    useApp.setState({
      deviceId: '254302511',
      identityPubkeyHex: 'cc'.repeat(32),
      hostname: 'DESKTOP-LOCAL',
      platform: 'win',
      accountToken: 'sync_tok',
      accountUser: {
        id: 'u-sync',
        customerUid: 'U-30000001',
        serverDeployKey: 'U-30000001.sec',
        username: 'carol',
        email: 'carol@example.com',
        displayName: 'Carol',
        groupHashHex: 'c'.repeat(64),
      },
      accountDevices: [],
    });

    const synced = await useApp.getState().syncAccountDevices({ silent: true });
    expect(listSpy).toHaveBeenCalledTimes(1);
    expect(regSpy).toHaveBeenCalledTimes(1);
    expect(synced?.map((d) => d.deviceId)).toEqual(['254302511', '715779457']);
    expect(useApp.getState().accountDevices).toHaveLength(2);

    useApp.getState().handleAccountWsEvent({
      type: 'device_updated',
      device: { ...remoteDev, alias: 'Build Server', presence: 'in_session' },
    });
    expect(
      useApp.getState().accountDevices.find((d) => d.deviceId === '715779457')?.alias,
    ).toBe('Build Server');

    useApp.getState().handleAccountWsEvent({
      type: 'device_removed',
      device_id: '715779457',
    });
    expect(useApp.getState().accountDevices.map((d) => d.deviceId)).toEqual(['254302511']);

    useApp.getState().signOutAccount();
    expect(useApp.getState().accountDevices).toEqual([]);

    listSpy.mockRestore();
    regSpy.mockRestore();
    pubNmSpy.mockRestore();
  });

  it('leaves the system service out of the account until it is bound', async () => {
    const statusSpy = vi
      .spyOn(api, 'hostServiceStatus')
      .mockResolvedValue({ state: 'running', outdated: false, account: null });
    const listSpy = vi.spyOn(accountServerApi, 'listDevices').mockResolvedValue([]);
    const regSpy = vi
      .spyOn(accountServerApi, 'registerDevice')
      .mockResolvedValue({ deviceId: '254302511' } as Awaited<
        ReturnType<typeof accountServerApi.registerDevice>
      >);
    useApp.setState({
      deviceId: '254302511',
      identityPubkeyHex: 'cc'.repeat(32),
      hostname: 'DESKTOP-LOCAL',
      accountToken: 'sync_tok',
      accountUser: { id: 'u-sync', username: 'carol' } as AccountUserProfile,
      accountDevices: [],
    });

    await useApp.getState().syncAccountDevices({ silent: true });
    expect(regSpy).not.toHaveBeenCalled();

    const registration = {
      deviceId: '254302511',
      identityPubkeyHex: 'cc'.repeat(32),
      deviceProof: 'proof',
    };
    await useApp.getState().registerHostService(registration);
    expect(regSpy.mock.calls[0]?.[2]).toMatchObject(registration);

    useApp.setState({ accountToken: null, accountUser: null, accountDevices: [] });
    statusSpy.mockRestore();
    listSpy.mockRestore();
    regSpy.mockRestore();
  });

  it('says which setting on the other device allows a refused feature', () => {
    const known = String(explainHostDenied('HOST_DENIED:terminal: remote terminals are not allowed'));
    expect(known).not.toContain('HOST_DENIED');
    expect(known).not.toContain('session.denied');
    expect(explainHostDenied('HOST_DENIED:new_feature: not allowed there')).toBe('not allowed there');
    expect(explainHostDenied('RDP_CERT_UNTRUSTED:aa||tls')).toBe('RDP_CERT_UNTRUSTED:aa||tls');
  });

  it('keeps the old settings when the administrator prompt is closed', async () => {
    const saveSpy = vi.spyOn(api, 'saveSettings').mockRejectedValue('ELEVATION_CANCELLED');
    const before = useApp.getState().settings;
    useApp.setState({ toasts: [] });
    await useApp.getState().saveSettings((s) => (s.security.allowFileWrite = false));
    expect(useApp.getState().settings).toBe(before);
    const toast = useApp.getState().toasts[0];
    expect(toast?.tone).toBe('error');
    expect(toast?.text).not.toContain('ELEVATION');
    saveSpy.mockRestore();
  });

  it('decodes both planar I420 and RGBA tile binary session frames accurately', () => {
    const headerObj = {
      netRttMs: 8.5,
      frameMs: 4.2,
      telemetry: {
        seq: 1,
        width: 4,
        height: 4,
        codec: 'h264',
        chroma: 'yuv420',
        targetFps: 60,
        targetBitrateKbps: 4000,
        rttMs: 8.5,
        queuingDelayMs: 1.0,
        dirtyTiles: 1,
        encryptedBytes: 24,
      },
      privacyActive: false,
      displays: [],
      messages: [],
      remoteCursor: null,
      i420: {
        displayWidth: 4,
        displayHeight: 4,
        yWidth: 4,
        yHeight: 4,
        uvWidth: 2,
        uvHeight: 2,
      },
    };
    const headerBytes = new TextEncoder().encode(JSON.stringify(headerObj));
    const yPlane = new Uint8Array(16).fill(180);
    const uPlane = new Uint8Array(4).fill(128);
    const vPlane = new Uint8Array(4).fill(128);
    const buf = new ArrayBuffer(4 + headerBytes.byteLength + 4 + 16 + 4 + 4);
    const view = new DataView(buf);
    const out = new Uint8Array(buf);
    view.setUint32(0, headerBytes.byteLength, true);
    out.set(headerBytes, 4);
    let off = 4 + headerBytes.byteLength;
    view.setUint32(off, 0, true); // tileCount = 0
    off += 4;
    out.set(yPlane, off);
    off += 16;
    out.set(uPlane, off);
    off += 4;
    out.set(vPlane, off);

    const parsed = decodeBinarySessionFrame(buf);
    expect(parsed.tiles).toHaveLength(0);
    expect(parsed.i420).toBeDefined();
    expect(parsed.i420?.displayWidth).toBe(4);
    expect(parsed.i420?.y.byteLength).toBe(16);
    expect(parsed.i420?.y[0]).toBe(180);
    expect(parsed.i420?.u[0]).toBe(128);
    expect(parsed.i420?.v[0]).toBe(128);
  });
});
