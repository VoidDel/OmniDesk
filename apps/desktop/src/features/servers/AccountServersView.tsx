import { useState } from 'react';

import { Icon } from '../../components/Icon';
import { Switch } from '../../components/ui';
import { accountServerApi, type PrivateRelayServer } from '../../lib/consoleClient';
import { useApp } from '../../store/app';

interface ServerConfigDraft {
  alias: string;
  regionId: string;
  preferredPort: string;
  maxRelayMbps: string;
  weight: string;
}

export function AccountServersView() {
  const consoleUrl = useApp((s) => s.consoleUrl);
  const setConsoleUrl = useApp((s) => s.setConsoleUrl);
  const accountToken = useApp((s) => s.accountToken);
  const accountUser = useApp((s) => s.accountUser);
  const privateServers = useApp((s) => s.privateServers);
  const accountWsConnected = useApp((s) => s.accountWsConnected);
  const platform = useApp((s) => s.platform);
  const deviceId = useApp((s) => s.deviceId);
  const applyAccountSession = useApp((s) => s.applyAccountSession);
  const setAccountUser = useApp((s) => s.setAccountUser);
  const syncAccountNodes = useApp((s) => s.syncAccountNodes);
  const signOutAccount = useApp((s) => s.signOutAccount);
  const notify = useApp((s) => s.notify);

  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [mfaTicket, setMfaTicket] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [drafts, setDrafts] = useState<Record<string, ServerConfigDraft>>({});

  const deviceLabel = `OmniDesk-${platform}-${deviceId.slice(0, 3)}`;

  const handleLogin = async () => {
    if (!identifier.trim() || !password) return;
    setBusy(true);
    try {
      const res = await accountServerApi.login(consoleUrl, identifier.trim(), password, deviceLabel);
      if (res.status === 'mfa_required') {
        setMfaTicket(res.mfaTicket);
        notify('Two-factor authentication code required', 'info');
      } else {
        await applyAccountSession(consoleUrl, res.accessToken, res.user);
        setPassword('');
        notify(`Signed in as ${res.user.username} (${res.user.customerUid})`, 'success');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleVerify2fa = async () => {
    if (!mfaTicket || !mfaCode.trim()) return;
    setBusy(true);
    try {
      const res = await accountServerApi.verify2fa(consoleUrl, mfaTicket, mfaCode.trim(), deviceLabel);
      setMfaTicket(null);
      setMfaCode('');
      setPassword('');
      await applyAccountSession(consoleUrl, res.accessToken, res.user);
      notify(`Signed in as ${res.user.username} (${res.user.customerUid})`, 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setBusy(false);
    }
  };

  if (!accountUser || !accountToken) {
    return (
      <div className="desk-home">
        <div className="desk-cards">
          <section className="desk-card">
            <header className="desk-card-hd">
              <Icon name="globe" />
              <h2>Sign In to Sync Account & Single-Port Relay Servers</h2>
            </header>
            <p className="desk-k">
              Sign in with your OmniDesk account to receive your unique Customer UID (
              <code>U-xxxxxxxx</code>) and automatically distribute any private{' '}
              <code>OmniDesk-Server --owner-id</code> nodes to all your logged-in devices.
            </p>
            {!mfaTicket ? (
              <form
                className="desk-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleLogin();
                }}
              >
                <input
                  className="inp"
                  value={consoleUrl}
                  onChange={(e) => setConsoleUrl(e.target.value)}
                  placeholder="Management Server URL (e.g. https://console.example.com)"
                  spellCheck={false}
                />
                <input
                  className="inp"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="Username or Email"
                  spellCheck={false}
                />
                <input
                  type="password"
                  className="inp"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Password"
                />
                <div className="desk-actions">
                  <button type="submit" className="btn primary" disabled={busy}>
                    <Icon name="bolt" />
                    <span>{busy ? 'Signing in…' : 'Sign In & Sync Nodes'}</span>
                  </button>
                </div>
              </form>
            ) : (
              <form
                className="desk-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleVerify2fa();
                }}
              >
                <input
                  className="inp"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="6-digit Authenticator TOTP or Recovery Code"
                />
                <div className="desk-actions">
                  <button type="submit" className="btn primary" disabled={busy}>
                    <span>Verify 2FA</span>
                  </button>
                  <button type="button" className="btn" onClick={() => setMfaTicket(null)}>
                    <span>Back</span>
                  </button>
                </div>
              </form>
            )}
          </section>
        </div>
      </div>
    );
  }

  const deployCmd = `omnidesk-server --owner-id "${accountUser.serverDeployKey}" --console-url "${consoleUrl}"`;

  const copyText = (label: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    notify(`Copied ${label}`, 'success');
  };

  const rotateKey = async () => {
    const updated = await accountServerApi.rotateDeployKey(consoleUrl, accountToken);
    setAccountUser(updated);
    notify(`Rotated deploy key for ${updated.customerUid}`, 'warn');
  };

  const getDraft = (srv: PrivateRelayServer): ServerConfigDraft =>
    drafts[srv.serverId] ?? {
      alias: srv.alias,
      regionId: srv.regionId,
      preferredPort: srv.preferredPort ? String(srv.preferredPort) : '',
      maxRelayMbps: String(srv.maxRelayMbps),
      weight: String(srv.weight),
    };

  const setDraft = (srv: PrivateRelayServer, patch: Partial<ServerConfigDraft>) => {
    const cur = getDraft(srv);
    setDrafts((prev) => ({ ...prev, [srv.serverId]: { ...cur, ...patch } }));
  };

  const applyServerPatch = async (srv: PrivateRelayServer) => {
    const d = getDraft(srv);
    const trimmedPort = d.preferredPort.trim();
    const parsedPort = trimmedPort === '' ? 0 : Math.min(65535, Math.max(0, Number(trimmedPort) || 0));
    await accountServerApi.updatePrivateServer(consoleUrl, accountToken, srv.serverId, {
      alias: d.alias.trim() || srv.alias,
      regionId: d.regionId.trim() || srv.regionId,
      preferredPort: srv.portFixed ? undefined : parsedPort,
      maxRelayMbps: Math.max(1, Number(d.maxRelayMbps) || srv.maxRelayMbps),
      weight: Math.max(1, Number(d.weight) || srv.weight),
    });
    await syncAccountNodes();
    notify(
      parsedPort > 0 && !srv.portFixed
        ? `Pushed port :${parsedPort} & policy to ${d.alias || srv.alias}`
        : `Updated private server ${d.alias || srv.alias}`,
      'success',
    );
  };

  const toggleRelay = async (srv: PrivateRelayServer, relayEnabled: boolean) => {
    await accountServerApi.updatePrivateServer(consoleUrl, accountToken, srv.serverId, {
      relayEnabled,
    });
    await syncAccountNodes();
    notify(
      relayEnabled
        ? `Enabled E2EE Blind Relay on ${srv.alias}`
        : `Paused relay forwarding on ${srv.alias}`,
      'info',
    );
  };

  const toggleDrain = async (srv: PrivateRelayServer) => {
    const nextStatus = srv.status === 'draining' ? 'online' : 'draining';
    await accountServerApi.updatePrivateServer(consoleUrl, accountToken, srv.serverId, {
      status: nextStatus,
    });
    await syncAccountNodes();
    notify(`${srv.alias} set to ${nextStatus.toUpperCase()}`, 'info');
  };

  const unbindServer = async (srv: PrivateRelayServer) => {
    await accountServerApi.deletePrivateServer(consoleUrl, accountToken, srv.serverId);
    await syncAccountNodes();
    notify(`Unbound ${srv.alias} from your account`, 'warn');
  };

  return (
    <div className="desk-home">
      <div className="desk-cards">
        <section className="desk-card">
          <header className="desk-card-hd">
            <Icon name="shield" />
            <h2>
              Account {accountUser.username} · Customer UID: {accountUser.customerUid}
            </h2>
          </header>
          <div className="desk-kv">
            <div>
              <span className="desk-k">Live AccountNetMap Stream</span>
              <strong>
                {accountWsConnected ? '● Connected (Real-Time WSS)' : '○ Polling Snapshot'}
              </strong>
            </div>
            <div>
              <span className="desk-k">Enrolled Private Servers</span>
              <strong>{privateServers.length} Single-Port Node(s)</strong>
            </div>
          </div>
          <div style={{ margin: '10px 0' }}>
            <span className="desk-k">
              1-Line Native Deploy (Random Boot Port → Remote Console Port Control)
            </span>
            <code style={{ display: 'block', wordBreak: 'break-all', fontSize: '0.8rem' }}>
              {deployCmd}
            </code>
          </div>
          <div className="desk-actions">
            <button
              type="button"
              className="btn primary"
              onClick={() => copyText('deploy command', deployCmd)}
            >
              <Icon name="copy" />
              <span>Copy Deploy Command</span>
            </button>
            <button type="button" className="btn" onClick={() => void syncAccountNodes()}>
              <Icon name="refresh" />
              <span>Sync Nodes</span>
            </button>
            <button type="button" className="btn" onClick={() => void rotateKey()}>
              <span>Rotate Key</span>
            </button>
            <button type="button" className="btn" onClick={signOutAccount}>
              <span>Sign Out</span>
            </button>
          </div>
        </section>

        {privateServers.map((srv) => {
          const draft = getDraft(srv);
          const usedMbps = (srv.usedBandwidthBps / 1_000_000).toFixed(1);
          return (
            <section key={srv.serverId} className="desk-card">
              <header className="desk-card-hd">
                <span className={`desk-dot ${srv.online ? 'ok' : ''}`} />
                <h2>
                  {srv.alias} ({srv.portFixed ? 'DOCKER FIXED' : 'DYNAMIC PORT'} ·{' '}
                  {srv.online ? srv.status.toUpperCase() : 'OFFLINE'})
                </h2>
              </header>
              <div className="desk-kv">
                <div>
                  <span className="desk-k">Unified UDP/TCP Endpoint</span>
                  <strong>
                    {srv.publicAddr}
                    {srv.preferredPort && !srv.portFixed ? ` (Target :${srv.preferredPort})` : ''}
                  </strong>
                </div>
                <div>
                  <span className="desk-k">Active Relays & Bandwidth</span>
                  <strong>
                    {srv.activeRelays} relays · {usedMbps} / {srv.maxRelayMbps} Mbps
                  </strong>
                </div>
              </div>
              {srv.lastPortError && (
                <p className="desk-k" style={{ color: 'var(--danger, #ff6b6b)' }}>
                  Port hot-rebind notice: {srv.lastPortError}
                </p>
              )}
              <div className="desk-setting-row">
                <span>Single-Port E2EE Blind Relay Forwarding</span>
                <Switch
                  label="Single-Port E2EE Blind Relay"
                  checked={srv.relayEnabled}
                  onChange={(v) => void toggleRelay(srv, v)}
                />
              </div>
              <div className="desk-actions" style={{ flexWrap: 'wrap', marginTop: 8 }}>
                <input
                  className="inp"
                  value={draft.alias}
                  onChange={(e) => setDraft(srv, { alias: e.target.value })}
                  placeholder="Alias"
                  style={{ width: 135 }}
                />
                <input
                  className="inp"
                  value={draft.regionId}
                  onChange={(e) => setDraft(srv, { regionId: e.target.value })}
                  placeholder="Region"
                  style={{ width: 100 }}
                />
                <input
                  className="inp"
                  value={draft.preferredPort}
                  disabled={srv.portFixed}
                  onChange={(e) => setDraft(srv, { preferredPort: e.target.value })}
                  placeholder={srv.portFixed ? 'Fixed' : 'Auto Port'}
                  title={
                    srv.portFixed
                      ? 'Bridged Docker uses fixed container port mapping'
                      : 'Assign specific UDP/TCP port (blank or 0 = auto)'
                  }
                  style={{ width: 100 }}
                />
                <input
                  className="inp"
                  value={draft.maxRelayMbps}
                  onChange={(e) => setDraft(srv, { maxRelayMbps: e.target.value })}
                  placeholder="Max Mbps"
                  style={{ width: 90 }}
                />
                <input
                  className="inp"
                  value={draft.weight}
                  onChange={(e) => setDraft(srv, { weight: e.target.value })}
                  placeholder="Weight"
                  style={{ width: 80 }}
                />
                <button
                  type="button"
                  className="btn primary"
                  onClick={() => void applyServerPatch(srv)}
                >
                  <Icon name="sliders" />
                  <span>Apply</span>
                </button>
                <button type="button" className="btn" onClick={() => void toggleDrain(srv)}>
                  <span>{srv.status === 'draining' ? 'Bring Online' : 'Drain'}</span>
                </button>
                <button type="button" className="btn" onClick={() => void unbindServer(srv)}>
                  <span>Unbind</span>
                </button>
              </div>
            </section>
          );
        })}
      </div>
    </div>
  );
}
