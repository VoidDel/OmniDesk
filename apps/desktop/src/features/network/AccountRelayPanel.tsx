import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, Panel, Pill, SettingRow, Stat } from '../../components/layout';
import { PasswordInput, Switch } from '../../components/ui';
import { accountServerApi, type PrivateRelayServer } from '../../lib/consoleClient';
import { useApp } from '../../store/app';

interface ServerConfigDraft {
  alias: string;
  regionId: string;
  preferredPort: string;
  maxRelayMbps: string;
  weight: string;
}

export function AccountRelayPanel() {
  const accountToken = useApp((s) => s.accountToken);
  const accountUser = useApp((s) => s.accountUser);
  return accountUser && accountToken ? <SignedIn /> : <SignIn />;
}

function SignIn() {
  const { t } = useTranslation();
  const consoleUrl = useApp((s) => s.consoleUrl);
  const setConsoleUrl = useApp((s) => s.setConsoleUrl);
  const platform = useApp((s) => s.platform);
  const deviceId = useApp((s) => s.deviceId);
  const applyAccountSession = useApp((s) => s.applyAccountSession);
  const notify = useApp((s) => s.notify);
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [mfaTicket, setMfaTicket] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [busy, setBusy] = useState(false);
  const deviceLabel = `OmniDesk-${platform}-${deviceId.slice(0, 3)}`;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    try {
      await fn();
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setBusy(false);
    }
  };

  const login = () =>
    run(async () => {
      if (!identifier.trim() || !password) return;
      const res = await accountServerApi.login(consoleUrl, identifier.trim(), password, deviceLabel);
      if (res.status === 'mfa_required') {
        setMfaTicket(res.mfaTicket);
        return;
      }
      await applyAccountSession(consoleUrl, res.accessToken, res.user);
      setPassword('');
      notify(t('network.account.toast.signedIn', { name: res.user.username }), 'success');
    });

  const verify = () =>
    run(async () => {
      if (!mfaTicket || !mfaCode.trim()) return;
      const res = await accountServerApi.verify2fa(consoleUrl, mfaTicket, mfaCode.trim(), deviceLabel);
      setMfaTicket(null);
      setMfaCode('');
      setPassword('');
      await applyAccountSession(consoleUrl, res.accessToken, res.user);
      notify(t('network.account.toast.signedIn', { name: res.user.username }), 'success');
    });

  return (
    <div className="auth">
      <Panel
        icon={mfaTicket ? 'key' : 'globe'}
        title={mfaTicket ? t('network.account.mfaTitle') : t('network.account.signInTitle')}
        desc={mfaTicket ? t('network.account.mfaDesc') : t('network.account.signInDesc')}
      >
        <form
          className="form-stack"
          onSubmit={(e) => {
            e.preventDefault();
            void (mfaTicket ? verify() : login());
          }}
        >
          {!mfaTicket ? (
            <>
              <Field label={t('network.account.server')} htmlFor="acc-url">
                <input
                  id="acc-url"
                  className="inp mono"
                  value={consoleUrl}
                  onChange={(e) => setConsoleUrl(e.target.value)}
                  placeholder="https://console.example.com"
                  spellCheck={false}
                />
              </Field>
              <Field label={t('network.account.identifier')} htmlFor="acc-id">
                <input
                  id="acc-id"
                  className="inp"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  autoComplete="username"
                  spellCheck={false}
                />
              </Field>
              <Field label={t('network.account.password')}>
                <PasswordInput
                  value={password}
                  onChange={setPassword}
                  label={t('network.account.password')}
                  toggleLabel={t('common.show')}
                  onEnter={() => void login()}
                />
              </Field>
            </>
          ) : (
            <Field label={t('network.account.mfaCode')} htmlFor="acc-mfa">
              <input
                id="acc-mfa"
                className="inp mono"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
              />
            </Field>
          )}
          <div className="btn-row">
            <button type="submit" className="btn primary lg" disabled={busy}>
              {busy ? t('network.account.working') : mfaTicket ? t('network.account.verify') : t('network.account.signIn')}
            </button>
            {mfaTicket && (
              <button type="button" className="btn lg" onClick={() => setMfaTicket(null)}>
                {t('common.back')}
              </button>
            )}
          </div>
          <p className="hint">{t('network.account.why')}</p>
        </form>
      </Panel>
    </div>
  );
}

function SignedIn() {
  const { t } = useTranslation();
  const consoleUrl = useApp((s) => s.consoleUrl);
  const accountToken = useApp((s) => s.accountToken)!;
  const accountUser = useApp((s) => s.accountUser)!;
  const privateServers = useApp((s) => s.privateServers);
  const accountWsConnected = useApp((s) => s.accountWsConnected);
  const setAccountUser = useApp((s) => s.setAccountUser);
  const syncAccountNodes = useApp((s) => s.syncAccountNodes);
  const signOutAccount = useApp((s) => s.signOutAccount);
  const notify = useApp((s) => s.notify);
  const [editing, setEditing] = useState<string | null>(null);
  const [drafts, setDrafts] = useState<Record<string, ServerConfigDraft>>({});

  const deployCmd = `omnidesk-server --owner-id "${accountUser.serverDeployKey}" --console-url "${consoleUrl}"`;
  const initial = (accountUser.displayName || accountUser.username || '?').slice(0, 1).toUpperCase();

  const copy = (text: string) => {
    void navigator.clipboard?.writeText(text);
    notify(t('common.copied'), 'success');
  };

  const getDraft = (srv: PrivateRelayServer): ServerConfigDraft =>
    drafts[srv.serverId] ?? {
      alias: srv.alias,
      regionId: srv.regionId,
      preferredPort: srv.preferredPort ? String(srv.preferredPort) : '',
      maxRelayMbps: String(srv.maxRelayMbps),
      weight: String(srv.weight),
    };

  const setDraft = (srv: PrivateRelayServer, patch: Partial<ServerConfigDraft>) =>
    setDrafts((prev) => ({ ...prev, [srv.serverId]: { ...getDraft(srv), ...patch } }));

  const patchServer = async (srv: PrivateRelayServer, patch: Parameters<typeof accountServerApi.updatePrivateServer>[3]) => {
    try {
      await accountServerApi.updatePrivateServer(consoleUrl, accountToken, srv.serverId, patch);
      await syncAccountNodes();
      return true;
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
      return false;
    }
  };

  const applyDraft = async (srv: PrivateRelayServer) => {
    const d = getDraft(srv);
    const port = d.preferredPort.trim() === '' ? 0 : Math.min(65535, Math.max(0, Number(d.preferredPort) || 0));
    const ok = await patchServer(srv, {
      alias: d.alias.trim() || srv.alias,
      regionId: d.regionId.trim() || srv.regionId,
      preferredPort: srv.portFixed ? undefined : port,
      maxRelayMbps: Math.max(1, Number(d.maxRelayMbps) || srv.maxRelayMbps),
      weight: Math.max(1, Number(d.weight) || srv.weight),
    });
    if (ok) {
      setEditing(null);
      notify(t('network.relay.toast.updated', { name: d.alias || srv.alias }), 'success');
    }
  };

  const rotateKey = async () => {
    try {
      setAccountUser(await accountServerApi.rotateDeployKey(consoleUrl, accountToken));
      notify(t('network.account.toast.keyRotated'), 'warn');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    }
  };

  const unbind = async (srv: PrivateRelayServer) => {
    try {
      await accountServerApi.deletePrivateServer(consoleUrl, accountToken, srv.serverId);
      await syncAccountNodes();
      notify(t('network.relay.toast.unbound', { name: srv.alias }), 'warn');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    }
  };

  const statusPill = (srv: PrivateRelayServer) =>
    !srv.online ? (
      <Pill tone="danger">{t('network.relay.status.offline')}</Pill>
    ) : srv.status === 'draining' ? (
      <Pill tone="warn">{t('network.relay.status.draining')}</Pill>
    ) : (
      <Pill tone="ok">{t('network.relay.status.online')}</Pill>
    );

  return (
    <>
      <Panel
        title={
          <span className="acct">
            <span className="avatar" aria-hidden="true">
              {initial}
            </span>
            <span className="lrow-main">
              <b>{accountUser.displayName || accountUser.username}</b>
              <span className="mono">
                {accountUser.customerUid} · {accountUser.email}
              </span>
            </span>
          </span>
        }
        actions={
          <>
            {accountWsConnected ? (
              <Pill tone="ok">{t('network.account.live')}</Pill>
            ) : (
              <Pill tone="muted">{t('network.account.polling')}</Pill>
            )}
            <button type="button" className="btn" onClick={() => void syncAccountNodes()}>
              <Icon name="refresh" />
              <span>{t('network.account.sync')}</span>
            </button>
            <button type="button" className="btn" onClick={signOutAccount}>
              <Icon name="logout" />
              <span>{t('network.account.signOut')}</span>
            </button>
          </>
        }
      >
        <div className="field">
          <span className="flabel">{t('network.account.deployTitle')}</span>
          <div className="codeblock">
            <code>{deployCmd}</code>
            <button
              type="button"
              className="iconbtn sm"
              title={t('common.copy')}
              aria-label={t('common.copy')}
              onClick={() => copy(deployCmd)}
            >
              <Icon name="copy" />
            </button>
          </div>
          <p className="hint">{t('network.account.deployHint')}</p>
        </div>
        <div className="btn-row">
          <button type="button" className="btn outline" onClick={() => void rotateKey()}>
            <Icon name="key" />
            <span>{t('network.account.rotateKey')}</span>
          </button>
          <span className="hint">{t('network.account.rotateHint')}</span>
        </div>
      </Panel>

      {privateServers.length === 0 ? (
        <Panel>
          <EmptyState icon="drive" title={t('network.relay.emptyTitle')} desc={t('network.relay.emptyDesc')} />
        </Panel>
      ) : (
        privateServers.map((srv) => {
          const draft = getDraft(srv);
          const isEditing = editing === srv.serverId;
          return (
            <Panel
              key={srv.serverId}
              icon="drive"
              title={srv.alias}
              desc={
                <span className="mono">
                  {srv.publicAddr} · {srv.regionId}
                </span>
              }
              actions={
                <>
                  {statusPill(srv)}
                  <Pill tone="muted" dot={false}>
                    {srv.portFixed ? t('network.relay.portFixed') : t('network.relay.portDynamic')}
                  </Pill>
                </>
              }
              footer={
                <>
                  <button
                    type="button"
                    className={isEditing ? 'btn' : 'btn outline'}
                    onClick={() => setEditing(isEditing ? null : srv.serverId)}
                  >
                    <Icon name={isEditing ? 'x' : 'edit'} />
                    <span>{isEditing ? t('common.cancel') : t('network.relay.edit')}</span>
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() =>
                      void patchServer(srv, { status: srv.status === 'draining' ? 'online' : 'draining' })
                    }
                  >
                    <Icon name={srv.status === 'draining' ? 'play' : 'pause'} />
                    <span>{srv.status === 'draining' ? t('network.relay.resume') : t('network.relay.drain')}</span>
                  </button>
                  <span className="spacer" />
                  <button type="button" className="btn danger" onClick={() => void unbind(srv)}>
                    <Icon name="trash" />
                    <span>{t('network.relay.unbind')}</span>
                  </button>
                </>
              }
            >
              <div className="stats">
                <Stat inset label={t('network.relay.relays')} value={srv.activeRelays} />
                <Stat
                  inset
                  label={t('network.relay.bandwidth')}
                  value={`${(srv.usedBandwidthBps / 1_000_000).toFixed(1)} / ${srv.maxRelayMbps} Mbps`}
                />
                <Stat
                  inset
                  label={t('network.relay.port')}
                  value={srv.preferredPort && !srv.portFixed ? `:${srv.preferredPort}` : t('network.relay.portAuto')}
                />
              </div>
              {srv.lastPortError && (
                <div className="notice" role="status">
                  <Icon name="alert" />
                  <span>{t('network.relay.portError', { error: srv.lastPortError })}</span>
                </div>
              )}
              <div className="set-group">
                <SettingRow title={t('network.relay.relayToggle')} desc={t('network.relay.relayToggleDesc')}>
                  <Switch
                    label={t('network.relay.relayToggle')}
                    checked={srv.relayEnabled}
                    onChange={(v) => void patchServer(srv, { relayEnabled: v })}
                  />
                </SettingRow>
              </div>
              {isEditing && (
                <div className="srv-edit">
                  <div className="form-grid">
                    <Field label={t('network.relay.field.alias')}>
                      <input className="inp" value={draft.alias} onChange={(e) => setDraft(srv, { alias: e.target.value })} />
                    </Field>
                    <Field label={t('network.relay.field.region')}>
                      <input className="inp" value={draft.regionId} onChange={(e) => setDraft(srv, { regionId: e.target.value })} />
                    </Field>
                    <Field
                      label={t('network.relay.field.port')}
                      hint={srv.portFixed ? t('network.relay.field.portFixedHint') : t('network.relay.field.portHint')}
                    >
                      <input
                        className="inp mono"
                        inputMode="numeric"
                        value={draft.preferredPort}
                        disabled={srv.portFixed}
                        placeholder={t('network.relay.portAuto')}
                        onChange={(e) => setDraft(srv, { preferredPort: e.target.value.replace(/\D/g, '') })}
                      />
                    </Field>
                    <Field label={t('network.relay.field.maxMbps')}>
                      <input
                        className="inp mono"
                        inputMode="numeric"
                        value={draft.maxRelayMbps}
                        onChange={(e) => setDraft(srv, { maxRelayMbps: e.target.value.replace(/\D/g, '') })}
                      />
                    </Field>
                    <Field label={t('network.relay.field.weight')} hint={t('network.relay.field.weightHint')}>
                      <input
                        className="inp mono"
                        inputMode="numeric"
                        value={draft.weight}
                        onChange={(e) => setDraft(srv, { weight: e.target.value.replace(/\D/g, '') })}
                      />
                    </Field>
                  </div>
                  <div className="btn-row">
                    <button type="button" className="btn primary" onClick={() => void applyDraft(srv)}>
                      <Icon name="check" />
                      <span>{t('common.apply')}</span>
                    </button>
                  </div>
                </div>
              )}
            </Panel>
          );
        })
      )}
    </>
  );
}
