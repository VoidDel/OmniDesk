import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { Field, Panel, Pill } from '../../components/layout';
import { PasswordInput } from '../../components/ui';
import { accountServerApi } from '../../lib/consoleClient';
import { useApp } from '../../store/app';

export function AccountRelayPanel() {
  const accountToken = useApp((s) => s.accountToken);
  const accountUser = useApp((s) => s.accountUser);
  return accountUser && accountToken ? <SignedIn /> : <SignIn />;
}

function SignIn() {
  const { t } = useTranslation();
  const consoleUrl = useApp((s) => s.consoleUrl);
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
      await applyAccountSession(consoleUrl, res.accessToken, res.user, res.refreshToken);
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
      await applyAccountSession(consoleUrl, res.accessToken, res.user, res.refreshToken);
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
          <div className="form-foot">
            {mfaTicket && (
              <button type="button" className="btn" onClick={() => setMfaTicket(null)}>
                {t('common.back')}
              </button>
            )}
            <button type="submit" className="btn primary" disabled={busy}>
              <Icon name="bolt" />
              <span>
                {busy ? t('network.account.working') : mfaTicket ? t('network.account.verify') : t('network.account.signIn')}
              </span>
            </button>
          </div>
        </form>
      </Panel>
    </div>
  );
}

function SignedIn() {
  const { t } = useTranslation();
  const consoleUrl = useApp((s) => s.consoleUrl);
  const accountUser = useApp((s) => s.accountUser)!;
  const accountWsConnected = useApp((s) => s.accountWsConnected);
  const nodes = useApp((s) => s.nodes);
  const syncAccountNodes = useApp((s) => s.syncAccountNodes);
  const signOutAccount = useApp((s) => s.signOutAccount);

  const initial = (accountUser.displayName || accountUser.username || '?').slice(0, 1).toUpperCase();

  return (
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
      desc={`所有公有与私有服务器节点均由 Console (${consoleUrl}) 统一配置并自动下发，当前已同步 ${nodes.length} 个节点。`}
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
    />
  );
}
