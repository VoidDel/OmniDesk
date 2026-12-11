import { formatDeviceId } from '@omnidesk/ui-shared';
import { onSystemThemeChange, type Platform } from 'omni-ui';
import { useEffect, useState } from 'react';
import { Trans, useTranslation } from 'react-i18next';

import { Icon } from './components/Icon';
import { Field } from './components/layout';
import { Modal, PasswordInput, Segmented, Toasts } from './components/ui';
import { DevicesView } from './features/devices/DevicesView';
import { DiscoveryView } from './features/discovery/DiscoveryView';
import { HomeView } from './features/home/HomeView';
import { ControlledMonitorView } from './features/monitor/ControlledMonitorView';
import { SessionView } from './features/session/SessionView';
import { SettingsView } from './features/settings/SettingsView';
import { ResizeEdges, Sidebar, StatusBar, TitleBar } from './features/shell/Chrome';
import { buildAccountWsUrl, isAccessTokenFresh, type AccountWsEvent } from './lib/consoleClient';
import { applyTheme } from './lib/theme';
import { SESSION_INACTIVITY_LIMIT_MS, useApp } from './store/app';

export function App({ platform }: { platform: Platform }) {
  const { t } = useTranslation();
  const section = useApp((s) => s.section);
  const activeSession = useApp((s) => s.activeSession);
  const endRemoteSession = useApp((s) => s.endRemoteSession);
  const appearance = useApp((s) => s.settings.appearance);
  const consoleUrl = useApp((s) => s.consoleUrl);
  const accountToken = useApp((s) => s.accountToken);
  const accountRefreshToken = useApp((s) => s.accountRefreshToken);
  const refreshAccountToken = useApp((s) => s.refreshAccountToken);
  const markUserActivity = useApp((s) => s.markUserActivity);
  const syncAccountNodes = useApp((s) => s.syncAccountNodes);
  const refreshNetworkStatus = useApp((s) => s.refreshNetworkStatus);
  const refreshHostRegistration = useApp((s) => s.refreshHostRegistration);
  const handleAccountWsEvent = useApp((s) => s.handleAccountWsEvent);
  const setAccountWsConnected = useApp((s) => s.setAccountWsConnected);
  const toasts = useApp((s) => s.toasts);
  const dismissToast = useApp((s) => s.dismissToast);
  const pendingAuth = useApp((s) => s.pendingAuth);
  const cancelAuthPrompt = useApp((s) => s.cancelAuthPrompt);
  const submitAuthCode = useApp((s) => s.submitAuthCode);
  const pendingRdp = useApp((s) => s.pendingRdp);
  const cancelRdpPrompt = useApp((s) => s.cancelRdpPrompt);
  const submitRdpConnect = useApp((s) => s.submitRdpConnect);
  const connectTo = useApp((s) => s.connectTo);
  const [authCodeInput, setAuthCodeInput] = useState('');
  const [rdpUser, setRdpUser] = useState('Administrator');
  const [rdpPassword, setRdpPassword] = useState('');
  const [rdpDomain, setRdpDomain] = useState('');
  const [rdpAccessCode, setRdpAccessCode] = useState('');
  const [rdpEngine, setRdpEngine] = useState<'ironrdp' | 'native'>('ironrdp');

  useEffect(() => {
    if (pendingAuth) setAuthCodeInput('');
  }, [pendingAuth?.targetId]);

  useEffect(() => {
    if (!pendingRdp) return;
    const raw = pendingRdp.target.replace(/^rdp:\/\//i, '');
    const at = raw.lastIndexOf('@');
    if (at > 0) {
      setRdpUser(raw.slice(0, at));
    }
    setRdpPassword('');
    setRdpAccessCode(pendingRdp.accessCode ?? '');
  }, [pendingRdp?.target]);

  useEffect(() => {
    void refreshNetworkStatus();
    const timer = window.setInterval(() => void refreshNetworkStatus(), 10_000);
    return () => window.clearInterval(timer);
  }, [refreshNetworkStatus]);

  useEffect(() => {
    void refreshHostRegistration();
    const timer = window.setInterval(() => void refreshHostRegistration(), 2_000);
    return () => window.clearInterval(timer);
  }, [refreshHostRegistration]);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void import('@tauri-apps/api/event')
      .then(({ listen }) =>
        listen<string>('omnidesk-deep-link', (ev) => {
          const raw = String(ev.payload ?? '').trim();
          if (/^omnidesk:\/\/auth(?:\?|$)/i.test(raw)) {
            const qIdx = raw.indexOf('?');
            const params = new URLSearchParams(qIdx >= 0 ? raw.slice(qIdx + 1) : '');
            const code = params.get('code')?.trim() ?? '';
            const state = params.get('state')?.trim() ?? '';
            if (code && state) {
              void useApp.getState().completeBrowserAuth(code, state);
            }
            return;
          }
          const m = raw.match(/^omnidesk:\/\/connect\/([^/?#]+)/i);
          if (m?.[1]) {
            void connectTo(decodeURIComponent(m[1]));
          }
        }),
      )
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {
        // Non-Tauri browser preview
      });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [connectTo]);

  useEffect(() => {
    const onActive = () => markUserActivity();
    window.addEventListener('pointerdown', onActive, { passive: true });
    window.addEventListener('keydown', onActive, { passive: true });
    window.addEventListener('focus', onActive);
    return () => {
      window.removeEventListener('pointerdown', onActive);
      window.removeEventListener('keydown', onActive);
      window.removeEventListener('focus', onActive);
    };
  }, [markUserActivity]);

  useEffect(() => {
    if (!accountToken || !accountRefreshToken) return;
    const CHECK_INTERVAL_MS = 2 * 60 * 1000;
    const RENEW_BEFORE_EXPIRY_MS = 5 * 60 * 1000;
    const checkAndRenew = () => {
      const s = useApp.getState();
      if (!s.accountToken || !s.accountRefreshToken) return;
      if (!s.activeSession && Date.now() - s.lastActivityAt >= SESSION_INACTIVITY_LIMIT_MS) {
        s.signOutAccount();
        s.notify(t('account.idleSignedOut'), 'warn');
        return;
      }
      if (!isAccessTokenFresh(s.accountToken, RENEW_BEFORE_EXPIRY_MS)) {
        void refreshAccountToken({ silent: true });
      }
    };
    const timer = window.setInterval(checkAndRenew, CHECK_INTERVAL_MS);
    const onResume = () => {
      if (document.visibilityState === 'visible') {
        checkAndRenew();
      }
    };
    window.addEventListener('focus', checkAndRenew);
    document.addEventListener('visibilitychange', onResume);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('focus', checkAndRenew);
      document.removeEventListener('visibilitychange', onResume);
    };
  }, [accountToken, accountRefreshToken, refreshAccountToken]);

  useEffect(() => {
    if (!accountToken) return;
    void syncAccountNodes();
    if (typeof globalThis.WebSocket === 'undefined') return;
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(buildAccountWsUrl(consoleUrl, accountToken));
      ws.onopen = () => setAccountWsConnected(true);
      ws.onclose = () => setAccountWsConnected(false);
      ws.onmessage = (ev) => {
        try {
          handleAccountWsEvent(JSON.parse(String(ev.data)) as AccountWsEvent);
        } catch {
          // Ignore malformed frames
        }
      };
    } catch {
      setAccountWsConnected(false);
    }
    return () => {
      ws?.close();
      setAccountWsConnected(false);
    };
  }, [accountToken, consoleUrl, syncAccountNodes, handleAccountWsEvent, setAccountWsConnected]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
      const key = e.key.toLowerCase();
      if (key === ',') {
        e.preventDefault();
        const s = useApp.getState();
        s.setSection(s.section === 'settings' ? 'remote' : 'settings');
      } else if (key === 'f' || key === 'k') {
        e.preventDefault();
        // The home page hides the title-bar box and owns its own connect field.
        const box =
          document.querySelector<HTMLInputElement>('.connect-target-inp') ??
          (document.getElementById('quick-connect') as HTMLInputElement | null);
        box?.focus();
        box?.select();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (appearance.mode !== 'system') return;
    return onSystemThemeChange(() => applyTheme(appearance, platform, true));
  }, [appearance, platform]);

  return (
    <div className="window">
      <Sidebar platform={platform} />
      <div className="maincol">
        <TitleBar platform={platform} />
        <main className={`content${!activeSession && section === 'remote' ? ' content-fixed' : ''}`}>
          {activeSession && section === 'remote' ? (
            <SessionView
              sessionId={activeSession.sessionId}
              targetId={activeSession.targetId}
              onClose={() => void endRemoteSession()}
            />
          ) : section === 'settings' ? (
            <SettingsView />
          ) : section === 'devices' ? (
            <DevicesView />
          ) : section === 'discovery' ? (
            <DiscoveryView />
          ) : section === 'monitor' ? (
            <ControlledMonitorView />
          ) : (
            <HomeView />
          )}
        </main>
        <StatusBar />
      </div>
      {pendingAuth && (
        <Modal
          title={t('auth.title')}
          onClose={cancelAuthPrompt}
          closeLabel={t('common.close')}
          width={420}
          footer={
            <>
              <button
                type="button"
                className="btn"
                disabled={pendingAuth.busy}
                onClick={cancelAuthPrompt}
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className="btn primary"
                disabled={pendingAuth.busy || !authCodeInput.trim()}
                onClick={() => void submitAuthCode(authCodeInput)}
              >
                <Icon name="shield" />
                <span>{pendingAuth.busy ? t('auth.submitting') : t('auth.submit')}</span>
              </button>
            </>
          }
        >
          <div className="form-stack">
            <p className="hint" style={{ margin: 0 }}>
              <Trans
                i18nKey="auth.prompt"
                values={{ id: formatDeviceId(pendingAuth.targetId) }}
                components={{ b: <b className="mono" /> }}
              />
            </p>
            <Field label={t('auth.codeLabel')}>
              <PasswordInput
                value={authCodeInput}
                onChange={setAuthCodeInput}
                label={t('auth.codeLabel')}
                toggleLabel={t('common.show')}
                autoFocus
                onEnter={() => void submitAuthCode(authCodeInput)}
              />
            </Field>
            {pendingAuth.error && (
              <p className="err" role="alert" style={{ margin: 0 }}>
                {pendingAuth.error}
              </p>
            )}
          </div>
        </Modal>
      )}
      {pendingRdp && (() => {
        const rawHost = pendingRdp.target.replace(/^rdp:\/\//i, '');
        const atIdx = rawHost.lastIndexOf('@');
        const hostPort = atIdx > 0 ? rawHost.slice(atIdx + 1) : rawHost;
        const hostOnly = hostPort.split(':')[0]?.trim() ?? '';
        const isNineDigitDeviceId =
          /^[\d\s]+$/.test(hostOnly) && hostOnly.replace(/\s+/g, '').length === 9;
        const rdpModeLabel =
          pendingRdp.connectionMode === 'force_direct'
            ? t('connect.route.directOnly')
            : pendingRdp.connectionMode === 'peer_relay'
              ? t('connect.route.relayOnly')
              : null;
        return (
          <Modal
            title={t('rdp.title')}
            onClose={cancelRdpPrompt}
            closeLabel={t('common.close')}
            width={460}
            footer={
              <>
                <button
                  type="button"
                  className="btn"
                  disabled={pendingRdp.busy}
                  onClick={cancelRdpPrompt}
                >
                  {t('common.cancel')}
                </button>
                <button
                  type="button"
                  className="btn primary"
                  disabled={
                    pendingRdp.busy ||
                    !rdpUser.trim() ||
                    (rdpEngine === 'ironrdp' && !rdpPassword)
                  }
                  onClick={() =>
                    void submitRdpConnect({
                      username: rdpUser.trim(),
                      password: rdpPassword,
                      domain: rdpDomain.trim() || undefined,
                      accessCode: rdpAccessCode.trim() || undefined,
                      viaSessionId: activeSession?.sessionId,
                      useNativeClient: rdpEngine === 'native',
                      trustCert: rdpEngine === 'ironrdp' && Boolean(pendingRdp.cert),
                    })
                  }
                >
                  <Icon name="play" />
                  <span>
                    {pendingRdp.busy
                      ? t('rdp.submitting')
                      : pendingRdp.cert && rdpEngine === 'ironrdp'
                        ? t('rdp.cert.trust')
                        : t('rdp.submit')}
                  </span>
                </button>
              </>
            }
          >
            <div className="form-stack">
              <p className="hint" style={{ margin: 0 }}>
                {isNineDigitDeviceId ? t('rdp.targetDevice') : t('rdp.targetHost')}{' '}
                <b className="mono">
                  {isNineDigitDeviceId ? formatDeviceId(hostOnly) : pendingRdp.target}
                </b>
                {isNineDigitDeviceId
                  ? `${t('rdp.viaDeviceTunnel')}${rdpModeLabel ? ` (${rdpModeLabel})` : ''}`
                  : activeSession
                    ? t('rdp.viaSession')
                    : ''}
              </p>
              <Field label={t('rdp.engine')}>
                <Segmented<'ironrdp' | 'native'>
                  label={t('rdp.engine')}
                  value={rdpEngine}
                  onChange={setRdpEngine}
                  options={[
                    ['ironrdp', t('rdp.engineIron')],
                    ['native', t('rdp.engineNative')],
                  ]}
                />
              </Field>
              {isNineDigitDeviceId && (
                <Field label={t('rdp.peerCode')}>
                  <PasswordInput
                    value={rdpAccessCode}
                    onChange={setRdpAccessCode}
                    label={t('rdp.peerCodeShort')}
                    toggleLabel={t('common.show')}
                  />
                </Field>
              )}
              <div className="form-grid">
                <Field label={t('common.username')}>
                  <input
                    className="inp"
                    value={rdpUser}
                    onChange={(e) => setRdpUser(e.target.value)}
                    spellCheck={false}
                  />
                </Field>
                <Field label={t('rdp.domain')}>
                  <input
                    className="inp"
                    value={rdpDomain}
                    onChange={(e) => setRdpDomain(e.target.value)}
                    placeholder="WORKGROUP"
                    spellCheck={false}
                  />
                </Field>
              </div>
              {rdpEngine === 'ironrdp' && (
                <Field label={t('rdp.loginPassword')}>
                  <PasswordInput
                    value={rdpPassword}
                    onChange={setRdpPassword}
                    label={t('rdp.loginPasswordShort')}
                    toggleLabel={t('common.show')}
                    autoFocus
                    onEnter={() =>
                      void submitRdpConnect({
                        username: rdpUser.trim(),
                        password: rdpPassword,
                        domain: rdpDomain.trim() || undefined,
                        accessCode: rdpAccessCode.trim() || undefined,
                        viaSessionId: activeSession?.sessionId,
                        useNativeClient: false,
                      })
                    }
                  />
                </Field>
              )}
              {pendingRdp.cert && rdpEngine === 'ironrdp' && (
                <div role="alert">
                  <p className="err" style={{ margin: 0 }}>
                    {pendingRdp.cert.expected ? t('rdp.cert.changed') : t('rdp.cert.unknown')}{' '}
                    {!pendingRdp.cert.nla && t('rdp.cert.noNla')}
                  </p>
                  <p className="hint mono" style={{ margin: '8px 0 0', wordBreak: 'break-all' }}>
                    {t('rdp.cert.presented')} {pendingRdp.cert.presented}
                  </p>
                  {pendingRdp.cert.expected && (
                    <p className="hint mono" style={{ margin: '4px 0 0', wordBreak: 'break-all' }}>
                      {t('rdp.cert.expected')} {pendingRdp.cert.expected}
                    </p>
                  )}
                </div>
              )}
              {pendingRdp.error && (
                <p className="err" role="alert" style={{ margin: 0 }}>
                  {pendingRdp.error}
                </p>
              )}
            </div>
          </Modal>
        );
      })()}
      <Toasts toasts={toasts} onDismiss={dismissToast} closeLabel={t('common.close')} />
      <ResizeEdges platform={platform} />
    </div>
  );
}
