import { formatDeviceId } from '@omnidesk/ui-shared';
import { onSystemThemeChange, type Platform } from 'omni-ui';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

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
        s.notify('已连续 7 天未使用，账号已自动退出登录', 'warn');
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
        const box = document.getElementById('quick-connect') as HTMLInputElement | null;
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
          title="远程访问安全验证"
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
                <span>{pendingAuth.busy ? '验证并连接中...' : '验证并连接'}</span>
              </button>
            </>
          }
        >
          <div className="form-stack">
            <p className="hint" style={{ margin: 0 }}>
              正在连接设备 <b className="mono">{formatDeviceId(pendingAuth.targetId)}</b>，请输入该设备的一次性验证码或无人值守访问密码：
            </p>
            <Field label="验证码 / 访问密码">
              <PasswordInput
                value={authCodeInput}
                onChange={setAuthCodeInput}
                label="验证码 / 访问密码"
                toggleLabel={t('common.show')}
                autoFocus
                onEnter={() => void submitAuthCode(authCodeInput)}
              />
            </Field>
            {pendingAuth.error && (
              <p style={{ margin: 0, color: 'var(--danger, #e5484d)', fontSize: '0.86rem' }}>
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
            ? '仅直连'
            : pendingRdp.connectionMode === 'peer_relay'
              ? '仅中转'
              : null;
        return (
          <Modal
            title="RDP 远程桌面连接 (IronRDP / P2P 隧道)"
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
                    })
                  }
                >
                  <Icon name="play" />
                  <span>{pendingRdp.busy ? '正在建立 RDP 会话...' : '启动 RDP 连接'}</span>
                </button>
              </>
            }
          >
            <div className="form-stack">
              <p className="hint" style={{ margin: 0 }}>
                {isNineDigitDeviceId ? '目标设备: ' : '目标主机: '}
                <b className="mono">
                  {isNineDigitDeviceId ? formatDeviceId(hostOnly) : pendingRdp.target}
                </b>
                {isNineDigitDeviceId
                  ? ` · 自动通过 E2EE P2P 隧道转发至对方 3389 端口${rdpModeLabel ? `（${rdpModeLabel}）` : ''}`
                  : activeSession
                    ? ' · 将自动经由当前 E2EE P2P 多路隧道转发'
                    : ''}
              </p>
              <Field label="连接引擎">
                <Segmented<'ironrdp' | 'native'>
                  label="连接引擎"
                  value={rdpEngine}
                  onChange={setRdpEngine}
                  options={[
                    ['ironrdp', '内置 IronRDP (wgpu 渲染)'],
                    ['native', '系统原生 (.rdp 隧道)'],
                  ]}
                />
              </Field>
              {isNineDigitDeviceId && (
                <Field label="对方设备验证码 / 访问密码（同账号免密可留空）">
                  <PasswordInput
                    value={rdpAccessCode}
                    onChange={setRdpAccessCode}
                    label="对方设备验证码"
                    toggleLabel={t('common.show')}
                  />
                </Field>
              )}
              <div className="form-grid">
                <Field label="用户名">
                  <input
                    className="inp"
                    value={rdpUser}
                    onChange={(e) => setRdpUser(e.target.value)}
                    spellCheck={false}
                  />
                </Field>
                <Field label="域 (可选)">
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
                <Field label="登录密码 (CredSSP / NTLMv2)">
                  <PasswordInput
                    value={rdpPassword}
                    onChange={setRdpPassword}
                    label="登录密码"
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
              {pendingRdp.error && (
                <p style={{ margin: 0, color: 'var(--danger, #e5484d)', fontSize: '0.86rem' }}>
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
