import { formatDeviceId } from '@omnidesk/ui-shared';
import { onSystemThemeChange, type Platform } from 'omni-ui';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from './components/Icon';
import { Field } from './components/layout';
import { Modal, PasswordInput, Toasts } from './components/ui';
import { DevicesView } from './features/devices/DevicesView';
import { HomeView } from './features/home/HomeView';
import { ControlledMonitorView } from './features/monitor/ControlledMonitorView';
import { NetworkView } from './features/network/NetworkView';
import { SessionView } from './features/session/SessionView';
import { SettingsView } from './features/settings/SettingsView';
import { ResizeEdges, Sidebar, StatusBar, TitleBar } from './features/shell/Chrome';
import { TerminalView } from './features/terminals/TerminalView';
import { FileTransferView } from './features/transfers/FileTransferView';
import { buildAccountWsUrl, type AccountWsEvent } from './lib/consoleClient';
import { applyTheme } from './lib/theme';
import { useApp } from './store/app';

export function App({ platform }: { platform: Platform }) {
  const { t } = useTranslation();
  const section = useApp((s) => s.section);
  const activeSession = useApp((s) => s.activeSession);
  const endRemoteSession = useApp((s) => s.endRemoteSession);
  const appearance = useApp((s) => s.settings.appearance);
  const consoleUrl = useApp((s) => s.consoleUrl);
  const accountToken = useApp((s) => s.accountToken);
  const syncAccountNodes = useApp((s) => s.syncAccountNodes);
  const refreshNetworkStatus = useApp((s) => s.refreshNetworkStatus);
  const handleAccountWsEvent = useApp((s) => s.handleAccountWsEvent);
  const setAccountWsConnected = useApp((s) => s.setAccountWsConnected);
  const toasts = useApp((s) => s.toasts);
  const dismissToast = useApp((s) => s.dismissToast);
  const pendingAuth = useApp((s) => s.pendingAuth);
  const cancelAuthPrompt = useApp((s) => s.cancelAuthPrompt);
  const submitAuthCode = useApp((s) => s.submitAuthCode);
  const [authCodeInput, setAuthCodeInput] = useState('');

  useEffect(() => {
    if (pendingAuth) setAuthCodeInput('');
  }, [pendingAuth?.targetId]);

  useEffect(() => {
    void refreshNetworkStatus();
    const timer = window.setInterval(() => void refreshNetworkStatus(), 10_000);
    return () => window.clearInterval(timer);
  }, [refreshNetworkStatus]);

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
        <main className="content">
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
          ) : section === 'monitor' ? (
            <ControlledMonitorView />
          ) : section === 'network' ? (
            <NetworkView />
          ) : section === 'terminals' ? (
            <TerminalView />
          ) : section === 'transfers' ? (
            <FileTransferView />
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
      <Toasts toasts={toasts} onDismiss={dismissToast} closeLabel={t('common.close')} />
      <ResizeEdges platform={platform} />
    </div>
  );
}
