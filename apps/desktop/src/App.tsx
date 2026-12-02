import { onSystemThemeChange, type Platform } from 'omni-ui';
import { useEffect } from 'react';
import { useTranslation } from 'react-i18next';

import { Toasts } from './components/ui';
import { AddressBookView } from './features/devices/AddressBookView';
import { DiagnosticsView } from './features/diagnostics/DiagnosticsView';
import { HomeView } from './features/home/HomeView';
import { LanView } from './features/lan/LanView';
import { RecentAuditView } from './features/recent/RecentAuditView';
import { AccountServersView } from './features/servers/AccountServersView';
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
  const handleAccountWsEvent = useApp((s) => s.handleAccountWsEvent);
  const setAccountWsConnected = useApp((s) => s.setAccountWsConnected);
  const toasts = useApp((s) => s.toasts);
  const dismissToast = useApp((s) => s.dismissToast);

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
          {activeSession ? (
            <SessionView
              sessionId={activeSession.sessionId}
              targetId={activeSession.targetId}
              onClose={() => void endRemoteSession()}
            />
          ) : section === 'settings' ? (
            <SettingsView />
          ) : section === 'devices' ? (
            <AddressBookView />
          ) : section === 'servers' ? (
            <AccountServersView />
          ) : section === 'terminals' ? (
            <TerminalView />
          ) : section === 'transfers' ? (
            <FileTransferView />
          ) : section === 'diagnostics' ? (
            <DiagnosticsView />
          ) : section === 'lan' ? (
            <LanView />
          ) : section === 'recent' ? (
            <RecentAuditView />
          ) : (
            <HomeView />
          )}
        </main>
        <StatusBar />
      </div>
      <Toasts toasts={toasts} onDismiss={dismissToast} closeLabel={t('common.close')} />
      <ResizeEdges platform={platform} />
    </div>
  );
}
