import { getCurrentWindow } from '@tauri-apps/api/window';
import { Component, StrictMode, useEffect, type ErrorInfo, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';

import 'omni-ui/styles.css';
import './styles/app.css';

import { App } from './App';
import { Toasts } from './components/ui';
import { ControlledBannerView, IncomingConsentView } from './features/monitor/ControlledBannerView';
import { ControlledMonitorView } from './features/monitor/ControlledMonitorView';
import { SessionLauncher } from './features/session/SessionLauncher';
import { SessionView } from './features/session/SessionView';
import { TerminalView } from './features/terminals/TerminalView';
import { FileTransferView } from './features/transfers/FileTransferView';
import i18n, { systemLang } from './i18n';
import { api } from './lib/api';
import { getAccessTokenExpiryMs, isAccessTokenFresh } from './lib/consoleClient';
import { applyTheme, setSystemLook } from './lib/theme';
import {
  LEGACY_ACCOUNT_STORAGE_KEY,
  useApp,
  type PersistedAccountSession,
} from './store/app';

/**
 * Shows this window once its page has drawn. Windows open hidden (`reveal_window` in lib.rs):
 * shown at once, they are white, then the page background before the theme, then the theme.
 * Outside the error boundary, so a window whose page fails still appears.
 */
function RevealWindow() {
  useEffect(() => {
    void api.revealWindow().catch(() => {});
  }, []);
  return null;
}

class WindowErrorBoundary extends Component<
  { children: ReactNode },
  { error: string | null }
> {
  state: { error: string | null } = { error: null };

  static getDerivedStateFromError(err: unknown): { error: string } {
    return { error: err instanceof Error ? err.message : String(err) };
  }

  componentDidCatch(err: unknown, info: ErrorInfo) {
    console.error('[OmniDesk] Window render error:', err, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="standalone-tool-root" style={{ padding: 24, justifyContent: 'center', alignItems: 'center' }}>
        <div className="panel" style={{ maxWidth: 460, width: '100%', padding: 20 }}>
          <h3 style={{ margin: '0 0 8px' }}>{i18n.t('app.renderError')}</h3>
          <p className="hint mono" style={{ margin: '0 0 16px', wordBreak: 'break-word' }}>
            {this.state.error}
          </p>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button type="button" className="btn" onClick={() => window.location.reload()}>
              {i18n.t('common.reload')}
            </button>
            <button
              type="button"
              className="btn primary"
              onClick={() => void getCurrentWindow().close().catch(() => window.close())}
            >
              {i18n.t('common.closeWindow')}
            </button>
          </div>
        </div>
      </div>
    );
  }
}

async function loadOrMigrateAccount(): Promise<PersistedAccountSession | null> {
  const encrypted = await api.loadAccountSession<PersistedAccountSession>().catch(() => null);
  if (encrypted?.accountToken) return encrypted;

  try {
    const legacyRaw = globalThis.localStorage?.getItem(LEGACY_ACCOUNT_STORAGE_KEY);
    if (legacyRaw) {
      const parsed = JSON.parse(legacyRaw) as PersistedAccountSession;
      globalThis.localStorage?.removeItem(LEGACY_ACCOUNT_STORAGE_KEY);
      if (parsed?.accountToken) {
        await api.saveAccountSession(parsed);
        return parsed;
      }
    }
  } catch {
    // Ignore malformed legacy localStorage state
  }
  return null;
}

async function init() {
  const [boot, acct] = await Promise.all([
    api.bootstrap(),
    loadOrMigrateAccount(),
  ]);

  setSystemLook({
    materialSupported: boot.materialSupported,
    systemAccent: boot.systemAccent,
  });
  const lang = boot.settings.language === 'auto' ? systemLang() : boot.settings.language;
  await i18n.changeLanguage(lang);
  applyTheme(boot.settings.appearance, boot.platform, false);

  const params = new URLSearchParams(window.location.search);
  const windowMode = params.get('windowMode');
  const popupSessionId = params.get('sessionId');
  const popupTargetId = params.get('targetId');

  const tokenExpMs = getAccessTokenExpiryMs(acct?.accountToken);
  const estimatedRefreshAt = tokenExpMs ? Math.max(0, tokenExpMs - 15 * 60 * 1000) : 0;

  useApp.setState({
    version: boot.version,
    platform: boot.platform,
    deviceId: boot.deviceId,
    identityPubkeyHex: boot.identityPubkeyHex,
    hostname: boot.hostname,
    oneTimeCode: boot.oneTimeCode,
    directPort: boot.directPort,
    settings: boot.settings,
    ...(acct
      ? {
          consoleUrl:
            acct.consoleUrl && acct.consoleUrl !== 'http://127.0.0.1:36590'
              ? acct.consoleUrl
              : 'https://omnidesk.omnikoi.com',
          accountToken: acct.accountToken,
          accountRefreshToken: acct.refreshToken ?? null,
          accountUser: acct.accountUser,
          lastAccountRefreshAt: estimatedRefreshAt,
        }
      : {}),
  });

  // Only the main window manages background token renewal (never popup windows),
  // and skip startup refresh if the current access token is still fresh (> 3 min left).
  if (!windowMode) {
    if (acct?.refreshToken && !isAccessTokenFresh(acct.accountToken, 3 * 60 * 1000)) {
      void useApp.getState().refreshAccountToken({ silent: true });
    }
    void useApp.getState().refreshNetworkStatus();
    void useApp.getState().syncAccountNodes();
    if (acct?.accountToken) {
      void useApp.getState().syncAccountDevices({ silent: true });
      void useApp.getState().syncCloudVault({ silent: true });
    }
  }

  function StandaloneToastHost() {
    const toasts = useApp((s) => s.toasts);
    const dismissToast = useApp((s) => s.dismissToast);
    return <Toasts toasts={toasts} onDismiss={dismissToast} closeLabel={i18n.t('common.close')} />;
  }

  if (windowMode === 'transfer') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <WindowErrorBoundary>
          <div className="standalone-tool-root">
            <FileTransferView
              standalone
              sessionId={popupSessionId ?? undefined}
              targetId={popupTargetId ?? undefined}
            />
            <StandaloneToastHost />
          </div>
        </WindowErrorBoundary>
        <RevealWindow />
      </StrictMode>,
    );
    return;
  }

  if (windowMode === 'ssh') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <WindowErrorBoundary>
          <div className="standalone-tool-root">
            <TerminalView
              standalone
              sessionId={popupSessionId ?? undefined}
              initialTarget={params.get('target') ?? undefined}
              initialCommand={params.get('cmd') ?? undefined}
            />
            <StandaloneToastHost />
          </div>
        </WindowErrorBoundary>
        <RevealWindow />
      </StrictMode>,
    );
    return;
  }

  if (windowMode === 'banner') {
    // public/window-mode.js marks the card window before the first paint; this is the fallback.
    document.documentElement.classList.add('cc-window');
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <WindowErrorBoundary>
          <ControlledBannerView />
        </WindowErrorBoundary>
      </StrictMode>,
    );
    return;
  }

  if (windowMode === 'consent') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <WindowErrorBoundary>
          <IncomingConsentView />
        </WindowErrorBoundary>
        <RevealWindow />
      </StrictMode>,
    );
    return;
  }

  if (windowMode === 'cm') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <WindowErrorBoundary>
          <div className="standalone-tool-root">
            <ControlledMonitorView standalone />
            <StandaloneToastHost />
          </div>
        </WindowErrorBoundary>
        <RevealWindow />
      </StrictMode>,
    );
    return;
  }

  const connectingId = params.get('connectingId');
  if (connectingId && popupTargetId) {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <WindowErrorBoundary>
          <div className="standalone-session-root">
            <SessionLauncher connectingId={connectingId} targetId={popupTargetId} />
          </div>
        </WindowErrorBoundary>
        <RevealWindow />
      </StrictMode>,
    );
    return;
  }

  if (popupSessionId && popupTargetId) {
    const closeStandalone = async () => {
      await api.closeRemoteSession(popupSessionId).catch(() => {});
      await getCurrentWindow().close().catch(() => window.close());
    };
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <WindowErrorBoundary>
          <div className="standalone-session-root">
            <SessionView
              sessionId={popupSessionId}
              targetId={popupTargetId}
              standalone
              onClose={() => void closeStandalone()}
            />
          </div>
        </WindowErrorBoundary>
        <RevealWindow />
      </StrictMode>,
    );
    return;
  }

  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <WindowErrorBoundary>
        <App platform={boot.platform} />
      </WindowErrorBoundary>
      <RevealWindow />
    </StrictMode>,
  );
}

void init().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error('[OmniDesk] Bootstrap failed:', err);
  const rootEl = document.getElementById('root');
  if (rootEl) {
    createRoot(rootEl).render(
      <div className="standalone-tool-root" style={{ padding: 24, justifyContent: 'center', alignItems: 'center' }}>
        <div className="panel" style={{ maxWidth: 460, width: '100%', padding: 20 }}>
          <h3 style={{ margin: '0 0 8px' }}>{i18n.t('app.initError')}</h3>
          <p className="hint mono" style={{ margin: '0 0 16px', wordBreak: 'break-word' }}>
            {msg}
          </p>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <button type="button" className="btn" onClick={() => window.location.reload()}>
              {i18n.t('common.retry')}
            </button>
            <button
              type="button"
              className="btn primary"
              onClick={() => void getCurrentWindow().close().catch(() => window.close())}
            >
              {i18n.t('common.closeWindow')}
            </button>
          </div>
        </div>
        <RevealWindow />
      </div>,
    );
  }
});
