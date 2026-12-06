import { getCurrentWindow } from '@tauri-apps/api/window';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import 'omni-ui/styles.css';
import './styles/app.css';

import { App } from './App';
import { Toasts } from './components/ui';
import { ControlledBannerView, IncomingConsentView } from './features/monitor/ControlledBannerView';
import { ControlledMonitorView } from './features/monitor/ControlledMonitorView';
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
  }

  function StandaloneToastHost() {
    const toasts = useApp((s) => s.toasts);
    const dismissToast = useApp((s) => s.dismissToast);
    return <Toasts toasts={toasts} onDismiss={dismissToast} closeLabel={i18n.t('common.close')} />;
  }

  if (windowMode === 'transfer') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <div className="standalone-tool-root">
          <FileTransferView
            standalone
            sessionId={popupSessionId ?? undefined}
            targetId={popupTargetId ?? undefined}
          />
          <StandaloneToastHost />
        </div>
      </StrictMode>,
    );
    return;
  }

  if (windowMode === 'ssh') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <div className="standalone-tool-root">
          <TerminalView
            standalone
            sessionId={popupSessionId ?? undefined}
            initialTarget={params.get('target') ?? undefined}
            initialCommand={params.get('cmd') ?? undefined}
          />
          <StandaloneToastHost />
        </div>
      </StrictMode>,
    );
    return;
  }

  if (windowMode === 'banner') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <ControlledBannerView />
      </StrictMode>,
    );
    return;
  }

  if (windowMode === 'consent') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <IncomingConsentView />
      </StrictMode>,
    );
    return;
  }

  if (windowMode === 'cm') {
    createRoot(document.getElementById('root')!).render(
      <StrictMode>
        <div className="standalone-tool-root">
          <ControlledMonitorView standalone />
          <StandaloneToastHost />
        </div>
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
        <div className="standalone-session-root">
          <SessionView
            sessionId={popupSessionId}
            targetId={popupTargetId}
            standalone
            onClose={() => void closeStandalone()}
          />
        </div>
      </StrictMode>,
    );
    return;
  }

  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App platform={boot.platform} />
    </StrictMode>,
  );
}

void init();
