import { formatDeviceId } from '@omnidesk/ui-shared';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { useEffect, useState } from 'react';
import { Trans, useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { api, type ControlledMonitorSnapshot } from '../../lib/api';

/**
 * Always-on-top edge anti-silent control banner (`windowMode=banner`, `doc/07 #30`)
 * ensuring the controlled host user always sees active remote sessions with a one-click Disconnect button.
 */
export function ControlledBannerView() {
  const { t } = useTranslation();
  const [snap, setSnap] = useState<ControlledMonitorSnapshot | null>(null);

  useEffect(() => {
    const refresh = () => {
      void api.getControlledMonitorSnapshot().then(setSnap).catch(() => {});
    };
    refresh();
    const t = window.setInterval(refresh, 1500);
    return () => window.clearInterval(t);
  }, []);

  const first = snap?.controllers[0];
  const count = snap?.controllers.length ?? 0;

  return (
    <div
      data-tauri-drag-region
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: 10,
        height: '100vh',
        padding: '0 14px',
        background: 'linear-gradient(90deg, #0f172a 0%, #1e293b 100%)',
        color: '#f8fafc',
        fontSize: 12,
        userSelect: 'none',
        border: '1px solid rgba(56, 189, 248, 0.45)',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, overflow: 'hidden' }} data-tauri-drag-region>
        <span
          style={{
            width: 8,
            height: 8,
            borderRadius: '50%',
            background: 'var(--success)',
            boxShadow: '0 0 8px var(--success)',
            flexShrink: 0,
          }}
        />
        <span style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
          {first
            ? t('banner.controlledBy', {
                id: formatDeviceId(first.peerDeviceId),
                more: count > 1 ? ` (+${count - 1})` : '',
              })
            : t('banner.idle')}
        </span>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
        <button
          type="button"
          className="btn"
          style={{ padding: '4px 8px', fontSize: 11 }}
          onClick={() => void api.openConnectionManagerWindow()}
        >
          <Icon name="shield" />
          <span>{t('common.details')}</span>
        </button>
        <button
          type="button"
          className="btn danger"
          style={{ padding: '4px 10px', fontSize: 11 }}
          onClick={() => {
            void api.disconnectAllControlledPeers().finally(() => {
              void getCurrentWindow().close().catch(() => {});
            });
          }}
        >
          <Icon name="x" />
          <span>{t('common.disconnect')}</span>
        </button>
      </div>
    </div>
  );
}

/**
 * Always-on-top compact `.mini` incoming consent dialog (`windowMode=consent`, `doc/07 #13`).
 */
export function IncomingConsentView() {
  const { t } = useTranslation();
  const [snap, setSnap] = useState<ControlledMonitorSnapshot | null>(null);
  const [allowInput, setAllowInput] = useState(true);
  const [allowClipboard, setAllowClipboard] = useState(true);
  const [allowFiles, setAllowFiles] = useState(true);

  useEffect(() => {
    const refresh = () => {
      void api.getControlledMonitorSnapshot().then(setSnap).catch(() => {});
    };
    refresh();
    const t = window.setInterval(refresh, 1000);
    return () => window.clearInterval(t);
  }, []);

  const pending = snap?.pendingConsent;

  const respond = async (accepted: boolean) => {
    if (!pending) return;
    await api.respondIncomingConsent({
      requestId: pending.requestId,
      accepted,
      allowInput,
      allowClipboard,
      allowFileTransfer: allowFiles,
    });
    await getCurrentWindow().close().catch(() => {});
  };

  return (
    <div style={{ padding: 18, display: 'flex', flexDirection: 'column', gap: 12, height: '100vh' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <Icon name="shield" />
        <strong style={{ fontSize: 15 }}>{t('banner.requestTitle')}</strong>
      </div>
      <p style={{ margin: 0, fontSize: 13, opacity: 0.85 }}>
        <Trans
          i18nKey="banner.requestBody"
          values={{
            id: pending ? formatDeviceId(pending.peerDeviceId) : '—',
            method: pending ? ` (${pending.authMethod})` : '',
          }}
          components={{ code: <code className="mono" /> }}
        />
      </p>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13 }}>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <input type="checkbox" checked={allowInput} onChange={(e) => setAllowInput(e.target.checked)} />
          <span>{t('banner.allowInput')}</span>
        </label>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <input type="checkbox" checked={allowClipboard} onChange={(e) => setAllowClipboard(e.target.checked)} />
          <span>{t('banner.allowClipboard')}</span>
        </label>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <input type="checkbox" checked={allowFiles} onChange={(e) => setAllowFiles(e.target.checked)} />
          <span>{t('banner.allowFiles')}</span>
        </label>
      </div>
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 'auto' }}>
        <button type="button" className="btn danger" onClick={() => void respond(false)}>
          {t('banner.deny')}
        </button>
        <button type="button" className="btn primary" disabled={!pending} onClick={() => void respond(true)}>
          {t('banner.accept')}
        </button>
      </div>
    </div>
  );
}
