import { formatBytes, formatDeviceId } from '@omnidesk/ui-shared';
import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, ListRow, Panel, Pill } from '../../components/layout';
import { Switch } from '../../components/ui';
import i18n from '../../i18n';
import { api, type ControlledMonitorSnapshot } from '../../lib/api';
import { useApp } from '../../store/app';

function formatElapsed(startedMs: number): string {
  const sec = Math.max(0, Math.floor((Date.now() - startedMs) / 1000));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return i18n.t('monitor.elapsed.h', { h, m });
  if (m > 0) return i18n.t('monitor.elapsed.m', { m, s });
  return i18n.t('monitor.elapsed.s', { s });
}

function friendlyEventLabel(kind: string): string {
  const k = kind.toLowerCase();
  if (k.includes('reject') || k.includes('fail') || k.includes('deny')) return i18n.t('monitor.event.blocked');
  if (k.includes('privacy')) return i18n.t('monitor.event.privacy');
  if (k.includes('transfer') || k.includes('file')) return i18n.t('monitor.event.transfer');
  if (k.includes('disconnect') || k.includes('close')) return i18n.t('monitor.event.disconnected');
  if (k.includes('connect') || k.includes('auth') || k.includes('accept')) return i18n.t('monitor.event.connected');
  return i18n.t('monitor.event.other');
}

export function ControlledMonitorView({ standalone = false }: { standalone?: boolean }) {
  const { t } = useTranslation();
  const security = useApp((s) => s.settings.security);
  const saveSettings = useApp((s) => s.saveSettings);
  const notify = useApp((s) => s.notify);
  const [snap, setSnap] = useState<ControlledMonitorSnapshot | null>(null);

  const refresh = useCallback(async () => {
    try {
      const next = await api.getControlledMonitorSnapshot();
      setSnap(next);
    } catch {
      // Ignore transient IPC error
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 1500);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const disconnectOne = async (sessionId: string, peerId: string) => {
    await api.disconnectControlledPeer(sessionId);
    notify(t('monitor.toast.disconnectedOne', { id: formatDeviceId(peerId) }), 'info');
    void refresh();
  };

  const disconnectAll = async () => {
    const count = await api.disconnectAllControlledPeers();
    notify(t('monitor.toast.disconnectedAll', { count }), 'warn');
    void refresh();
  };

  const closeSsh = async (ptyId: string, target: string) => {
    await api.closePtySession(ptyId);
    notify(t('monitor.toast.sshClosed', { target }), 'info');
    void refresh();
  };

  const activeControllers = snap?.controllers ?? [];
  const transfers = snap?.transfers ?? [];
  // On sessions controlling this computer the host's "upload" is the controller uploading,
  // i.e. this computer receiving; on sessions this computer opened it means sending.
  const incomingSessions = new Set(
    activeControllers.filter((c) => c.incoming).map((c) => c.sessionId),
  );
  const isReceiving = (tr: { sessionId: string; direction: string }) =>
    incomingSessions.has(tr.sessionId) ? tr.direction === 'upload' : tr.direction !== 'upload';
  const activeSsh = (snap?.sshSessions ?? []).filter((s) => s.active);
  const recentEvents = (snap?.recentEvents ?? []).slice(0, 10);
  const hasActiveConnections = activeControllers.length > 0 || activeSsh.length > 0;

  const statusTone = !security.allowIncomingControl
    ? 'danger'
    : activeControllers.length > 0
      ? 'warn'
      : 'ok';

  return (
    <div className={standalone ? 'pg standalone-pg' : 'pg'}>
      <section className="panel monitor-hero" aria-label={t('monitor.hero.label')}>
        <div className={`monitor-hero-ico ${statusTone}`} aria-hidden="true">
          <Icon name="shield" />
        </div>
        <div className="monitor-hero-meta">
          <div className="user-title-row">
            <strong>
              {!security.allowIncomingControl
                ? t('monitor.hero.off')
                : activeControllers.length > 0
                  ? t('monitor.hero.active')
                  : t('monitor.hero.idle')}
            </strong>
            {!security.allowIncomingControl ? (
              <Pill tone="danger">{t('monitor.hero.pillBlocked')}</Pill>
            ) : activeControllers.length > 0 ? (
              <Pill tone="warn">{t('monitor.hero.pillActive', { count: activeControllers.length })}</Pill>
            ) : (
              <Pill tone="ok">{t('monitor.hero.pillIdle')}</Pill>
            )}
          </div>
          <div className="user-sub">
            {!security.allowIncomingControl
              ? t('monitor.hero.descOff')
              : activeControllers.length > 0
                ? t('monitor.hero.descActive')
                : t('monitor.hero.descIdle')}
          </div>
        </div>
        <div className="monitor-hero-actions">
          <label className="monitor-toggle">
            <span>{t('monitor.hero.allow')}</span>
            <Switch
              label={t('monitor.hero.allow')}
              checked={security.allowIncomingControl}
              onChange={(v) => {
                void saveSettings((s) => (s.security.allowIncomingControl = v));
                if (!v && activeControllers.length > 0) {
                  void disconnectAll();
                }
              }}
            />
          </label>
          {hasActiveConnections && (
            <button type="button" className="btn" onClick={() => void api.showControlledCard()}>
              <Icon name="eye" />
              <span>{t('banner.showCard')}</span>
            </button>
          )}
          {hasActiveConnections && (
            <button
              type="button"
              className="btn danger"
              onClick={() => void disconnectAll()}
            >
              <Icon name="power" />
              <span>{t('monitor.hero.disconnectAll')}</span>
            </button>
          )}
        </div>
      </section>

      <Panel
        icon="monitor"
        title={t('monitor.current.title')}
        desc={t('monitor.current.desc')}
        actions={
          activeControllers.length > 0 ? (
            <Pill tone="warn">{t('monitor.current.count', { count: activeControllers.length })}</Pill>
          ) : undefined
        }
        list
      >
        {activeControllers.length === 0 ? (
          <EmptyState
            icon="monitor"
            title={t('monitor.current.emptyTitle')}
            desc={t('monitor.current.emptyDesc')}
          />
        ) : (
          <div className="list">
            {activeControllers.map((c) => (
              <ListRow
                key={c.sessionId}
                icon="monitor"
                tone="ok"
                title={<span className="mono">{t('common.deviceId', { id: formatDeviceId(c.peerDeviceId) })}</span>}
                sub={
                  <span>
                    {t('monitor.current.sub', {
                      elapsed: formatElapsed(c.connectedAtMs),
                      rtt: c.rttMs.toFixed(0),
                    })}
                  </span>
                }
                actions={
                  <>
                    {c.privacyActive && <Pill tone="warn">{t('monitor.event.privacy')}</Pill>}
                    {security.allowRemoteInput && (
                      <Pill tone="accent" dot={false}>
                        {t('monitor.current.input')}
                      </Pill>
                    )}
                    {(security.allowFileRead || security.allowFileWrite) && (
                      <Pill tone="accent" dot={false}>
                        {t('monitor.event.transfer')}
                      </Pill>
                    )}
                    <button
                      type="button"
                      className="btn danger sm"
                      onClick={() => void disconnectOne(c.sessionId, c.peerDeviceId)}
                    >
                      <Icon name="power" />
                      <span>{t('common.disconnect')}</span>
                    </button>
                  </>
                }
              />
            ))}
          </div>
        )}
      </Panel>

      {transfers.length > 0 && (
        <Panel
          icon="folderOpen"
          title={t('monitor.transfers.title', { count: transfers.length })}
          desc={t('monitor.transfers.desc')}
          list
        >
          <div className="list">
            {transfers.map((tr) => (
              <ListRow
                key={tr.transferId}
                icon={isReceiving(tr) ? 'download' : 'upload'}
                tone={tr.status === 'failed' ? 'danger' : 'ok'}
                title={tr.fileName}
                sub={
                  <span>
                    {isReceiving(tr) ? t('monitor.transfers.download') : t('monitor.transfers.upload')} ·{' '}
                    <span className="mono">{t('common.deviceId', { id: formatDeviceId(tr.peerDeviceId) })}</span> ·{' '}
                    {tr.bytesTotal > 0 ? formatBytes(tr.bytesTotal) : t('monitor.transfers.preparing')}
                  </span>
                }
                actions={
                  <Pill tone={tr.status === 'failed' ? 'danger' : 'ok'}>
                    {tr.status === 'completed'
                      ? t('monitor.transfers.completed')
                      : tr.status === 'failed'
                        ? t('monitor.transfers.failed')
                        : t('monitor.transfers.running')}
                  </Pill>
                }
              />
            ))}
          </div>
        </Panel>
      )}

      {activeSsh.length > 0 && (
        <Panel
          icon="terminal"
          title={t('monitor.ssh.title', { count: activeSsh.length })}
          desc={t('monitor.ssh.desc')}
          list
        >
          <div className="list">
            {activeSsh.map((s) => (
              <ListRow
                key={s.ptyId}
                icon="terminal"
                tone="ok"
                title={<span className="mono">{s.target}</span>}
                sub={<span>{t('monitor.ssh.running', { elapsed: formatElapsed(s.startedAtMs) })}</span>}
                actions={
                  <button
                    type="button"
                    className="btn danger sm"
                    onClick={() => void closeSsh(s.ptyId, s.target)}
                  >
                    <Icon name="x" />
                    <span>{t('common.disconnect')}</span>
                  </button>
                }
              />
            ))}
          </div>
        </Panel>
      )}

      <Panel
        icon="clock"
        title={t('monitor.history.title')}
        desc={t('monitor.history.desc')}
        list
      >
        {recentEvents.length === 0 ? (
          <EmptyState
            icon="clock"
            title={t('monitor.history.emptyTitle')}
            desc={t('monitor.history.emptyDesc')}
          />
        ) : (
          <div className="list audit">
            {recentEvents.map((ev, idx) => {
              const tone =
                ev.kind.includes('reject') || ev.kind.includes('fail') || ev.kind.includes('deny')
                  ? 'danger'
                  : ev.kind.includes('privacy')
                    ? 'warn'
                    : 'accent';
              return (
                <ListRow
                  key={`${ev.timestampMs}-${idx}`}
                  icon="shield"
                  tone={tone}
                  title={ev.summary}
                  sub={
                    <span>
                      <span className="mono">{t('common.deviceId', { id: formatDeviceId(ev.peerId) })}</span> ·{' '}
                      {new Date(ev.timestampMs).toLocaleTimeString()}
                    </span>
                  }
                  actions={
                    <Pill tone={tone} dot={false}>
                      {friendlyEventLabel(ev.kind)}
                    </Pill>
                  }
                />
              );
            })}
          </div>
        )}
      </Panel>
    </div>
  );
}
