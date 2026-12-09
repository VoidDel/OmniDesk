import { formatBytes, formatDeviceId } from '@omnidesk/ui-shared';
import { useVirtualizer } from '@tanstack/react-virtual';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { FileIcon, Icon } from '../../components/Icon';
import { EmptyState, Field, Panel, Pill } from '../../components/layout';
import { PasswordInput, Segmented } from '../../components/ui';
import {
  api,
  type DirectoryEntryInfo,
  type PacerModeWire,
  type PacerSnapshot,
} from '../../lib/api';
import { useApp } from '../../store/app';

type UiPacerChoice = 'auto' | 'cap20' | 'unlimited';

const PACER_MODE: Record<UiPacerChoice, PacerModeWire> = {
  auto: { mode: 'auto_scavenger' },
  cap20: { mode: 'fixed_cap_kbps', kbps: 20_000 },
  unlimited: { mode: 'unlimited' },
};

function parentDirOf(currentPath: string): string | null {
  const normalized = currentPath.replace(/[/\\]+$/, '');
  if (!normalized) return null;
  const slashIdx = Math.max(normalized.lastIndexOf('/'), normalized.lastIndexOf('\\'));
  if (slashIdx <= 0) return null;
  const parent = normalized.slice(0, slashIdx);
  if (/^[A-Za-z]:$/.test(parent)) return `${parent}\\`;
  return parent;
}

export function FileTransferView({
  standalone = false,
  sessionId: propSessionId,
  targetId: propTargetId,
}: {
  standalone?: boolean;
  sessionId?: string;
  targetId?: string;
} = {}) {
  const { t } = useTranslation();
  const notify = useApp((s) => s.notify);
  const storeSession = useApp((s) => s.activeSession);
  const setSection = useApp((s) => s.setSection);
  const localScrollRef = useRef<HTMLDivElement>(null);
  const remoteScrollRef = useRef<HTMLDivElement>(null);
  const [discoveredSession, setDiscoveredSession] = useState<{
    sessionId: string;
    targetId: string;
  } | null>(null);
  const [sftpSession, setSftpSession] = useState<{
    sessionId: string;
    targetId: string;
  } | null>(null);
  const [sftpHost, setSftpHost] = useState(() =>
    propTargetId?.startsWith('sftp://')
      ? propTargetId.replace(/^sftp:\/\//i, '').replace(/^.*@/, '').replace(/:\d+$/, '')
      : '',
  );
  const [sftpPort, setSftpPort] = useState(() => {
    const m = propTargetId?.match(/:(\d+)$/);
    return m ? m[1] : '22';
  });
  const [sftpUser, setSftpUser] = useState(() => {
    const cleaned = propTargetId?.replace(/^sftp:\/\//i, '') ?? '';
    const at = cleaned.lastIndexOf('@');
    return at > 0 ? cleaned.slice(0, at) : 'root';
  });
  const [sftpPassword, setSftpPassword] = useState('');
  const [sftpConnecting, setSftpConnecting] = useState(false);

  const activeSession =
    sftpSession ??
    (propSessionId && propTargetId
      ? { sessionId: propSessionId, targetId: propTargetId }
      : storeSession ?? discoveredSession);
  const isSftpMode = Boolean(activeSession?.sessionId.startsWith('ssh-'));

  useEffect(() => {
    if (propSessionId || storeSession) return;
    let alive = true;
    const discover = async () => {
      try {
        const snap = await api.getControlledMonitorSnapshot();
        if (!alive) return;
        const first = snap.controllers[0];
        if (first) {
          setDiscoveredSession({ sessionId: first.sessionId, targetId: first.peerDeviceId });
        } else {
          setDiscoveredSession(null);
        }
      } catch {
        // Ignore
      }
    };
    void discover();
    const timer = window.setInterval(() => void discover(), 2500);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [propSessionId, storeSession]);

  const [localPath, setLocalPath] = useState('');
  const [entries, setEntries] = useState<DirectoryEntryInfo[]>([]);
  const [remotePath, setRemotePath] = useState('');
  const [remoteEntries, setRemoteEntries] = useState<DirectoryEntryInfo[]>([]);
  const [busyFile, setBusyFile] = useState<string | null>(null);
  const [choice, setChoice] = useState<UiPacerChoice>('auto');
  const [snapshot, setSnapshot] = useState<PacerSnapshot | null>(null);

  const loadLocal = useCallback(async (targetPath?: string) => {
    const res = await api.browseLocalDirectory(targetPath);
    setLocalPath(res.currentPath);
    setEntries(
      [...res.entries].sort(
        (a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name),
      ),
    );
  }, []);

  const loadRemote = useCallback(
    async (targetPath?: string) => {
      if (!activeSession) {
        setRemotePath('');
        setRemoteEntries([]);
        return;
      }
      try {
        const res = await api.listRemoteDirectory(activeSession.sessionId, targetPath);
        setRemotePath(res.currentPath);
        setRemoteEntries(
          [...res.entries].sort(
            (a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name),
          ),
        );
      } catch (err) {
        notify(t('transfers.toast.failed', { reason: String(err) }), 'error');
      }
    },
    [activeSession, notify, t],
  );

  useEffect(() => {
    void loadLocal();
  }, [loadLocal]);

  useEffect(() => {
    void loadRemote();
  }, [loadRemote]);

  useEffect(() => {
    let alive = true;
    const refreshPacer = async () => {
      let videoTargetKbps = 1_200;
      let rtQueueMs = 2.0;
      let inMotion = false;
      if (activeSession) {
        try {
          const hud = await api.getSessionHudSnapshot(activeSession.sessionId);
          if (hud.telemetry) {
            videoTargetKbps = hud.telemetry.targetBitrateKbps;
            rtQueueMs = hud.telemetry.queuingDelayMs;
            inMotion = hud.telemetry.dirtyTiles > 2;
          }
        } catch {
          // Session idle
        }
      }
      const snap = await api.evaluateScavengerPacer(PACER_MODE[choice], {
        estimatedLinkKbps: 60_000,
        videoTargetKbps,
        rtQueuingDelayMs: rtQueueMs,
        bulkQueuingDelayMs: busyFile ? Math.max(4.5, rtQueueMs) : 1.5,
        screenInMotion: inMotion,
      });
      if (alive) setSnapshot(snap);
    };
    void refreshPacer();
    const timer = window.setInterval(() => void refreshPacer(), 2500);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [choice, activeSession, busyFile]);

  const localVirtualizer = useVirtualizer({
    count: entries.length,
    getScrollElement: () => localScrollRef.current,
    estimateSize: () => 36,
    overscan: 8,
  });

  const remoteVirtualizer = useVirtualizer({
    count: remoteEntries.length,
    getScrollElement: () => remoteScrollRef.current,
    estimateSize: () => 36,
    overscan: 8,
  });

  const sendFile = async (item: DirectoryEntryInfo) => {
    if (!activeSession) return;
    setBusyFile(item.path);
    notify(t('transfers.toast.queued', { name: item.name }), 'info');
    try {
      await api.sendFileToRemote(
        activeSession.sessionId,
        item.path,
        remotePath || undefined,
      );
      notify(t('transfers.toast.sent', { name: item.name }), 'success');
      await loadRemote(remotePath || undefined);
    } catch (err) {
      notify(t('transfers.toast.failed', { reason: String(err) }), 'error');
    } finally {
      setBusyFile(null);
    }
  };

  const pullFile = async (item: DirectoryEntryInfo) => {
    if (!activeSession) return;
    setBusyFile(item.path);
    notify(t('transfers.toast.pulling', { name: item.name }), 'info');
    try {
      await api.pullFileFromRemote(
        activeSession.sessionId,
        item.path,
        localPath || undefined,
      );
      notify(t('transfers.toast.pulled', { name: item.name }), 'success');
      await loadLocal(localPath || undefined);
    } catch (err) {
      notify(t('transfers.toast.failed', { reason: String(err) }), 'error');
    } finally {
      setBusyFile(null);
    }
  };

  const localParent = parentDirOf(localPath);
  const remoteParent = parentDirOf(remotePath);

  return (
    <div className={standalone ? 'pg fill standalone-pg' : 'pg fill'}>
      <Panel
        icon="gauge"
        title={
          activeSession
            ? `${t('transfers.speed.title')} · ${formatDeviceId(activeSession.targetId)}`
            : t('transfers.speed.title')
        }
        desc={t(`transfers.speed.desc.${choice}`)}
        actions={
          <div className="pacer-stats">
            {activeSession && (
              <Pill tone="accent" dot={false}>
                {isSftpMode ? t('transfers.sftpChannel') : t('transfers.udpChannel')}
              </Pill>
            )}
            {snapshot && !isSftpMode && (
              <>
                <Pill tone="accent" dot={false}>
                  <span className="num">
                    {t('transfers.speed.rate', {
                      mbps: (snapshot.allowedBulkKbps / 1000).toFixed(1),
                    })}
                  </span>
                </Pill>
                {snapshot.yieldingToScreen ? (
                  <Pill tone="warn">{t('transfers.speed.yielding')}</Pill>
                ) : (
                  <Pill tone="ok">{t('transfers.speed.full')}</Pill>
                )}
              </>
            )}
            {!standalone && (
              <button
                type="button"
                className="btn outline"
                onClick={() =>
                  void api.openTransferWindow(activeSession?.sessionId, activeSession?.targetId)
                }
              >
                <Icon name="folderOpen" />
                <span>{t('common.openInWindow')}</span>
              </button>
            )}
          </div>
        }
        footer={
          <Segmented<UiPacerChoice>
            label={t('transfers.speed.title')}
            value={choice}
            onChange={setChoice}
            options={[
              ['auto', t('transfers.speed.auto')],
              ['cap20', t('transfers.speed.cap20')],
              ['unlimited', t('transfers.speed.unlimited')],
            ]}
          />
        }
      />

      <div className="xfer">
        <Panel
          className="grow"
          icon="drive"
          title={t('transfers.local.title')}
          desc={
            localPath
              ? `${localPath} · ${t('transfers.local.count', { count: entries.length })}`
              : t('transfers.local.count', { count: entries.length })
          }
          actions={
            <>
              <button
                type="button"
                className="iconbtn sm"
                disabled={!localParent}
                title={t('transfers.up')}
                aria-label={t('transfers.up')}
                onClick={() => localParent && void loadLocal(localParent)}
              >
                <Icon name="chevronUp" />
              </button>
              <button
                type="button"
                className="iconbtn sm"
                title={t('transfers.refresh')}
                aria-label={t('transfers.refresh')}
                onClick={() => void loadLocal(localPath || undefined)}
              >
                <Icon name="refresh" />
              </button>
            </>
          }
          list
        >
          <div className="thead" role="row">
            <span>{t('transfers.col.name')}</span>
            <span className="num">{t('transfers.col.size')}</span>
            <span />
          </div>
          <div ref={localScrollRef} className="xfer-scroll">
            <div className="rows" style={{ height: localVirtualizer.getTotalSize() }}>
              {localVirtualizer.getVirtualItems().map((vRow) => {
                const item = entries[vRow.index];
                return (
                  <div
                    key={item.path}
                    className="trow"
                    style={{ transform: `translateY(${vRow.start}px)`, height: vRow.size }}
                  >
                    <span className="nm">
                      <FileIcon name={item.name} isDir={item.isDir} />
                      <span className="ellipsis">{item.name}</span>
                    </span>
                    <span className="num dim">
                      {item.isDir ? '—' : formatBytes(item.sizeBytes)}
                    </span>
                    <span className="act">
                      {item.isDir ? (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => void loadLocal(item.path)}
                        >
                          <span>{t('transfers.openDir')}</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn outline"
                          disabled={!activeSession || busyFile === item.path}
                          title={activeSession ? undefined : t('transfers.needSession')}
                          onClick={() => void sendFile(item)}
                        >
                          <Icon name="upload" />
                          <span>{t('transfers.send')}</span>
                        </button>
                      )}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </Panel>

        <Panel
          className="grow"
          icon="monitor"
          title={t('transfers.remote.title')}
          desc={
            activeSession
              ? remotePath
                ? `${formatDeviceId(activeSession.targetId)} · ${remotePath}`
                : t('transfers.remote.connected', {
                    id: formatDeviceId(activeSession.targetId),
                  })
              : t('transfers.remote.idle')
          }
          actions={
            activeSession ? (
              <>
                <button
                  type="button"
                  className="iconbtn sm"
                  disabled={!remoteParent}
                  title={t('transfers.up')}
                  aria-label={t('transfers.up')}
                  onClick={() => remoteParent && void loadRemote(remoteParent)}
                >
                  <Icon name="chevronUp" />
                </button>
                <button
                  type="button"
                  className="iconbtn sm"
                  title={t('transfers.refresh')}
                  aria-label={t('transfers.refresh')}
                  onClick={() => void loadRemote(remotePath || undefined)}
                >
                  <Icon name="refresh" />
                </button>
              </>
            ) : undefined
          }
          list
        >
          {!activeSession ? (
            <div style={{ padding: '16px', display: 'grid', gap: '12px' }}>
              <EmptyState
                icon="monitor"
                title={t('transfers.remote.emptyTitle')}
                desc={t('transfers.sftpDesc')}
                action={
                  <button
                    type="button"
                    className="btn outline"
                    onClick={() => setSection('remote')}
                  >
                    <Icon name="play" />
                    <span>{t('transfers.remote.connect')}</span>
                  </button>
                }
              />
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: '1.3fr 0.5fr 0.8fr 1.2fr auto',
                  gap: '8px',
                  alignItems: 'end',
                }}
              >
                <Field label={t('transfers.sftpHost')}>
                  <input
                    className="inp mono"
                    value={sftpHost}
                    onChange={(e) => setSftpHost(e.target.value)}
                    placeholder="192.168.1.10"
                    spellCheck={false}
                  />
                </Field>
                <Field label={t('common.port')}>
                  <input
                    className="inp mono"
                    value={sftpPort}
                    onChange={(e) => setSftpPort(e.target.value.replace(/\D/g, ''))}
                    placeholder="22"
                  />
                </Field>
                <Field label={t('common.username')}>
                  <input
                    className="inp"
                    value={sftpUser}
                    onChange={(e) => setSftpUser(e.target.value)}
                    placeholder="root"
                    spellCheck={false}
                  />
                </Field>
                <Field label={t('common.password')}>
                  <PasswordInput
                    value={sftpPassword}
                    onChange={setSftpPassword}
                    label={t('common.password')}
                    toggleLabel={t('common.show')}
                  />
                </Field>
                <button
                  type="button"
                  className="btn primary"
                  disabled={sftpConnecting || !sftpHost.trim() || !sftpPassword}
                  onClick={async () => {
                    setSftpConnecting(true);
                    try {
                      const sid = await api.openSshSession({
                        host: sftpHost.trim(),
                        port: Number(sftpPort) || 22,
                        username: sftpUser.trim() || 'root',
                        authKind: 'password',
                        secret: sftpPassword,
                        cols: 80,
                        rows: 24,
                      });
                      setSftpSession({
                        sessionId: sid,
                        targetId: `${sftpUser.trim() || 'root'}@${sftpHost.trim()}:${Number(sftpPort) || 22}`,
                      });
                      notify(t('transfers.sftpConnected'), 'success');
                    } catch (err) {
                      notify(String(err), 'error');
                    } finally {
                      setSftpConnecting(false);
                    }
                  }}
                >
                  <Icon name="lock" />
                  <span>{sftpConnecting ? t('common.connecting') : t('transfers.sftpConnect')}</span>
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className="thead" role="row">
                <span>{t('transfers.col.name')}</span>
                <span className="num">{t('transfers.col.size')}</span>
                <span />
              </div>
              <div ref={remoteScrollRef} className="xfer-scroll">
                <div className="rows" style={{ height: remoteVirtualizer.getTotalSize() }}>
                  {remoteVirtualizer.getVirtualItems().map((vRow) => {
                    const item = remoteEntries[vRow.index];
                    return (
                      <div
                        key={`remote-${item.path}`}
                        className="trow"
                        style={{
                          transform: `translateY(${vRow.start}px)`,
                          height: vRow.size,
                        }}
                      >
                        <span className="nm">
                          <FileIcon name={item.name} isDir={item.isDir} />
                          <span className="ellipsis">{item.name}</span>
                        </span>
                        <span className="num dim">
                          {item.isDir ? '—' : formatBytes(item.sizeBytes)}
                        </span>
                        <span className="act">
                          {item.isDir ? (
                            <button
                              type="button"
                              className="btn"
                              onClick={() => void loadRemote(item.path)}
                            >
                              <span>{t('transfers.openDir')}</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn outline"
                              disabled={busyFile === item.path}
                              onClick={() => void pullFile(item)}
                            >
                              <Icon name="download" />
                              <span>{t('transfers.pull')}</span>
                            </button>
                          )}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </>
          )}
        </Panel>
      </div>
    </div>
  );
}
