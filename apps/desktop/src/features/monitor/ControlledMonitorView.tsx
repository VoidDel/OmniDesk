import { formatBytes, formatDeviceId } from '@omnidesk/ui-shared';
import { useCallback, useEffect, useState } from 'react';

import { Icon } from '../../components/Icon';
import { EmptyState, ListRow, Panel, Pill } from '../../components/layout';
import { Switch } from '../../components/ui';
import { api, type ControlledMonitorSnapshot } from '../../lib/api';
import { useApp } from '../../store/app';

function formatElapsed(startedMs: number): string {
  const sec = Math.max(0, Math.floor((Date.now() - startedMs) / 1000));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h} 小时 ${m} 分`;
  if (m > 0) return `${m} 分 ${s} 秒`;
  return `${s} 秒`;
}

function friendlyEventLabel(kind: string): string {
  const k = kind.toLowerCase();
  if (k.includes('reject') || k.includes('fail') || k.includes('deny')) return '已拦截';
  if (k.includes('privacy')) return '隐私屏';
  if (k.includes('transfer') || k.includes('file')) return '文件传输';
  if (k.includes('disconnect') || k.includes('close')) return '已断开';
  if (k.includes('connect') || k.includes('auth') || k.includes('accept')) return '已接入';
  return '安全记录';
}

export function ControlledMonitorView({ standalone = false }: { standalone?: boolean }) {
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
    notify(`已断开设备 ${formatDeviceId(peerId)} 的控制连接`, 'info');
    void refresh();
  };

  const disconnectAll = async () => {
    const count = await api.disconnectAllControlledPeers();
    notify(`已断开全部 ${count} 个活跃连接`, 'warn');
    void refresh();
  };

  const closeSsh = async (ptyId: string, target: string) => {
    await api.closePtySession(ptyId);
    notify(`已关闭终端会话 (${target})`, 'info');
    void refresh();
  };

  const activeControllers = snap?.controllers ?? [];
  const transfers = snap?.transfers ?? [];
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
      <section className="panel monitor-hero" aria-label="本机被控状态">
        <div className={`monitor-hero-ico ${statusTone}`} aria-hidden="true">
          <Icon name="shield" />
        </div>
        <div className="monitor-hero-meta">
          <div className="user-title-row">
            <strong>
              {!security.allowIncomingControl
                ? '已关闭远程被控'
                : activeControllers.length > 0
                  ? '正在被远程控制'
                  : '本机处于安全待机状态'}
            </strong>
            {!security.allowIncomingControl ? (
              <Pill tone="danger">禁止接入</Pill>
            ) : activeControllers.length > 0 ? (
              <Pill tone="warn">{activeControllers.length} 台设备连接中</Pill>
            ) : (
              <Pill tone="ok">暂无设备接入</Pill>
            )}
          </div>
          <div className="user-sub">
            {!security.allowIncomingControl
              ? '外部设备当前无法远程控制这台电脑，重新开启右侧开关即可恢复。'
              : activeControllers.length > 0
                ? '下方可查看当前控制设备，点击「全部断开」可立即终止所有连接。'
                : '当有设备远程连接本机时，此处与屏幕边缘都会实时提醒，可随时一键断开。'}
          </div>
        </div>
        <div className="monitor-hero-actions">
          <label className="monitor-toggle">
            <span>允许被远程控制</span>
            <Switch
              label="允许被远程控制"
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
            <button
              type="button"
              className="btn danger"
              onClick={() => void disconnectAll()}
            >
              <Icon name="power" />
              <span>全部断开</span>
            </button>
          )}
        </div>
      </section>

      <Panel
        icon="monitor"
        title="当前连接"
        desc="正在控制这台电脑的设备，点击右侧按钮可随时断开。"
        actions={
          activeControllers.length > 0 ? (
            <Pill tone="warn">{activeControllers.length} 台控制中</Pill>
          ) : undefined
        }
        list
      >
        {activeControllers.length === 0 ? (
          <EmptyState
            icon="monitor"
            title="目前没有设备正在控制本机"
            desc="有设备接入时，这里会实时显示对方设备 ID、连接时长与一键断开按钮。"
          />
        ) : (
          <div className="list">
            {activeControllers.map((c) => (
              <ListRow
                key={c.sessionId}
                icon="monitor"
                tone="ok"
                title={<span className="mono">设备 {formatDeviceId(c.peerDeviceId)}</span>}
                sub={
                  <span>
                    已连接 {formatElapsed(c.connectedAtMs)} · 延迟 {c.rttMs.toFixed(0)} ms
                  </span>
                }
                actions={
                  <>
                    {c.privacyActive && <Pill tone="warn">隐私屏</Pill>}
                    {security.allowRemoteInput && (
                      <Pill tone="accent" dot={false}>
                        键鼠控制
                      </Pill>
                    )}
                    {security.allowFileTransfer && (
                      <Pill tone="accent" dot={false}>
                        文件传输
                      </Pill>
                    )}
                    <button
                      type="button"
                      className="btn danger sm"
                      onClick={() => void disconnectOne(c.sessionId, c.peerDeviceId)}
                    >
                      <Icon name="power" />
                      <span>断开</span>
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
          title={`正在传输的文件 (${transfers.length})`}
          desc="当前或最近通过远程会话进行的本机文件收发记录。"
          list
        >
          <div className="list">
            {transfers.map((tr) => (
              <ListRow
                key={tr.transferId}
                icon={tr.direction === 'upload' ? 'upload' : 'download'}
                tone={tr.status === 'failed' ? 'danger' : 'ok'}
                title={tr.fileName}
                sub={
                  <span>
                    {tr.direction === 'upload' ? '发送到对方' : '接收到本机'} · 设备{' '}
                    <span className="mono">{formatDeviceId(tr.peerDeviceId)}</span> ·{' '}
                    {tr.bytesTotal > 0 ? formatBytes(tr.bytesTotal) : '准备中'}
                  </span>
                }
                actions={
                  <Pill tone={tr.status === 'failed' ? 'danger' : 'ok'}>
                    {tr.status === 'completed' ? '已完成' : tr.status === 'failed' ? '失败' : '传输中'}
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
          title={`活跃终端会话 (${activeSsh.length})`}
          desc="当前正在运行的远程终端会话。"
          list
        >
          <div className="list">
            {activeSsh.map((s) => (
              <ListRow
                key={s.ptyId}
                icon="terminal"
                tone="ok"
                title={<span className="mono">{s.target}</span>}
                sub={<span>已运行 {formatElapsed(s.startedAtMs)}</span>}
                actions={
                  <button
                    type="button"
                    className="btn danger sm"
                    onClick={() => void closeSsh(s.ptyId, s.target)}
                  >
                    <Icon name="x" />
                    <span>断开</span>
                  </button>
                }
              />
            ))}
          </div>
        </Panel>
      )}

      <Panel
        icon="clock"
        title="最近被控记录"
        desc="记录最近接入、断开或被拦截的远程请求。"
        list
      >
        {recentEvents.length === 0 ? (
          <EmptyState
            icon="clock"
            title="暂无被控记录"
            desc="有设备连接或尝试访问本机时，记录会显示在这里。"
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
                      设备 <span className="mono">{formatDeviceId(ev.peerId)}</span> ·{' '}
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
