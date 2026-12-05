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
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function ControlledMonitorView({ standalone = false }: { standalone?: boolean }) {
  const security = useApp((s) => s.settings.security);
  const saveSettings = useApp((s) => s.saveSettings);
  const notify = useApp((s) => s.notify);
  const [snap, setSnap] = useState<ControlledMonitorSnapshot | null>(null);
  const [revealCode, setRevealCode] = useState(false);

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
    notify(`已强制断开控制端 ${formatDeviceId(peerId)}`, 'info');
    void refresh();
  };

  const disconnectAll = async () => {
    const count = await api.disconnectAllControlledPeers();
    notify(`已紧急断开 ${count} 个活跃控制会话并关闭活跃终端`, 'warn');
    void refresh();
  };

  const closeSsh = async (ptyId: string, target: string) => {
    await api.closePtySession(ptyId);
    notify(`已终止 SSH/终端会话 (${target})`, 'info');
    void refresh();
  };

  const activeControllers = snap?.controllers ?? [];
  const transfers = snap?.transfers ?? [];
  const sshSessions = snap?.sshSessions ?? [];
  const activeSshCount = sshSessions.filter((s) => s.active).length;

  return (
    <div className={standalone ? 'pg standalone-pg' : 'pg'}>
      <Panel
        icon="shield"
        title="被控端状态与连接监控"
        desc="实时展示接入本机的控制端信息、文件传输活动与 SSH / 终端连接状态，可随时干预或断开。"
        actions={
          <>
            {snap?.daemonConnected ? (
              <Pill tone="ok">已共享后台服务</Pill>
            ) : (
              <Pill tone="muted">本地模式</Pill>
            )}
            {!security.allowIncomingControl ? (
              <Pill tone="danger">已禁止远程控制</Pill>
            ) : activeControllers.length > 0 ? (
              <Pill tone="warn">被控中 · {activeControllers.length} 个控制端</Pill>
            ) : (
              <Pill tone="ok">待机就绪</Pill>
            )}
            {!standalone && (
              <button
                type="button"
                className="btn outline"
                onClick={() => void api.openConnectionManagerWindow()}
              >
                <Icon name="monitor" />
                <span>弹出独立监控窗</span>
              </button>
            )}
            <button
              type="button"
              className="btn danger"
              disabled={activeControllers.length === 0 && activeSshCount === 0}
              onClick={() => void disconnectAll()}
            >
              <Icon name="power" />
              <span>紧急全部断开</span>
            </button>
          </>
        }
      >
        <div className="monitor-summary">
          <div className="monitor-stat">
            <span className="lbl-sm">本机识别码</span>
            <b className="mono">{formatDeviceId(snap?.deviceId ?? '000000000')}</b>
          </div>
          <div className="monitor-stat">
            <span className="lbl-sm">当前一次性验证码</span>
            <div className="inline-field">
              <b className="mono">{revealCode ? (snap?.oneTimeCode ?? '------') : '••••••'}</b>
              <button
                type="button"
                className="iconbtn sm"
                onClick={() => setRevealCode((v) => !v)}
                aria-label="显示或隐藏验证码"
              >
                <Icon name={revealCode ? 'eyeOff' : 'eye'} />
              </button>
            </div>
          </div>
          <div className="monitor-stat">
            <span className="lbl-sm">允许被远程控制</span>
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
          </div>
          <div className="monitor-stat">
            <span className="lbl-sm">同账户免密直连</span>
            <Switch
              label="同账户免密直连"
              checked={security.allowSameAccountDirect}
              disabled={!security.allowIncomingControl}
              onChange={(v) => void saveSettings((s) => (s.security.allowSameAccountDirect = v))}
            />
          </div>
        </div>
      </Panel>

      <div className="monitor-grid">
        <Panel
          icon="monitor"
          title={`活跃控制端信息 (${activeControllers.length})`}
          desc="当前与本机建立端到端加密远程控制通道的控制端设备。"
          list
        >
          {activeControllers.length === 0 ? (
            <EmptyState
              icon="monitor"
              title="暂无活跃控制端"
              desc="当有控制端接入本机远程桌面时，此处会实时显示对方设备 ID、传输路径、分辨率与权限。"
            />
          ) : (
            <div className="list">
              {activeControllers.map((c) => (
                <ListRow
                  key={c.sessionId}
                  icon="monitor"
                  tone="ok"
                  title={
                    <span className="mono">
                      控制端 {formatDeviceId(c.peerDeviceId)}
                    </span>
                  }
                  sub={
                    <span className="mono">
                      {c.transportPath} · {c.width}×{c.height} · {c.rttMs.toFixed(0)} ms · 已连接{' '}
                      {formatElapsed(c.connectedAtMs)}
                    </span>
                  }
                  actions={
                    <>
                      {c.privacyActive && <Pill tone="warn">隐私屏</Pill>}
                      {security.allowRemoteInput && <Pill tone="accent" dot={false}>鼠键</Pill>}
                      {security.allowClipboardSync && <Pill tone="accent" dot={false}>剪贴板</Pill>}
                      {security.allowFileTransfer && <Pill tone="accent" dot={false}>文件</Pill>}
                      <button
                        type="button"
                        className="btn outline sm"
                        onClick={() => void api.openTransferWindow(c.sessionId, c.peerDeviceId)}
                      >
                        <Icon name="folderOpen" />
                        <span>文件</span>
                      </button>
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

        <Panel
          icon="folderOpen"
          title={`文件传输监控 (${transfers.length})`}
          desc="展示当前及最近通过端到端通道进行的上传/下载文件记录。"
          actions={
            <button
              type="button"
              className="btn outline sm"
              onClick={() =>
                void api.openTransferWindow(
                  activeControllers[0]?.sessionId,
                  activeControllers[0]?.peerDeviceId,
                )
              }
            >
              <Icon name="folderOpen" />
              <span>独立文件窗口</span>
            </button>
          }
          list
        >
          {transfers.length === 0 ? (
            <EmptyState
              icon="folderOpen"
              title="暂无文件传输记录"
              desc="当控制端上传或下载文件时，这里会实时列出文件名、方向、大小和传输状态。"
            />
          ) : (
            <div className="list">
              {transfers.map((tr) => (
                <ListRow
                  key={tr.transferId}
                  icon={tr.direction === 'upload' ? 'upload' : 'download'}
                  tone={tr.status === 'failed' ? 'danger' : 'ok'}
                  title={tr.fileName}
                  sub={
                    <span className="mono">
                      {tr.direction === 'upload' ? '上传 → 远端' : '下载 ← 远端'} · 对端{' '}
                      {formatDeviceId(tr.peerDeviceId)} ·{' '}
                      {tr.bytesTotal > 0 ? formatBytes(tr.bytesTotal) : '已排队'} ·{' '}
                      {new Date(tr.startedAtMs).toLocaleTimeString()}
                    </span>
                  }
                  actions={
                    <Pill tone={tr.status === 'failed' ? 'danger' : 'ok'}>
                      {tr.status === 'completed' ? '已完成' : tr.status}
                    </Pill>
                  }
                />
              ))}
            </div>
          )}
        </Panel>

        <Panel
          icon="terminal"
          title={`SSH / 终端连接信息 (${activeSshCount} 活跃 / ${sshSessions.length} 总计)`}
          desc="实时监控通过独立 SSH 窗口或内置终端建立的会话连接。"
          actions={
            <button
              type="button"
              className="btn outline sm"
              onClick={() => void api.openSshWindow()}
            >
              <Icon name="terminal" />
              <span>新建独立 SSH 窗口</span>
            </button>
          }
          list
        >
          {sshSessions.length === 0 ? (
            <EmptyState
              icon="terminal"
              title="暂无 SSH / 终端连接"
              desc="打开独立 SSH 终端或从快速连接栏发起 ssh:// 连接后，会话状态将显示在这里。"
            />
          ) : (
            <div className="list">
              {sshSessions.map((s) => (
                <ListRow
                  key={s.ptyId}
                  icon="terminal"
                  tone={s.active ? 'ok' : undefined}
                  title={<span className="mono">{s.target}</span>}
                  sub={
                    <span className="mono">
                      {s.command} · {s.cols}×{s.rows} ·{' '}
                      {s.active ? `运行 ${formatElapsed(s.startedAtMs)}` : '已结束'}
                    </span>
                  }
                  actions={
                    s.active ? (
                      <>
                        <Pill tone="ok">活跃</Pill>
                        <button
                          type="button"
                          className="btn danger sm"
                          onClick={() => void closeSsh(s.ptyId, s.target)}
                        >
                          <Icon name="x" />
                          <span>终止</span>
                        </button>
                      </>
                    ) : (
                      <Pill tone="muted">已关闭</Pill>
                    )
                  }
                />
              ))}
            </div>
          )}
        </Panel>

        <Panel
          icon="shield"
          title="实时安全审计事件"
          desc="记录接入授权、密码校验、隐私屏、文件传输与终端活动。"
          list
        >
          {(snap?.recentEvents ?? []).length === 0 ? (
            <EmptyState icon="shield" title="暂无事件" desc="尚无安全审计记录。" />
          ) : (
            <div className="list audit">
              {(snap?.recentEvents ?? []).slice(0, 15).map((ev, idx) => (
                <ListRow
                  key={`${ev.timestampMs}-${idx}`}
                  icon="shield"
                  tone={
                    ev.kind.includes('reject') || ev.kind.includes('fail')
                      ? 'danger'
                      : ev.kind.includes('privacy')
                        ? 'warn'
                        : 'accent'
                  }
                  title={ev.summary}
                  sub={
                    <span className="mono">
                      {ev.peerId} · {ev.kind} · {new Date(ev.timestampMs).toLocaleTimeString()}
                    </span>
                  }
                />
              ))}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
