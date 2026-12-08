import '@xterm/xterm/css/xterm.css';

import { formatDeviceId } from '@omnidesk/ui-shared';
import { FitAddon } from '@xterm/addon-fit';
import { Terminal, type ITheme } from '@xterm/xterm';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { Field, Panel, Pill } from '../../components/layout';
import { PasswordInput, Segmented } from '../../components/ui';
import { api } from '../../lib/api';
import { useApp } from '../../store/app';

type TerminalMode = 'local' | 'p2p' | 'ssh';

function parseSshTargetString(raw?: string): { user: string; host: string; port: string } {
  if (!raw) return { user: 'root', host: '', port: '22' };
  const cleaned = raw.trim().replace(/^ssh:\/\//i, '');
  const atIdx = cleaned.lastIndexOf('@');
  const user = atIdx > 0 ? cleaned.slice(0, atIdx) : 'root';
  const hostPort = atIdx > 0 ? cleaned.slice(atIdx + 1) : cleaned;
  const colonIdx = hostPort.lastIndexOf(':');
  if (colonIdx > 0 && !hostPort.endsWith(']')) {
    const maybePort = hostPort.slice(colonIdx + 1);
    if (/^\d{1,5}$/.test(maybePort)) {
      return { user, host: hostPort.slice(0, colonIdx), port: maybePort };
    }
  }
  return { user, host: hostPort, port: '22' };
}

/** xterm colours from the current omni-ui theme tokens, so the terminal follows light / dark themes. */
function themeFromTokens(): ITheme {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return {
    background: v('--bg-canvas'),
    foreground: v('--fg-primary'),
    cursor: v('--accent'),
    cursorAccent: v('--bg-canvas'),
    selectionBackground: v('--selection-bg'),
    red: v('--danger'),
    green: v('--success'),
    yellow: v('--warning'),
    blue: v('--info'),
    brightBlack: v('--fg-muted'),
  };
}

export function TerminalView({
  standalone = false,
  sessionId: propSessionId,
  initialTarget,
  initialCommand,
}: {
  standalone?: boolean;
  sessionId?: string;
  initialTarget?: string;
  initialCommand?: string;
} = {}) {
  const { t } = useTranslation();
  const notify = useApp((s) => s.notify);
  const storeSession = useApp((s) => s.activeSession);
  const pendingSshCommand = useApp((s) => s.pendingSshCommand);
  const consumePendingSshCommand = useApp((s) => s.consumePendingSshCommand);
  const pendingSshTarget = useApp((s) => s.pendingSshTarget);
  const consumePendingSshTarget = useApp((s) => s.consumePendingSshTarget);

  const effectiveP2pSessionId = propSessionId ?? storeSession?.sessionId;
  const parsedInit = parseSshTargetString(initialTarget);

  const [mode, setMode] = useState<TerminalMode>(() => {
    if (propSessionId) return 'p2p';
    if (initialTarget) return 'ssh';
    if (storeSession?.sessionId) return 'p2p';
    return 'local';
  });

  const [sshHost, setSshHost] = useState(parsedInit.host);
  const [sshPort, setSshPort] = useState(parsedInit.port);
  const [sshUser, setSshUser] = useState(parsedInit.user);
  const [sshAuthKind, setSshAuthKind] = useState<'password' | 'private_key'>('password');
  const [sshSecret, setSshSecret] = useState('');
  const [sshViaP2p, setSshViaP2p] = useState(Boolean(effectiveP2pSessionId));
  const [sshConnectTrigger, setSshConnectTrigger] = useState(0);
  const [connecting, setConnecting] = useState(false);
  const [connectError, setConnectError] = useState<string | null>(null);

  const hostRef = useRef<HTMLDivElement>(null);
  const initialCmdSentRef = useRef(false);
  const [ptyId, setPtyId] = useState<string | null>(null);
  const [epoch, setEpoch] = useState(0);

  useEffect(() => {
    if (!pendingSshTarget) return;
    const tgt = consumePendingSshTarget();
    if (tgt) {
      const p = parseSshTargetString(tgt);
      setSshHost(p.host);
      setSshPort(p.port);
      setSshUser(p.user);
      setMode('ssh');
    }
  }, [pendingSshTarget, consumePendingSshTarget]);

  useEffect(() => {
    if (!ptyId) return;
    if (initialCommand && !initialCmdSentRef.current && mode === 'local') {
      initialCmdSentRef.current = true;
      const line =
        initialCommand.endsWith('\r') || initialCommand.endsWith('\n')
          ? initialCommand
          : `${initialCommand}\r`;
      void api.writePtyInput(ptyId, line);
      return;
    }
    if (pendingSshCommand && mode === 'local') {
      const cmd = consumePendingSshCommand();
      if (cmd) {
        void api.writePtyInput(ptyId, cmd);
      }
    }
  }, [ptyId, mode, initialCommand, pendingSshCommand, consumePendingSshCommand]);

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      lineHeight: 1.2,
      fontFamily:
        getComputedStyle(document.documentElement).getPropertyValue('--font-mono').trim() ||
        'monospace',
      theme: themeFromTokens(),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);

    let active = true;
    let opened = false;
    let currentPtyId = '';
    let cursor = 0;
    setPtyId(null);
    setConnectError(null);
    setConnecting(false);

    const safeFit = () => {
      try {
        fit.fit();
      } catch {
        // Ignore transient 0-size / minimized layout measurements.
      }
    };

    const openRaf = window.requestAnimationFrame(() => {
      if (!active) return;
      term.open(container);
      opened = true;
      safeFit();
      term.focus();

      const cols = term.cols || 80;
      const rows = term.rows || 24;
      const cleanDigits = sshHost.replace(/\s+/g, '');
      const deviceHost = /^\d{9}$/.test(cleanDigits);

      if (mode === 'ssh' && sshConnectTrigger === 0) {
        term.writeln('\x1b[36m[OmniDesk Pure-Rust russh SSHv2 Engine]\x1b[0m');
        if (deviceHost) {
          term.writeln(
            `\x1b[33m[提示] ${formatDeviceId(cleanDigits)} 是 OmniDesk 设备号。点击「建立 SSHv2 会话」会自动经 E2EE P2P 隧道连接对方本机 ${Number(sshPort) || 22} 端口，不用填 IP。\x1b[0m`,
          );
          term.writeln(
            '对方需要已开启 SSH 服务。若只要免端口的远端 Shell、不走 sshd，请先建立远程控制，再打开「P2P 远端终端」。',
          );
        } else {
          term.writeln('请在上方填写 SSH 主机、认证凭据后点击「建立 SSHv2 会话」...');
        }
        return;
      }

      if (mode === 'ssh') {
        const shownHost = deviceHost ? formatDeviceId(cleanDigits) : sshHost.trim();
        const via = deviceHost ? '经 P2P 隧道' : '';
        term.writeln(
          `\x1b[36m[正在${via}连接 ${sshUser.trim() || 'root'}@${shownHost}:${Number(sshPort) || 22}...]\x1b[0m`,
        );
      }
      setConnecting(true);

      const openPromise =
        mode === 'p2p' && effectiveP2pSessionId
          ? api.openRemotePtySession(effectiveP2pSessionId, cols, rows)
          : mode === 'ssh'
            ? api.openSshSession({
                host: sshHost.trim(),
                port: Number(sshPort) || 22,
                username: sshUser.trim() || 'root',
                authKind: sshAuthKind,
                secret: sshSecret,
                viaSessionId: sshViaP2p ? effectiveP2pSessionId : undefined,
                cols,
                rows,
              })
            : api.openPtySession(cols, rows);

      void openPromise
        .then((id) => {
          if (!active) {
            void api.closePtySession(id);
            return;
          }
          currentPtyId = id;
          setConnecting(false);
          setPtyId(id);
        })
        .catch((err) => {
          if (!active) return;
          const msg = err instanceof Error ? err.message : String(err);
          setConnecting(false);
          setConnectError(msg);
          term.writeln(`\x1b[31m[连接失败] ${msg}\x1b[0m`);
        });
    });

    const dataSub = term.onData((data) => {
      if (currentPtyId) void api.writePtyInput(currentPtyId, data);
    });

    const pollTimer = window.setInterval(async () => {
      if (!currentPtyId || !active) return;
      try {
        const chunk = await api.readPtyOutput(currentPtyId, cursor);
        if (active && opened && chunk.text.length > 0) term.write(chunk.text);
        cursor = chunk.nextCursor;
      } catch {
        // Transient poll errors while the session closes.
      }
    }, 45);

    const refit = () => {
      if (!opened) return;
      safeFit();
      if (currentPtyId) void api.resizePtySession(currentPtyId, term.cols, term.rows);
    };
    const resizeObs = new ResizeObserver(refit);
    resizeObs.observe(container);

    const themeObs = new MutationObserver(() => {
      term.options.theme = themeFromTokens();
    });
    themeObs.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['style', 'data-appearance'],
    });

    const onBeforeUnload = () => {
      if (currentPtyId) void api.closePtySession(currentPtyId);
    };
    window.addEventListener('beforeunload', onBeforeUnload);

    return () => {
      active = false;
      window.removeEventListener('beforeunload', onBeforeUnload);
      window.cancelAnimationFrame(openRaf);
      window.clearInterval(pollTimer);
      resizeObs.disconnect();
      themeObs.disconnect();
      dataSub.dispose();
      if (currentPtyId) void api.closePtySession(currentPtyId);
      if (opened) window.setTimeout(() => term.dispose(), 0);
      else term.dispose();
    };
  }, [epoch, mode, sshConnectTrigger, effectiveP2pSessionId]);

  const headerTitle =
    mode === 'p2p' && initialTarget
      ? `P2P 远端免端口终端 · ${formatDeviceId(initialTarget)}`
      : mode === 'ssh' && sshHost
        ? `SSHv2 终端 · ${sshUser}@${sshHost}:${sshPort}`
        : initialTarget
          ? `${t('terminal.title')} · ${initialTarget}`
          : t('terminal.title');

  return (
    <div className={standalone ? 'pg fill standalone-pg' : 'pg fill'}>
      <Panel
        className="grow"
        icon="terminal"
        title={headerTitle}
        desc={
          mode === 'p2p'
            ? '无需目标开启 22 端口 · E2EE P2P 加密直达被控端持久 Shell (1 MiB 环形回滚)'
            : mode === 'ssh'
              ? '纯 Rust russh SSHv2 客户端 · 支持 TOFU 主机指纹固定、SFTP 多路复用与 P2P 内网穿透'
              : t('terminal.desc')
        }
        actions={
          <>
            <Segmented<TerminalMode>
              label="终端模式"
              value={mode}
              onChange={(next) => {
                if (next === 'p2p' && !effectiveP2pSessionId) {
                  notify('当前没有活跃的 P2P 远程会话，请先建立远程控制或使用 SSHv2 直连', 'info');
                  return;
                }
                setMode(next);
              }}
              options={[
                ['local', '本机终端'],
                ['p2p', 'P2P 远端终端'],
                ['ssh', 'russh SSHv2'],
              ]}
            />
            {ptyId ? (
              <Pill tone="ok">{t('terminal.connected')}</Pill>
            ) : connectError ? (
              <Pill tone="danger">连接失败</Pill>
            ) : connecting ? (
              <Pill tone="muted">连接中...</Pill>
            ) : (
              <Pill tone="muted">{mode === 'ssh' && sshConnectTrigger === 0 ? '待连接' : t('terminal.starting')}</Pill>
            )}
            {ptyId && ptyId.startsWith('ssh-') && (
              <button
                type="button"
                className="btn outline"
                onClick={() =>
                  void api.openTransferWindow(ptyId, `${sshUser}@${sshHost}:${sshPort}`)
                }
              >
                <Icon name="folderOpen" />
                <span>SFTP 文件管理</span>
              </button>
            )}
            {!standalone && (
              <button
                type="button"
                className="btn outline"
                onClick={() =>
                  void api.openSshWindow(
                    mode === 'ssh' && sshHost ? `${sshUser}@${sshHost}:${sshPort}` : initialTarget,
                    initialCommand,
                    mode === 'p2p' ? effectiveP2pSessionId : undefined,
                  )
                }
              >
                <Icon name="terminal" />
                <span>独立窗口打开</span>
              </button>
            )}
            <button
              type="button"
              className="btn"
              onClick={() => {
                initialCmdSentRef.current = false;
                if (mode === 'ssh') setSshConnectTrigger((n) => n + 1);
                else setEpoch((n) => n + 1);
              }}
            >
              <Icon name="refresh" />
              <span>{t('terminal.restart')}</span>
            </button>
          </>
        }
      >
        {mode === 'ssh' && (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: '1.4fr 0.6fr 0.9fr 0.9fr 1.4fr auto',
              gap: '8px',
              alignItems: 'end',
              marginBottom: '10px',
            }}
          >
            <Field label="SSH 主机">
              <input
                className="inp mono"
                value={sshHost}
                onChange={(e) => setSshHost(e.target.value)}
                placeholder="设备号 / IP / 域名"
                spellCheck={false}
              />
            </Field>
            <Field label="端口">
              <input
                className="inp mono"
                value={sshPort}
                onChange={(e) => setSshPort(e.target.value.replace(/\D/g, ''))}
                placeholder="22"
              />
            </Field>
            <Field label="用户名">
              <input
                className="inp"
                value={sshUser}
                onChange={(e) => setSshUser(e.target.value)}
                placeholder="root"
                spellCheck={false}
              />
            </Field>
            <Field label="认证方式">
              <Segmented<'password' | 'private_key'>
                label="认证方式"
                value={sshAuthKind}
                onChange={setSshAuthKind}
                options={[
                  ['password', '密码'],
                  ['private_key', '私钥'],
                ]}
              />
            </Field>
            <Field label={sshAuthKind === 'private_key' ? 'OpenSSH 私钥 PEM' : 'SSH 密码'}>
              {sshAuthKind === 'password' ? (
                <PasswordInput
                  value={sshSecret}
                  onChange={setSshSecret}
                  label="SSH 密码"
                  toggleLabel={t('common.show')}
                  onEnter={() => setSshConnectTrigger((n) => n + 1)}
                />
              ) : (
                <input
                  className="inp mono"
                  value={sshSecret}
                  onChange={(e) => setSshSecret(e.target.value)}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----..."
                  spellCheck={false}
                />
              )}
            </Field>
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              {effectiveP2pSessionId && (
                <label className="hint" style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                  <input
                    type="checkbox"
                    checked={sshViaP2p}
                    onChange={(e) => setSshViaP2p(e.target.checked)}
                  />
                  <span>P2P 隧道</span>
                </label>
              )}
              <button
                type="button"
                className="btn primary"
                disabled={connecting || !sshHost.trim() || !sshSecret}
                onClick={() => setSshConnectTrigger((n) => n + 1)}
              >
                <Icon name="play" />
                <span>{connecting ? '连接中...' : '建立 SSHv2 会话'}</span>
              </button>
            </div>
          </div>
        )}
        <div ref={hostRef} className="term-host" />
        <p className="hint">{t('terminal.hint')}</p>
      </Panel>
    </div>
  );
}
