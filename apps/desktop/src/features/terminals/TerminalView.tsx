import '@xterm/xterm/css/xterm.css';

import { FitAddon } from '@xterm/addon-fit';
import { Terminal, type ITheme } from '@xterm/xterm';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { Panel, Pill } from '../../components/layout';
import { api } from '../../lib/api';
import { useApp } from '../../store/app';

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
  initialTarget,
  initialCommand,
}: {
  standalone?: boolean;
  initialTarget?: string;
  initialCommand?: string;
} = {}) {
  const { t } = useTranslation();
  const pendingSshCommand = useApp((s) => s.pendingSshCommand);
  const consumePendingSshCommand = useApp((s) => s.consumePendingSshCommand);
  const hostRef = useRef<HTMLDivElement>(null);
  const initialCmdSentRef = useRef(false);
  const [ptyId, setPtyId] = useState<string | null>(null);
  const [epoch, setEpoch] = useState(0);

  useEffect(() => {
    if (!ptyId) return;
    if (initialCommand && !initialCmdSentRef.current) {
      initialCmdSentRef.current = true;
      const line = initialCommand.endsWith('\r') || initialCommand.endsWith('\n')
        ? initialCommand
        : `${initialCommand}\r`;
      void api.writePtyInput(ptyId, line);
      return;
    }
    if (pendingSshCommand) {
      const cmd = consumePendingSshCommand();
      if (cmd) {
        void api.writePtyInput(ptyId, cmd);
      }
    }
  }, [ptyId, initialCommand, pendingSshCommand, consumePendingSshCommand]);

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      lineHeight: 1.2,
      fontFamily: getComputedStyle(document.documentElement).getPropertyValue('--font-mono').trim() || 'monospace',
      theme: themeFromTokens(),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);

    let active = true;
    let opened = false;
    let sessionId = '';
    let cursor = 0;
    setPtyId(null);

    const openRaf = window.requestAnimationFrame(() => {
      if (!active) return;
      term.open(container);
      opened = true;
      fit.fit();
      term.focus();
      void api.openPtySession(term.cols || 80, term.rows || 24).then((id) => {
        if (!active) {
          void api.closePtySession(id);
          return;
        }
        sessionId = id;
        setPtyId(id);
      });
    });

    const dataSub = term.onData((data) => {
      if (sessionId) void api.writePtyInput(sessionId, data);
    });

    const pollTimer = window.setInterval(async () => {
      if (!sessionId || !active) return;
      try {
        const chunk = await api.readPtyOutput(sessionId, cursor);
        if (active && opened && chunk.text.length > 0) term.write(chunk.text);
        cursor = chunk.nextCursor;
      } catch {
        // Transient poll errors while the session closes.
      }
    }, 45);

    const refit = () => {
      if (!opened) return;
      fit.fit();
      if (sessionId) void api.resizePtySession(sessionId, term.cols, term.rows);
    };
    const resizeObs = new ResizeObserver(refit);
    resizeObs.observe(container);

    // Theme switches rewrite the CSS variables on <html>: re-read them.
    const themeObs = new MutationObserver(() => {
      term.options.theme = themeFromTokens();
    });
    themeObs.observe(document.documentElement, { attributes: true, attributeFilter: ['style', 'data-appearance'] });

    return () => {
      active = false;
      window.cancelAnimationFrame(openRaf);
      window.clearInterval(pollTimer);
      resizeObs.disconnect();
      themeObs.disconnect();
      dataSub.dispose();
      if (sessionId) void api.closePtySession(sessionId);
      if (opened) window.setTimeout(() => term.dispose(), 0);
      else term.dispose();
    };
  }, [epoch]);

  return (
    <div className={standalone ? 'pg fill standalone-pg' : 'pg fill'}>
      <Panel
        className="grow"
        icon="terminal"
        title={initialTarget ? `${t('terminal.title')} · ${initialTarget}` : t('terminal.title')}
        desc={t('terminal.desc')}
        actions={
          <>
            {ptyId ? (
              <Pill tone="ok">{t('terminal.connected')}</Pill>
            ) : (
              <Pill tone="muted">{t('terminal.starting')}</Pill>
            )}
            {!standalone && (
              <button
                type="button"
                className="btn outline"
                onClick={() => void api.openSshWindow(initialTarget, initialCommand)}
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
                setEpoch((n) => n + 1);
              }}
            >
              <Icon name="refresh" />
              <span>{t('terminal.restart')}</span>
            </button>
          </>
        }
      >
        <div ref={hostRef} className="term-host" />
        <p className="hint">{t('terminal.hint')}</p>
      </Panel>
    </div>
  );
}
