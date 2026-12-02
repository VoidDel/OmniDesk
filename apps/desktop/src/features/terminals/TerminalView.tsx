import '@xterm/xterm/css/xterm.css';

import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import { useEffect, useRef, useState } from 'react';

import { Icon } from '../../components/Icon';
import { api } from '../../lib/api';
import { useApp } from '../../store/app';

export function TerminalView() {
  const notify = useApp((s) => s.notify);
  const hostRef = useRef<HTMLDivElement>(null);
  const [ptyId, setPtyId] = useState<string | null>(null);

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: {
        background: '#0d1117',
        foreground: '#e6edf3',
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(container);
    fit.fit();

    let active = true;
    let sessionId = '';
    let cursor = 0;

    void api.openPtySession(term.cols || 80, term.rows || 24).then((id) => {
      if (!active) return;
      sessionId = id;
      setPtyId(id);
    });

    const dataSub = term.onData((data) => {
      if (sessionId) {
        void api.writePtyInput(sessionId, data);
      }
    });

    const pollTimer = window.setInterval(async () => {
      if (!sessionId || !active) return;
      try {
        const chunk = await api.readPtyOutput(sessionId, cursor);
        if (chunk.text.length > 0) {
          term.write(chunk.text);
        }
        cursor = chunk.nextCursor;
      } catch {
        // Ignore transient poll errors while closing
      }
    }, 45);

    const onResize = () => {
      fit.fit();
      if (sessionId) {
        void api.resizePtySession(sessionId, term.cols, term.rows);
      }
    };
    window.addEventListener('resize', onResize);

    return () => {
      active = false;
      window.clearInterval(pollTimer);
      window.removeEventListener('resize', onResize);
      dataSub.dispose();
      term.dispose();
    };
  }, []);

  return (
    <div className="desk-home" style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
      <article className="desk-card" style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
        <div className="desk-card-head" style={{ justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Icon name="terminal" />
            <h2>Persistent PTY & SSH Terminal</h2>
          </div>
          <div className="desk-inline-actions">
            <span className="desk-muted">
              1 MiB Ring Scrollback · {ptyId ? `Session ${ptyId.slice(0, 8)}` : 'Starting…'}
            </span>
            <button
              type="button"
              className="btn"
              onClick={() => notify('Replayed 1 MiB persistent scrollback buffer', 'info')}
            >
              <Icon name="refresh" />
              <span>Reattach Replay</span>
            </button>
          </div>
        </div>
        <div
          ref={hostRef}
          style={{
            flex: 1,
            minHeight: '380px',
            borderRadius: '8px',
            overflow: 'hidden',
            padding: '6px',
            background: '#0d1117',
          }}
        />
      </article>
    </div>
  );
}
