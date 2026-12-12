import { formatDeviceId } from '@omnidesk/ui-shared';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Logo } from '../../components/Icon';
import { api, type ConnectingState } from '../../lib/api';
import { SessionView } from './SessionView';

/** After this long, the hint mentions what usually takes the time. */
const SLOW_AFTER_S = 8;

function closeWindow() {
  void getCurrentWindow()
    .close()
    .catch(() => window.close());
}

/**
 * A session window opened as soon as Connect is clicked: it shows the connection under way,
 * then the session in place once the main window hands it over (`attach_session_window`).
 */
export function SessionLauncher({
  connectingId,
  targetId,
}: {
  connectingId: string;
  targetId: string;
}) {
  const { t } = useTranslation();
  const [state, setState] = useState<ConnectingState>({ kind: 'connecting' });
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void api
      .onConnectingWindow((ev) => {
        if (ev.connectingId === connectingId) setState(ev.state);
      })
      .then((off) => {
        if (disposed) off();
        else unlisten = off;
      });
    // The connection may have finished before this page listened.
    void api
      .connectingWindowState(connectingId)
      .then((s) => {
        if (!disposed && s && s.kind !== 'connecting') setState(s);
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [connectingId]);

  const connecting = state.kind === 'connecting';
  useEffect(() => {
    if (!connecting) return;
    const started = Date.now();
    const timer = window.setInterval(
      () => setElapsed(Math.floor((Date.now() - started) / 1000)),
      1000,
    );
    return () => window.clearInterval(timer);
  }, [connecting]);

  if (state.kind === 'connected') {
    const sessionId = state.sessionId;
    return (
      <SessionView
        sessionId={sessionId}
        targetId={targetId}
        standalone
        onClose={() => {
          void api
            .closeRemoteSession(sessionId)
            .catch(() => {})
            .finally(closeWindow);
        }}
      />
    );
  }

  const failed = state.kind === 'failed';
  return (
    <div className={`connecting-screen${failed ? ' failed' : ''}`} role="status" aria-live="polite">
      <div className="connecting-mark" aria-hidden="true">
        {!failed && <span className="connecting-ring" />}
        {!failed && <span className="connecting-ring delay" />}
        <Logo size={64} />
      </div>
      <h1 className="connecting-title">
        {failed
          ? t('session.connecting.failed')
          : t('session.connecting.title', { id: formatDeviceId(targetId) })}
      </h1>
      <p className="connecting-detail">
        {failed
          ? state.message
          : t(elapsed >= SLOW_AFTER_S ? 'session.connecting.slow' : 'session.connecting.hint')}
      </p>
      {!failed && (
        <p className="connecting-elapsed mono">
          {t('session.connecting.elapsed', { s: elapsed })}
        </p>
      )}
      <button
        type="button"
        className={failed ? 'btn primary' : 'btn'}
        onClick={closeWindow}
        autoFocus
      >
        {failed ? t('common.close') : t('common.cancel')}
      </button>
    </div>
  );
}
