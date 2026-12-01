import { parseConnectTarget } from '@omnidesk/ui-shared';
import { Icon } from 'omni-ui';
import { useState } from 'react';

export function App() {
  const [target, setTarget] = useState('');
  const parsed = parseConnectTarget(target);

  return (
    <div className="window">
      <aside className="sidebar">
        <div className="sb-top">
          <span className="brandname">
            OmniDesk Web<span className="ver">{__APP_VERSION__}</span>
          </span>
        </div>
        <nav className="sb-nav">
          <button type="button" className="nav-item" aria-current={true}>
            <Icon name="monitor" />
            <span className="lbl">Remote Session</span>
          </button>
        </nav>
      </aside>
      <div className="maincol">
        <header className="titlebar">
          <div className="tb-side">
            <div className="ttl">
              <b>OmniDesk Web Client</b>
              <span>WebRTC P2P · WebCodecs</span>
            </div>
          </div>
        </header>
        <main className="content" style={{ padding: '24px' }}>
          <div style={{ maxWidth: 520, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <label htmlFor="web-target">Target ID or Protocol Address</label>
            <input
              id="web-target"
              className="inp"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="829 401 552 or ssh://user@host"
            />
            <div>
              <button type="button" className="btn primary" disabled={!parsed.target}>
                Connect ({parsed.protocol.toUpperCase()})
              </button>
            </div>
          </div>
        </main>
        <footer className="statusbar">
          <div className="lft">WebRTC STUN Ready</div>
          <div className="mid" />
          <div className="rgt">v{__APP_VERSION__}</div>
        </footer>
      </div>
    </div>
  );
}
