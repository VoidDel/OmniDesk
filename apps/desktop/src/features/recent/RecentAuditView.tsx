import { useEffect, useState } from 'react';

import { Icon } from '../../components/Icon';
import { Switch } from '../../components/ui';
import { api, type AuditEvent } from '../../lib/api';
import { useApp } from '../../store/app';

export function RecentAuditView() {
  const notify = useApp((s) => s.notify);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [allowInput, setAllowInput] = useState(true);
  const [allowClipboard, setAllowClipboard] = useState(true);
  const [allowPrivacy, setAllowPrivacy] = useState(false);

  useEffect(() => {
    void api.listAuditEvents().then(setEvents);
  }, []);

  return (
    <div className="desk-home">
      <section className="desk-hero-grid">
        <article className="desk-card">
          <div className="desk-card-head">
            <Icon name="shield" />
            <h2>Incoming Session Guard</h2>
          </div>
          <p className="desk-muted">
            Fine-grained permissions enforced by the local Connection Manager for interactive or unattended
            sessions. Physical user input always retains emergency override priority.
          </p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginTop: '8px' }}>
            <Switch
              checked={allowInput}
              onChange={setAllowInput}
              label="Allow Remote Keyboard & Mouse Control"
            />
            <Switch
              checked={allowClipboard}
              onChange={setAllowClipboard}
              label="Allow Clipboard & Lazy File Paste Sync"
            />
            <Switch
              checked={allowPrivacy}
              onChange={setAllowPrivacy}
              label="Permit Controlled-Side Privacy Curtain"
            />
          </div>
          <div className="desk-inline-actions" style={{ marginTop: '14px' }}>
            <button
              type="button"
              className="btn primary"
              onClick={() => notify('Default incoming session policy updated', 'success')}
            >
              <Icon name="check" />
              <span>Apply Policy</span>
            </button>
          </div>
        </article>

        <article className="desk-card">
          <div className="desk-card-head">
            <Icon name="history" />
            <h2>Security & Session Audit Log</h2>
          </div>
          <div className="desk-node-list">
            {events.map((ev) => (
              <div key={ev.seq} className="desk-node-row">
                <div>
                  <strong>{ev.kind.replaceAll('_', ' ')}</strong>
                  <span className="desk-node-id">{ev.summary}</span>
                </div>
                <div className="desk-node-metrics">
                  <span>#{ev.seq}</span>
                  <span>{ev.peerId.slice(0, 12)}</span>
                </div>
              </div>
            ))}
          </div>
        </article>
      </section>
    </div>
  );
}
