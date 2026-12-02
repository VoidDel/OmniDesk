import { Icon } from '../../components/Icon';
import { ProgressBar } from '../../components/ui';
import { useApp } from '../../store/app';

export function DiagnosticsView() {
  const nodes = useApp((s) => s.nodes);
  const settings = useApp((s) => s.settings);

  return (
    <div className="desk-home">
      <div className="desk-cards">
        <section className="desk-card">
          <header className="desk-card-hd">
            <Icon name="radar" />
            <h2>5-Stage UDP Traversal & NAT Profile</h2>
          </header>
          <div className="desk-kv">
            <div>
              <span className="desk-k">NAT Mapping Classification</span>
              <strong>Endpoint-Independent (EIM Cone)</strong>
            </div>
            <div>
              <span className="desk-k">Dual-Stack IPv6 / UPnP</span>
              <strong>
                {settings.network.enableIpv6 ? 'IPv6 Enabled' : 'IPv4 Only'} ·{' '}
                {settings.network.enableUpnp ? 'PCP/UPnP Ready' : 'UPnP Off'}
              </strong>
            </div>
          </div>
          <div className="desk-kv">
            <div>
              <span className="desk-k">PeerRelay Blind Mesh</span>
              <strong>
                {settings.network.peerRelayAssist
                  ? `Contributing up to ${settings.network.maxPeerRelayMbps} Mbps`
                  : 'Client Mode (E2EE Blind Splice)'}
              </strong>
            </div>
            <div>
              <span className="desk-k">Dual-Plane Bulk Transfer</span>
              <strong>Independent UDP Plane Active</strong>
            </div>
          </div>
        </section>

        <section className="desk-card">
          <header className="desk-card-hd">
            <Icon name="shareNodes" />
            <h2>Dynamic NetMap Server Nodes (4D Auto-Switch)</h2>
          </header>
          {nodes.map((n) => {
            const load = n.activeUsers / Math.max(1, n.maxUsers);
            return (
              <div key={n.nodeId} className="desk-setting-row" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <strong>
                    {n.selected && <span className="desk-dot ok" style={{ marginRight: 8 }} />}
                    {n.region} ({n.nodeId})
                  </strong>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.84rem' }}>
                    {n.rttMs} ms · ±{n.jitterMs} ms · {(n.lossRatio * 100).toFixed(1)}% loss · {n.availableMbps} Mbps free
                  </span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <span className="desk-k" style={{ margin: 0 }}>
                    Load {n.activeUsers}/{n.maxUsers}
                  </span>
                  <div style={{ flex: 1 }}>
                    <ProgressBar value={load} />
                  </div>
                </div>
              </div>
            );
          })}
        </section>
      </div>
    </div>
  );
}
