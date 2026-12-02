import { formatDeviceId } from '@omnidesk/ui-shared';
import { useEffect, useState } from 'react';

import { Icon } from '../../components/Icon';
import { api, type LanPeerRecord } from '../../lib/api';
import { useApp } from '../../store/app';

export function LanView() {
  const startRemoteSession = useApp((s) => s.startRemoteSession);
  const notify = useApp((s) => s.notify);
  const [peers, setPeers] = useState<LanPeerRecord[]>([]);
  const [customMac, setCustomMac] = useState('00:1A:2B:3C:4D:5E');
  const [broadcastAddr, setBroadcastAddr] = useState('255.255.255.255:9');

  useEffect(() => {
    void api.listLanPeers().then(setPeers);
  }, []);

  const triggerWol = async (mac: string, target = broadcastAddr) => {
    try {
      const bytes = await api.sendWakeOnLan(mac, target);
      notify(`Sent ${bytes}-byte Wake-on-LAN magic packet to ${mac}`, 'success');
    } catch (err) {
      notify(`Wake-on-LAN failed: ${String(err)}`, 'error');
    }
  };

  return (
    <div className="desk-home">
      <section className="desk-hero-grid">
        <article className="desk-card">
          <div className="desk-card-head">
            <Icon name="radar" />
            <h2>LAN Direct Discovery</h2>
          </div>
          <p className="desk-muted">
            Peers discovered on your local subnet via authenticated UDP beacons connect directly over LAN
            with sub-millisecond latency—even without internet connectivity.
          </p>
          <div className="desk-node-list">
            {peers.map((peer) => (
              <div key={peer.deviceId} className="desk-node-row">
                <div>
                  <strong>{peer.hostname}</strong>
                  <span className="desk-node-id">
                    {formatDeviceId(peer.deviceId)} · {peer.addr}
                  </span>
                </div>
                <div className="desk-inline-actions">
                  {peer.macAddress && (
                    <button
                      type="button"
                      className="btn"
                      onClick={() => void triggerWol(peer.macAddress!)}
                    >
                      <Icon name="power" />
                      <span>Wake</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => void startRemoteSession(peer.deviceId)}
                  >
                    <Icon name="play" />
                    <span>Direct Connect</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </article>

        <article className="desk-card">
          <div className="desk-card-head">
            <Icon name="power" />
            <h2>Wake-on-LAN (WoL)</h2>
          </div>
          <p className="desk-muted">
            Broadcast an IEEE 802.3 102-byte magic packet through local interfaces or an online LAN peer
            proxy to power on sleeping workstations before starting unattended control.
          </p>
          <form
            className="desk-connect-form"
            style={{ flexDirection: 'column', alignItems: 'stretch' }}
            onSubmit={(e) => {
              e.preventDefault();
              void triggerWol(customMac, broadcastAddr);
            }}
          >
            <input
              type="text"
              className="desk-input"
              value={customMac}
              onChange={(e) => setCustomMac(e.target.value)}
              placeholder="MAC address (AA:BB:CC:DD:EE:FF)"
              aria-label="Target MAC address"
            />
            <input
              type="text"
              className="desk-input"
              value={broadcastAddr}
              onChange={(e) => setBroadcastAddr(e.target.value)}
              placeholder="Broadcast target (255.255.255.255:9)"
              aria-label="Broadcast socket address"
            />
            <button type="submit" className="btn primary">
              <Icon name="power" />
              <span>Send Magic Packet</span>
            </button>
          </form>
        </article>
      </section>
    </div>
  );
}
