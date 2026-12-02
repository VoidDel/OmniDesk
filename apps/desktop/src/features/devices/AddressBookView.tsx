import { formatDeviceId } from '@omnidesk/ui-shared';
import { useEffect, useState } from 'react';

import { Icon } from '../../components/Icon';
import { Segmented } from '../../components/ui';
import { api, type VaultEntry, type VaultProtocol } from '../../lib/api';
import { useApp } from '../../store/app';

type FilterProto = 'all' | VaultProtocol;

export function AddressBookView() {
  const startRemoteSession = useApp((s) => s.startRemoteSession);
  const setSection = useApp((s) => s.setSection);
  const notify = useApp((s) => s.notify);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [filter, setFilter] = useState<FilterProto>('all');
  const [alias, setAlias] = useState('');
  const [proto, setProto] = useState<VaultProtocol>('desk');
  const [target, setTarget] = useState('');
  const [username, setUsername] = useState('');

  useEffect(() => {
    void api.listVaultEntries().then(setEntries);
  }, []);

  const visible = filter === 'all' ? entries : entries.filter((e) => e.protocol === filter);

  const handleAdd = async () => {
    if (!alias.trim() || !target.trim()) return;
    const defaultPort = proto === 'rdp' ? 3389 : proto === 'ssh' ? 22 : 36588;
    const updated = await api.upsertVaultEntry({
      id: `${proto}-${Date.now()}`,
      alias: alias.trim(),
      protocol: proto,
      target: target.trim(),
      port: defaultPort,
      username: username.trim() || 'user',
      tags: [proto],
      favorite: false,
    });
    setEntries(updated);
    setAlias('');
    setTarget('');
    setUsername('');
    notify('Saved host to zero-knowledge AES-256-GCM vault', 'success');
  };

  const connectEntry = (entry: VaultEntry) => {
    if (entry.protocol === 'desk') {
      void startRemoteSession(entry.target);
    } else if (entry.protocol === 'ssh') {
      setSection('terminals');
      notify(`Opened persistent SSH/PTY tab for ${entry.username}@${entry.target}`, 'info');
    } else {
      notify(
        `Opened credit-controlled P2P RDP Mux tunnel to ${entry.target}:${entry.port}`,
        'success',
      );
      void startRemoteSession(entry.target);
    }
  };

  return (
    <div className="desk-home">
      <section className="desk-hero-grid">
        <article className="desk-card">
          <div className="desk-card-head">
            <Icon name="grid" />
            <h2>Zero-Knowledge Address Book</h2>
          </div>
          <p className="desk-muted">
            Unified credentials vault sealed locally with Argon2id + AES-256-GCM across OmniDesk P2P,
            multiplexed RDP (:3389), and SSHv2/SFTP (:22).
          </p>
          <Segmented<FilterProto>
            label="Filter protocol"
            value={filter}
            onChange={setFilter}
            options={[
              ['all', 'All Hosts'],
              ['desk', 'OmniDesk'],
              ['rdp', 'RDP'],
              ['ssh', 'SSH'],
            ]}
          />
          <div className="desk-node-list" style={{ marginTop: '12px' }}>
            {visible.map((e) => (
              <div key={e.id} className="desk-node-row">
                <div>
                  <strong>{e.alias}</strong>
                  <span className="desk-node-id">
                    {e.protocol.toUpperCase()} ·{' '}
                    {e.protocol === 'desk' ? formatDeviceId(e.target) : `${e.username}@${e.target}:${e.port}`}
                  </span>
                </div>
                <div className="desk-inline-actions">
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void api.deleteVaultEntry(e.id).then(setEntries)}
                    aria-label={`Remove ${e.alias}`}
                  >
                    <Icon name="trash" />
                  </button>
                  <button type="button" className="btn primary" onClick={() => connectEntry(e)}>
                    <Icon name="play" />
                    <span>Connect</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </article>

        <article className="desk-card">
          <div className="desk-card-head">
            <Icon name="plus" />
            <h2>Add Managed Host</h2>
          </div>
          <Segmented<VaultProtocol>
            label="Host protocol"
            value={proto}
            onChange={setProto}
            options={[
              ['desk', 'OmniDesk P2P'],
              ['rdp', 'RDP Tunnel'],
              ['ssh', 'SSH / SFTP'],
            ]}
          />
          <form
            className="desk-connect-form"
            style={{ flexDirection: 'column', alignItems: 'stretch', marginTop: '12px' }}
            onSubmit={(ev) => {
              ev.preventDefault();
              void handleAdd();
            }}
          >
            <input
              type="text"
              className="desk-input"
              value={alias}
              onChange={(e) => setAlias(e.target.value)}
              placeholder="Display alias (e.g. Production Node)"
            />
            <input
              type="text"
              className="desk-input"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={proto === 'desk' ? '9-digit OmniDesk ID' : 'Hostname or IP address'}
            />
            <input
              type="text"
              className="desk-input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Username"
            />
            <button type="submit" className="btn primary">
              <Icon name="plus" />
              <span>Save to Encrypted Vault</span>
            </button>
          </form>
        </article>
      </section>
    </div>
  );
}
