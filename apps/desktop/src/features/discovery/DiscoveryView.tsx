import { formatDeviceId } from '@omnidesk/ui-shared';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, ListRow, Panel, Pill } from '../../components/layout';
import { Modal } from '../../components/ui';
import { api, type LanPeerRecord, type VaultEntry } from '../../lib/api';
import { useApp } from '../../store/app';
import { PROTOCOL_ICON } from '../devices/protocol';

export function DiscoveryView() {
  const { t } = useTranslation();
  const connectTo = useApp((s) => s.connectTo);
  const notify = useApp((s) => s.notify);
  const accountToken = useApp((s) => s.accountToken);
  const syncCloudVault = useApp((s) => s.syncCloudVault);
  const [peers, setPeers] = useState<LanPeerRecord[]>([]);
  const [vaultEntries, setVaultEntries] = useState<VaultEntry[]>([]);
  const [query, setQuery] = useState('');
  const [refreshing, setRefreshing] = useState(false);
  const [wolOpen, setWolOpen] = useState(false);
  const [wolMac, setWolMac] = useState('');
  const [wolAddr, setWolAddr] = useState('255.255.255.255:9');

  const refreshPeers = async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const [lan, vault] = await Promise.all([api.listLanPeers(), api.listVaultEntries()]);
      setPeers(lan);
      setVaultEntries(vault);
    } finally {
      if (manual) setRefreshing(false);
    }
  };

  useEffect(() => {
    void refreshPeers(false);
    const timer = window.setInterval(() => {
      void api.listLanPeers().then(setPeers);
    }, 4000);
    return () => window.clearInterval(timer);
  }, []);

  const visiblePeers = useMemo(() => {
    const q = query.trim().toLowerCase();
    return peers.filter(
      (p) =>
        !q ||
        `${p.hostname} ${p.deviceId} ${p.addr} ${p.platform}`.toLowerCase().includes(q),
    );
  }, [peers, query]);

  const findVaultMatch = (deviceId: string) => {
    const norm = deviceId.replace(/\s+/g, '');
    return vaultEntries.find(
      (e) => e.protocol === 'desk' && e.target.replace(/\s+/g, '') === norm,
    );
  };

  const toggleFavoritePeer = async (peer: LanPeerRecord) => {
    const existing = findVaultMatch(peer.deviceId);
    const updated = existing
      ? await api.upsertVaultEntry({ ...existing, favorite: !existing.favorite })
      : await api.upsertVaultEntry({
          id: `desk-${Date.now()}`,
          alias: peer.hostname || formatDeviceId(peer.deviceId),
          protocol: 'desk',
          target: peer.deviceId.replace(/\s+/g, ''),
          port: 36588,
          username: '',
          password: '',
          privateKey: '',
          tags: ['lan'],
          favorite: true,
        });
    setVaultEntries(updated);
    const nowFav = existing ? !existing.favorite : true;
    notify(
      t(nowFav ? 'discovery.favorited' : 'discovery.unfavorited', { name: peer.hostname }),
      'success',
    );
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const wake = async (mac: string, addr = '255.255.255.255:9') => {
    try {
      await api.sendWakeOnLan(mac, addr);
      notify(t('devices.toast.woken', { mac }), 'success');
    } catch (err) {
      notify(t('devices.toast.wakeFailed', { reason: String(err) }), 'error');
    }
  };

  return (
    <div className="pg">
      <div className="pg-bar">
        <label className="searchbox">
          <Icon name="search" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('discovery.search')}
            aria-label={t('discovery.searchLabel')}
          />
        </label>
        <span className="spacer" />
        <button type="button" className="btn" disabled={refreshing} onClick={() => void refreshPeers(true)}>
          <Icon name="refresh" />
          <span>{refreshing ? t('discovery.scanning') : t('discovery.rescan')}</span>
        </button>
        <button type="button" className="btn primary" onClick={() => setWolOpen(true)}>
          <Icon name="power" />
          <span>{t('devices.lan.wakeByMac')}</span>
        </button>
      </div>

      <Panel
        icon="radar"
        title={t('devices.lan.title')}
        desc={t('devices.lan.desc')}
        actions={<Pill tone="accent" dot={false}>{t('common.count', { count: visiblePeers.length })}</Pill>}
        list
      >
        {visiblePeers.length === 0 ? (
          <EmptyState icon="radar" title={t('devices.lan.emptyTitle')} desc={t('devices.lan.emptyDesc')} />
        ) : (
          <div className="list">
            {visiblePeers.map((p) => {
              const matched = findVaultMatch(p.deviceId);
              const isFav = Boolean(matched?.favorite);
              const ip = p.addr.split(':')[0];
              return (
                <ListRow
                  key={p.deviceId}
                  icon="monitor"
                  tone="ok"
                  title={matched?.alias || p.hostname}
                  badge={p.platform ? <span className="badge">{p.platform}</span> : undefined}
                  sub={
                    <span className="mono">
                      {formatDeviceId(p.deviceId)} · {ip}
                      {p.macAddress ? ` · ${p.macAddress}` : ''}
                    </span>
                  }
                  actions={
                    <>
                      <button
                        type="button"
                        className={`iconbtn${isFav ? ' on' : ''}`}
                        aria-pressed={isFav}
                        title={isFav ? t('common.unfavorite') : t('common.favorite')}
                        aria-label={isFav ? t('common.unfavorite') : t('common.favorite')}
                        onClick={() => void toggleFavoritePeer(p)}
                      >
                        <Icon name="star" />
                      </button>
                      {p.macAddress && (
                        <button
                          type="button"
                          className="iconbtn"
                          title={t('devices.lan.wake')}
                          aria-label={t('devices.lan.wake')}
                          onClick={() => void wake(p.macAddress!)}
                        >
                          <Icon name="power" />
                        </button>
                      )}
                      <button
                        type="button"
                        className="iconbtn"
                        title={t('connect.proto.rdp')}
                        aria-label={t('discovery.connectVia', { proto: 'RDP', name: p.hostname })}
                        onClick={() => void connectTo(`rdp://${ip}`)}
                      >
                        <Icon name={PROTOCOL_ICON.rdp} />
                      </button>
                      <button
                        type="button"
                        className="iconbtn"
                        title={t('connect.proto.ssh')}
                        aria-label={t('discovery.connectVia', { proto: 'SSH', name: p.hostname })}
                        onClick={() => void connectTo(`ssh://${ip}`)}
                      >
                        <Icon name={PROTOCOL_ICON.ssh} />
                      </button>
                      <button type="button" className="btn outline" onClick={() => void connectTo(p.deviceId)}>
                        <Icon name={PROTOCOL_ICON.desk} />
                        <span>{t('devices.connect')}</span>
                      </button>
                    </>
                  }
                />
              );
            })}
          </div>
        )}
      </Panel>

      {wolOpen && (
        <Modal
          title={t('devices.wol.title')}
          onClose={() => setWolOpen(false)}
          closeLabel={t('common.close')}
          width={420}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setWolOpen(false)}>
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className="btn primary"
                disabled={!wolMac.trim()}
                onClick={() => {
                  void wake(wolMac.trim(), wolAddr.trim() || '255.255.255.255:9');
                  setWolOpen(false);
                }}
              >
                <Icon name="power" />
                <span>{t('devices.wol.send')}</span>
              </button>
            </>
          }
        >
          <Field label={t('devices.wol.mac')} htmlFor="wol-mac">
            <input
              id="wol-mac"
              className="inp mono"
              value={wolMac}
              onChange={(e) => setWolMac(e.target.value)}
              placeholder="AA:BB:CC:DD:EE:FF"
              spellCheck={false}
              autoFocus
            />
          </Field>
          <Field label={t('devices.wol.broadcast')} htmlFor="wol-addr">
            <input
              id="wol-addr"
              className="inp mono"
              value={wolAddr}
              onChange={(e) => setWolAddr(e.target.value)}
              spellCheck={false}
            />
          </Field>
        </Modal>
      )}
    </div>
  );
}
