import { formatDeviceId } from '@omnidesk/ui-shared';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, ListRow, Panel, Pill } from '../../components/layout';
import { Modal } from '../../components/ui';
import { api, type LanDiscoveryStatus, type LanPeerRecord, type VaultEntry } from '../../lib/api';
import { useApp } from '../../store/app';
import { PROTOCOL_ICON } from '../devices/protocol';

/** IP part of `ip:port` / `[ipv6]:port`, and the form RDP/SSH URLs need. */
function peerHost(addr: string): { ip: string; urlHost: string } {
  const v6 = /^\[([^\]]+)\]:\d+$/.exec(addr);
  if (v6) return { ip: v6[1], urlHost: `[${v6[1]}]` };
  const ip = addr.replace(/:\d+$/, '');
  return { ip, urlHost: ip };
}

/** Wait after a probe before reading the list: peers answer within a few hundred ms. */
const PROBE_SETTLE_MS = 900;

/**
 * Machines seen with a MAC address are remembered here, so they can still be woken after they
 * go to sleep and stop sending beacons.
 */
const KNOWN_KEY = 'omnidesk.lan.known.v1';
const KNOWN_MAX = 50;
const KNOWN_TTL_MS = 30 * 24 * 3600 * 1000;

type KnownPeer = LanPeerRecord & { macAddress: string };

function loadKnown(): KnownPeer[] {
  try {
    const raw = globalThis.localStorage?.getItem(KNOWN_KEY);
    const list: unknown = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(list)) return [];
    return list.filter(
      (p): p is KnownPeer =>
        !!p &&
        typeof p.deviceId === 'string' &&
        typeof p.hostname === 'string' &&
        typeof p.addr === 'string' &&
        typeof p.macAddress === 'string' &&
        typeof p.lastSeenMs === 'number',
    );
  } catch {
    return [];
  }
}

function saveKnown(list: KnownPeer[]) {
  try {
    globalThis.localStorage?.setItem(KNOWN_KEY, JSON.stringify(list));
  } catch {
    /* storage full or unavailable: remembering is best effort */
  }
}

function mergeKnown(known: KnownPeer[], live: LanPeerRecord[]): KnownPeer[] {
  const byId = new Map(known.map((k) => [k.deviceId, k]));
  for (const p of live) {
    if (p.macAddress) byId.set(p.deviceId, { ...p, macAddress: p.macAddress });
  }
  const cutoff = Date.now() - KNOWN_TTL_MS;
  return [...byId.values()]
    .filter((k) => k.lastSeenMs >= cutoff)
    .sort((a, b) => b.lastSeenMs - a.lastSeenMs)
    .slice(0, KNOWN_MAX);
}

/** "5 minutes ago" in the UI language. */
function sinceLabel(ms: number, lang: string): string {
  const rtf = new Intl.RelativeTimeFormat(lang, { numeric: 'auto' });
  const secs = Math.round((ms - Date.now()) / 1000);
  const abs = Math.abs(secs);
  if (abs < 60) return rtf.format(secs, 'second');
  if (abs < 3600) return rtf.format(Math.round(secs / 60), 'minute');
  if (abs < 86400) return rtf.format(Math.round(secs / 3600), 'hour');
  return rtf.format(Math.round(secs / 86400), 'day');
}

export function DiscoveryView() {
  const { t, i18n } = useTranslation();
  const connectTo = useApp((s) => s.connectTo);
  const notify = useApp((s) => s.notify);
  const accountToken = useApp((s) => s.accountToken);
  const syncCloudVault = useApp((s) => s.syncCloudVault);
  const [peers, setPeers] = useState<LanPeerRecord[]>([]);
  const [status, setStatus] = useState<LanDiscoveryStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [known, setKnown] = useState<KnownPeer[]>(loadKnown);
  const [vaultEntries, setVaultEntries] = useState<VaultEntry[]>([]);
  const [query, setQuery] = useState('');
  const [refreshing, setRefreshing] = useState(false);
  const [wolOpen, setWolOpen] = useState(false);
  const [wolMac, setWolMac] = useState('');
  const [wolAddr, setWolAddr] = useState('255.255.255.255:9');

  const applySnapshot = (snap: Awaited<ReturnType<typeof api.listLanPeers>>) => {
    setPeers(snap.peers);
    if (snap.peers.some((p) => p.macAddress)) {
      setKnown((prev) => {
        const next = mergeKnown(prev, snap.peers);
        saveKnown(next);
        return next;
      });
    }
    setStatus(snap.discovery);
    setStatusError(snap.discovery ? null : snap.error);
  };

  const refreshPeers = async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      // A manual rescan probes the LAN first, then reads the answers.
      const [first, vault] = await Promise.all([api.listLanPeers(manual), api.listVaultEntries()]);
      setVaultEntries(vault);
      if (manual) {
        await new Promise((r) => window.setTimeout(r, PROBE_SETTLE_MS));
        applySnapshot(await api.listLanPeers());
      } else {
        applySnapshot(first);
      }
    } catch {
      /* the next poll retries */
    } finally {
      if (manual) setRefreshing(false);
    }
  };

  useEffect(() => {
    // Opening the page probes too, so nearby machines show up at once.
    void refreshPeers(true);
    const timer = window.setInterval(() => {
      void api.listLanPeers().then(applySnapshot).catch(() => undefined);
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

  const offlinePeers = useMemo(() => {
    const q = query.trim().toLowerCase();
    const online = new Set(peers.map((p) => p.deviceId));
    return known.filter(
      (k) =>
        !online.has(k.deviceId) &&
        (!q || `${k.hostname} ${k.deviceId} ${k.addr} ${k.macAddress}`.toLowerCase().includes(q)),
    );
  }, [known, peers, query]);

  const forgetPeer = (deviceId: string) => {
    setKnown((prev) => {
      const next = prev.filter((k) => k.deviceId !== deviceId);
      saveKnown(next);
      return next;
    });
  };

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

  const notes: string[] = [];
  if (status && !status.discoveryPortOk) {
    notes.push(t('discovery.portBusy', { port: 36587 }));
  }
  if (status && !status.directPortOk) {
    notes.push(t('discovery.directPortBusy', { port: 36588, actual: status.directPort }));
  }
  if (!status && statusError) {
    notes.push(t('discovery.unavailable'));
  }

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

      {notes.length > 0 && (
        <div className="disc-note" role="status">
          <Icon name="alert" />
          <div>
            {notes.map((n) => (
              <p key={n}>{n}</p>
            ))}
          </div>
        </div>
      )}

      <Panel
        icon="radar"
        title={t('devices.lan.title')}
        desc={t('devices.lan.desc')}
        actions={<Pill tone="accent" dot={false}>{t('common.count', { count: visiblePeers.length })}</Pill>}
        list
      >
        {visiblePeers.length === 0 && offlinePeers.length === 0 ? (
          <EmptyState icon="radar" title={t('devices.lan.emptyTitle')} desc={t('devices.lan.emptyDesc')} />
        ) : (
          <div className="list">
            {visiblePeers.map((p) => {
              const matched = findVaultMatch(p.deviceId);
              const isFav = Boolean(matched?.favorite);
              const { ip, urlHost } = peerHost(p.addr);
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
                        onClick={() => void connectTo(`rdp://${urlHost}`)}
                      >
                        <Icon name={PROTOCOL_ICON.rdp} />
                      </button>
                      <button
                        type="button"
                        className="iconbtn"
                        title={t('connect.proto.ssh')}
                        aria-label={t('discovery.connectVia', { proto: 'SSH', name: p.hostname })}
                        onClick={() => void connectTo(`ssh://${urlHost}`)}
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
            {offlinePeers.length > 0 && (
              <div className="disc-group">{t('discovery.offlineTitle')}</div>
            )}
            {offlinePeers.map((k) => {
              const matched = findVaultMatch(k.deviceId);
              return (
                <ListRow
                  key={`off-${k.deviceId}`}
                  icon="monitor"
                  title={matched?.alias || k.hostname}
                  badge={k.platform ? <span className="badge">{k.platform}</span> : undefined}
                  sub={
                    <span className="mono">
                      {formatDeviceId(k.deviceId)} · {k.macAddress} ·{' '}
                      {t('discovery.lastSeen', { when: sinceLabel(k.lastSeenMs, i18n.language) })}
                    </span>
                  }
                  actions={
                    <>
                      <button
                        type="button"
                        className="iconbtn"
                        title={t('discovery.forget')}
                        aria-label={t('discovery.forgetName', { name: k.hostname })}
                        onClick={() => forgetPeer(k.deviceId)}
                      >
                        <Icon name="x" />
                      </button>
                      <button type="button" className="btn outline" onClick={() => void wake(k.macAddress)}>
                        <Icon name="power" />
                        <span>{t('devices.lan.wake')}</span>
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
