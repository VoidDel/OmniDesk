import { formatDeviceId } from '@omnidesk/ui-shared';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, ListRow, Panel, Pill } from '../../components/layout';
import { Modal, Segmented } from '../../components/ui';
import { api, type LanPeerRecord, type VaultEntry, type VaultProtocol } from '../../lib/api';
import { useApp } from '../../store/app';
import { DEFAULT_PORT, PROTOCOL_ICON } from './protocol';

type FilterProto = 'all' | VaultProtocol;

interface Draft {
  alias: string;
  protocol: VaultProtocol;
  target: string;
  port: string;
  username: string;
  password: string;
}

const EMPTY_DRAFT: Draft = {
  alias: '',
  protocol: 'desk',
  target: '',
  port: '',
  username: '',
  password: '',
};

export function DevicesView() {
  const { t } = useTranslation();
  const connectTo = useApp((s) => s.connectTo);
  const notify = useApp((s) => s.notify);
  const accountToken = useApp((s) => s.accountToken);
  const syncCloudVault = useApp((s) => s.syncCloudVault);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [peers, setPeers] = useState<LanPeerRecord[]>([]);
  const [filter, setFilter] = useState<FilterProto>('all');
  const [query, setQuery] = useState('');
  const [draft, setDraft] = useState<Draft | null>(null);
  const [wolOpen, setWolOpen] = useState(false);
  const [wolMac, setWolMac] = useState('');
  const [wolAddr, setWolAddr] = useState('255.255.255.255:9');
  const [syncBusy, setSyncBusy] = useState(false);

  useEffect(() => {
    void api.listVaultEntries().then(setEntries);
    void api.listLanPeers().then(setPeers);
    const timer = window.setInterval(() => {
      void api.listLanPeers().then(setPeers);
    }, 4000);
    return () => window.clearInterval(timer);
  }, []);

  // Silently sync saved devices across this user's devices whenever signed in.
  useEffect(() => {
    if (!accountToken) return;
    void syncCloudVault({ silent: true }).then((merged) => {
      if (merged) setEntries(merged);
    });
  }, [accountToken, syncCloudVault]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries
      .filter((e) => filter === 'all' || e.protocol === filter)
      .filter((e) => !q || `${e.alias} ${e.target} ${e.username} ${e.tags.join(' ')}`.toLowerCase().includes(q))
      .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.alias.localeCompare(b.alias));
  }, [entries, filter, query]);

  const connectEntry = (e: VaultEntry) => {
    const userPrefix = e.username ? `${e.username}@` : '';
    const addr =
      e.protocol === 'ssh'
        ? `ssh://${userPrefix}${e.target}:${e.port}`
        : e.protocol === 'rdp'
          ? `rdp://${userPrefix}${e.target}:${e.port}`
          : e.target;
    void connectTo(addr, e.password?.trim() || undefined);
  };

  const toggleFavorite = async (e: VaultEntry) => {
    setEntries(await api.upsertVaultEntry({ ...e, favorite: !e.favorite }));
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const removeEntry = async (e: VaultEntry) => {
    setEntries(await api.deleteVaultEntry(e.id));
    notify(t('devices.toast.removed', { name: e.alias }), 'info');
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const saveDraft = async () => {
    if (!draft || !draft.alias.trim() || !draft.target.trim()) return;
    const port = Number(draft.port) || DEFAULT_PORT[draft.protocol];
    const updated = await api.upsertVaultEntry({
      id: `${draft.protocol}-${Date.now()}`,
      alias: draft.alias.trim(),
      protocol: draft.protocol,
      target: draft.target.trim(),
      port,
      username: draft.username.trim(),
      password: draft.password.trim(),
      privateKey: '',
      tags: [draft.protocol],
      favorite: false,
    });
    setEntries(updated);
    setDraft(null);
    notify(t('devices.toast.saved', { name: draft.alias.trim() }), 'success');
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

  const syncNow = async () => {
    setSyncBusy(true);
    try {
      const merged = await syncCloudVault({ silent: false });
      if (merged) setEntries(merged);
    } finally {
      setSyncBusy(false);
    }
  };

  const describe = (e: VaultEntry) =>
    e.protocol === 'desk' ? formatDeviceId(e.target) : `${e.username ? `${e.username}@` : ''}${e.target}:${e.port}`;

  return (
    <div className="pg">
      <div className="pg-bar">
        <label className="searchbox">
          <Icon name="search" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('devices.search')}
            aria-label={t('devices.search')}
          />
        </label>
        <Segmented<FilterProto>
          label={t('devices.filter')}
          value={filter}
          onChange={setFilter}
          options={[
            ['all', t('devices.proto.all')],
            ['desk', t('devices.proto.desk')],
            ['rdp', t('devices.proto.rdp')],
            ['ssh', t('devices.proto.ssh')],
          ]}
        />
        <span className="spacer" />
        {accountToken && (
          <button type="button" className="btn" disabled={syncBusy} onClick={() => void syncNow()}>
            <Icon name="refresh" />
            <span>{syncBusy ? '同步中…' : '同步设备'}</span>
          </button>
        )}
        <button type="button" className="btn primary" onClick={() => setDraft({ ...EMPTY_DRAFT })}>
          <Icon name="plus" />
          <span>{t('devices.add')}</span>
        </button>
      </div>

      <div className="cols main-side">
        <Panel
          icon="grid"
          title={t('devices.saved.title')}
          desc={t('devices.saved.desc')}
          actions={<Pill tone="accent" dot={false}>{t('devices.saved.count', { count: entries.length })}</Pill>}
          list
        >
          {visible.length === 0 ? (
            <EmptyState
              icon={entries.length ? 'search' : 'monitor'}
              title={entries.length ? t('devices.saved.noMatch') : t('devices.saved.emptyTitle')}
              desc={entries.length ? undefined : t('devices.saved.emptyDesc')}
              action={
                entries.length ? undefined : (
                  <button type="button" className="btn primary" onClick={() => setDraft({ ...EMPTY_DRAFT })}>
                    <Icon name="plus" />
                    <span>{t('devices.add')}</span>
                  </button>
                )
              }
            />
          ) : (
            <div className="list">
              {visible.map((e) => (
                <ListRow
                  key={e.id}
                  icon={PROTOCOL_ICON[e.protocol]}
                  tone="accent"
                  title={e.alias}
                  badge={<span className="badge">{t(`devices.proto.${e.protocol}`)}</span>}
                  sub={<span className="mono">{describe(e)}</span>}
                  actions={
                    <>
                      <button
                        type="button"
                        className={`iconbtn${e.favorite ? ' on' : ' reveal'}`}
                        aria-pressed={e.favorite}
                        title={e.favorite ? t('devices.unfavorite') : t('devices.favorite')}
                        aria-label={e.favorite ? t('devices.unfavorite') : t('devices.favorite')}
                        onClick={() => void toggleFavorite(e)}
                      >
                        <Icon name="star" />
                      </button>
                      <button
                        type="button"
                        className="iconbtn reveal"
                        title={t('common.remove')}
                        aria-label={t('devices.removeNamed', { name: e.alias })}
                        onClick={() => void removeEntry(e)}
                      >
                        <Icon name="trash" />
                      </button>
                      <button type="button" className="btn outline" onClick={() => connectEntry(e)}>
                        <Icon name={e.protocol === 'ssh' ? 'terminal' : 'play'} />
                        <span>{e.protocol === 'ssh' ? t('devices.openTerminal') : t('devices.connect')}</span>
                      </button>
                    </>
                  }
                />
              ))}
            </div>
          )}
        </Panel>

        <Panel
          icon="radar"
          title={t('devices.lan.title')}
          desc={t('devices.lan.desc')}
          actions={
            <button type="button" className="btn" onClick={() => setWolOpen(true)}>
              <Icon name="power" />
              <span>{t('devices.lan.wakeByMac')}</span>
            </button>
          }
          list
        >
          {peers.length === 0 ? (
            <EmptyState icon="radar" title={t('devices.lan.emptyTitle')} desc={t('devices.lan.emptyDesc')} />
          ) : (
            <div className="list">
              {peers.map((p) => (
                <ListRow
                  key={p.deviceId}
                  icon="monitor"
                  tone="ok"
                  title={p.hostname}
                  sub={
                    <span className="mono">
                      {formatDeviceId(p.deviceId)} · {p.addr.split(':')[0]}
                    </span>
                  }
                  actions={
                    <>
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
                      <button type="button" className="btn outline" onClick={() => void connectTo(p.deviceId)}>
                        <Icon name="play" />
                        <span>{t('devices.connect')}</span>
                      </button>
                    </>
                  }
                />
              ))}
            </div>
          )}
        </Panel>
      </div>

      {draft && (
        <Modal
          title={t('devices.addDialog.title')}
          onClose={() => setDraft(null)}
          closeLabel={t('common.close')}
          width={480}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setDraft(null)}>
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className="btn primary"
                disabled={!draft.alias.trim() || !draft.target.trim()}
                onClick={() => void saveDraft()}
              >
                {t('common.save')}
              </button>
            </>
          }
        >
          <Field label={t('devices.addDialog.protocol')}>
            <Segmented<VaultProtocol>
              label={t('devices.addDialog.protocol')}
              value={draft.protocol}
              onChange={(protocol) => setDraft({ ...draft, protocol })}
              options={[
                ['desk', t('devices.proto.desk')],
                ['rdp', t('devices.proto.rdp')],
                ['ssh', t('devices.proto.ssh')],
              ]}
            />
          </Field>
          <Field label={t('devices.addDialog.alias')} htmlFor="dev-alias">
            <input
              id="dev-alias"
              className="inp"
              value={draft.alias}
              onChange={(e) => setDraft({ ...draft, alias: e.target.value })}
              placeholder={t('devices.addDialog.aliasPh')}
              autoFocus
            />
          </Field>
          <div className="form-grid">
            <Field
              label={draft.protocol === 'desk' ? t('devices.addDialog.deviceId') : t('devices.addDialog.host')}
              htmlFor="dev-target"
            >
              <input
                id="dev-target"
                className="inp mono"
                value={draft.target}
                onChange={(e) => setDraft({ ...draft, target: e.target.value })}
                placeholder={draft.protocol === 'desk' ? '123 456 789' : '192.168.1.10'}
                spellCheck={false}
              />
            </Field>
            {draft.protocol !== 'desk' && (
              <Field label={t('devices.addDialog.port')} htmlFor="dev-port">
                <input
                  id="dev-port"
                  className="inp mono"
                  inputMode="numeric"
                  value={draft.port}
                  onChange={(e) => setDraft({ ...draft, port: e.target.value.replace(/\D/g, '') })}
                  placeholder={String(DEFAULT_PORT[draft.protocol])}
                />
              </Field>
            )}
          </div>
          {draft.protocol !== 'desk' && (
            <Field label={t('devices.addDialog.username')} htmlFor="dev-user">
              <input
                id="dev-user"
                className="inp"
                value={draft.username}
                onChange={(e) => setDraft({ ...draft, username: e.target.value })}
                spellCheck={false}
              />
            </Field>
          )}
          <Field label="加密保存访问密码 / 口令（可选，Argon2id + AES-256-GCM）" htmlFor="dev-pass">
            <input
              id="dev-pass"
              type="password"
              className="inp"
              value={draft.password}
              onChange={(e) => setDraft({ ...draft, password: e.target.value })}
              placeholder="留空则连接时手动输入"
            />
          </Field>
          <p className="hint">
            <Icon name="lock" /> {t('devices.addDialog.vaultHint')}
          </p>
        </Modal>
      )}

      {wolOpen && (
        <Modal
          title={t('devices.wol.title')}
          onClose={() => setWolOpen(false)}
          closeLabel={t('common.close')}
          width={440}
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
                  void wake(wolMac.trim(), wolAddr.trim());
                  setWolOpen(false);
                }}
              >
                <Icon name="power" />
                <span>{t('devices.wol.send')}</span>
              </button>
            </>
          }
        >
          <p className="hint">{t('devices.wol.desc')}</p>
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
          <Field label={t('devices.wol.broadcast')} hint={t('devices.wol.broadcastHint')} htmlFor="wol-addr">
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
