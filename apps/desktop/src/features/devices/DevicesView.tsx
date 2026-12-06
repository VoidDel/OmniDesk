import { formatDeviceId } from '@omnidesk/ui-shared';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, ListRow, Panel, Pill } from '../../components/layout';
import { Modal, Segmented } from '../../components/ui';
import { api, type LanPeerRecord, type VaultEntry, type VaultProtocol } from '../../lib/api';
import { accountServerApi } from '../../lib/consoleClient';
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
  const consoleUrl = useApp((s) => s.consoleUrl);
  const accountToken = useApp((s) => s.accountToken);
  const setSection = useApp((s) => s.setSection);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [peers, setPeers] = useState<LanPeerRecord[]>([]);
  const [filter, setFilter] = useState<FilterProto>('all');
  const [query, setQuery] = useState('');
  const [draft, setDraft] = useState<Draft | null>(null);
  const [wolOpen, setWolOpen] = useState(false);
  const [wolMac, setWolMac] = useState('');
  const [wolAddr, setWolAddr] = useState('255.255.255.255:9');
  const [syncOpen, setSyncOpen] = useState(false);
  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [cloudRev, setCloudRev] = useState<number>(0);
  const [cloudDigest, setCloudDigest] = useState<string>('');
  const [cloudCiphertext, setCloudCiphertext] = useState<string>('');
  const [syncBusy, setSyncBusy] = useState(false);

  useEffect(() => {
    void api.listVaultEntries().then(setEntries);
    void api.listLanPeers().then(setPeers);
    const timer = window.setInterval(() => {
      void api.listLanPeers().then(setPeers);
    }, 4000);
    return () => window.clearInterval(timer);
  }, []);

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
  };

  const removeEntry = async (e: VaultEntry) => {
    setEntries(await api.deleteVaultEntry(e.id));
    notify(t('devices.toast.removed', { name: e.alias }), 'info');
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
  };

  const wake = async (mac: string, addr = '255.255.255.255:9') => {
    try {
      await api.sendWakeOnLan(mac, addr);
      notify(t('devices.toast.woken', { mac }), 'success');
    } catch (err) {
      notify(t('devices.toast.wakeFailed', { reason: String(err) }), 'error');
    }
  };

  const openCloudVaultModal = async () => {
    if (!accountToken) {
      notify('请先在「网络」页面登录 OmniDesk Console 账号后再同步加密地址簿', 'warn');
      setSection('network');
      return;
    }
    setSyncOpen(true);
    try {
      const snap = await accountServerApi.getCloudVault(consoleUrl, accountToken);
      setCloudRev(snap.revision);
      setCloudDigest(snap.blake3Hex);
      setCloudCiphertext(snap.ciphertextB64);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    }
  };

  const pullCloudVault = async () => {
    if (!accountToken || vaultPassphrase.length < 6) {
      notify('请输入至少 6 位零知识保险库主口令', 'warn');
      return;
    }
    setSyncBusy(true);
    try {
      const snap = await accountServerApi.getCloudVault(consoleUrl, accountToken);
      setCloudRev(snap.revision);
      setCloudDigest(snap.blake3Hex);
      setCloudCiphertext(snap.ciphertextB64);
      if (!snap.ciphertextB64) {
        notify('云端保险库当前为空，可直接加密推送本地地址簿', 'info');
        return;
      }
      const merged = await api.importEncryptedVaultBlob(snap.ciphertextB64, vaultPassphrase);
      setEntries(merged);
      notify(`已从云端拉取并解密合并地址簿 (Rev #${snap.revision})`, 'success');
      setSyncOpen(false);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSyncBusy(false);
    }
  };

  const pushCloudVault = async () => {
    if (!accountToken || vaultPassphrase.length < 6) {
      notify('请输入至少 6 位零知识保险库主口令', 'warn');
      return;
    }
    setSyncBusy(true);
    try {
      const latest = await accountServerApi.getCloudVault(consoleUrl, accountToken);
      const b64 = await api.exportEncryptedVaultBlob(vaultPassphrase);
      const saved = await accountServerApi.putCloudVault(
        consoleUrl,
        accountToken,
        latest.revision,
        b64,
      );
      setCloudRev(saved.revision);
      setCloudDigest(saved.blake3Hex);
      setCloudCiphertext(saved.ciphertextB64);
      notify(`零知识加密地址簿已推送至云端 (Rev #${saved.revision})`, 'success');
      setSyncOpen(false);
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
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
        <button type="button" className="btn" onClick={() => void openCloudVaultModal()}>
          <Icon name="lock" />
          <span>云端加密同步</span>
        </button>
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
      {syncOpen && (
        <Modal
          title="零知识云端地址簿同步 (Argon2id + AES-256-GCM)"
          onClose={() => setSyncOpen(false)}
          closeLabel={t('common.close')}
          width={460}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setSyncOpen(false)}>
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className="btn"
                disabled={syncBusy || vaultPassphrase.length < 6}
                onClick={() => void pullCloudVault()}
              >
                <Icon name="download" />
                <span>拉取解密合并</span>
              </button>
              <button
                type="button"
                className="btn primary"
                disabled={syncBusy || vaultPassphrase.length < 6}
                onClick={() => void pushCloudVault()}
              >
                <Icon name="upload" />
                <span>加密推送 (#{cloudRev + 1})</span>
              </button>
            </>
          }
        >
          <p className="hint">
            <Icon name="shield" /> 地址簿在本地使用主口令经 Argon2id 派生密钥并封装为 AES-256-GCM 密文，服务端仅存储密文与 BLAKE3 摘要（零知识）。
          </p>
          <div className="form-grid">
            <Field label="云端乐观锁版本">
              <input className="inp mono" readOnly value={`Revision #${cloudRev}${cloudCiphertext ? '' : ' (空)'}`} />
            </Field>
            <Field label="BLAKE3 密文摘要">
              <input className="inp mono" readOnly value={cloudDigest ? `${cloudDigest.slice(0, 18)}…` : '—'} />
            </Field>
          </div>
          <Field label="保险库零知识主口令 (>= 6 位)" htmlFor="vault-sync-pass">
            <input
              id="vault-sync-pass"
              type="password"
              className="inp"
              value={vaultPassphrase}
              onChange={(e) => setVaultPassphrase(e.target.value)}
              placeholder="与 Console 端一致的独立加密口令"
              autoFocus
            />
          </Field>
        </Modal>
      )}
    </div>
  );
}
