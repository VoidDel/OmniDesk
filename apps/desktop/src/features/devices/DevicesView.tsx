import { formatDeviceId, type ConnectionMode } from '@omnidesk/ui-shared';
import { useEffect, useMemo, useState, type MouseEvent as ReactMouseEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, ListRow, Panel, Pill } from '../../components/layout';
import { ContextMenu, Modal, Segmented, type MenuItem } from '../../components/ui';
import { api, type VaultEntry, type VaultProtocol } from '../../lib/api';
import { useApp } from '../../store/app';
import { DEFAULT_PORT, PROTOCOL_ICON } from './protocol';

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
  const accountUser = useApp((s) => s.accountUser);
  const privateServers = useApp((s) => s.privateServers);
  const browserAuthWaiting = useApp((s) => s.browserAuthWaiting);
  const startBrowserLogin = useApp((s) => s.startBrowserLogin);
  const signOutAccount = useApp((s) => s.signOutAccount);
  const syncCloudVault = useApp((s) => s.syncCloudVault);
  const mode = useApp((s) => s.settings.network.connectionMode);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [query, setQuery] = useState('');
  const [draft, setDraft] = useState<Draft | null>(null);
  const [renaming, setRenaming] = useState<VaultEntry | null>(null);
  const [renameAlias, setRenameAlias] = useState('');
  const [syncBusy, setSyncBusy] = useState(false);
  const [routeMenu, setRouteMenu] = useState<{
    x: number;
    y: number;
    items: MenuItem[];
  } | null>(null);

  useEffect(() => {
    void api.listVaultEntries().then(setEntries);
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
      .filter((e) => !q || `${e.alias} ${e.target} ${e.username} ${e.tags.join(' ')}`.toLowerCase().includes(q))
      .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.alias.localeCompare(b.alias));
  }, [entries, query]);

  const favoriteEntries = useMemo(() => visible.filter((e) => e.favorite), [visible]);

  const connectEntry = (
    e: VaultEntry,
    proto: VaultProtocol = e.protocol,
    overrideMode?: ConnectionMode,
  ) => {
    const host = e.target.trim().replace(/^(omnidesk|rdp|ssh|sftp):\/\//i, '');
    const userPrefix = e.username ? `${e.username}@` : '';
    const addr =
      proto === 'ssh'
        ? `ssh://${userPrefix}${host}${e.protocol === 'ssh' && e.port ? `:${e.port}` : ''}`
        : proto === 'rdp'
          ? `rdp://${userPrefix}${host}${e.protocol === 'rdp' && e.port ? `:${e.port}` : ''}`
          : host;
    void connectTo(addr, e.password?.trim() || undefined, overrideMode);
  };

  const currentModeLabel =
    mode === 'force_direct'
      ? t('connect.mode.forceDirect')
      : mode === 'peer_relay'
        ? t('connect.mode.peerRelay')
        : t('connect.mode.auto');

  const openRouteContextMenu = (
    ev: ReactMouseEvent<HTMLElement>,
    e: VaultEntry,
    proto: VaultProtocol,
  ) => {
    ev.preventDefault();
    ev.stopPropagation();
    setRouteMenu({
      x: ev.clientX,
      y: ev.clientY,
      items: [
        { label: '直连', icon: 'link', run: () => connectEntry(e, proto, 'force_direct') },
        { label: '中转', icon: 'globe', run: () => connectEntry(e, proto, 'peer_relay') },
        { separator: true },
        {
          label: `跟随设置（${currentModeLabel}）`,
          icon: 'gear',
          run: () => connectEntry(e, proto, undefined),
        },
      ],
    });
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

  const saveRename = async () => {
    if (!renaming || !renameAlias.trim()) return;
    const nextName = renameAlias.trim();
    setEntries(await api.upsertVaultEntry({ ...renaming, alias: nextName }));
    setRenaming(null);
    notify(t('devices.toast.saved', { name: nextName }), 'success');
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

  const renderDeviceRow = (e: VaultEntry) => (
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
            title="重命名"
            aria-label={`重命名 ${e.alias}`}
            onClick={() => {
              setRenaming(e);
              setRenameAlias(e.alias);
            }}
          >
            <Icon name="pencil" />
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
          <button
            type="button"
            className="iconbtn fav-proto-primary"
            title="OmniDesk 远程控制（右键选择直连/中转）"
            aria-label={`OmniDesk 连接 ${e.alias}`}
            onClick={() => connectEntry(e, 'desk')}
            onContextMenu={(ev) => openRouteContextMenu(ev, e, 'desk')}
          >
            <Icon name={PROTOCOL_ICON.desk} />
          </button>
          <button
            type="button"
            className="iconbtn"
            title="RDP 远程桌面（右键选择直连/中转）"
            aria-label={`RDP 连接 ${e.alias}`}
            onClick={() => connectEntry(e, 'rdp')}
            onContextMenu={(ev) => openRouteContextMenu(ev, e, 'rdp')}
          >
            <Icon name={PROTOCOL_ICON.rdp} />
          </button>
          <button
            type="button"
            className="iconbtn"
            title="SSH 终端（右键选择直连/中转）"
            aria-label={`SSH 连接 ${e.alias}`}
            onClick={() => connectEntry(e, 'ssh')}
            onContextMenu={(ev) => openRouteContextMenu(ev, e, 'ssh')}
          >
            <Icon name={PROTOCOL_ICON.ssh} />
          </button>
        </>
      }
    />
  );

  const signedIn = Boolean(accountToken && accountUser);
  const displayName = accountUser?.displayName || accountUser?.username || '';
  const avatarInitial = displayName.trim().slice(0, 1).toUpperCase() || 'U';

  return (
    <div className="pg">
      <section className="panel user-card" aria-label="用户账号">
        <div className={`user-avatar${signedIn ? ' signed-in' : ''}`} aria-hidden="true">
          {signedIn ? <span>{avatarInitial}</span> : <Icon name="user" />}
        </div>
        <div className="user-meta">
          {signedIn && accountUser ? (
            <>
              <div className="user-title-row">
                <strong>{displayName}</strong>
                <Pill tone="ok">已登录 · 自动同步</Pill>
                {privateServers.length > 0 && (
                  <Pill tone="accent" dot={false}>
                    自建服务器 {privateServers.length} 台
                  </Pill>
                )}
              </div>
              <div className="user-sub">
                <span className="mono">{accountUser.customerUid}</span>
                <span>·</span>
                <span>{accountUser.email}</span>
              </div>
            </>
          ) : (
            <div className="user-title-row">
              <strong>未登录 OmniDesk 账号</strong>
            </div>
          )}
        </div>
        <div className="user-actions">
          {signedIn ? (
            <>
              <button
                type="button"
                className="btn"
                onClick={() => void api.openExternalUrl(consoleUrl)}
              >
                <Icon name="externalLink" />
                <span>控制台</span>
              </button>
              <button type="button" className="btn" disabled={syncBusy} onClick={() => void syncNow()}>
                <Icon name="refresh" />
                <span>{syncBusy ? '同步中…' : '同步设备'}</span>
              </button>
              <button type="button" className="btn ghost" onClick={() => signOutAccount()}>
                <Icon name="logout" />
                <span>退出登录</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn primary"
              onClick={() => void startBrowserLogin()}
            >
              <Icon name="externalLink" />
              <span>{browserAuthWaiting ? '等待浏览器登录…' : '登录 / 注册'}</span>
            </button>
          )}
        </div>
      </section>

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
        <span className="spacer" />
        <button type="button" className="btn primary" onClick={() => setDraft({ ...EMPTY_DRAFT })}>
          <Icon name="plus" />
          <span>{t('devices.add')}</span>
        </button>
      </div>

      <Panel
        icon="grid"
        title="我的设备"
        desc={
          signedIn
            ? '已开启账号自动加密同步，增删改设备会自动同步到名下所有设备。'
            : '保存在本机，未登录也可直接使用；登录后将自动与账号云端同步。'
        }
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
          <div className="list">{visible.map(renderDeviceRow)}</div>
        )}
      </Panel>

      <Panel
        icon="star"
        title="我的收藏"
        desc="在首页「连接记录」、发现页或上方「我的设备」中点亮星标即可加入我的收藏。"
        actions={<Pill tone="accent" dot={false}>共 {favoriteEntries.length} 台</Pill>}
        list
      >
        {favoriteEntries.length === 0 ? (
          <EmptyState
            icon="star"
            title="还没有收藏的设备"
            desc="点击任意设备右侧的星号即可快速加入我的收藏。"
          />
        ) : (
          <div className="list">{favoriteEntries.map(renderDeviceRow)}</div>
        )}
      </Panel>

      {routeMenu && (
        <ContextMenu
          x={routeMenu.x}
          y={routeMenu.y}
          items={routeMenu.items}
          onClose={() => setRouteMenu(null)}
        />
      )}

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
                  onChange={(e) => setDraft({ ...draft, port: e.target.value })}
                  placeholder={String(DEFAULT_PORT[draft.protocol])}
                />
              </Field>
            )}
          </div>
          {draft.protocol !== 'desk' && (
            <Field label={t('devices.addDialog.user')} htmlFor="dev-user">
              <input
                id="dev-user"
                className="inp mono"
                value={draft.username}
                onChange={(e) => setDraft({ ...draft, username: e.target.value })}
                spellCheck={false}
              />
            </Field>
          )}
          <Field label="访问密码 / 验证码（选填，加密存储于本地保险库）" htmlFor="dev-password">
            <input
              id="dev-password"
              type="password"
              className="inp mono"
              value={draft.password}
              onChange={(e) => setDraft({ ...draft, password: e.target.value })}
              placeholder="留空则连接时手动输入"
              autoComplete="new-password"
            />
          </Field>
        </Modal>
      )}

      {renaming && (
        <Modal
          title="重命名设备"
          onClose={() => setRenaming(null)}
          closeLabel={t('common.close')}
          width={380}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setRenaming(null)}>
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className="btn primary"
                disabled={!renameAlias.trim()}
                onClick={() => void saveRename()}
              >
                {t('common.save')}
              </button>
            </>
          }
        >
          <form
            onSubmit={(ev) => {
              ev.preventDefault();
              void saveRename();
            }}
          >
            <Field label={t('devices.addDialog.alias')} htmlFor="dev-rename-input">
              <input
                id="dev-rename-input"
                className="inp"
                value={renameAlias}
                onChange={(ev) => setRenameAlias(ev.target.value)}
                autoFocus
              />
            </Field>
          </form>
        </Modal>
      )}
    </div>
  );
}
