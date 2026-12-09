import { formatDeviceId, type ConnectionMode } from '@omnidesk/ui-shared';
import { useEffect, useMemo, useState, type MouseEvent as ReactMouseEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, ListRow, Panel, Pill } from '../../components/layout';
import { ContextMenu, Modal, Segmented, type MenuItem } from '../../components/ui';
import { api, type VaultEntry, type VaultProtocol } from '../../lib/api';
import type { ManagedDevice } from '../../lib/consoleClient';
import { useApp } from '../../store/app';
import { DEFAULT_PORT, PROTOCOL_ICON } from './protocol';

function normalizeDeviceKey(raw: string): string {
  return raw.trim().replace(/\s+/g, '');
}

function formatPlatformLabel(raw: string): string {
  const lower = raw.trim().toLowerCase();
  if (lower.includes('win')) return 'Windows';
  if (lower.includes('mac') || lower.includes('darwin')) return 'macOS';
  if (lower.includes('linux')) return 'Linux';
  return raw.trim() || 'Desktop';
}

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
  const currentDeviceId = useApp((s) => s.deviceId);
  const consoleUrl = useApp((s) => s.consoleUrl);
  const accountToken = useApp((s) => s.accountToken);
  const accountUser = useApp((s) => s.accountUser);
  const accountDevices = useApp((s) => s.accountDevices);
  const privateServers = useApp((s) => s.privateServers);
  const browserAuthWaiting = useApp((s) => s.browserAuthWaiting);
  const startBrowserLogin = useApp((s) => s.startBrowserLogin);
  const signOutAccount = useApp((s) => s.signOutAccount);
  const syncAccountDevices = useApp((s) => s.syncAccountDevices);
  const updateAccountDevice = useApp((s) => s.updateAccountDevice);
  const removeAccountDevice = useApp((s) => s.removeAccountDevice);
  const syncCloudVault = useApp((s) => s.syncCloudVault);
  const mode = useApp((s) => s.settings.network.connectionMode);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [query, setQuery] = useState('');
  const [draft, setDraft] = useState<Draft | null>(null);
  const [renaming, setRenaming] = useState<VaultEntry | null>(null);
  const [renamingAccount, setRenamingAccount] = useState<ManagedDevice | null>(null);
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

  // Silently sync both account-bound devices and saved vault entries whenever signed in.
  useEffect(() => {
    if (!accountToken) return;
    void syncAccountDevices({ silent: true });
    void syncCloudVault({ silent: true }).then((merged) => {
      if (merged) setEntries(merged);
    });
  }, [accountToken, syncAccountDevices, syncCloudVault]);

  const selfKey = normalizeDeviceKey(currentDeviceId);

  const vaultByDeskId = useMemo(() => {
    const map = new Map<string, VaultEntry>();
    for (const e of entries) {
      if (e.protocol === 'desk') {
        map.set(normalizeDeviceKey(e.target), e);
      }
    }
    return map;
  }, [entries]);

  const accountDeviceKeys = useMemo(
    () => new Set(accountDevices.map((d) => normalizeDeviceKey(d.deviceId))),
    [accountDevices],
  );

  const standaloneVaultEntries = useMemo(
    () =>
      entries.filter(
        (e) => !(e.protocol === 'desk' && accountDeviceKeys.has(normalizeDeviceKey(e.target))),
      ),
    [entries, accountDeviceKeys],
  );

  const visibleAccountDevices = useMemo(() => {
    const q = query.trim().toLowerCase();
    return accountDevices
      .filter((d) => {
        if (!q) return true;
        return `${d.alias} ${d.hostname} ${d.deviceId} ${formatDeviceId(d.deviceId)} ${d.platform} ${d.tags.join(' ')}`
          .toLowerCase()
          .includes(q);
      })
      .sort((a, b) => {
        const aOnline = a.presence !== 'offline' ? 1 : 0;
        const bOnline = b.presence !== 'offline' ? 1 : 0;
        if (bOnline !== aOnline) return bOnline - aOnline;
        if (Number(b.favorite) !== Number(a.favorite)) return Number(b.favorite) - Number(a.favorite);
        return (a.alias || a.hostname).localeCompare(b.alias || b.hostname);
      });
  }, [accountDevices, query]);

  const visibleVaultEntries = useMemo(() => {
    const q = query.trim().toLowerCase();
    return standaloneVaultEntries
      .filter((e) => !q || `${e.alias} ${e.target} ${e.username} ${e.tags.join(' ')}`.toLowerCase().includes(q))
      .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.alias.localeCompare(b.alias));
  }, [standaloneVaultEntries, query]);

  const favoriteAccountDevices = useMemo(
    () => visibleAccountDevices.filter((d) => d.favorite),
    [visibleAccountDevices],
  );
  const favoriteVaultEntries = useMemo(
    () => visibleVaultEntries.filter((e) => e.favorite),
    [visibleVaultEntries],
  );

  const totalDevicesCount = accountDevices.length + standaloneVaultEntries.length;
  const visibleDevicesCount = visibleAccountDevices.length + visibleVaultEntries.length;
  const totalFavoritesCount = favoriteAccountDevices.length + favoriteVaultEntries.length;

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

  const connectAccountDevice = (
    d: ManagedDevice,
    proto: VaultProtocol = 'desk',
    overrideMode?: ConnectionMode,
  ) => {
    const saved = vaultByDeskId.get(normalizeDeviceKey(d.deviceId));
    const sshHost = d.lanIp?.trim() || d.deviceId;
    const addr =
      proto === 'ssh'
        ? `ssh://${sshHost}`
        : proto === 'rdp'
          ? `rdp://${d.deviceId}`
          : d.deviceId;
    void connectTo(addr, saved?.password?.trim() || undefined, overrideMode);
  };

  const currentModeLabel =
    mode === 'force_direct'
      ? t('connect.mode.forceDirect')
      : mode === 'force_relay'
        ? t('connect.mode.forceRelay')
        : mode === 'peer_relay'
          ? t('connect.mode.peerRelay')
          : t('connect.mode.auto');

  const openRouteContextMenu = (
    ev: ReactMouseEvent<HTMLElement>,
    onSelect: (overrideMode?: ConnectionMode) => void,
    disabled = false,
  ) => {
    ev.preventDefault();
    ev.stopPropagation();
    setRouteMenu({
      x: ev.clientX,
      y: ev.clientY,
      items: [
        { label: t('connect.route.direct'), icon: 'link', disabled, run: () => onSelect('force_direct') },
        { label: t('connect.route.relay'), icon: 'globe', disabled, run: () => onSelect('peer_relay') },
        { label: t('connect.route.cloudRelay'), icon: 'shield', disabled, run: () => onSelect('force_relay') },
        { separator: true },
        {
          label: t('connect.route.followSettings', { mode: currentModeLabel }),
          icon: 'gear',
          disabled,
          run: () => onSelect(undefined),
        },
      ],
    });
  };

  const toggleFavorite = async (e: VaultEntry) => {
    setEntries(await api.upsertVaultEntry({ ...e, favorite: !e.favorite }));
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const toggleAccountFavorite = async (d: ManagedDevice) => {
    await updateAccountDevice(d.deviceId, { favorite: !d.favorite });
  };

  const removeEntry = async (e: VaultEntry) => {
    setEntries(await api.deleteVaultEntry(e.id));
    notify(t('devices.toast.removed', { name: e.alias }), 'info');
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const removeAccountDev = async (d: ManagedDevice) => {
    const ok = await removeAccountDevice(d.deviceId);
    if (ok) {
      notify(t('devices.toast.removed', { name: d.alias || d.hostname }), 'info');
    }
  };

  const saveRename = async () => {
    const nextName = renameAlias.trim();
    if (!nextName) return;
    if (renamingAccount) {
      const updated = await updateAccountDevice(renamingAccount.deviceId, { alias: nextName });
      if (updated) {
        setRenamingAccount(null);
        notify(t('devices.toast.saved', { name: nextName }), 'success');
      }
      return;
    }
    if (!renaming) return;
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
      const [syncedDevices, mergedVault] = await Promise.all([
        syncAccountDevices({ silent: false }),
        syncCloudVault({ silent: true }),
      ]);
      if (mergedVault) setEntries(mergedVault);
      if (syncedDevices !== null) {
        const devKeys = new Set(syncedDevices.map((d) => normalizeDeviceKey(d.deviceId)));
        const extraVaultCount = (mergedVault ?? entries).filter(
          (e) => !(e.protocol === 'desk' && devKeys.has(normalizeDeviceKey(e.target))),
        ).length;
        if (syncedDevices.length === 0 && extraVaultCount === 0) {
          notify(t('devices.account.syncedNone'), 'info');
        } else if (extraVaultCount > 0) {
          notify(
            t('devices.account.syncedMixed', {
              account: syncedDevices.length,
              manual: extraVaultCount,
            }),
            'success',
          );
        } else {
          notify(t('devices.account.synced', { count: syncedDevices.length }), 'success');
        }
      }
    } finally {
      setSyncBusy(false);
    }
  };

  const describe = (e: VaultEntry) =>
    e.protocol === 'desk' ? formatDeviceId(e.target) : `${e.username ? `${e.username}@` : ''}${e.target}:${e.port}`;

  const renderAccountDeviceRow = (d: ManagedDevice) => {
    const isSelf = normalizeDeviceKey(d.deviceId) === selfKey;
    const displayName = d.alias?.trim() || d.hostname || formatDeviceId(d.deviceId);
    const presenceTone =
      d.presence === 'online' ? 'ok' : d.presence === 'in_session' ? 'accent' : 'muted';
    const presenceLabel =
      d.presence === 'online'
        ? t('common.online')
        : d.presence === 'in_session'
          ? t('common.inSession')
          : t('common.offline');
    return (
      <ListRow
        key={`acct-${d.deviceId}`}
        icon={PROTOCOL_ICON.desk}
        tone={d.presence !== 'offline' ? 'ok' : 'accent'}
        title={displayName}
        badge={
          <>
            <span className="badge">{formatPlatformLabel(d.platform)}</span>
            {isSelf && <span className="badge">{t('common.thisDevice')}</span>}
          </>
        }
        sub={
          <>
            <span className="mono">{formatDeviceId(d.deviceId)}</span>
            {d.hostname && d.hostname !== displayName ? ` · ${d.hostname}` : ''}
          </>
        }
        meta={<Pill tone={presenceTone}>{presenceLabel}</Pill>}
        actions={
          <>
            <button
              type="button"
              className={`iconbtn${d.favorite ? ' on' : ' reveal'}`}
              aria-pressed={d.favorite}
              title={d.favorite ? t('devices.unfavorite') : t('devices.favorite')}
              aria-label={d.favorite ? t('devices.unfavorite') : t('devices.favorite')}
              onClick={() => void toggleAccountFavorite(d)}
            >
              <Icon name="star" />
            </button>
            <button
              type="button"
              className="iconbtn reveal"
              title={t('common.rename')}
              aria-label={t('common.renameNamed', { name: displayName })}
              onClick={() => {
                setRenaming(null);
                setRenamingAccount(d);
                setRenameAlias(displayName);
              }}
            >
              <Icon name="pencil" />
            </button>
            <button
              type="button"
              className="iconbtn reveal"
              title={t('devices.account.unbind')}
              aria-label={t('devices.account.removeNamed', { name: displayName })}
              onClick={() => void removeAccountDev(d)}
            >
              <Icon name="trash" />
            </button>
            <span
              className="proto-btn-wrap"
              onContextMenu={(ev) =>
                openRouteContextMenu(ev, (m) => connectAccountDevice(d, 'desk', m), isSelf)
              }
            >
              <button
                type="button"
                className="iconbtn fav-proto-primary"
                disabled={isSelf}
                title={isSelf ? t('connect.currentDevice') : t('connect.withRoute', { name: t('connect.proto.desk') })}
                aria-label={t('connect.protoTo', { proto: 'OmniDesk', name: displayName })}
                onClick={() => connectAccountDevice(d, 'desk')}
              >
                <Icon name={PROTOCOL_ICON.desk} />
              </button>
            </span>
            <span
              className="proto-btn-wrap"
              onContextMenu={(ev) =>
                openRouteContextMenu(ev, (m) => connectAccountDevice(d, 'rdp', m), isSelf)
              }
            >
              <button
                type="button"
                className="iconbtn"
                disabled={isSelf}
                title={isSelf ? t('connect.currentDevice') : t('connect.withRoute', { name: t('connect.proto.rdp') })}
                aria-label={t('connect.protoTo', { proto: 'RDP', name: displayName })}
                onClick={() => connectAccountDevice(d, 'rdp')}
              >
                <Icon name={PROTOCOL_ICON.rdp} />
              </button>
            </span>
            <span
              className="proto-btn-wrap"
              onContextMenu={(ev) =>
                openRouteContextMenu(ev, (m) => connectAccountDevice(d, 'ssh', m), isSelf)
              }
            >
              <button
                type="button"
                className="iconbtn"
                disabled={isSelf}
                title={isSelf ? t('connect.currentDevice') : t('connect.withRoute', { name: t('connect.proto.ssh') })}
                aria-label={t('connect.protoTo', { proto: 'SSH', name: displayName })}
                onClick={() => connectAccountDevice(d, 'ssh')}
              >
                <Icon name={PROTOCOL_ICON.ssh} />
              </button>
            </span>
          </>
        }
      />
    );
  };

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
            title={t('common.rename')}
            aria-label={t('common.renameNamed', { name: e.alias })}
            onClick={() => {
              setRenamingAccount(null);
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
            title={t('connect.withRoute', { name: t('connect.proto.desk') })}
            aria-label={t('connect.protoTo', { proto: 'OmniDesk', name: e.alias })}
            onClick={() => connectEntry(e, 'desk')}
            onContextMenu={(ev) => openRouteContextMenu(ev, (m) => connectEntry(e, 'desk', m))}
          >
            <Icon name={PROTOCOL_ICON.desk} />
          </button>
          <button
            type="button"
            className="iconbtn"
            title={t('connect.withRoute', { name: t('connect.proto.rdp') })}
            aria-label={t('connect.protoTo', { proto: 'RDP', name: e.alias })}
            onClick={() => connectEntry(e, 'rdp')}
            onContextMenu={(ev) => openRouteContextMenu(ev, (m) => connectEntry(e, 'rdp', m))}
          >
            <Icon name={PROTOCOL_ICON.rdp} />
          </button>
          <button
            type="button"
            className="iconbtn"
            title={t('connect.withRoute', { name: t('connect.proto.ssh') })}
            aria-label={t('connect.protoTo', { proto: 'SSH', name: e.alias })}
            onClick={() => connectEntry(e, 'ssh')}
            onContextMenu={(ev) => openRouteContextMenu(ev, (m) => connectEntry(e, 'ssh', m))}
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
      <section className="panel user-card" aria-label={t('devices.account.label')}>
        <div className={`user-avatar${signedIn ? ' signed-in' : ''}`} aria-hidden="true">
          {signedIn ? <span>{avatarInitial}</span> : <Icon name="user" />}
        </div>
        <div className="user-meta">
          {signedIn && accountUser ? (
            <>
              <div className="user-title-row">
                <strong>{displayName}</strong>
                <Pill tone="ok">{t('devices.account.signedIn')}</Pill>
                {privateServers.length > 0 && (
                  <Pill tone="accent" dot={false}>
                    {t('devices.account.servers', { count: privateServers.length })}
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
              <strong>{t('devices.account.signedOut')}</strong>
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
                <span>{t('devices.account.console')}</span>
              </button>
              <button type="button" className="btn" disabled={syncBusy} onClick={() => void syncNow()}>
                <Icon name="refresh" />
                <span>{syncBusy ? t('devices.account.syncing') : t('devices.account.sync')}</span>
              </button>
              <button type="button" className="btn ghost" onClick={() => signOutAccount()}>
                <Icon name="logout" />
                <span>{t('devices.account.signOut')}</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn primary"
              onClick={() => void startBrowserLogin()}
            >
              <Icon name="externalLink" />
              <span>{browserAuthWaiting ? t('devices.account.waitingBrowser') : t('devices.account.signIn')}</span>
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
        title={t('devices.mine.title')}
        desc={
          signedIn
            ? t('devices.mine.descSignedIn')
            : t('devices.mine.descSignedOut')
        }
        actions={<Pill tone="accent" dot={false}>{t('devices.saved.count', { count: totalDevicesCount })}</Pill>}
        list
      >
        {visibleDevicesCount === 0 ? (
          <EmptyState
            icon={totalDevicesCount ? 'search' : 'monitor'}
            title={totalDevicesCount ? t('devices.saved.noMatch') : t('devices.saved.emptyTitle')}
            desc={totalDevicesCount ? undefined : t('devices.saved.emptyDesc')}
            action={
              totalDevicesCount ? undefined : (
                <button type="button" className="btn primary" onClick={() => setDraft({ ...EMPTY_DRAFT })}>
                  <Icon name="plus" />
                  <span>{t('devices.add')}</span>
                </button>
              )
            }
          />
        ) : (
          <div className="list">
            {visibleAccountDevices.map(renderAccountDeviceRow)}
            {visibleVaultEntries.map(renderDeviceRow)}
          </div>
        )}
      </Panel>

      <Panel
        icon="star"
        title={t('devices.favs.title')}
        desc={t('devices.favs.desc')}
        actions={<Pill tone="accent" dot={false}>{t('common.count', { count: totalFavoritesCount })}</Pill>}
        list
      >
        {totalFavoritesCount === 0 ? (
          <EmptyState
            icon="star"
            title={t('devices.favs.emptyTitle')}
            desc={t('devices.favs.emptyDesc')}
          />
        ) : (
          <div className="list">
            {favoriteAccountDevices.map(renderAccountDeviceRow)}
            {favoriteVaultEntries.map(renderDeviceRow)}
          </div>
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
            <Field label={t('devices.addDialog.username')} htmlFor="dev-user">
              <input
                id="dev-user"
                className="inp mono"
                value={draft.username}
                onChange={(e) => setDraft({ ...draft, username: e.target.value })}
                spellCheck={false}
              />
            </Field>
          )}
          <Field label={t('devices.vaultPassword')} htmlFor="dev-password">
            <input
              id="dev-password"
              type="password"
              className="inp mono"
              value={draft.password}
              onChange={(e) => setDraft({ ...draft, password: e.target.value })}
              placeholder={t('devices.vaultPasswordPlaceholder')}
              autoComplete="new-password"
            />
          </Field>
        </Modal>
      )}

      {(renaming || renamingAccount) && (
        <Modal
          title={t('devices.renameTitle')}
          onClose={() => {
            setRenaming(null);
            setRenamingAccount(null);
          }}
          closeLabel={t('common.close')}
          width={380}
          footer={
            <>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setRenaming(null);
                  setRenamingAccount(null);
                }}
              >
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
