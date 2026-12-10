import {
  formatDeviceId,
  type AccessCodeMode,
  type ConnectionMode,
  type TempCodeRotation,
} from '@omnidesk/ui-shared';
import { useEffect, useState, type MouseEvent as ReactMouseEvent } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, Panel, Pill } from '../../components/layout';
import { ContextMenu, Modal, PasswordInput, Select, type MenuItem } from '../../components/ui';
import { api, type VaultEntry, type VaultProtocol } from '../../lib/api';
import { hostErrorText } from '../../lib/hostError';
import { useApp, type RecentConnectionRecord } from '../../store/app';
import { DEFAULT_PORT, PROTOCOL_ICON } from '../devices/protocol';
import { CapturePermissionNotice } from '../settings/CapturePermissions';

function stripProtoPrefix(raw: string): string {
  return raw.trim().replace(/^(omnidesk|rdp|ssh|sftp):\/\//i, '');
}

function buildRecordTarget(rec: RecentConnectionRecord, proto: VaultProtocol): string {
  const host = stripProtoPrefix(rec.target);
  const userPrefix = rec.username ? `${rec.username}@` : '';
  if (proto === 'ssh') {
    const portPart = rec.protocol === 'ssh' && rec.port ? `:${rec.port}` : '';
    return `ssh://${userPrefix}${host}${portPart}`;
  }
  if (proto === 'rdp') {
    const portPart = rec.protocol === 'rdp' && rec.port ? `:${rec.port}` : '';
    return `rdp://${userPrefix}${host}${portPart}`;
  }
  return host;
}

function matchVaultEntry(list: VaultEntry[], rec: RecentConnectionRecord): VaultEntry | undefined {
  const norm = rec.protocol === 'desk' ? rec.target.replace(/\s+/g, '') : rec.target.trim().toLowerCase();
  return list.find((e) => {
    const eNorm = e.protocol === 'desk' ? e.target.replace(/\s+/g, '') : e.target.trim().toLowerCase();
    return e.protocol === rec.protocol && eNorm === norm;
  });
}

/** Same machine, different protocol: `desk` / `rdp` / `ssh` to one device id. */
function connectionIdentity(rec: RecentConnectionRecord): string {
  return stripProtoPrefix(rec.target).replace(/\s+/g, '').toLowerCase();
}

interface RecentGroup {
  id: string;
  records: RecentConnectionRecord[];
}

function groupRecentConnections(list: RecentConnectionRecord[]): RecentGroup[] {
  const order: string[] = [];
  const map = new Map<string, RecentConnectionRecord[]>();
  const sorted = [...list].sort((a, b) => b.lastConnectedAt - a.lastConnectedAt);
  for (const rec of sorted) {
    const id = connectionIdentity(rec);
    const bucket = map.get(id);
    if (bucket) bucket.push(rec);
    else {
      map.set(id, [rec]);
      order.push(id);
    }
  }
  return order.map((id) => ({ id, records: map.get(id) ?? [] }));
}

function groupDisplay(
  group: RecentGroup,
  vault: VaultEntry[],
): { title: string; subtitle: string; device: boolean } {
  const host = group.id;
  const device = /^\d{9}$/.test(host);
  const formatted = device ? formatDeviceId(host) : host;
  let custom = '';
  for (const rec of group.records) {
    const alias = matchVaultEntry(vault, rec)?.alias || rec.alias;
    const norm = alias.replace(/\s+/g, '').toLowerCase();
    if (alias && norm !== host) {
      custom = alias;
      break;
    }
  }
  if (device) {
    return {
      title: custom || formatted,
      subtitle: custom ? formatted : '',
      device: true,
    };
  }
  const primary = group.records[0];
  const subtitle =
    primary.protocol === 'desk'
      ? primary.target
      : `${primary.username ? `${primary.username}@` : ''}${primary.target}:${primary.port}`;
  return { title: custom || primary.alias || primary.target, subtitle, device: false };
}

export function HomeView() {
  const { t } = useTranslation();
  const deviceId = useApp((s) => s.deviceId);
  const oneTimeCode = useApp((s) => s.oneTimeCode);
  const security = useApp((s) => s.settings.security);
  const mode = useApp((s) => s.settings.network.connectionMode);
  const accountToken = useApp((s) => s.accountToken);
  const recentConnections = useApp((s) => s.recentConnections);
  const renameRecentConnection = useApp((s) => s.renameRecentConnection);
  const removeRecentConnection = useApp((s) => s.removeRecentConnection);
  const saveSettings = useApp((s) => s.saveSettings);
  const rotateCode = useApp((s) => s.rotateCode);
  const connectTo = useApp((s) => s.connectTo);
  const setSection = useApp((s) => s.setSection);
  const syncCloudVault = useApp((s) => s.syncCloudVault);
  const notify = useApp((s) => s.notify);
  const [target, setTarget] = useState('');
  const [accessCode, setAccessCode] = useState('');
  const [revealCode, setRevealCode] = useState(false);
  const [vaultEntries, setVaultEntries] = useState<VaultEntry[]>([]);
  const [renaming, setRenaming] = useState<RecentConnectionRecord[] | null>(null);
  const [renameAlias, setRenameAlias] = useState('');
  const [hasFixedCode, setHasFixedCode] = useState(false);
  const [fixedModalMode, setFixedModalMode] = useState<AccessCodeMode | null>(null);
  const [fixedInput, setFixedInput] = useState('');
  const [fixedConfirm, setFixedConfirm] = useState('');
  const [fixedSaving, setFixedSaving] = useState(false);
  const [routeMenu, setRouteMenu] = useState<{
    x: number;
    y: number;
    items: MenuItem[];
  } | null>(null);

  const codeMode: AccessCodeMode = security.accessCodeMode ?? 'temp_only';
  const tempRotation: TempCodeRotation = security.tempCodeRotation ?? 'after_session';

  useEffect(() => {
    void api.listVaultEntries().then(setVaultEntries);
    const syncDaemonCodeState = () => {
      void api
        .getControlledMonitorSnapshot()
        .then((snap) => {
          setHasFixedCode(Boolean(snap.hasPermanentPassword));
          if (snap.oneTimeCode && snap.oneTimeCode !== useApp.getState().oneTimeCode) {
            useApp.setState({ oneTimeCode: snap.oneTimeCode });
          }
        })
        .catch(() => {});
    };
    syncDaemonCodeState();
    const timer = window.setInterval(syncDaemonCodeState, 5000);
    return () => window.clearInterval(timer);
  }, []);

  const copy = (text: string, msg?: string) => {
    void navigator.clipboard?.writeText(text);
    notify(msg ?? t('common.copied'), 'success');
  };

  const handleCodeModeChange = (next: AccessCodeMode) => {
    if ((next === 'temp_and_fixed' || next === 'fixed_only') && !hasFixedCode) {
      setFixedInput('');
      setFixedConfirm('');
      setFixedModalMode(next);
      return;
    }
    void saveSettings((s) => {
      s.security.accessCodeMode = next;
    });
  };

  const handleTempRotationChange = (next: TempCodeRotation) => {
    void saveSettings((s) => {
      s.security.tempCodeRotation = next;
    });
  };

  const openEditFixedCodeModal = () => {
    setFixedInput('');
    setFixedConfirm('');
    setFixedModalMode(codeMode === 'temp_only' ? 'temp_and_fixed' : codeMode);
  };

  const saveFixedCode = async () => {
    const pw = fixedInput.trim();
    if (pw.length < 6) {
      notify(t('home.local.fixed.tooShort'), 'warn');
      return;
    }
    if (pw !== fixedConfirm.trim()) {
      notify(t('home.local.fixed.mismatch'), 'warn');
      return;
    }
    setFixedSaving(true);
    try {
      await api.setHostPermanentPassword(pw);
      setHasFixedCode(true);
      const nextMode = fixedModalMode ?? 'temp_and_fixed';
      await saveSettings((s) => {
        s.security.accessCodeMode = nextMode;
      });
      setFixedModalMode(null);
      setFixedInput('');
      setFixedConfirm('');
      notify(t('home.local.fixed.saved'), 'success');
    } catch (err) {
      notify(hostErrorText(err), 'error');
    } finally {
      setFixedSaving(false);
    }
  };

  const connectByProtocol = (proto: VaultProtocol, overrideMode?: ConnectionMode) => {
    const clean = stripProtoPrefix(target);
    if (!clean) return;
    const dest = proto === 'ssh' ? `ssh://${clean}` : proto === 'rdp' ? `rdp://${clean}` : clean;
    void connectTo(dest, accessCode.trim() || undefined, overrideMode);
  };

  const connectSubmit = () => {
    const raw = target.trim();
    if (!raw) return;
    void connectTo(raw, accessCode.trim() || undefined);
  };

  const connectRecord = (
    rec: RecentConnectionRecord,
    proto: VaultProtocol = rec.protocol,
    overrideMode?: ConnectionMode,
  ) => {
    const saved = matchVaultEntry(vaultEntries, rec);
    void connectTo(
      buildRecordTarget(rec, proto),
      saved?.password?.trim() || undefined,
      overrideMode,
    );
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
    enabled: boolean,
    onPick: (overrideMode?: ConnectionMode) => void,
  ) => {
    ev.preventDefault();
    ev.stopPropagation();
    setRouteMenu({
      x: ev.clientX,
      y: ev.clientY,
      items: [
        {
          label: t('connect.route.direct'),
          icon: 'link',
          disabled: !enabled,
          run: () => onPick('force_direct'),
        },
        {
          label: t('connect.route.relay'),
          icon: 'globe',
          disabled: !enabled,
          run: () => onPick('peer_relay'),
        },
        { separator: true },
        {
          label: t('connect.route.followSettings', { mode: currentModeLabel }),
          icon: 'gear',
          disabled: !enabled,
          run: () => onPick(undefined),
        },
      ],
    });
  };

  const toggleFavoriteGroup = async (records: RecentConnectionRecord[]) => {
    const favorited = records.flatMap((rec) => {
      const entry = matchVaultEntry(vaultEntries, rec);
      return entry?.favorite ? [entry] : [];
    });
    if (favorited.length > 0) {
      let latest = vaultEntries;
      for (const entry of favorited) {
        latest = await api.upsertVaultEntry({ ...entry, favorite: false });
      }
      setVaultEntries(latest);
      notify(t('common.unfavorited'), 'success');
      if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
      return;
    }
    await toggleFavoriteRecord(records[0]);
  };

  const toggleFavoriteRecord = async (rec: RecentConnectionRecord) => {
    const existing = matchVaultEntry(vaultEntries, rec);
    const updated = existing
      ? await api.upsertVaultEntry({ ...existing, favorite: !existing.favorite })
      : await api.upsertVaultEntry({
          id: `${rec.protocol}-${Date.now()}`,
          alias: rec.alias || (rec.protocol === 'desk' ? formatDeviceId(rec.target) : rec.target),
          protocol: rec.protocol,
          target: rec.target,
          port: rec.port || DEFAULT_PORT[rec.protocol],
          username: rec.username || '',
          password: '',
          privateKey: '',
          tags: [rec.protocol],
          favorite: true,
        });
    setVaultEntries(updated);
    const nowFav = existing ? !existing.favorite : true;
    notify(nowFav ? t('common.favorited') : t('common.unfavorited'), 'success');
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const startRename = (records: RecentConnectionRecord[], displayAlias: string) => {
    setRenaming(records);
    setRenameAlias(displayAlias);
  };

  const saveRename = async () => {
    if (!renaming?.length || !renameAlias.trim()) return;
    const nextName = renameAlias.trim();
    for (const rec of renaming) renameRecentConnection(rec.id, nextName);
    let latest = vaultEntries;
    let touched = false;
    for (const rec of renaming) {
      const existing = matchVaultEntry(latest, rec);
      if (existing) {
        latest = await api.upsertVaultEntry({ ...existing, alias: nextName });
        touched = true;
      }
    }
    if (touched) {
      setVaultEntries(latest);
      if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
    }
    setRenaming(null);
    notify(t('devices.toast.saved', { name: nextName }), 'success');
  };

  const removeGroup = (records: RecentConnectionRecord[], displayAlias: string) => {
    for (const rec of records) removeRecentConnection(rec.id);
    notify(t('home.recent.removed', { name: displayAlias }), 'info');
  };

  return (
    <div className="pg fill home-pg">
      <div className="hero">
        <Panel
          className="hero-local"
          icon="shield"
          title={t('home.local.title')}
          desc={t('home.local.desc')}
          actions={
            !security.allowIncomingControl ? (
              <Pill tone="danger">{t('home.local.blocked')}</Pill>
            ) : accountToken && security.allowSameAccountDirect ? (
              <Pill tone="ok">{t('home.local.allowedSameAccount')}</Pill>
            ) : (
              <Pill tone={accountToken ? 'warn' : 'ok'}>{t('home.local.allowedWithCode')}</Pill>
            )
          }
        >
          <CapturePermissionNotice />
          <div className="id-pair">
            <div className="id-block">
              <span className="lbl-sm">{t('home.local.yourId')}</span>
              <div className="id-row">
                <span className="id-value">{formatDeviceId(deviceId)}</span>
                <button
                  type="button"
                  className="iconbtn"
                  title={t('common.copy')}
                  aria-label={t('common.copy')}
                  onClick={() => copy(deviceId)}
                >
                  <Icon name="copy" />
                </button>
                <button
                  type="button"
                  className="iconbtn"
                  title={t('home.local.copyInvite')}
                  aria-label={t('home.local.copyInvite')}
                  onClick={() =>
                    copy(
                      t('home.local.inviteText', {
                        id: formatDeviceId(deviceId),
                        code: codeMode === 'fixed_only' ? t('home.local.useFixedCode') : oneTimeCode,
                      }),
                      t('home.local.inviteCopied'),
                    )
                  }
                >
                  <Icon name="share" />
                </button>
              </div>
            </div>

            <div className="id-block code-block">
              <div className="code-controls">
                <Select<AccessCodeMode>
                  label={t('home.local.codeMode')}
                  value={codeMode}
                  onChange={handleCodeModeChange}
                  options={[
                    ['temp_only', t('home.local.codeModes.temp_only')],
                    ['temp_and_fixed', t('home.local.codeModes.temp_and_fixed')],
                    ['fixed_only', t('home.local.codeModes.fixed_only')],
                  ]}
                />
                {codeMode !== 'fixed_only' && (
                  <Select<TempCodeRotation>
                    label={t('home.local.rotation')}
                    value={tempRotation}
                    onChange={handleTempRotationChange}
                    options={[
                      ['after_session', t('home.local.rotations.after_session')],
                      ['hourly', t('home.local.rotations.hourly')],
                      ['daily', t('home.local.rotations.daily')],
                      ['manual', t('home.local.rotations.manual')],
                    ]}
                  />
                )}
              </div>
              <div className="id-row">
                {codeMode === 'fixed_only' ? (
                  <>
                    <span className="code-value fixed-mask">••••••••</span>
                    <button
                      type="button"
                      className="iconbtn"
                      title={t('home.local.fixed.edit')}
                      aria-label={t('home.local.fixed.edit')}
                      onClick={openEditFixedCodeModal}
                    >
                      <Icon name="pencil" />
                    </button>
                  </>
                ) : (
                  <>
                    <span className="code-value">{revealCode ? oneTimeCode : '••••••'}</span>
                    <button
                      type="button"
                      className="iconbtn"
                      aria-pressed={revealCode}
                      title={revealCode ? t('common.hide') : t('common.show')}
                      aria-label={revealCode ? t('common.hide') : t('common.show')}
                      onClick={() => setRevealCode((v) => !v)}
                    >
                      <Icon name={revealCode ? 'eyeOff' : 'eye'} />
                    </button>
                    <button
                      type="button"
                      className="iconbtn"
                      title={t('home.local.rotateCode')}
                      aria-label={t('home.local.rotateCode')}
                      onClick={() => void rotateCode()}
                    >
                      <Icon name="refresh" />
                    </button>
                    {codeMode === 'temp_and_fixed' && (
                      <button
                        type="button"
                        className="iconbtn"
                        title={t('home.local.fixed.edit')}
                        aria-label={t('home.local.fixed.edit')}
                        onClick={openEditFixedCodeModal}
                      >
                        <Icon name="pencil" />
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>
          </div>
        </Panel>

        <Panel icon="monitor" title={t('home.remote.title')} desc={t('home.remote.desc')}>
          <form
            className="connect-unified"
            onSubmit={(e) => {
              e.preventDefault();
              connectSubmit();
            }}
          >
            <div className="connect-box">
              <Icon name="link" />
              <input
                className="connect-target-inp"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={t('home.remote.placeholder')}
                aria-label={t('home.remote.placeholder')}
                spellCheck={false}
                autoComplete="off"
              />
              <span className="connect-sep" aria-hidden="true" />
              <Icon name="key" />
              <input
                type="password"
                className="connect-code-inp"
                value={accessCode}
                onChange={(e) => setAccessCode(e.target.value)}
                placeholder={t('home.remote.accessCodeOptional')}
                aria-label={t('home.remote.accessCode')}
                spellCheck={false}
                autoComplete="off"
              />
              <div className="proto-actions" role="group" aria-label={t('home.remote.otherProtocols')}>
                {(['rdp', 'ssh'] as const).map((proto) => (
                  <button
                    key={proto}
                    type="button"
                    className="iconbtn proto-btn"
                    disabled={!target.trim()}
                    title={t('connect.withRoute', { name: t(`connect.proto.${proto}`) })}
                    aria-label={t(`connect.proto.${proto}`)}
                    onClick={() => connectByProtocol(proto)}
                    onContextMenu={(ev) =>
                      openRouteContextMenu(ev, Boolean(target.trim()), (m) =>
                        connectByProtocol(proto, m),
                      )
                    }
                  >
                    <Icon name={PROTOCOL_ICON[proto]} />
                  </button>
                ))}
              </div>
            </div>
            <button
              type="submit"
              className="btn primary connect-go"
              disabled={!target.trim()}
              title={t('connect.withRoute', { name: t('connect.proto.desk') })}
              onContextMenu={(ev) =>
                openRouteContextMenu(ev, Boolean(target.trim()), (m) => connectByProtocol('desk', m))
              }
            >
              <Icon name={PROTOCOL_ICON.desk} />
              <span>{t('home.remote.connect')}</span>
            </button>
          </form>
        </Panel>
      </div>

      <Panel
        className="grow home-favorites"
        icon="clock"
        title={t('home.recent.title')}
        desc={t('home.recent.desc')}
        actions={
          <button type="button" className="btn" onClick={() => setSection('devices')}>
            <span>{t('home.favorites.manage')}</span>
            <Icon name="chevronRight" />
          </button>
        }
      >
        {recentConnections.length === 0 ? (
          <div className="fav-empty-center">
            <EmptyState
              icon="clock"
              title={t('home.recent.emptyTitle')}
              desc={t('home.recent.emptyDesc')}
            />
          </div>
        ) : (
          <div className="fav-scroll">
            <div className="cards tight">
              {groupRecentConnections(recentConnections).map((group) => {
                const primary = group.records[0];
                const isFav = group.records.some((rec) => matchVaultEntry(vaultEntries, rec)?.favorite);
                const { title, subtitle, device } = groupDisplay(group, vaultEntries);
                const forProto = (proto: VaultProtocol) =>
                  group.records.find((rec) => rec.protocol === proto) ?? primary;
                const connectProto = (proto: VaultProtocol, overrideMode?: ConnectionMode) =>
                  connectRecord(forProto(proto), proto, overrideMode);
                return (
                  <div
                    key={group.id}
                    role="button"
                    tabIndex={0}
                    className="card fav-card"
                    title={t('home.favorites.connectTo', { name: title })}
                    onClick={() => connectRecord(primary)}
                    onKeyDown={(ev) => {
                      if (ev.key === 'Enter' || ev.key === ' ') {
                        ev.preventDefault();
                        connectRecord(primary);
                      }
                    }}
                  >
                    <button
                      type="button"
                      className="card-x"
                      title={t('home.recent.remove')}
                      aria-label={t('home.recent.removeNamed', { name: title })}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        removeGroup(group.records, title);
                      }}
                    >
                      <Icon name="x" />
                    </button>
                    <div className="fav-main">
                      <span className="ico" aria-hidden="true">
                        <Icon name={device ? PROTOCOL_ICON.desk : PROTOCOL_ICON[primary.protocol]} />
                      </span>
                      <span className="meta">
                        <b className={device && !subtitle ? 'is-id' : undefined}>{title}</b>
                        {subtitle ? <span className="mono">{subtitle}</span> : null}
                      </span>
                    </div>

                    <div className="fav-foot">
                      <div className="fav-protos">
                        {(['desk', 'rdp', 'ssh'] as const).map((proto) => {
                          const used = group.records.some((rec) => rec.protocol === proto);
                          const label = t(`connect.proto.${proto}`);
                          const tone =
                            proto === primary.protocol
                              ? ' fav-proto-primary'
                              : used
                                ? ''
                                : ' fav-proto-idle';
                          return (
                            <button
                              key={proto}
                              type="button"
                              className={`iconbtn sm${tone}`}
                              title={t('connect.withRoute', { name: used ? label : t('connect.neverUsed', { name: label }) })}
                              aria-label={`${label} ${title}`}
                              onClick={(ev) => {
                                ev.stopPropagation();
                                connectProto(proto);
                              }}
                              onContextMenu={(ev) =>
                                openRouteContextMenu(ev, true, (m) => connectProto(proto, m))
                              }
                            >
                              <Icon name={PROTOCOL_ICON[proto]} />
                            </button>
                          );
                        })}
                      </div>
                      <div className="fav-tools">
                        <button
                          type="button"
                          className={`iconbtn sm${isFav ? ' on' : ''}`}
                          aria-pressed={isFav}
                          title={isFav ? t('common.unfavorite') : t('common.favorite')}
                          aria-label={isFav ? t('common.unfavorite') : t('common.favorite')}
                          onClick={(ev) => {
                            ev.stopPropagation();
                            void toggleFavoriteGroup(group.records);
                          }}
                        >
                          <Icon name="star" />
                        </button>
                        <button
                          type="button"
                          className="iconbtn sm"
                          title={t('common.rename')}
                          aria-label={t('common.renameNamed', { name: title })}
                          onClick={(ev) => {
                            ev.stopPropagation();
                            startRename(group.records, title);
                          }}
                        >
                          <Icon name="pencil" />
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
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

      {fixedModalMode && (
        <Modal
          title={hasFixedCode ? t('home.local.fixed.edit') : t('home.local.fixed.set')}
          onClose={() => setFixedModalMode(null)}
          closeLabel={t('common.close')}
          width={400}
          footer={
            <>
              <button
                type="button"
                className="btn"
                disabled={fixedSaving}
                onClick={() => setFixedModalMode(null)}
              >
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className="btn primary"
                disabled={fixedSaving || fixedInput.trim().length < 6 || fixedInput !== fixedConfirm}
                onClick={() => void saveFixedCode()}
              >
                {fixedSaving ? t('common.saving') : t('common.save')}
              </button>
            </>
          }
        >
          <form
            className="form-stack"
            onSubmit={(ev) => {
              ev.preventDefault();
              void saveFixedCode();
            }}
          >
            <p className="hint">
              {t('home.local.fixed.desc')}
            </p>
            <Field label={t('home.local.fixed.label')}>
              <PasswordInput
                value={fixedInput}
                onChange={setFixedInput}
                label={t('home.local.fixed.label')}
                toggleLabel={t('common.show')}
                autoFocus
              />
            </Field>
            <Field label={t('home.local.fixed.confirm')}>
              <PasswordInput
                value={fixedConfirm}
                onChange={setFixedConfirm}
                label={t('home.local.fixed.confirm')}
                toggleLabel={t('common.show')}
                onEnter={() => void saveFixedCode()}
              />
            </Field>
          </form>
        </Modal>
      )}

      {renaming && (
        <Modal
          title={t('home.recent.renameTitle')}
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
            <Field label={t('devices.addDialog.alias')} htmlFor="fav-rename-input">
              <input
                id="fav-rename-input"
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
