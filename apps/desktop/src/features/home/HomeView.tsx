import { formatDeviceId, type ConnectionMode } from '@omnidesk/ui-shared';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Field, Panel, Pill } from '../../components/layout';
import { Modal, Select } from '../../components/ui';
import { api, type VaultEntry, type VaultProtocol } from '../../lib/api';
import { useApp } from '../../store/app';
import { PROTOCOL_ICON } from '../devices/protocol';

function stripProtoPrefix(raw: string): string {
  return raw.trim().replace(/^(omnidesk|rdp|ssh|sftp):\/\//i, '');
}

function buildEntryTarget(entry: VaultEntry, proto: VaultProtocol): string {
  const host = stripProtoPrefix(entry.target);
  const userPrefix = entry.username ? `${entry.username}@` : '';
  if (proto === 'ssh') {
    const portPart = entry.protocol === 'ssh' && entry.port ? `:${entry.port}` : '';
    return `ssh://${userPrefix}${host}${portPart}`;
  }
  if (proto === 'rdp') {
    const portPart = entry.protocol === 'rdp' && entry.port ? `:${entry.port}` : '';
    return `rdp://${userPrefix}${host}${portPart}`;
  }
  return host;
}

export function HomeView() {
  const { t } = useTranslation();
  const deviceId = useApp((s) => s.deviceId);
  const oneTimeCode = useApp((s) => s.oneTimeCode);
  const security = useApp((s) => s.settings.security);
  const mode = useApp((s) => s.settings.network.connectionMode);
  const accountToken = useApp((s) => s.accountToken);
  const saveSettings = useApp((s) => s.saveSettings);
  const rotateCode = useApp((s) => s.rotateCode);
  const connectTo = useApp((s) => s.connectTo);
  const setSection = useApp((s) => s.setSection);
  const syncCloudVault = useApp((s) => s.syncCloudVault);
  const notify = useApp((s) => s.notify);
  const [target, setTarget] = useState('');
  const [accessCode, setAccessCode] = useState('');
  const [revealCode, setRevealCode] = useState(false);
  const [favorites, setFavorites] = useState<VaultEntry[]>([]);
  const [renaming, setRenaming] = useState<VaultEntry | null>(null);
  const [renameAlias, setRenameAlias] = useState('');

  const applyFavorites = (list: VaultEntry[]) => {
    setFavorites(list.filter((e) => e.favorite).slice(0, 12));
  };

  useEffect(() => {
    void api.listVaultEntries().then(applyFavorites);
  }, []);

  const copy = (text: string) => {
    void navigator.clipboard?.writeText(text);
    notify(t('common.copied'), 'success');
  };

  const connectByProtocol = (proto: VaultProtocol) => {
    const clean = stripProtoPrefix(target);
    if (!clean) return;
    const dest = proto === 'ssh' ? `ssh://${clean}` : proto === 'rdp' ? `rdp://${clean}` : clean;
    void connectTo(dest, accessCode.trim() || undefined);
  };

  const connectSubmit = () => {
    const raw = target.trim();
    if (!raw) return;
    void connectTo(raw, accessCode.trim() || undefined);
  };

  const connectEntry = (entry: VaultEntry, proto: VaultProtocol = entry.protocol) => {
    void connectTo(buildEntryTarget(entry, proto), entry.password?.trim() || undefined);
  };

  const toggleFavorite = async (entry: VaultEntry) => {
    const updated = await api.upsertVaultEntry({ ...entry, favorite: !entry.favorite });
    applyFavorites(updated);
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const startRename = (entry: VaultEntry) => {
    setRenaming(entry);
    setRenameAlias(entry.alias);
  };

  const saveRename = async () => {
    if (!renaming || !renameAlias.trim()) return;
    const nextName = renameAlias.trim();
    const updated = await api.upsertVaultEntry({ ...renaming, alias: nextName });
    applyFavorites(updated);
    setRenaming(null);
    notify(t('devices.toast.saved', { name: nextName }), 'success');
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const removeEntry = async (entry: VaultEntry) => {
    const updated = await api.deleteVaultEntry(entry.id);
    applyFavorites(updated);
    notify(t('devices.toast.removed', { name: entry.alias }), 'info');
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  return (
    <div className="pg">
      <div className="hero">
        <Panel
          className="hero-local"
          icon="shield"
          title={t('home.local.title')}
          desc={t('home.local.desc')}
          actions={
            !security.allowIncomingControl ? (
              <Pill tone="danger">已禁止远程控制</Pill>
            ) : security.allowSameAccountDirect ? (
              <Pill tone="ok">允许被控 · 同账户免密</Pill>
            ) : (
              <Pill tone="warn">允许被控 · 需验证码</Pill>
            )
          }
          footer={
            <>
              <button
                type="button"
                className="btn outline"
                onClick={() =>
                  copy(
                    t('home.local.inviteText', {
                      id: formatDeviceId(deviceId),
                      code: oneTimeCode,
                    }),
                  )
                }
              >
                <Icon name="copy" />
                <span>{t('home.local.copyInvite')}</span>
              </button>
              <span className="spacer" />
              <span className="hint">{t('home.local.codeHint')}</span>
            </>
          }
        >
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
              </div>
            </div>
            <div className="id-block">
              <span className="lbl-sm">{t('home.local.oneTimeCode')}</span>
              <div className="id-row">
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
              </div>
            </div>
          </div>
        </Panel>

        <Panel icon="monitor" title={t('home.remote.title')} desc={t('home.remote.desc')}>
          <form
            className="form-stack"
            onSubmit={(e) => {
              e.preventDefault();
              connectSubmit();
            }}
          >
            <div className="connect-box">
              <Icon name="link" />
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={t('home.remote.placeholder')}
                aria-label={t('home.remote.placeholder')}
                spellCheck={false}
                autoComplete="off"
              />
              <div className="proto-actions" role="group" aria-label={t('home.remote.connect')}>
                <button
                  type="button"
                  className="btn primary proto-btn"
                  disabled={!target.trim()}
                  title="OmniDesk 远程控制"
                  aria-label="OmniDesk 远程控制"
                  onClick={() => connectByProtocol('desk')}
                >
                  <Icon name={PROTOCOL_ICON.desk} />
                </button>
                <button
                  type="button"
                  className="btn outline proto-btn"
                  disabled={!target.trim()}
                  title="RDP 远程桌面"
                  aria-label="RDP 远程桌面"
                  onClick={() => connectByProtocol('rdp')}
                >
                  <Icon name={PROTOCOL_ICON.rdp} />
                </button>
                <button
                  type="button"
                  className="btn outline proto-btn"
                  disabled={!target.trim()}
                  title="SSH 终端"
                  aria-label="SSH 终端"
                  onClick={() => connectByProtocol('ssh')}
                >
                  <Icon name={PROTOCOL_ICON.ssh} />
                </button>
              </div>
            </div>
            <div className="inline-field grow-input">
              <span className="lbl-sm">{t('home.remote.accessCode')}</span>
              <input
                type="password"
                className="inp mono"
                value={accessCode}
                onChange={(e) => setAccessCode(e.target.value)}
                placeholder={t('home.remote.accessCodePlaceholder')}
                aria-label={t('home.remote.accessCode')}
                spellCheck={false}
                autoComplete="off"
              />
              <Select<ConnectionMode>
                label={t('home.remote.mode')}
                value={mode}
                onChange={(next) => void saveSettings((s) => (s.network.connectionMode = next))}
                options={[
                  ['auto', t('connect.mode.auto')],
                  ['force_direct', t('connect.mode.forceDirect')],
                  ['peer_relay', t('connect.mode.peerRelay')],
                ]}
              />
            </div>
            <p className="hint">{t('home.remote.hint')}</p>
          </form>
        </Panel>
      </div>

      <Panel
        icon="star"
        title={t('home.favorites.title')}
        desc={t('home.favorites.desc')}
        actions={
          <button type="button" className="btn" onClick={() => setSection('devices')}>
            <span>{t('home.favorites.manage')}</span>
            <Icon name="chevronRight" />
          </button>
        }
      >
        {favorites.length === 0 ? (
          <EmptyState
            icon="star"
            title={t('home.favorites.emptyTitle')}
            desc={t('home.favorites.emptyDesc')}
          />
        ) : (
          <div className="cards tight">
            {favorites.map((e) => (
              <div
                key={e.id}
                role="button"
                tabIndex={0}
                className="card fav-card"
                title={t('home.favorites.connectTo', { name: e.alias })}
                onClick={() => connectEntry(e)}
                onKeyDown={(ev) => {
                  if (ev.key === 'Enter' || ev.key === ' ') {
                    ev.preventDefault();
                    connectEntry(e);
                  }
                }}
              >
                <span className="ico" aria-hidden="true">
                  <Icon name={PROTOCOL_ICON[e.protocol]} />
                </span>
                <span className="meta">
                  <b>{e.alias}</b>
                  <span className="mono">
                    {e.protocol === 'desk'
                      ? formatDeviceId(e.target)
                      : `${e.username ? `${e.username}@` : ''}${e.target}:${e.port}`}
                  </span>
                </span>

                <div className="fav-corner fav-top-right">
                  <button
                    type="button"
                    className={`iconbtn sm${e.favorite ? ' on' : ''}`}
                    title={e.favorite ? t('devices.unfavorite') : t('devices.favorite')}
                    aria-label={e.favorite ? t('devices.unfavorite') : t('devices.favorite')}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      void toggleFavorite(e);
                    }}
                  >
                    <Icon name="star" />
                  </button>
                  <button
                    type="button"
                    className="iconbtn sm"
                    title="重命名"
                    aria-label={`重命名 ${e.alias}`}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      startRename(e);
                    }}
                  >
                    <Icon name="pencil" />
                  </button>
                  <button
                    type="button"
                    className="iconbtn sm danger"
                    title={t('common.remove')}
                    aria-label={t('devices.removeNamed', { name: e.alias })}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      void removeEntry(e);
                    }}
                  >
                    <Icon name="trash" />
                  </button>
                </div>

                <div className="fav-corner fav-bottom-right">
                  <button
                    type="button"
                    className="iconbtn sm fav-proto-primary"
                    title="OmniDesk 远程控制"
                    aria-label={`OmniDesk 连接 ${e.alias}`}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      connectEntry(e, 'desk');
                    }}
                  >
                    <Icon name={PROTOCOL_ICON.desk} />
                  </button>
                  <button
                    type="button"
                    className="iconbtn sm"
                    title="RDP 远程桌面"
                    aria-label={`RDP 连接 ${e.alias}`}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      connectEntry(e, 'rdp');
                    }}
                  >
                    <Icon name={PROTOCOL_ICON.rdp} />
                  </button>
                  <button
                    type="button"
                    className="iconbtn sm"
                    title="SSH 终端"
                    aria-label={`SSH 连接 ${e.alias}`}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      connectEntry(e, 'ssh');
                    }}
                  >
                    <Icon name={PROTOCOL_ICON.ssh} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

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
