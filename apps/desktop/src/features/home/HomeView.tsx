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
import { useApp, type RecentConnectionRecord } from '../../store/app';
import { DEFAULT_PORT, PROTOCOL_ICON } from '../devices/protocol';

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
  const [renaming, setRenaming] = useState<RecentConnectionRecord | null>(null);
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
      notify('固定验证码至少需要 6 位字符', 'warn');
      return;
    }
    if (pw !== fixedConfirm.trim()) {
      notify('两次输入的固定验证码不一致', 'warn');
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
      notify('固定验证码已设置并生效', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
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
          label: '直连',
          icon: 'link',
          disabled: !enabled,
          run: () => onPick('force_direct'),
        },
        {
          label: '中转',
          icon: 'globe',
          disabled: !enabled,
          run: () => onPick('peer_relay'),
        },
        { separator: true },
        {
          label: `跟随设置（${currentModeLabel}）`,
          icon: 'gear',
          disabled: !enabled,
          run: () => onPick(undefined),
        },
      ],
    });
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
    notify(nowFav ? '已收藏到「我的设备 → 我的收藏」' : '已取消收藏', 'success');
    if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
  };

  const startRename = (rec: RecentConnectionRecord, displayAlias: string) => {
    setRenaming(rec);
    setRenameAlias(displayAlias);
  };

  const saveRename = async () => {
    if (!renaming || !renameAlias.trim()) return;
    const nextName = renameAlias.trim();
    renameRecentConnection(renaming.id, nextName);
    const existing = matchVaultEntry(vaultEntries, renaming);
    if (existing) {
      const updated = await api.upsertVaultEntry({ ...existing, alias: nextName });
      setVaultEntries(updated);
      if (accountToken) void syncCloudVault({ silent: true, pushLocal: true });
    }
    setRenaming(null);
    notify(t('devices.toast.saved', { name: nextName }), 'success');
  };

  const removeRecord = (rec: RecentConnectionRecord, displayAlias: string) => {
    removeRecentConnection(rec.id);
    notify(`已移除连接记录「${displayAlias}」`, 'info');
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
              <Pill tone="danger">已禁止远程控制</Pill>
            ) : accountToken && security.allowSameAccountDirect ? (
              <Pill tone="ok">允许被控 · 同账户免密</Pill>
            ) : (
              <Pill tone={accountToken ? 'warn' : 'ok'}>允许被控 · 需验证码</Pill>
            )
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
                <button
                  type="button"
                  className="iconbtn"
                  title={t('home.local.copyInvite')}
                  aria-label={t('home.local.copyInvite')}
                  onClick={() =>
                    copy(
                      t('home.local.inviteText', {
                        id: formatDeviceId(deviceId),
                        code: codeMode === 'fixed_only' ? '（请使用固定验证码）' : oneTimeCode,
                      }),
                      '已复制邀请信息',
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
                  label="验证码模式"
                  value={codeMode}
                  onChange={handleCodeModeChange}
                  options={[
                    ['temp_only', '临时验证码'],
                    ['temp_and_fixed', '临时 + 固定验证码'],
                    ['fixed_only', '仅固定验证码'],
                  ]}
                />
                {codeMode !== 'fixed_only' && (
                  <Select<TempCodeRotation>
                    label="临时验证码轮换周期"
                    value={tempRotation}
                    onChange={handleTempRotationChange}
                    options={[
                      ['after_session', '每次远程后'],
                      ['hourly', '每小时'],
                      ['daily', '每天'],
                      ['manual', '关闭轮换'],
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
                      title="修改固定验证码"
                      aria-label="修改固定验证码"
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
                        title="修改固定验证码"
                        aria-label="修改固定验证码"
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
                placeholder="验证码（可留空）"
                aria-label={t('home.remote.accessCode')}
                spellCheck={false}
                autoComplete="off"
              />
              <div className="proto-actions" role="group" aria-label={t('home.remote.connect')}>
                <span
                  className="proto-btn-wrap"
                  onContextMenu={(ev) =>
                    openRouteContextMenu(ev, Boolean(target.trim()), (m) =>
                      connectByProtocol('desk', m),
                    )
                  }
                >
                  <button
                    type="submit"
                    className="btn outline proto-btn"
                    disabled={!target.trim()}
                    title="OmniDesk 远程控制（右键选择直连/中转）"
                    aria-label="OmniDesk 远程控制"
                  >
                    <Icon name={PROTOCOL_ICON.desk} />
                  </button>
                </span>
                <span
                  className="proto-btn-wrap"
                  onContextMenu={(ev) =>
                    openRouteContextMenu(ev, Boolean(target.trim()), (m) =>
                      connectByProtocol('rdp', m),
                    )
                  }
                >
                  <button
                    type="button"
                    className="btn outline proto-btn"
                    disabled={!target.trim()}
                    title="RDP 远程桌面（右键选择直连/中转）"
                    aria-label="RDP 远程桌面"
                    onClick={() => connectByProtocol('rdp')}
                  >
                    <Icon name={PROTOCOL_ICON.rdp} />
                  </button>
                </span>
                <span
                  className="proto-btn-wrap"
                  onContextMenu={(ev) =>
                    openRouteContextMenu(ev, Boolean(target.trim()), (m) =>
                      connectByProtocol('ssh', m),
                    )
                  }
                >
                  <button
                    type="button"
                    className="btn outline proto-btn"
                    disabled={!target.trim()}
                    title="SSH 终端（右键选择直连/中转）"
                    aria-label="SSH 终端"
                    onClick={() => connectByProtocol('ssh')}
                  >
                    <Icon name={PROTOCOL_ICON.ssh} />
                  </button>
                </span>
              </div>
            </div>
          </form>
        </Panel>
      </div>

      <Panel
        className="grow home-favorites"
        icon="clock"
        title="连接记录"
        desc="最近连接过的设备，点击星标可加入「我的设备 → 我的收藏」。"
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
              title="还没有连接记录"
              desc="发起远程控制、RDP 或 SSH 连接后，设备会自动记录在这里。"
            />
          </div>
        ) : (
          <div className="fav-scroll">
            <div className="cards tight">
              {recentConnections.map((rec) => {
                const matched = matchVaultEntry(vaultEntries, rec);
                const isFav = Boolean(matched?.favorite);
                const displayAlias = matched?.alias || rec.alias;
                return (
                  <div
                    key={rec.id}
                    role="button"
                    tabIndex={0}
                    className="card fav-card"
                    title={t('home.favorites.connectTo', { name: displayAlias })}
                    onClick={() => connectRecord(rec)}
                    onKeyDown={(ev) => {
                      if (ev.key === 'Enter' || ev.key === ' ') {
                        ev.preventDefault();
                        connectRecord(rec);
                      }
                    }}
                  >
                    <span className="ico" aria-hidden="true">
                      <Icon name={PROTOCOL_ICON[rec.protocol]} />
                    </span>
                    <span className="meta">
                      <b>{displayAlias}</b>
                      <span className="mono">
                        {rec.protocol === 'desk'
                          ? formatDeviceId(rec.target)
                          : `${rec.username ? `${rec.username}@` : ''}${rec.target}:${rec.port}`}
                      </span>
                    </span>

                    <div className="fav-corner fav-top-right">
                      <button
                        type="button"
                        className={`iconbtn sm${isFav ? ' on' : ''}`}
                        aria-pressed={isFav}
                        title={isFav ? '取消收藏' : '收藏到设备页'}
                        aria-label={isFav ? '取消收藏' : '收藏到设备页'}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          void toggleFavoriteRecord(rec);
                        }}
                      >
                        <Icon name="star" />
                      </button>
                      <button
                        type="button"
                        className="iconbtn sm"
                        title="重命名"
                        aria-label={`重命名 ${displayAlias}`}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          startRename(rec, displayAlias);
                        }}
                      >
                        <Icon name="pencil" />
                      </button>
                      <button
                        type="button"
                        className="iconbtn sm danger"
                        title="移除记录"
                        aria-label={`移除记录 ${displayAlias}`}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          removeRecord(rec, displayAlias);
                        }}
                      >
                        <Icon name="trash" />
                      </button>
                    </div>

                    <div className="fav-corner fav-bottom-right">
                      <button
                        type="button"
                        className="iconbtn sm fav-proto-primary"
                        title="OmniDesk 远程控制（右键选择直连/中转）"
                        aria-label={`OmniDesk 连接 ${displayAlias}`}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          connectRecord(rec, 'desk');
                        }}
                        onContextMenu={(ev) =>
                          openRouteContextMenu(ev, true, (m) => connectRecord(rec, 'desk', m))
                        }
                      >
                        <Icon name={PROTOCOL_ICON.desk} />
                      </button>
                      <button
                        type="button"
                        className="iconbtn sm"
                        title="RDP 远程桌面（右键选择直连/中转）"
                        aria-label={`RDP 连接 ${displayAlias}`}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          connectRecord(rec, 'rdp');
                        }}
                        onContextMenu={(ev) =>
                          openRouteContextMenu(ev, true, (m) => connectRecord(rec, 'rdp', m))
                        }
                      >
                        <Icon name={PROTOCOL_ICON.rdp} />
                      </button>
                      <button
                        type="button"
                        className="iconbtn sm"
                        title="SSH 终端（右键选择直连/中转）"
                        aria-label={`SSH 连接 ${displayAlias}`}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          connectRecord(rec, 'ssh');
                        }}
                        onContextMenu={(ev) =>
                          openRouteContextMenu(ev, true, (m) => connectRecord(rec, 'ssh', m))
                        }
                      >
                        <Icon name={PROTOCOL_ICON.ssh} />
                      </button>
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
          title={hasFixedCode ? '修改固定验证码' : '设置固定验证码'}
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
                {fixedSaving ? '保存中…' : t('common.save')}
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
              启用固定验证码后，可随时使用该密码无人值守连接本机（至少 6 位字符）。
            </p>
            <Field label="固定验证码">
              <PasswordInput
                value={fixedInput}
                onChange={setFixedInput}
                label="固定验证码"
                toggleLabel={t('common.show')}
                autoFocus
              />
            </Field>
            <Field label="确认固定验证码">
              <PasswordInput
                value={fixedConfirm}
                onChange={setFixedConfirm}
                label="确认固定验证码"
                toggleLabel={t('common.show')}
                onEnter={() => void saveFixedCode()}
              />
            </Field>
          </form>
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
