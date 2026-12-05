import { formatDeviceId, type ConnectionMode } from '@omnidesk/ui-shared';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { EmptyState, Panel, Pill } from '../../components/layout';
import { Select } from '../../components/ui';
import { api, type VaultEntry } from '../../lib/api';
import { useApp } from '../../store/app';
import { PROTOCOL_ICON } from '../devices/protocol';

export function HomeView() {
  const { t } = useTranslation();
  const deviceId = useApp((s) => s.deviceId);
  const oneTimeCode = useApp((s) => s.oneTimeCode);
  const security = useApp((s) => s.settings.security);
  const mode = useApp((s) => s.settings.network.connectionMode);
  const saveSettings = useApp((s) => s.saveSettings);
  const rotateCode = useApp((s) => s.rotateCode);
  const connectTo = useApp((s) => s.connectTo);
  const setSection = useApp((s) => s.setSection);
  const notify = useApp((s) => s.notify);
  const [target, setTarget] = useState('');
  const [accessCode, setAccessCode] = useState('');
  const [revealCode, setRevealCode] = useState(false);
  const [favorites, setFavorites] = useState<VaultEntry[]>([]);

  useEffect(() => {
    void api
      .listVaultEntries()
      .then((list) => setFavorites(list.filter((e) => e.favorite).slice(0, 6)));
  }, []);

  const copy = (text: string) => {
    void navigator.clipboard?.writeText(text);
    notify(t('common.copied'), 'success');
  };

  const connect = () => {
    if (!target.trim()) return;
    void connectTo(target, accessCode.trim() || undefined);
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
              connect();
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
              <button type="submit" className="btn primary" disabled={!target.trim()}>
                <Icon name="play" />
                <span>{t('home.remote.connect')}</span>
              </button>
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
              <button
                key={e.id}
                type="button"
                className="card"
                title={t('home.favorites.connectTo', { name: e.alias })}
                onClick={() =>
                  void connectTo(
                    e.protocol === 'ssh'
                      ? `ssh://${e.username ? `${e.username}@` : ''}${e.target}:${e.port}`
                      : e.protocol === 'rdp'
                        ? `rdp://${e.username ? `${e.username}@` : ''}${e.target}:${e.port}`
                        : e.target,
                  )
                }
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
              </button>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
