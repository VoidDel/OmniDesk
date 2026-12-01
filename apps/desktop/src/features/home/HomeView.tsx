import { formatDeviceId, parseConnectTarget, type ConnectionMode } from '@omnidesk/ui-shared';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { Segmented } from '../../components/ui';
import { useApp } from '../../store/app';

export function HomeView() {
  const { t } = useTranslation();
  const deviceId = useApp((s) => s.deviceId);
  const oneTimeCode = useApp((s) => s.oneTimeCode);
  const mode = useApp((s) => s.settings.network.connectionMode);
  const saveSettings = useApp((s) => s.saveSettings);
  const rotateCode = useApp((s) => s.rotateCode);
  const notify = useApp((s) => s.notify);
  const [target, setTarget] = useState('');
  const [revealCode, setRevealCode] = useState(true);

  const parsed = parseConnectTarget(target);

  const copyInvite = () => {
    const text = `OmniDesk ID: ${formatDeviceId(deviceId)} | Code: ${oneTimeCode}`;
    void navigator.clipboard?.writeText(text);
    notify(t('common.copied'), 'success');
  };

  return (
    <div className="desk-home">
      <div className="desk-cards">
        <section className="desk-card">
          <header className="desk-card-hd">
            <Icon name="shield" />
            <h2>{t('home.thisDesk')}</h2>
          </header>
          <div className="desk-kv">
            <div>
              <span className="desk-k">{t('home.yourId')}</span>
              <div className="desk-id">{formatDeviceId(deviceId)}</div>
            </div>
            <div>
              <span className="desk-k">{t('home.oneTimeCode')}</span>
              <div className="desk-code-row">
                <span className="desk-code">{revealCode ? oneTimeCode : '••••••'}</span>
                <button
                  type="button"
                  className="iconbtn"
                  title="Toggle visibility"
                  onClick={() => setRevealCode((v) => !v)}
                >
                  <Icon name={revealCode ? 'eye' : 'eyeOff'} />
                </button>
                <button
                  type="button"
                  className="iconbtn"
                  title={t('home.rotateCode')}
                  onClick={() => void rotateCode()}
                >
                  <Icon name="refresh" />
                </button>
              </div>
            </div>
          </div>
          <div className="desk-actions">
            <button type="button" className="btn" onClick={copyInvite}>
              <Icon name="copy" />
              <span>{t('home.copyInvite')}</span>
            </button>
          </div>
        </section>

        <section className="desk-card">
          <header className="desk-card-hd">
            <Icon name="bolt" />
            <h2>{t('home.connectRemote')}</h2>
          </header>
          <div className="desk-form">
            <input
              className="inp desk-target-inp"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={t('home.targetPlaceholder')}
              spellCheck={false}
            />
            <div className="desk-mode-row">
              <span className="desk-k">{t('home.mode.label')}</span>
              <Segmented<ConnectionMode>
                label={t('home.mode.label')}
                value={mode}
                onChange={(next) => void saveSettings((s) => (s.network.connectionMode = next))}
                options={[
                  ['auto', t('home.mode.auto')],
                  ['force_direct', t('home.mode.forceDirect')],
                  ['peer_relay', t('home.mode.peerRelay')],
                ]}
              />
            </div>
            <div className="desk-actions">
              <button
                type="button"
                className="btn primary"
                disabled={!parsed.target}
                onClick={() =>
                  notify(`Opening ${parsed.protocol.toUpperCase()} session to ${parsed.target}`)
                }
              >
                <Icon name="play" />
                <span>{t('home.connectNow')}</span>
              </button>
              <button
                type="button"
                className="btn"
                disabled={!parsed.target}
                onClick={() => notify(`Opening file transfer with ${parsed.target}`)}
              >
                <Icon name="folderOpen" />
                <span>{t('home.fileTransfer')}</span>
              </button>
              <button
                type="button"
                className="btn"
                disabled={!parsed.target}
                onClick={() => notify(`Opening terminal session to ${parsed.target}`)}
              >
                <Icon name="terminal" />
                <span>{t('home.openTerminal')}</span>
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
