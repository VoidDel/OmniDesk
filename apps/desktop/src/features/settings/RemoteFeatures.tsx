import type { FeatureAccess } from '@omnidesk/ui-shared';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { SettingRow } from '../../components/layout';
import { Select, Switch } from '../../components/ui';
import { api } from '../../lib/api';
import { useApp } from '../../store/app';

type AccessField = 'terminalAccess' | 'localTunnelAccess' | 'lanTunnelAccess';

/** Files, terminals and port forwarding: each is allowed on its own. */
export function RemoteFeatures() {
  const { t } = useTranslation();
  const security = useApp((s) => s.settings.security);
  const save = useApp((s) => s.saveSettings);

  const accessRow = (field: AccessField, title: string, desc: string) => (
    <SettingRow title={title} desc={desc}>
      <Select<FeatureAccess>
        label={title}
        value={security[field]}
        onChange={(v) => void save((s) => (s.security[field] = v))}
        options={[
          ['off', t('settings.security.accessOff')],
          ['same_account', t('settings.security.accessOwn')],
          ['everyone', t('settings.security.accessEveryone')],
        ]}
      />
    </SettingRow>
  );

  return (
    <>
      <SettingRow title={t('settings.security.allowFileRead')} desc={t('settings.security.allowFileReadDesc')}>
        <Switch
          label={t('settings.security.allowFileRead')}
          checked={security.allowFileRead}
          onChange={(v) => void save((s) => (s.security.allowFileRead = v))}
        />
      </SettingRow>
      <SettingRow title={t('settings.security.allowFileWrite')} desc={t('settings.security.allowFileWriteDesc')}>
        <Switch
          label={t('settings.security.allowFileWrite')}
          checked={security.allowFileWrite}
          onChange={(v) => void save((s) => (s.security.allowFileWrite = v))}
        />
      </SettingRow>
      {accessRow('terminalAccess', t('settings.security.terminal'), t('settings.security.terminalDesc'))}
      {accessRow('localTunnelAccess', t('settings.security.localTunnel'), t('settings.security.localTunnelDesc'))}
      {accessRow('lanTunnelAccess', t('settings.security.lanTunnel'), t('settings.security.lanTunnelDesc'))}
      {security.lanTunnelAccess !== 'off' && <LanTargets saved={security.lanTunnelTargets} />}
    </>
  );
}

function LanTargets({ saved }: { saved: string[] }) {
  const { t } = useTranslation();
  const save = useApp((s) => s.saveSettings);
  const [text, setText] = useState(saved.join(', '));
  const [invalid, setInvalid] = useState<string[]>([]);

  const commit = async () => {
    const targets = [...new Set(text.split(/[\s,，;；]+/).filter(Boolean))];
    const wrong = await api.invalidLanTargets(targets);
    setInvalid(wrong);
    if (wrong.length === 0 && targets.join() !== saved.join()) {
      await save((s) => (s.security.lanTunnelTargets = targets));
    }
  };

  return (
    <SettingRow
      title={t('settings.security.lanTargets')}
      desc={
        invalid.length > 0
          ? t('settings.security.lanTargetsInvalid', { targets: invalid.join(', ') })
          : saved.length === 0
            ? t('settings.security.lanTargetsEmpty')
            : t('settings.security.lanTargetsDesc')
      }
      col
    >
      <div className="grow-input inline-field">
        <input
          className="inp mono"
          value={text}
          aria-label={t('settings.security.lanTargets')}
          aria-invalid={invalid.length > 0}
          placeholder="192.168.1.20:3389, 192.168.1.0/24:22, nas.local:445"
          spellCheck={false}
          onChange={(e) => setText(e.target.value)}
          onBlur={() => void commit()}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void commit();
          }}
        />
      </div>
    </SettingRow>
  );
}
