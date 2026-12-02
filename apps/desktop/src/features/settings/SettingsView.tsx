import type { Density, ThemeMode } from '@omnidesk/ui-shared';
import { builtinThemes, summarize } from 'omni-ui';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Segmented, Select, Switch } from '../../components/ui';
import { useApp } from '../../store/app';

const ALL_THEMES = builtinThemes.map((th) => summarize(th, true));

export function SettingsView() {
  const {
    t,
    i18n: { language },
  } = useTranslation();
  const tab = useApp((s) => s.settingsTab);
  const settings = useApp((s) => s.settings);
  const save = useApp((s) => s.saveSettings);
  const setSection = useApp((s) => s.setSection);
  const notify = useApp((s) => s.notify);
  const [bootstrapText, setBootstrapText] = useState(
    settings.network.bootstrapServers.join(', '),
  );

  if (tab === 'appearance') {
    const lightThemes = ALL_THEMES.filter((x) => x.appearance === 'light');
    const darkThemes = ALL_THEMES.filter((x) => x.appearance === 'dark');
    return (
      <div className="desk-settings">
        <h2>{t('shell.settingsTabs.appearance')}</h2>
        <div className="desk-setting-row">
          <span>{t('shell.theme.title')}</span>
          <Segmented<ThemeMode>
            label={t('shell.theme.title')}
            value={settings.appearance.mode}
            onChange={(m) => void save((s) => (s.appearance.mode = m))}
            options={[
              ['light', t('shell.theme.light')],
              ['dark', t('shell.theme.dark')],
              ['system', t('shell.theme.system')],
            ]}
          />
        </div>
        <div className="desk-setting-row">
          <span>Light Theme</span>
          <Select
            label="Light Theme"
            value={settings.appearance.lightTheme}
            onChange={(v) => void save((s) => (s.appearance.lightTheme = v))}
            options={lightThemes.map((th): [string, string] => [
              th.id,
              th.name[language] ?? th.name['en-US'],
            ])}
          />
        </div>
        <div className="desk-setting-row">
          <span>Dark Theme</span>
          <Select
            label="Dark Theme"
            value={settings.appearance.darkTheme}
            onChange={(v) => void save((s) => (s.appearance.darkTheme = v))}
            options={darkThemes.map((th): [string, string] => [
              th.id,
              th.name[language] ?? th.name['en-US'],
            ])}
          />
        </div>
        <div className="desk-setting-row">
          <span>Density</span>
          <Segmented<Density>
            label="Density"
            value={settings.appearance.density}
            onChange={(d) => void save((s) => (s.appearance.density = d))}
            options={[
              ['compact', 'Compact'],
              ['comfortable', 'Comfortable'],
              ['spacious', 'Spacious'],
            ]}
          />
        </div>
        <div className="desk-setting-row">
          <span>Window Material (Mica / Vibrancy)</span>
          <Switch
            label="Window Material"
            checked={settings.appearance.material}
            onChange={(v) => void save((s) => (s.appearance.material = v))}
          />
        </div>
      </div>
    );
  }

  if (tab === 'network') {
    const applyBootstrapList = () => {
      const parsed = bootstrapText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (parsed.length === 0) return;
      void save((s) => {
        s.network.bootstrapServers = parsed;
      });
      notify('Saved bootstrap signaling & relay server endpoints', 'success');
    };

    return (
      <div className="desk-settings">
        <h2>{t('shell.settingsTabs.network')}</h2>
        <div className="desk-setting-row">
          <span>Account-Bound Private Relay Servers (--owner-id)</span>
          <button type="button" className="btn primary" onClick={() => setSection('servers')}>
            <span>Manage Account & Relay Servers</span>
          </button>
        </div>
        <div className="desk-setting-row" style={{ gap: 8 }}>
          <span>Bootstrap Server Endpoints</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <input
              className="inp"
              value={bootstrapText}
              onChange={(e) => setBootstrapText(e.target.value)}
              placeholder="203.0.113.10:21116, 127.0.0.1:21116"
              style={{ width: 260 }}
            />
            <button type="button" className="btn" onClick={applyBootstrapList}>
              <span>{t('common.save')}</span>
            </button>
          </div>
        </div>
        <div className="desk-setting-row">
          <span>Dual-Stack IPv6 Direct Hole Punching</span>
          <Switch
            label="Dual-Stack IPv6 Direct Hole Punching"
            checked={settings.network.enableIpv6}
            onChange={(v) => void save((s) => (s.network.enableIpv6 = v))}
          />
        </div>
        <div className="desk-setting-row">
          <span>UPnP / NAT-PMP / PCP Port Mapping</span>
          <Switch
            label="UPnP / NAT-PMP / PCP Port Mapping"
            checked={settings.network.enableUpnp}
            onChange={(v) => void save((s) => (s.network.enableUpnp = v))}
          />
        </div>
        <div className="desk-setting-row">
          <span>Contribute Idle Blind PeerRelay Bandwidth (E2EE)</span>
          <Switch
            label="Contribute Idle Blind PeerRelay Bandwidth"
            checked={settings.network.peerRelayAssist}
            onChange={(v) => void save((s) => (s.network.peerRelayAssist = v))}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="desk-settings">
      <h2>{t(`shell.settingsTabs.${tab}`)}</h2>
      <div className="desk-setting-row">
        <span>Unattended Background Service</span>
        <Switch
          label="Unattended Background Service"
          checked={settings.security.unattendedEnabled}
          onChange={(v) => void save((s) => (s.security.unattendedEnabled = v))}
        />
      </div>
      <div className="desk-setting-row">
        <span>Auto-Lock Host Screen on Session Disconnect</span>
        <Switch
          label="Auto-Lock Host Screen on Session Disconnect"
          checked={settings.security.autoLockOnDisconnect}
          onChange={(v) => void save((s) => (s.security.autoLockOnDisconnect = v))}
        />
      </div>
      <div className="desk-setting-row">
        <span>Enable Controlled Privacy Screen Shield by Default</span>
        <Switch
          label="Enable Controlled Privacy Screen Shield by Default"
          checked={settings.security.privacyModePreferred}
          onChange={(v) => void save((s) => (s.security.privacyModePreferred = v))}
        />
      </div>
    </div>
  );
}
