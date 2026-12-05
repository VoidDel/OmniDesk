import { formatDeviceId, type ConnectionMode, type Density, type ThemeMode } from '@omnidesk/ui-shared';
import { builtinThemes, summarize, type ThemeSummary } from 'omni-ui';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Logo } from '../../components/Icon';
import { EmptyState, ListRow, Pill, SettingGroup, SettingRow } from '../../components/layout';
import { Segmented, Select, Switch } from '../../components/ui';
import { LANGUAGE_NAMES, SUPPORTED, systemLang } from '../../i18n';
import { api, type AuditEvent } from '../../lib/api';
import { useApp } from '../../store/app';

const ALL_THEMES = builtinThemes.map((th) => summarize(th, true));

export function SettingsView() {
  const tab = useApp((s) => s.settingsTab);
  const { t } = useTranslation();
  return (
    <div className="settings">
      <div className="set-body">
        <h2>{t(`shell.settingsTabs.${tab}`)}</h2>
        {tab === 'appearance' ? (
          <AppearanceSettings />
        ) : tab === 'network' ? (
          <NetworkSettings />
        ) : tab === 'security' ? (
          <SecuritySettings />
        ) : tab === 'about' ? (
          <About />
        ) : (
          <GeneralSettings />
        )}
      </div>
    </div>
  );
}

function GeneralSettings() {
  const { t } = useTranslation();
  const settings = useApp((s) => s.settings);
  const save = useApp((s) => s.saveSettings);
  return (
    <>
      <SettingGroup>
        <SettingRow title={t('settings.general.language')} desc={t('settings.general.languageDesc')}>
          <Select
            label={t('settings.general.language')}
            value={settings.language || 'auto'}
            onChange={(v) => void save((s) => (s.language = v))}
            options={[
              ['auto', t('shell.languageAuto', { name: LANGUAGE_NAMES[systemLang()] })],
              ...SUPPORTED.map((l): [string, string] => [l, LANGUAGE_NAMES[l]]),
            ]}
          />
        </SettingRow>
        <SettingRow title={t('settings.general.closeToTray')} desc={t('settings.general.closeToTrayDesc')}>
          <Switch
            label={t('settings.general.closeToTray')}
            checked={settings.closeToTray}
            onChange={(v) => void save((s) => (s.closeToTray = v))}
          />
        </SettingRow>
      </SettingGroup>
      <SettingGroup title={t('settings.general.connection')}>
        <SettingRow title={t('settings.general.mode')} desc={t('settings.general.modeDesc')}>
          <Select<ConnectionMode>
            label={t('settings.general.mode')}
            value={settings.network.connectionMode}
            onChange={(v) => void save((s) => (s.network.connectionMode = v))}
            options={[
              ['auto', t('connect.mode.auto')],
              ['force_direct', t('connect.mode.forceDirect')],
              ['peer_relay', t('connect.mode.peerRelay')],
            ]}
          />
        </SettingRow>
      </SettingGroup>
    </>
  );
}

function ThemeCard({ th, active, onPick }: { th: ThemeSummary; active: boolean; onPick: () => void }) {
  const {
    i18n: { language },
  } = useTranslation();
  const c = th.colors;
  return (
    <button type="button" className="tcard" aria-pressed={active} onClick={onPick}>
      <div className="prev" style={{ background: c['bg.canvas'] }} aria-hidden="true">
        <div className="ps" style={{ background: c['bg.sidebar'] }}>
          <i style={{ background: c.accent, width: '80%' }} />
          <i style={{ background: c['fg.secondary'], width: '65%' }} />
          <i style={{ background: c['fg.secondary'], width: '72%' }} />
        </div>
        <div className="pm">
          <i style={{ background: c['fg.primary'], width: '55%' }} />
          <i style={{ background: c['border.default'], width: '90%' }} />
          <i style={{ background: c['border.default'], width: '75%' }} />
          <i style={{ background: c.accent, width: '32%' }} />
        </div>
      </div>
      <div className="tn">
        <span>{th.name[language] ?? th.name['en-US']}</span>
        {th.highContrast && <small>HC</small>}
      </div>
    </button>
  );
}

function AppearanceSettings() {
  const { t } = useTranslation();
  const appearance = useApp((s) => s.settings.appearance);
  const save = useApp((s) => s.saveSettings);
  const light = ALL_THEMES.filter((x) => x.appearance === 'light');
  const dark = ALL_THEMES.filter((x) => x.appearance === 'dark');
  return (
    <>
      <SettingGroup>
        <SettingRow title={t('settings.appearance.mode')}>
          <Segmented<ThemeMode>
            label={t('settings.appearance.mode')}
            value={appearance.mode}
            onChange={(m) => void save((s) => (s.appearance.mode = m))}
            options={[
              ['light', t('shell.theme.light')],
              ['dark', t('shell.theme.dark')],
              ['system', t('shell.theme.system')],
            ]}
          />
        </SettingRow>
        <SettingRow title={t('settings.appearance.lightTheme')} col>
          <div className="themes">
            {light.map((th) => (
              <ThemeCard
                key={th.id}
                th={th}
                active={appearance.lightTheme === th.id}
                onPick={() => void save((s) => (s.appearance.lightTheme = th.id))}
              />
            ))}
          </div>
        </SettingRow>
        <SettingRow title={t('settings.appearance.darkTheme')} col>
          <div className="themes">
            {dark.map((th) => (
              <ThemeCard
                key={th.id}
                th={th}
                active={appearance.darkTheme === th.id}
                onPick={() => void save((s) => (s.appearance.darkTheme = th.id))}
              />
            ))}
          </div>
        </SettingRow>
      </SettingGroup>
      <SettingGroup>
        <SettingRow title={t('settings.appearance.density')} desc={t('settings.appearance.densityDesc')}>
          <Segmented<Density>
            label={t('settings.appearance.density')}
            value={appearance.density}
            onChange={(d) => void save((s) => (s.appearance.density = d))}
            options={[
              ['compact', t('settings.appearance.compact')],
              ['comfortable', t('settings.appearance.comfortable')],
              ['spacious', t('settings.appearance.spacious')],
            ]}
          />
        </SettingRow>
        <SettingRow title={t('settings.appearance.material')} desc={t('settings.appearance.materialDesc')}>
          <Switch
            label={t('settings.appearance.material')}
            checked={appearance.material}
            onChange={(v) => void save((s) => (s.appearance.material = v))}
          />
        </SettingRow>
      </SettingGroup>
    </>
  );
}

function NetworkSettings() {
  const { t } = useTranslation();
  const network = useApp((s) => s.settings.network);
  const save = useApp((s) => s.saveSettings);
  const setSection = useApp((s) => s.setSection);
  const notify = useApp((s) => s.notify);
  const [servers, setServers] = useState(network.bootstrapServers.join(', '));

  const applyServers = () => {
    const parsed = servers
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsed.length === 0) return;
    void save((s) => (s.network.bootstrapServers = parsed));
    notify(t('settings.network.serversSaved'), 'success');
  };

  return (
    <>
      <SettingGroup title={t('settings.network.servers')}>
        <SettingRow title={t('settings.network.bootstrap')} desc={t('settings.network.bootstrapDesc')} col>
          <div className="inline-field grow-input">
            <input
              className="inp mono"
              value={servers}
              onChange={(e) => setServers(e.target.value)}
              placeholder="203.0.113.10:36580"
              spellCheck={false}
              aria-label={t('settings.network.bootstrap')}
            />
            <button type="button" className="btn outline" onClick={applyServers}>
              {t('common.save')}
            </button>
          </div>
        </SettingRow>
        <SettingRow title={t('settings.network.private')} desc={t('settings.network.privateDesc')}>
          <button type="button" className="btn outline" onClick={() => setSection('network')}>
            {t('settings.network.manage')}
          </button>
        </SettingRow>
      </SettingGroup>
      <SettingGroup title={t('settings.network.traversal')}>
        <SettingRow title={t('settings.network.ipv6')} desc={t('settings.network.ipv6Desc')}>
          <Switch
            label={t('settings.network.ipv6')}
            checked={network.enableIpv6}
            onChange={(v) => void save((s) => (s.network.enableIpv6 = v))}
          />
        </SettingRow>
        <SettingRow title={t('settings.network.upnp')} desc={t('settings.network.upnpDesc')}>
          <Switch
            label={t('settings.network.upnp')}
            checked={network.enableUpnp}
            onChange={(v) => void save((s) => (s.network.enableUpnp = v))}
          />
        </SettingRow>
        <SettingRow title={t('settings.network.assist')} desc={t('settings.network.assistDesc')}>
          <Switch
            label={t('settings.network.assist')}
            checked={network.peerRelayAssist}
            onChange={(v) => void save((s) => (s.network.peerRelayAssist = v))}
          />
        </SettingRow>
        {network.peerRelayAssist && (
          <SettingRow title={t('settings.network.assistLimit')} desc={t('settings.network.assistLimitDesc')}>
            <Select
              label={t('settings.network.assistLimit')}
              value={String(network.maxPeerRelayMbps)}
              onChange={(v) => void save((s) => (s.network.maxPeerRelayMbps = Number(v)))}
              options={['2', '4', '8', '16', '32'].map((v): [string, string] => [v, `${v} Mbps`])}
            />
          </SettingRow>
        )}
      </SettingGroup>
    </>
  );
}

function SecuritySettings() {
  const { t } = useTranslation();
  const security = useApp((s) => s.settings.security);
  const save = useApp((s) => s.saveSettings);
  const [events, setEvents] = useState<AuditEvent[]>([]);

  useEffect(() => {
    void api.listAuditEvents().then(setEvents);
  }, []);

  const toneOf = (kind: string) =>
    kind.includes('reject') || kind.includes('fail') ? 'danger' : kind.includes('privacy') ? 'warn' : 'accent';

  return (
    <>
      <SettingGroup title={t('settings.security.access')}>
        <SettingRow
          title="允许本机被远程控制"
          desc="关闭后，任何设备（包括同一账户下的设备）均无法远程控制本机。"
        >
          <Switch
            label="允许本机被远程控制"
            checked={security.allowIncomingControl}
            onChange={(v) => void save((s) => (s.security.allowIncomingControl = v))}
          />
        </SettingRow>
        <SettingRow
          title="同账户设备免密直连"
          desc="默认开启。同一 OmniDesk 账户下的设备可直接连接本机，无需输入验证码；关闭后同账户也需输入验证码。"
        >
          <Switch
            label="同账户设备免密直连"
            checked={security.allowSameAccountDirect}
            disabled={!security.allowIncomingControl}
            onChange={(v) => void save((s) => (s.security.allowSameAccountDirect = v))}
          />
        </SettingRow>
        <SettingRow title={t('settings.security.unattended')} desc={t('settings.security.unattendedDesc')}>
          <Switch
            label={t('settings.security.unattended')}
            checked={security.unattendedEnabled}
            disabled={!security.allowIncomingControl}
            onChange={(v) => void save((s) => (s.security.unattendedEnabled = v))}
          />
        </SettingRow>
        <SettingRow title={t('settings.security.require2fa')} desc={t('settings.security.require2faDesc')}>
          <Switch
            label={t('settings.security.require2fa')}
            checked={security.require2fa}
            onChange={(v) => void save((s) => (s.security.require2fa = v))}
          />
        </SettingRow>
        <SettingRow title={t('settings.security.autoLock')} desc={t('settings.security.autoLockDesc')}>
          <Switch
            label={t('settings.security.autoLock')}
            checked={security.autoLockOnDisconnect}
            onChange={(v) => void save((s) => (s.security.autoLockOnDisconnect = v))}
          />
        </SettingRow>
        <SettingRow title={t('settings.security.privacy')} desc={t('settings.security.privacyDesc')}>
          <Switch
            label={t('settings.security.privacy')}
            checked={security.privacyModePreferred}
            onChange={(v) => void save((s) => (s.security.privacyModePreferred = v))}
          />
        </SettingRow>
      </SettingGroup>

      <SettingGroup title={t('settings.security.permissions')}>
        <SettingRow title={t('settings.security.allowInput')} desc={t('settings.security.allowInputDesc')}>
          <Switch
            label={t('settings.security.allowInput')}
            checked={security.allowRemoteInput}
            onChange={(v) => void save((s) => (s.security.allowRemoteInput = v))}
          />
        </SettingRow>
        <SettingRow title={t('settings.security.allowClipboard')} desc={t('settings.security.allowClipboardDesc')}>
          <Switch
            label={t('settings.security.allowClipboard')}
            checked={security.allowClipboardSync}
            onChange={(v) => void save((s) => (s.security.allowClipboardSync = v))}
          />
        </SettingRow>
        <SettingRow title={t('settings.security.allowFiles')} desc={t('settings.security.allowFilesDesc')}>
          <Switch
            label={t('settings.security.allowFiles')}
            checked={security.allowFileTransfer}
            onChange={(v) => void save((s) => (s.security.allowFileTransfer = v))}
          />
        </SettingRow>
      </SettingGroup>

      <SettingGroup title={t('settings.security.audit')}>
        {events.length === 0 ? (
          <EmptyState icon="history" title={t('settings.security.auditEmpty')} />
        ) : (
          <div className="list audit">
            {events.map((ev) => (
              <ListRow
                key={ev.seq}
                icon="history"
                tone={toneOf(ev.kind)}
                title={t(`audit.kind.${ev.kind}`, { defaultValue: ev.kind.replaceAll('_', ' ') })}
                sub={ev.summary}
                meta={
                  <>
                    <span className="mono">{formatDeviceId(ev.peerId).slice(0, 14)}</span>
                    <Pill tone="muted" dot={false}>
                      {new Date(ev.timestampMs).toLocaleString()}
                    </Pill>
                  </>
                }
              />
            ))}
          </div>
        )}
      </SettingGroup>
    </>
  );
}

function About() {
  const { t } = useTranslation();
  const version = useApp((s) => s.version);
  const deviceId = useApp((s) => s.deviceId);
  const platform = useApp((s) => s.platform);
  return (
    <>
      <div className="set-group">
        <div className="set-row">
          <div className="about-hd">
            <Logo size={48} />
            <div className="lab">
              <h2>OmniDesk</h2>
              <small>{t('settings.about.tagline')}</small>
            </div>
          </div>
          <Pill tone="accent" dot={false}>
            v{version}
          </Pill>
        </div>
        <SettingRow title={t('settings.about.deviceId')}>
          <span className="mono">{formatDeviceId(deviceId)}</span>
        </SettingRow>
        <SettingRow title={t('settings.about.platform')}>
          <span>{t(`settings.about.platforms.${platform}`)}</span>
        </SettingRow>
        <SettingRow title={t('settings.about.license')}>
          <span>MIT</span>
        </SettingRow>
      </div>
      <p className="hint">{t('settings.about.family')}</p>
    </>
  );
}
