import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { SettingGroup, SettingRow } from '../../components/layout';
import { api, type CaptureAccess } from '../../lib/api';
import { useApp } from '../../store/app';

/** What the system allows the host, asked again now and then. `null` until it is known. */
function useCaptureAccess(): [CaptureAccess | null, () => void] {
  const [access, setAccess] = useState<CaptureAccess | null>(null);
  const refresh = useCallback(() => {
    void api
      .hostCaptureAccess()
      .then((next) => {
        if (next) setAccess(next);
      })
      .catch(() => {});
  }, []);
  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, 4000);
    return () => window.clearInterval(timer);
  }, [refresh]);
  return [access, refresh];
}

function isComplete(access: CaptureAccess): boolean {
  return access.kind === 'none' || (access.screen && access.control && !access.problem);
}

/** Tells on the home page that this computer cannot be shown or controlled yet. */
export function CapturePermissionNotice() {
  const { t } = useTranslation();
  const [access] = useCaptureAccess();
  const openSettings = useApp((s) => s.setSettingsTab);
  if (!access || isComplete(access)) return null;
  return (
    <div className="notice">
      <Icon name="shield" />
      <span>
        {t('settings.capture.notice')}{' '}
        <button type="button" className="btn sm" onClick={() => openSettings('security')}>
          {t('settings.capture.open')}
        </button>
      </span>
    </div>
  );
}

/** The permissions macOS and Wayland desktops ask for. Shows nothing once all are given. */
export function CapturePermissions() {
  const { t } = useTranslation();
  const notify = useApp((s) => s.notify);
  const [access, refresh] = useCaptureAccess();
  const [asked, setAsked] = useState(false);
  if (!access || isComplete(access)) return null;

  const run = (action: Promise<unknown>) =>
    void action
      .catch((err: unknown) => notify(err instanceof Error ? err.message : String(err), 'error'))
      .finally(refresh);

  if (access.kind === 'macos') {
    const ask = (screen: boolean) => {
      setAsked(true);
      // The first request puts OmniDesk on the list, the settings page is where it is turned on.
      run(api.requestHostCaptureAccess().then(() => api.openPermissionSettings(screen)));
    };
    return (
      <SettingGroup title={t('settings.capture.title')}>
        {!access.screen && (
          <SettingRow title={t('settings.capture.macScreen')} desc={t('settings.capture.macScreenDesc')}>
            <button type="button" className="btn" onClick={() => ask(true)}>
              {t('settings.capture.allow')}
            </button>
          </SettingRow>
        )}
        {!access.control && (
          <SettingRow title={t('settings.capture.macControl')} desc={t('settings.capture.macControlDesc')}>
            <button type="button" className="btn" onClick={() => ask(false)}>
              {t('settings.capture.allow')}
            </button>
          </SettingRow>
        )}
        {asked && (
          <SettingRow title={t('settings.capture.restart')} desc={t('settings.capture.restartDesc')}>
            <button type="button" className="btn" onClick={() => run(api.restartHost())}>
              {t('settings.capture.restartNow')}
            </button>
          </SettingRow>
        )}
      </SettingGroup>
    );
  }

  return (
    <SettingGroup title={t('settings.capture.title')}>
      {access.problem === 'GSTREAMER_MISSING' ? (
        <SettingRow
          title={t('settings.capture.tools')}
          desc={t('settings.capture.toolsDesc', {
            packages: 'gstreamer1.0-tools gstreamer1.0-pipewire gstreamer1.0-plugins-base',
          })}
        />
      ) : (
        <SettingRow
          title={t(
            access.screen && !access.control
              ? 'settings.capture.portalControl'
              : 'settings.capture.portalScreen',
          )}
          desc={t(
            access.problem === 'ASKS_EVERY_TIME'
              ? 'settings.capture.asksEveryTime'
              : 'settings.capture.portalDesc',
          )}
        >
          {!(access.screen && access.control) && access.problem !== 'ASKS_EVERY_TIME' && (
            <button
              type="button"
              className="btn"
              onClick={() => run(api.requestHostCaptureAccess())}
            >
              {t('settings.capture.allow')}
            </button>
          )}
        </SettingRow>
      )}
    </SettingGroup>
  );
}
