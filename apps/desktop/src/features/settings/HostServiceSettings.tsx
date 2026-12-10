import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { SettingGroup, SettingRow } from '../../components/layout';
import { Switch } from '../../components/ui';
import { api, type DeviceRegistration, type HostServiceStatus } from '../../lib/api';
import { hostErrorText } from '../../lib/hostError';
import { useApp } from '../../store/app';

/** Unattended access through the system service. Shows nothing where there is none. */
export function HostServiceSettings() {
  const { t } = useTranslation();
  const notify = useApp((s) => s.notify);
  const accountUser = useApp((s) => s.accountUser);
  // Windows, macOS and Linux differ in what the service can do.
  const context = useApp((s) => s.platform);
  const registerHostService = useApp((s) => s.registerHostService);
  const [status, setStatus] = useState<HostServiceStatus | null>(null);
  const [hasFixedCode, setHasFixedCode] = useState(true);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    const next = await api.hostServiceStatus();
    setStatus(next);
    if (next.state !== 'running') return;
    const host = await api.getControlledMonitorSnapshot();
    if (host.daemonConnected) setHasFixedCode(Boolean(host.hasPermanentPassword));
    // The service may be another device than this app's own host was.
    if (host.deviceId) useApp.setState({ deviceId: host.deviceId });
  }, []);

  useEffect(() => {
    const tick = () => void refresh().catch(() => {});
    tick();
    const timer = window.setInterval(tick, 3000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  if (!status || status.state === 'unsupported') return null;

  const run = async (
    action: () => Promise<DeviceRegistration | null | void>,
    done?: string,
  ): Promise<void> => {
    setBusy(true);
    try {
      const registration = await action();
      if (registration) {
        await registerHostService(registration).catch((err: unknown) =>
          notify(
            t('settings.service.errors.registerFailed', { reason: hostErrorText(err) }),
            'warn',
          ),
        );
      }
      if (done) notify(done, 'success');
    } catch (err) {
      notify(hostErrorText(err), 'error');
    } finally {
      await refresh().catch(() => {});
      setBusy(false);
    }
  };

  const installed = status.state !== 'off';
  const running = status.state === 'running';
  const ownAccount = accountUser ? accountUser.displayName || accountUser.username : null;
  const install = () => run(() => api.enableHostService(), t('settings.service.enabled'));

  return (
    <SettingGroup title={t('settings.service.title')}>
      <SettingRow
        title={t('settings.service.enable')}
        desc={
          busy
            ? t('settings.service.working')
            : t(installed ? 'settings.service.onDesc' : 'settings.service.enableDesc', { context })
        }
      >
        <Switch
          label={t('settings.service.enable')}
          checked={installed}
          disabled={busy}
          onChange={(on) =>
            void (on
              ? install()
              : run(() => api.disableHostService(), t('settings.service.disabled', { context })))
          }
        />
      </SettingRow>
      {(status.state === 'stopped' || status.outdated) && (
        <SettingRow title={t(running ? 'settings.service.outdated' : 'settings.service.stopped')}>
          <button type="button" className="btn" disabled={busy} onClick={() => void install()}>
            {t(running ? 'settings.service.update' : 'settings.service.start')}
          </button>
        </SettingRow>
      )}
      {running && (
        <SettingRow
          title={t('settings.service.account')}
          desc={
            <>
              {status.account
                ? t('settings.service.accountBound', { name: status.account })
                : t('settings.service.accountNone')}{' '}
              {!status.account && !ownAccount && t('settings.service.signInFirst')}
            </>
          }
        >
          {ownAccount && status.account !== ownAccount && (
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => void run(() => api.bindHostService(true))}
            >
              {t('settings.service.bind')}
            </button>
          )}
          {status.account && (
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => void run(() => api.bindHostService(false))}
            >
              {t('settings.service.unbind')}
            </button>
          )}
        </SettingRow>
      )}
      {running && !status.account && !hasFixedCode && (
        <p className="hint">{t('settings.service.noPassword')}</p>
      )}
    </SettingGroup>
  );
}
