import type { Settings } from '@omnidesk/ui-shared';
import { invoke, isTauri } from '@tauri-apps/api/core';
import type { Platform } from 'omni-ui';

export interface BootstrapPayload {
  version: string;
  platform: Platform;
  deviceId: string;
  oneTimeCode: string;
  materialSupported: boolean;
  systemAccent: string | null;
  settings: Settings;
}

const FALLBACK_SETTINGS: Settings = {
  schemaVersion: 1,
  language: 'auto',
  closeToTray: true,
  appearance: {
    mode: 'system',
    lightTheme: 'aurora',
    darkTheme: 'midnight',
    accent: 'theme',
    density: 'comfortable',
    material: true,
    materialKind: 'mica',
  },
  network: {
    connectionMode: 'auto',
    bootstrapServers: ['127.0.0.1:21116'],
    enableIpv6: true,
    enableUpnp: true,
    peerRelayAssist: false,
    maxPeerRelayMbps: 4,
  },
  security: {
    unattendedEnabled: true,
    autoLockOnDisconnect: false,
    privacyModePreferred: false,
    require2fa: false,
  },
};

export const api = {
  async bootstrap(): Promise<BootstrapPayload> {
    if (!isTauri()) {
      return {
        version: __APP_VERSION__,
        platform: 'linux',
        deviceId: '829401552',
        oneTimeCode: 'a9K3m8',
        materialSupported: false,
        systemAccent: null,
        settings: structuredClone(FALLBACK_SETTINGS),
      };
    }
    return invoke<BootstrapPayload>('bootstrap');
  },

  async saveSettings(settings: Settings): Promise<Settings> {
    if (!isTauri()) return settings;
    return invoke<Settings>('save_settings', { settings });
  },

  async rotateOneTimeCode(): Promise<string> {
    if (!isTauri()) {
      return Math.random().toString(36).slice(2, 8);
    }
    return invoke<string>('rotate_one_time_code');
  },
};
