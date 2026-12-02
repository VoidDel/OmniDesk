import type { Settings } from '@omnidesk/ui-shared';
import { invoke, isTauri } from '@tauri-apps/api/core';
import type { Platform } from 'omni-ui';

export type CodecFormat = 'h265' | 'av1' | 'h264' | 'vp9' | 'tilelz4';
export type ChromaSubsampling = 'yuv420' | 'yuv444';
export type KeyboardMode = 'auto' | 'map' | 'translate' | 'legacy';

export interface SessionTelemetry {
  seq: number;
  width: number;
  height: number;
  codec: CodecFormat;
  chroma: ChromaSubsampling;
  targetFps: number;
  targetBitrateKbps: number;
  rttMs: number;
  queuingDelayMs: number;
  dirtyTiles: number;
  encryptedBytes: number;
}

export interface SessionFramePayload {
  rgbaBase64: string;
  telemetry: SessionTelemetry;
}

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

  async openRemoteSession(targetId: string): Promise<string> {
    if (!isTauri()) return `mock-${targetId}`;
    return invoke<string>('open_remote_session', { targetId });
  },

  async pollSessionFrame(sessionId: string): Promise<SessionFramePayload> {
    return invoke<SessionFramePayload>('poll_session_frame', { sessionId });
  },

  async configureSessionMedia(
    sessionId: string,
    codec: CodecFormat,
    chroma: ChromaSubsampling,
    keyboardMode: KeyboardMode,
  ): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('configure_session_media', { sessionId, codec, chroma, keyboardMode });
  },

  async sendSessionPointer(sessionId: string, x: number, y: number): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_pointer', { sessionId, x, y });
  },

  async closeRemoteSession(sessionId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('close_remote_session', { sessionId });
  },
};
