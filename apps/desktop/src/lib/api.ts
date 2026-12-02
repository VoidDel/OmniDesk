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
  privacyActive: boolean;
}

export interface LanPeerRecord {
  deviceId: string;
  hostname: string;
  platform: string;
  addr: string;
  macAddress: string | null;
  lastSeenMs: number;
}

export interface AuditEvent {
  seq: number;
  timestampMs: number;
  kind: string;
  peerId: string;
  summary: string;
}

export interface ChatMessage {
  senderId: string;
  body: string;
  timestampMs: number;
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

  async setSessionPrivacy(sessionId: string, enabled: boolean): Promise<boolean> {
    if (!isTauri()) return enabled;
    return invoke<boolean>('set_session_privacy', { sessionId, enabled });
  },

  async closeRemoteSession(sessionId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('close_remote_session', { sessionId });
  },

  async listLanPeers(): Promise<LanPeerRecord[]> {
    if (!isTauri()) {
      return [
        {
          deviceId: '310482915',
          hostname: 'workstation-render-01',
          platform: 'linux',
          addr: '192.168.1.42:21118',
          macAddress: '00:1A:2B:3C:4D:5E',
          lastSeenMs: Date.now(),
        },
        {
          deviceId: '749201638',
          hostname: 'mac-studio-edit',
          platform: 'mac',
          addr: '192.168.1.68:21118',
          macAddress: 'AC:DE:48:00:11:22',
          lastSeenMs: Date.now(),
        },
      ];
    }
    return invoke<LanPeerRecord[]>('list_lan_peers');
  },

  async sendWakeOnLan(macAddress: string, broadcastAddr: string): Promise<number> {
    if (!isTauri()) return 102;
    return invoke<number>('send_wake_on_lan', { macAddress, broadcastAddr });
  },

  async listAuditEvents(): Promise<AuditEvent[]> {
    if (!isTauri()) {
      return [
        {
          seq: 1,
          timestampMs: Date.now() - 12_000,
          kind: 'session_accepted',
          peerId: '829401552',
          summary: 'Unattended runtime initialized and ready for P2P discovery',
        },
      ];
    }
    return invoke<AuditEvent[]>('list_audit_events');
  },

  async sendSessionChat(sessionId: string, body: string): Promise<ChatMessage[]> {
    if (!isTauri()) {
      return [{ senderId: 'local', body, timestampMs: Date.now() }];
    }
    return invoke<ChatMessage[]>('send_session_chat', { sessionId, body });
  },
};
