import type { Settings } from '@omnidesk/ui-shared';
import { invoke, isTauri } from '@tauri-apps/api/core';
import type { Platform } from 'omni-ui';

export type CodecFormat = 'h265' | 'av1' | 'h264' | 'vp9' | 'tilelz4';
export type ChromaSubsampling = 'yuv420' | 'yuv444';
export type KeyboardMode = 'auto' | 'map' | 'translate' | 'legacy';
export type VaultProtocol = 'desk' | 'rdp' | 'ssh';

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

export interface VaultEntry {
  id: string;
  alias: string;
  protocol: VaultProtocol;
  target: string;
  port: number;
  username: string;
  tags: string[];
  favorite: boolean;
}

export interface PtyChunkPayload {
  text: string;
  nextCursor: number;
}

export interface DirectoryEntryInfo {
  name: string;
  path: string;
  isDir: boolean;
  sizeBytes: number;
  modifiedMs: number;
}

export type PacerModeWire =
  | { mode: 'auto_scavenger' }
  | { mode: 'fixed_cap_kbps'; kbps: number }
  | { mode: 'unlimited' };

export interface PacerTelemetryInput {
  estimatedLinkKbps: number;
  videoTargetKbps: number;
  rtQueuingDelayMs: number;
  bulkQueuingDelayMs: number;
  screenInMotion: boolean;
}

export interface PacerSnapshot {
  mode: PacerModeWire;
  allowedBulkKbps: number;
  yieldingToScreen: boolean;
  observedQueueMs: number;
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
    bootstrapServers: ['127.0.0.1:36580'],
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

let mockVault: VaultEntry[] = [
  {
    id: 'desk-01',
    alias: 'Design Workstation',
    protocol: 'desk',
    target: '310482915',
    port: 36588,
    username: 'designer',
    tags: ['lan', 'gpu'],
    favorite: true,
  },
  {
    id: 'rdp-01',
    alias: 'Windows Build Host (P2P Mux)',
    protocol: 'rdp',
    target: '10.20.4.18',
    port: 3389,
    username: 'Administrator',
    tags: ['rdp', 'ci'],
    favorite: true,
  },
  {
    id: 'ssh-01',
    alias: 'Core Signaling Node',
    protocol: 'ssh',
    target: '192.168.1.10',
    port: 22,
    username: 'devops',
    tags: ['ssh', 'infra'],
    favorite: false,
  },
];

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

  async openRemoteSession(
    targetId: string,
    opts?: { consoleUrl?: string; accessToken?: string; groupHashHex?: string },
  ): Promise<string> {
    if (!isTauri()) return `mock-${targetId}`;
    return invoke<string>('open_remote_session', {
      targetId,
      consoleUrl: opts?.consoleUrl ?? null,
      accessToken: opts?.accessToken ?? null,
      groupHashHex: opts?.groupHashHex ?? null,
    });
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

  async sendSessionButton(sessionId: string, button: number, pressed: boolean): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_button', { sessionId, button, pressed });
  },

  async sendSessionWheel(sessionId: string, deltaY: number): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_wheel', { sessionId, deltaY });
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
          addr: '192.168.1.42:36588',
          macAddress: '00:1A:2B:3C:4D:5E',
          lastSeenMs: Date.now(),
        },
        {
          deviceId: '749201638',
          hostname: 'mac-studio-edit',
          platform: 'mac',
          addr: '192.168.1.68:36588',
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

  async listVaultEntries(): Promise<VaultEntry[]> {
    if (!isTauri()) return [...mockVault];
    return invoke<VaultEntry[]>('list_vault_entries');
  },

  async upsertVaultEntry(entry: VaultEntry): Promise<VaultEntry[]> {
    if (!isTauri()) {
      const idx = mockVault.findIndex((e) => e.id === entry.id);
      if (idx >= 0) mockVault[idx] = entry;
      else mockVault.push(entry);
      return [...mockVault];
    }
    return invoke<VaultEntry[]>('upsert_vault_entry', { entry });
  },

  async deleteVaultEntry(id: string): Promise<VaultEntry[]> {
    if (!isTauri()) {
      mockVault = mockVault.filter((e) => e.id !== id);
      return [...mockVault];
    }
    return invoke<VaultEntry[]>('delete_vault_entry', { id });
  },

  async openPtySession(cols: number, rows: number): Promise<string> {
    if (!isTauri()) return 'mock-pty-01';
    return invoke<string>('open_pty_session', { cols, rows });
  },

  async writePtyInput(sessionId: string, data: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('write_pty_input', { sessionId, data });
  },

  async readPtyOutput(sessionId: string, cursor: number): Promise<PtyChunkPayload> {
    if (!isTauri()) {
      if (cursor === 0) {
        return {
          text: 'OmniDesk Persistent PTY (1 MiB Ring Scrollback)\r\nomnidesk@host:~$ ',
          nextCursor: 64,
        };
      }
      return { text: '', nextCursor: cursor };
    }
    return invoke<PtyChunkPayload>('read_pty_output', { sessionId, cursor });
  },

  async resizePtySession(sessionId: string, cols: number, rows: number): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('resize_pty_session', { sessionId, cols, rows });
  },

  async closePtySession(sessionId: string): Promise<boolean> {
    if (!isTauri()) return true;
    return invoke<boolean>('close_pty_session', { sessionId });
  },

  async listDirectoryEntries(path?: string): Promise<DirectoryEntryInfo[]> {
    if (!isTauri()) {
      return [
        { name: 'Documents', path: '/home/user/Documents', isDir: true, sizeBytes: 0, modifiedMs: Date.now() },
        { name: 'Downloads', path: '/home/user/Downloads', isDir: true, sizeBytes: 0, modifiedMs: Date.now() },
        { name: 'deploy-bundle.tar.zst', path: '/home/user/deploy-bundle.tar.zst', isDir: false, sizeBytes: 84_219_904, modifiedMs: Date.now() },
        { name: 'cluster-netmap.json', path: '/home/user/cluster-netmap.json', isDir: false, sizeBytes: 4_812, modifiedMs: Date.now() },
      ];
    }
    return invoke<DirectoryEntryInfo[]>('list_directory_entries', { path: path ?? null });
  },

  async evaluateScavengerPacer(
    mode: PacerModeWire,
    input: PacerTelemetryInput,
  ): Promise<PacerSnapshot> {
    if (!isTauri()) {
      const yielding = mode.mode === 'auto_scavenger' && (input.screenInMotion || input.rtQueuingDelayMs > 8);
      return {
        mode,
        allowedBulkKbps: yielding ? 8_200 : 42_000,
        yieldingToScreen: yielding,
        observedQueueMs: Math.max(input.rtQueuingDelayMs, input.bulkQueuingDelayMs),
      };
    }
    return invoke<PacerSnapshot>('evaluate_scavenger_pacer', { mode, input });
  },
};
