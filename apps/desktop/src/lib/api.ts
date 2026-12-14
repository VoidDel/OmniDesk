import type { ConnectionMode, FeatureAccess, Settings, SignalNodeMetrics } from '@omnidesk/ui-shared';
import { invoke as invokeBackend, isTauri, type InvokeArgs } from '@tauri-apps/api/core';
import type { Platform } from 'omni-ui';

import { explainHostDenied } from './hostDenied';

const invoke = <T>(command: string, args?: InvokeArgs): Promise<T> =>
  invokeBackend<T>(command, args).catch((err: unknown) => {
    throw explainHostDenied(err);
  });

export type CodecFormat = 'h265' | 'av1' | 'h264' | 'vp9' | 'tilelz4';
export type ChromaSubsampling = 'yuv420' | 'yuv444';
export type VideoQualityPreset = 'ultra' | 'balanced' | 'low_latency' | 'custom';
export type KeyboardMode = 'auto' | 'map' | 'translate' | 'legacy';
export type VaultProtocol = 'desk' | 'rdp' | 'ssh';
export type MouseButtonWire = 'left' | 'right' | 'middle' | 'back' | 'forward';

export interface HardwareAccelReport {
  backend: string;
  hw_encode_h264: boolean;
  hw_decode_h264: boolean;
  hw_encode_h265: boolean;
  hw_decode_h265: boolean;
  hw_encode_av1: boolean;
  hw_decode_av1: boolean;
  hw_encode_vp9: boolean;
  hw_decode_vp9: boolean;
}

export interface DisplayInfoWire {
  id: number;
  name: string;
  x: number;
  y: number;
  width: number;
  height: number;
  scale: number;
  primary: boolean;
}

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

export interface ChatMessage {
  senderId: string;
  body: string;
  timestampMs: number;
}

export interface ViewportRect {
  x: number;
  y: number;
  width: number;
  height: number;
  surfaceWidth: number;
  surfaceHeight: number;
  fullscreen: boolean;
}

export interface WgpuAttachInfo {
  active: boolean;
  backend: string;
  adapterName: string;
}

export interface RemoteCursorSnapshot {
  cursorId: number;
  x: number;
  y: number;
  hotX: number;
  hotY: number;
  width: number;
  height: number;
  visible: boolean;
  pngDataUrl: string | null;
}

export interface WindowsSessionInfo {
  sessionId: number;
  station: string;
  username: string;
  state: string;
  isCurrent: boolean;
}

export interface SessionHudSnapshot {
  rendererBackend: string;
  netRttMs: number;
  frameMs: number;
  telemetry: SessionTelemetry | null;
  privacyActive: boolean;
  displays: DisplayInfoWire[];
  messages: ChatMessage[];
  remoteCursor?: RemoteCursorSnapshot | null;
  windowsSessions?: WindowsSessionInfo[];
  windowsSessionId?: number;
  windowsSessionOk?: boolean;
  windowsSessionDetail?: string | null;
}

export interface KeyInputPayload {
  scancode: number;
  keysym?: number | null;
  text?: string | null;
  pressed: boolean;
}

export interface LanPeerRecord {
  deviceId: string;
  hostname: string;
  platform: string;
  /** The peer's LAN-direct listener, `ip:port` or `[ipv6%scope]:port`. */
  addr: string;
  macAddress: string | null;
  lastSeenMs: number;
}

export interface LanDiscoveryStatus {
  discoveryPort: number;
  /** False when another program holds the discovery port (UDP 36587). */
  discoveryPortOk: boolean;
  ipv6: boolean;
  directPort: number;
  /** False when LAN connections are accepted on a fallback port. */
  directPortOk: boolean;
  error: string | null;
}

export interface LanPeersSnapshot {
  peers: LanPeerRecord[];
  /** Null while the host runtime is starting or unreachable. */
  discovery: LanDiscoveryStatus | null;
  error: string | null;
}

export interface AuditEvent {
  seq: number;
  timestampMs: number;
  kind: string;
  peerId: string;
  summary: string;
}

/** Where the connection of a session window opened before its session stands. */
export type ConnectingState =
  | { kind: 'connecting' }
  | { kind: 'connected'; sessionId: string }
  | { kind: 'failed'; message: string };

export interface VaultEntry {
  id: string;
  alias: string;
  protocol: VaultProtocol;
  target: string;
  port: number;
  username: string;
  password?: string;
  privateKey?: string;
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

export interface RemoteDirListingPayload {
  currentPath: string;
  entries: DirectoryEntryInfo[];
}

export interface NetworkStatusPayload {
  natKind: string;
  observedAddr: string | null;
  directPort: number;
  nodes: SignalNodeMetrics[];
}

export type TransferSpeed =
  | { mode: 'auto' }
  | { mode: 'cap_kbps'; kbps: number }
  | { mode: 'unlimited' };

export interface TransferSpeedStatus {
  speed: TransferSpeed;
  /** The files being sent in the session; null when there are none. */
  sending: { kbps: number; givingWay: boolean } | null;
}

/** How a session reaches its peer. */
export interface SessionLinkInfo {
  kind: 'lan' | 'direct' | 'relay' | 'rdp' | 'loopback';
  /** `QUIC`, `UDP`, `TCP`, `QUIC/TCP` or `E2EE` (loopback). */
  transport: string;
  /** Peer address on direct paths, relay server address on relayed ones. */
  endpoint: string | null;
}

export interface SessionMonitorEntry {
  sessionId: string;
  peerDeviceId: string;
  transportPath: string;
  link?: SessionLinkInfo | null;
  /** `true` for a controller connected to this computer. */
  incoming?: boolean;
  width: number;
  height: number;
  rttMs: number;
  connectedAtMs: number;
  privacyActive: boolean;
}

export interface TransferMonitorEntry {
  transferId: string;
  sessionId: string;
  peerDeviceId: string;
  direction: 'upload' | 'download' | string;
  fileName: string;
  sourcePath: string;
  targetPath: string;
  bytesTotal: number;
  bytesTransferred: number;
  status: string;
  startedAtMs: number;
  /** Smoothed rate in bytes/s while running; 0 otherwise. */
  rateBps: number;
}

/** Pseudo-path that lists drive roots (Windows) or `/` instead of a directory. */
export const DRIVES_PATH = '::drives';
/** `remoteDir` of an upload that goes to the host's paste staging folder (see `sendSessionClipboardFiles`). */
export const PASTE_STAGING_TARGET = '?paste';
/** Error string a transfer command rejects with when the user cancelled it. */
export const TRANSFER_CANCELLED = 'TRANSFER_CANCELLED';

export interface SshMonitorEntry {
  ptyId: string;
  target: string;
  command: string;
  cols: number;
  rows: number;
  active: boolean;
  startedAtMs: number;
}

export interface DaemonPendingConsent {
  requestId: string;
  peerDeviceId: string;
  authMethod: string;
  requestedAtMs: number;
}

/** A chat message with a controller connected to this computer. */
export interface ControlledChatMessage {
  sessionId: string;
  sender: string;
  /** `true` when the controller wrote it, `false` for replies typed on this computer. */
  incoming: boolean;
  text: string;
  sentAtMs: number;
}

export interface ControlledMonitorSnapshot {
  daemonConnected: boolean;
  deviceId: string;
  oneTimeCode: string;
  allowIncomingControl: boolean;
  allowSameAccountDirect: boolean;
  allowRemoteInput: boolean;
  allowClipboardSync: boolean;
  allowFileRead: boolean;
  allowFileWrite: boolean;
  terminalAccess: FeatureAccess;
  localTunnelAccess: FeatureAccess;
  lanTunnelAccess: FeatureAccess;
  controllers: SessionMonitorEntry[];
  transfers: TransferMonitorEntry[];
  sshSessions: SshMonitorEntry[];
  recentEvents: AuditEvent[];
  pendingConsent?: DaemonPendingConsent | null;
  hasPermanentPassword?: boolean;
  require2fa?: boolean;
  chats?: ControlledChatMessage[];
}

/** The system service that lets this computer be reached while nobody is logged in. */
export interface HostServiceStatus {
  state: 'unsupported' | 'off' | 'stopped' | 'running';
  /** Installed by another version of the app. */
  outdated: boolean;
  /** Name of the account the service is bound to. */
  account: string | null;
}

/** What the operating system allows the host on this computer. */
export interface CaptureAccess {
  /** `none`: the system asks for no permission. */
  kind: 'macos' | 'portal' | 'none';
  screen: boolean;
  control: boolean;
  problem: 'GSTREAMER_MISSING' | 'ASKS_EVERY_TIME' | null;
}

export interface DeviceRegistration {
  deviceId: string;
  identityPubkeyHex: string;
  deviceProof: string;
}

export interface BootstrapPayload {
  version: string;
  platform: Platform;
  deviceId: string;
  identityPubkeyHex: string;
  hostname: string;
  oneTimeCode: string;
  directPort: number;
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
    bootstrapServers: [],
    enableIpv6: true,
    enableUpnp: true,
    peerRelayAssist: true,
    maxPeerRelayMbps: 4,
  },
  security: {
    allowIncomingControl: true,
    allowSameAccountDirect: true,
    autoLockOnDisconnect: false,
    privacyModePreferred: false,
    require2fa: false,
    allowRemoteInput: true,
    allowClipboardSync: true,
    allowFileRead: true,
    allowFileWrite: true,
    terminalAccess: 'off',
    localTunnelAccess: 'off',
    lanTunnelAccess: 'off',
    lanTunnelTargets: [],
    accessCodeMode: 'temp_only',
    tempCodeRotation: 'after_session',
  },
};

let browserVault: VaultEntry[] = [];
let browserAccount: unknown = null;

export interface BinarySessionTile {
  x: number;
  y: number;
  width: number;
  height: number;
  rgba: Uint8Array;
}

export interface BinarySessionI420Meta {
  displayWidth: number;
  displayHeight: number;
  yWidth: number;
  yHeight: number;
  uvWidth: number;
  uvHeight: number;
}

export interface BinarySessionI420Frame extends BinarySessionI420Meta {
  y: Uint8Array;
  u: Uint8Array;
  v: Uint8Array;
}

export interface BinarySessionFramePayload {
  tiles: BinarySessionTile[];
  i420?: BinarySessionI420Frame;
  netRttMs?: number;
  frameMs?: number;
  telemetry: SessionTelemetry;
  privacyActive: boolean;
  displays: DisplayInfoWire[];
  messages: ChatMessage[];
  remoteCursor?: RemoteCursorSnapshot | null;
  windowsSessions?: WindowsSessionInfo[];
  windowsSessionId?: number;
  windowsSessionOk?: boolean;
  windowsSessionDetail?: string | null;
}

export function decodeBinarySessionFrame(buffer: ArrayBuffer): BinarySessionFramePayload {
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  const headerLen = view.getUint32(0, true);
  const headerJson = new TextDecoder().decode(bytes.subarray(4, 4 + headerLen));
  const rawHeader = JSON.parse(headerJson) as Omit<BinarySessionFramePayload, 'tiles' | 'i420'> & {
    i420?: BinarySessionI420Meta;
  };
  const { i420: i420Meta, ...header } = rawHeader;

  let offset = 4 + headerLen;
  const tileCount = view.getUint32(offset, true);
  offset += 4;

  const tiles: BinarySessionTile[] = [];
  for (let i = 0; i < tileCount; i++) {
    const x = view.getUint32(offset, true);
    const y = view.getUint32(offset + 4, true);
    const width = view.getUint32(offset + 8, true);
    const height = view.getUint32(offset + 12, true);
    const len = view.getUint32(offset + 16, true);
    offset += 20;
    const rgba = bytes.subarray(offset, offset + len);
    offset += len;
    tiles.push({ x, y, width, height, rgba });
  }

  let i420: BinarySessionI420Frame | undefined;
  if (i420Meta) {
    const yLen = i420Meta.yWidth * i420Meta.yHeight;
    const uvLen = i420Meta.uvWidth * i420Meta.uvHeight;
    if (offset + yLen + uvLen * 2 <= bytes.byteLength) {
      const y = bytes.subarray(offset, offset + yLen);
      offset += yLen;
      const u = bytes.subarray(offset, offset + uvLen);
      offset += uvLen;
      const v = bytes.subarray(offset, offset + uvLen);
      i420 = { ...i420Meta, y, u, v };
    }
  }

  return { ...header, tiles, ...(i420 ? { i420 } : {}) };
}

export const api = {
  async bootstrap(): Promise<BootstrapPayload> {
    if (!isTauri()) {
      return {
        version: __APP_VERSION__,
        platform: 'linux',
        deviceId: '829401552',
        identityPubkeyHex: '',
        hostname: 'omnidesk-preview',
        oneTimeCode: 'k7m4p9',
        directPort: 36588,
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
      const bytes = new Uint8Array(6);
      crypto.getRandomValues(bytes);
      const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789';
      return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
    }
    return invoke<string>('rotate_one_time_code');
  },

  async getHostListenStatus(): Promise<{
    registered: boolean;
    signalServer: string;
    observedAddr: string | null;
  }> {
    if (!isTauri()) {
      return { registered: false, signalServer: '', observedAddr: null };
    }
    return invoke('host_listen_status');
  },

  async getNetworkStatus(): Promise<NetworkStatusPayload> {
    if (!isTauri()) {
      return {
        natKind: 'lan_ready',
        observedAddr: null,
        directPort: 36588,
        nodes: [],
      };
    }
    return invoke<NetworkStatusPayload>('get_network_status');
  },

  async loadAccountSession<T>(): Promise<T | null> {
    if (!isTauri()) return (browserAccount as T | null) ?? null;
    return invoke<T | null>('load_account_session');
  },

  async saveAccountSession<T>(session: T | null): Promise<void> {
    if (!isTauri()) {
      browserAccount = session;
      return;
    }
    return invoke<void>('save_account_session', { session });
  },

  async openRemoteSession(
    targetId: string,
    accessCode?: string,
    opts?: {
      consoleUrl?: string;
      accessToken?: string;
      groupHashHex?: string;
      connectionMode?: ConnectionMode;
      preferredNodeId?: string;
    },
  ): Promise<string> {
    if (!isTauri()) {
      throw new Error('Native TCP/UDP remote sessions require the desktop client');
    }
    return invoke<string>('open_remote_session', {
      targetId,
      accessCode: accessCode ?? null,
      consoleUrl: opts?.consoleUrl ?? null,
      accessToken: opts?.accessToken ?? null,
      groupHashHex: opts?.groupHashHex ?? null,
      connectionMode: opts?.connectionMode ?? null,
      preferredNodeId: opts?.preferredNodeId ?? null,
    });
  },

  async openSessionWindow(sessionId: string, targetId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('open_session_window', { sessionId, targetId });
  },

  /**
   * Opens a session window at once, showing the connection under way; returns its connecting id
   * for {@link attachSessionWindow} or {@link failSessionWindow} (`null` outside the app).
   */
  async openConnectingWindow(targetId: string): Promise<string | null> {
    if (!isTauri()) return null;
    return invoke<string>('open_connecting_window', { targetId });
  },

  async beginReconnect(connectingId: string, sessionId: string): Promise<boolean> {
    return invoke<boolean>('begin_reconnect', { connectingId, sessionId });
  },

  /** Hands a connecting window its session; rejects with `WINDOW_CLOSED` if it was closed. */
  async attachSessionWindow(connectingId: string, sessionId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('attach_session_window', { connectingId, sessionId });
  },

  /** Shows `message` in a connecting window, or closes it without one. */
  async failSessionWindow(connectingId: string, message: string | null): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('fail_session_window', { connectingId, message });
  },

  async connectingWindowState(connectingId: string): Promise<ConnectingState | null> {
    if (!isTauri()) return null;
    return invoke<ConnectingState | null>('connecting_window_state', { connectingId });
  },

  /** Fires when this connecting window's connection succeeds or fails. */
  async onConnectingWindow(
    handler: (ev: { connectingId: string; state: ConnectingState }) => void,
  ): Promise<() => void> {
    if (!isTauri()) return () => {};
    const { getCurrentWebviewWindow } = await import('@tauri-apps/api/webviewWindow');
    return getCurrentWebviewWindow().listen<{ connectingId: string; state: ConnectingState }>(
      'connecting-window',
      (ev) => handler(ev.payload),
    );
  },

  async setWindowFullscreen(fullscreen: boolean): Promise<boolean> {
    if (!isTauri()) return fullscreen;
    return invoke<boolean>('set_window_fullscreen', { fullscreen });
  },

  async openTransferWindow(sessionId?: string, targetId?: string): Promise<boolean> {
    if (!isTauri()) return false;
    await invoke<void>('open_transfer_window', {
      sessionId: sessionId ?? null,
      targetId: targetId ?? null,
    });
    return true;
  },

  async openSshWindow(target?: string, command?: string, sessionId?: string): Promise<boolean> {
    if (!isTauri()) return false;
    await invoke<void>('open_ssh_window', {
      target: target ?? null,
      command: command ?? null,
      sessionId: sessionId ?? null,
    });
    return true;
  },

  async openConnectionManagerWindow(): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('open_connection_manager_window');
  },

  async getControlledMonitorSnapshot(): Promise<ControlledMonitorSnapshot> {
    if (!isTauri()) {
      return {
        daemonConnected: false,
        deviceId: '829401552',
        oneTimeCode: 'k7m4p9',
        allowIncomingControl: true,
        allowSameAccountDirect: true,
        allowRemoteInput: true,
        allowClipboardSync: true,
        allowFileRead: true,
        allowFileWrite: true,
        terminalAccess: 'off',
        localTunnelAccess: 'off',
        lanTunnelAccess: 'off',
        controllers: [],
        transfers: [],
        sshSessions: [],
        recentEvents: [],
      };
    }
    return invoke<ControlledMonitorSnapshot>('get_controlled_monitor_snapshot');
  },

  async disconnectControlledPeer(sessionId: string): Promise<boolean> {
    if (!isTauri()) return false;
    return invoke<boolean>('disconnect_controlled_peer', { sessionId });
  },

  async sendControlledChat(sessionId: string, text: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_controlled_chat', { sessionId, text });
  },

  /** Shows the calling window: windows open hidden until their page has drawn. */
  async revealWindow(): Promise<void> {
    if (!isTauri()) return;
    await invoke('reveal_window');
  },

  /** Sizes the controlled-side card window to its content, keeping its right edge in place. */
  async fitControlledCard(width: number, height: number): Promise<void> {
    if (!isTauri()) return;
    await invoke('fit_controlled_card', { width, height });
  },

  /** Brings back the controlled-side connection card after it was hidden. */
  async showControlledCard(): Promise<void> {
    if (!isTauri()) return;
    await invoke('show_controlled_card');
  },

  async disconnectAllControlledPeers(): Promise<number> {
    if (!isTauri()) return 0;
    return invoke<number>('disconnect_all_controlled_peers');
  },

  async setSessionResolution(
    sessionId: string,
    width: number,
    height: number,
    scale = 1.0,
  ): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('set_session_resolution', { sessionId, width, height, scale });
  },

  async requestSessionKeyframe(sessionId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('request_session_keyframe', { sessionId });
  },

  /** Files copied in the local file manager; empty when the clipboard holds something else. */
  async readLocalClipboardFiles(): Promise<string[]> {
    if (!isTauri()) return [];
    return invoke<string[]>('read_local_clipboard_files');
  },

  /**
   * Puts files uploaded to the host's paste staging folder (paths relative to it) on the host
   * clipboard; with `paste`, also pastes them where the remote focus is.
   */
  async sendSessionClipboardFiles(
    sessionId: string,
    relativePaths: string[],
    paste: boolean,
  ): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_clipboard_files', { sessionId, relativePaths, paste });
  },

  async sendSessionClipboard(sessionId: string, text: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_clipboard', { sessionId, text });
  },

  /**
   * Sends the local clipboard text to the host now if it changed since it was last sent; the
   * session also does this on its own every half second. Resolves whether it sent.
   */
  async syncSessionClipboard(sessionId: string): Promise<boolean> {
    if (!isTauri()) return false;
    return invoke<boolean>('sync_session_clipboard', { sessionId });
  },

  async respondIncomingConsent(params: {
    requestId: string;
    accepted: boolean;
    allowInput: boolean;
    allowClipboard: boolean;
    allowFileTransfer: boolean;
    allowTerminal: boolean;
    allowTunnel: boolean;
  }): Promise<boolean> {
    if (!isTauri()) return false;
    return invoke<boolean>('respond_incoming_consent', params);
  },

  /** Those of `targets` that are no valid destination for `lanTunnelTargets`. */
  async invalidLanTargets(targets: string[]): Promise<string[]> {
    if (!isTauri()) return [];
    return invoke<string[]>('invalid_lan_targets', { targets });
  },

  async setHostPermanentPassword(password: string | null): Promise<boolean> {
    if (!isTauri()) return false;
    return invoke<boolean>('set_host_permanent_password', { password });
  },

  async configureHostTotp(secretB32: string | null, enabled: boolean): Promise<boolean> {
    if (!isTauri()) return false;
    return invoke<boolean>('configure_host_totp', { secretB32, enabled });
  },

  async hostServiceStatus(): Promise<HostServiceStatus> {
    if (!isTauri()) return { state: 'unsupported', outdated: false, account: null };
    return invoke<HostServiceStatus>('host_service_status');
  },

  /** Installs, updates or starts the service; asks for administrator rights. */
  async enableHostService(): Promise<DeviceRegistration | null> {
    return invoke<DeviceRegistration | null>('enable_host_service');
  },

  async disableHostService(): Promise<void> {
    await invoke<void>('disable_host_service');
  },

  async bindHostService(bind: boolean): Promise<DeviceRegistration | null> {
    return invoke<DeviceRegistration | null>('bind_host_service', { bind });
  },

  async hostCaptureAccess(): Promise<CaptureAccess | null> {
    if (!isTauri()) return null;
    return invoke<CaptureAccess | null>('host_capture_access');
  },

  /** Lets the system ask for the missing permissions. */
  async requestHostCaptureAccess(): Promise<CaptureAccess | null> {
    return invoke<CaptureAccess | null>('request_host_capture_access');
  },

  /** Opens the macOS list for screen recording or, with `false`, for accessibility. */
  async openPermissionSettings(screen: boolean): Promise<void> {
    await invoke<void>('open_permission_settings', { screen });
  },

  async restartHost(): Promise<void> {
    await invoke<void>('restart_host');
  },

  async sendSessionWhiteboardStroke(params: {
    sessionId: string;
    strokeId: number;
    colorRgba: number;
    widthPx: number;
    points: [number, number][];
    clearAll: boolean;
  }): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_whiteboard_stroke', params);
  },

  async startSessionRecording(sessionId: string): Promise<string> {
    if (!isTauri()) return 'preview.omrec';
    return invoke<string>('start_session_recording', { sessionId });
  },

  async stopSessionRecording(sessionId: string): Promise<string | null> {
    if (!isTauri()) return null;
    return invoke<string | null>('stop_session_recording', { sessionId });
  },

  async attachSessionWgpu(sessionId: string, viewport: ViewportRect): Promise<WgpuAttachInfo> {
    if (!isTauri()) {
      throw new Error('wgpu native surface requires Tauri desktop runtime');
    }
    return invoke<WgpuAttachInfo>('attach_session_wgpu', { sessionId, viewport });
  },

  async setSessionViewport(sessionId: string, viewport: ViewportRect): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('set_session_viewport', { sessionId, viewport });
  },

  async detachSessionWgpu(sessionId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('detach_session_wgpu', { sessionId });
  },

  async getSessionHudSnapshot(sessionId: string): Promise<SessionHudSnapshot> {
    if (!isTauri()) {
      return {
        rendererBackend: 'WebGL2',
        netRttMs: 1,
        frameMs: 1,
        telemetry: null,
        privacyActive: false,
        displays: [],
        messages: [],
        remoteCursor: null,
        windowsSessions: [],
        windowsSessionId: 0,
        windowsSessionOk: true,
        windowsSessionDetail: null,
      };
    }
    return invoke<SessionHudSnapshot>('get_session_hud_snapshot', { sessionId });
  },

  async getSessionLink(sessionId: string): Promise<SessionLinkInfo | null> {
    if (!isTauri()) {
      return { kind: 'direct', transport: 'QUIC', endpoint: '203.0.113.7:21118' };
    }
    return invoke<SessionLinkInfo | null>('get_session_link', { sessionId });
  },

  async selectWindowsSession(sessionId: string, windowsSessionId: number): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('select_windows_session', { sessionId, windowsSessionId });
  },

  async captureSessionScreenshotPng(sessionId: string): Promise<Uint8Array> {
    const raw = await invoke<ArrayBuffer>('capture_session_screenshot_png', { sessionId });
    return new Uint8Array(raw);
  },

  async pollSessionFrameBinary(sessionId: string): Promise<BinarySessionFramePayload> {
    const raw = await invoke<ArrayBuffer>('poll_session_frame_binary', { sessionId });
    return decodeBinarySessionFrame(raw);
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

  /**
   * Codecs a session may use (hardware on both sides, plus H.264 and TileLZ4), the one in use,
   * and whether the host encodes H.264 in software.
   */
  async getSessionCodecOptions(
    sessionId: string,
  ): Promise<{
    options: CodecFormat[];
    current: CodecFormat | null;
    h264_software: boolean;
  } | null> {
    if (!isTauri()) return null;
    return invoke('get_session_codec_options', { sessionId });
  },

  async getHardwareAccelReport(): Promise<HardwareAccelReport | null> {
    if (!isTauri()) return null;
    return invoke<HardwareAccelReport>('get_hardware_accel_report');
  },

  async setSessionQuality(
    sessionId: string,
    preset: VideoQualityPreset,
    maxFps?: number,
    maxBitrateKbps?: number,
  ): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('set_session_quality', {
      sessionId,
      preset,
      maxFps,
      maxBitrateKbps,
    });
  },

  async setSessionAudioMuted(sessionId: string, muted: boolean): Promise<boolean> {
    if (!isTauri()) return muted;
    return invoke<boolean>('set_session_audio_muted', { sessionId, muted });
  },

  async selectSessionDisplay(sessionId: string, displayId: number): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('select_session_display', { sessionId, displayId });
  },

  async sendSessionPointer(sessionId: string, x: number, y: number): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_pointer', { sessionId, x, y });
  },

  async sendSessionButton(
    sessionId: string,
    button: MouseButtonWire,
    pressed: boolean,
  ): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_button', { sessionId, button, pressed });
  },

  async sendSessionWheel(sessionId: string, deltaX: number, deltaY: number): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_wheel', { sessionId, deltaX, deltaY });
  },

  async sendSessionKey(sessionId: string, key: KeyInputPayload): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('send_session_key', { sessionId, key });
  },

  async setSessionPrivacy(sessionId: string, enabled: boolean): Promise<boolean> {
    if (!isTauri()) return enabled;
    return invoke<boolean>('set_session_privacy', { sessionId, enabled });
  },

  async closeRemoteSession(sessionId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke<void>('close_remote_session', { sessionId });
  },

  /** True when Internet traffic goes through a local TUN proxy (Mihomo/Clash Fake-IP). */
  async detectTunProxy(): Promise<boolean> {
    if (!isTauri()) return false;
    return invoke<boolean>('detect_tun_proxy').catch(() => false);
  },

  /** `probe` asks every machine on the LAN to answer right away (rescan). */
  async listLanPeers(probe = false): Promise<LanPeersSnapshot> {
    if (!isTauri()) return { peers: [], discovery: null, error: null };
    return invoke<LanPeersSnapshot>('list_lan_peers', { probe });
  },

  async sendWakeOnLan(macAddress: string, broadcastAddr: string): Promise<number> {
    if (!isTauri()) return 102;
    return invoke<number>('send_wake_on_lan', { macAddress, broadcastAddr });
  },

  async listAuditEvents(): Promise<AuditEvent[]> {
    if (!isTauri()) return [];
    return invoke<AuditEvent[]>('list_audit_events');
  },

  async sendSessionChat(sessionId: string, body: string): Promise<ChatMessage[]> {
    if (!isTauri()) {
      return [{ senderId: 'local', body, timestampMs: Date.now() }];
    }
    return invoke<ChatMessage[]>('send_session_chat', { sessionId, body });
  },

  async listVaultEntries(): Promise<VaultEntry[]> {
    if (!isTauri()) return [...browserVault];
    return invoke<VaultEntry[]>('list_vault_entries');
  },

  async upsertVaultEntry(entry: VaultEntry): Promise<VaultEntry[]> {
    if (!isTauri()) {
      const idx = browserVault.findIndex((e) => e.id === entry.id);
      if (idx >= 0) browserVault[idx] = entry;
      else browserVault.push(entry);
      return [...browserVault];
    }
    return invoke<VaultEntry[]>('upsert_vault_entry', { entry });
  },

  async deleteVaultEntry(id: string): Promise<VaultEntry[]> {
    if (!isTauri()) {
      browserVault = browserVault.filter((e) => e.id !== id);
      return [...browserVault];
    }
    return invoke<VaultEntry[]>('delete_vault_entry', { id });
  },

  async exportEncryptedVaultBlob(passphrase: string): Promise<string> {
    if (!isTauri()) {
      const { sealVaultBlob } = await import('@omnidesk/ui-shared');
      const raw = sealVaultBlob(passphrase, new TextEncoder().encode(JSON.stringify(browserVault)));
      let bin = '';
      for (let i = 0; i < raw.length; i++) bin += String.fromCharCode(raw[i]!);
      return btoa(bin);
    }
    return invoke<string>('export_encrypted_vault_blob', { passphrase });
  },

  async importEncryptedVaultBlob(ciphertextB64: string, passphrase: string): Promise<VaultEntry[]> {
    if (!isTauri()) {
      const { openVaultBlob } = await import('@omnidesk/ui-shared');
      const bin = atob(ciphertextB64.trim());
      const raw = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) raw[i] = bin.charCodeAt(i);
      const plain = openVaultBlob(passphrase, raw);
      const parsed = JSON.parse(new TextDecoder().decode(plain)) as Partial<VaultEntry>[];
      parsed.forEach((item, idx) => {
        if (!item.alias || !item.target || !item.protocol) return;
        const proto = item.protocol;
        const entry: VaultEntry = {
          id: item.id || `${proto}-${item.target}-${idx}`,
          alias: item.alias,
          protocol: proto,
          target: item.target,
          port: item.port || (proto === 'ssh' ? 22 : proto === 'rdp' ? 3389 : 36588),
          username: item.username ?? '',
          tags: item.tags ?? [proto],
          favorite: item.favorite ?? false,
        };
        const existingIdx = browserVault.findIndex((e) => e.id === entry.id);
        if (existingIdx >= 0) browserVault[existingIdx] = entry;
        else browserVault.push(entry);
      });
      return [...browserVault];
    }
    return invoke<VaultEntry[]>('import_encrypted_vault_blob', { ciphertextB64, passphrase });
  },

  async openPtySession(cols: number, rows: number): Promise<string> {
    if (!isTauri()) return 'mock-pty-01';
    return invoke<string>('open_pty_session', { cols, rows });
  },

  async openRemotePtySession(
    p2pSessionId: string,
    cols: number,
    rows: number,
  ): Promise<string> {
    if (!isTauri()) return `p2p-pty-mock-${p2pSessionId}`;
    return invoke<string>('open_remote_pty_session', { p2pSessionId, cols, rows });
  },

  async openSshSession(params: {
    host: string;
    port: number;
    username: string;
    authKind: 'password' | 'private_key';
    secret: string;
    passphrase?: string;
    /** Fingerprint of the host key the user accepted; see `parseSshHostKeyError`. */
    acceptedHostKey?: string;
    viaSessionId?: string;
    cols: number;
    rows: number;
  }): Promise<string> {
    if (!isTauri()) return 'ssh-mock-01';
    return invoke<string>('open_ssh_session', {
      host: params.host,
      port: params.port,
      username: params.username,
      authKind: params.authKind,
      secret: params.secret,
      passphrase: params.passphrase ?? null,
      acceptedHostKey: params.acceptedHostKey ?? null,
      viaSessionId: params.viaSessionId ?? null,
      cols: params.cols,
      rows: params.rows,
    });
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
    if (!isTauri()) return [];
    return invoke<DirectoryEntryInfo[]>('list_directory_entries', { path: path ?? null });
  },

  async browseLocalDirectory(path?: string): Promise<RemoteDirListingPayload> {
    if (!isTauri()) {
      return { currentPath: '~', entries: [] };
    }
    return invoke<RemoteDirListingPayload>('browse_local_directory', { path: path ?? null });
  },

  async listRemoteDirectory(sessionId: string, path?: string): Promise<RemoteDirListingPayload> {
    return invoke<RemoteDirListingPayload>('list_remote_directory', {
      sessionId,
      path: path ?? null,
    });
  },

  async sendFileToRemote(
    sessionId: string,
    localPath: string,
    remoteDir?: string,
    transferId?: string,
    /** Sub-folder under `remoteDir` the file sits in, when a whole folder is being sent. */
    relativeDir?: string,
  ): Promise<string> {
    return invoke<string>('send_file_to_remote', {
      sessionId,
      localPath,
      remoteDir: remoteDir ?? null,
      transferId: transferId ?? null,
      relativeDir: relativeDir ?? null,
    });
  },

  async pullFileFromRemote(
    sessionId: string,
    remotePath: string,
    localDestDir?: string,
    transferId?: string,
  ): Promise<string> {
    return invoke<string>('pull_file_from_remote', {
      sessionId,
      remotePath,
      localDestDir: localDestDir ?? null,
      transferId: transferId ?? null,
    });
  },

  /** Asks a running send/pull to stop; resolves false when the id is unknown or already finished. */
  async cancelFileTransfer(transferId: string): Promise<boolean> {
    if (!isTauri()) return false;
    return invoke<boolean>('cancel_file_transfer', { transferId });
  },

  /** Fires when a session's peer is gone (closed, or 10 s without a heartbeat). */
  async onSessionClosed(
    handler: (ev: { sessionId: string; reason: string; retryable: boolean }) => void,
  ): Promise<() => void> {
    if (!isTauri()) return () => {};
    const { listen } = await import('@tauri-apps/api/event');
    return listen<{ sessionId: string; reason: string; retryable: boolean }>('session-closed', (ev) =>
      handler(ev.payload),
    );
  },

  async onTransferSessionReplaced(
    handler: (previous: string, next: string, target: string) => void,
  ): Promise<() => void> {
    if (!isTauri()) return () => {};
    const { listen } = await import('@tauri-apps/api/event');
    return listen<[string, string, string]>('transfer-session-replaced', (event) =>
      handler(...event.payload),
    );
  },

  /** Subscribes to throttled `transfer-progress` events; returns the unsubscribe function. */
  async onTransferProgress(
    handler: (entry: TransferMonitorEntry) => void,
  ): Promise<() => void> {
    if (!isTauri()) return () => {};
    const { listen } = await import('@tauri-apps/api/event');
    return listen<TransferMonitorEntry>('transfer-progress', (ev) => handler(ev.payload));
  },

  async openP2pTcpTunnel(
    sessionId: string,
    targetHost: string,
    targetPort: number,
    localPort?: number,
  ): Promise<number> {
    return invoke<number>('open_p2p_tcp_tunnel', {
      sessionId,
      targetHost,
      targetPort,
      localPort: localPort ?? null,
    });
  },

  async launchRdpSession(
    target: string,
    opts?: {
      username?: string;
      password?: string;
      domain?: string;
      viaSessionId?: string;
      useNativeClient?: boolean;
      accessCode?: string;
      consoleUrl?: string;
      accessToken?: string;
      groupHashHex?: string;
      connectionMode?: ConnectionMode;
      acceptedCertSha256?: string;
    },
  ): Promise<string> {
    if (!isTauri()) {
      throw new Error('RDP launch requires the desktop client');
    }
    return invoke<string>('launch_rdp_session', {
      target,
      username: opts?.username ?? null,
      password: opts?.password ?? null,
      domain: opts?.domain ?? null,
      viaSessionId: opts?.viaSessionId ?? null,
      useNativeClient: opts?.useNativeClient ?? false,
      accessCode: opts?.accessCode ?? null,
      consoleUrl: opts?.consoleUrl ?? null,
      accessToken: opts?.accessToken ?? null,
      groupHashHex: opts?.groupHashHex ?? null,
      connectionMode: opts?.connectionMode ?? null,
      acceptedCertSha256: opts?.acceptedCertSha256 ?? null,
    });
  },

  /** How fast files are sent and how the ones of a session are doing; `speed` changes it first. */
  async transferSpeed(sessionId?: string, speed?: TransferSpeed): Promise<TransferSpeedStatus> {
    if (!isTauri()) return { speed: speed ?? { mode: 'auto' }, sending: null };
    return invoke<TransferSpeedStatus>('transfer_speed', {
      speed: speed ?? null,
      sessionId: sessionId ?? null,
    });
  },

  async beginBrowserAuth(consoleUrl: string, state: string, deviceName: string): Promise<string> {
    if (!isTauri()) {
      const base = consoleUrl.trim().replace(/\/+$/, '');
      const url = `${base}/?desktop_auth=1&state=${encodeURIComponent(state)}&device=${encodeURIComponent(deviceName)}`;
      globalThis.open?.(url, '_blank', 'noopener,noreferrer');
      return url;
    }
    return invoke<string>('begin_browser_auth', { consoleUrl, state, deviceName });
  },

  async openExternalUrl(url: string): Promise<void> {
    if (!isTauri()) {
      globalThis.open?.(url, '_blank', 'noopener,noreferrer');
      return;
    }
    await invoke<void>('open_external_url', { url });
  },

  async openLogsDir(): Promise<void> {
    if (isTauri()) await invoke<void>('open_logs_dir');
  },
};
