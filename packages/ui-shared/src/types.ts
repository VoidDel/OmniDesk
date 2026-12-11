export type ThemeMode = 'light' | 'dark' | 'system';
export type Density = 'compact' | 'comfortable' | 'spacious';
export type ConnectionMode = 'auto' | 'force_direct' | 'peer_relay' | 'force_relay';
export type ProtocolKind = 'desk' | 'rdp' | 'ssh' | 'sftp';
export type AccessCodeMode = 'temp_only' | 'temp_and_fixed' | 'fixed_only';
export type TempCodeRotation = 'after_session' | 'hourly' | 'daily' | 'manual';

export interface AppearanceSettings {
  mode: ThemeMode;
  lightTheme: string;
  darkTheme: string;
  accent: string;
  density: Density;
  material: boolean;
  materialKind: string;
}

export interface NetworkSettings {
  connectionMode: ConnectionMode;
  bootstrapServers: string[];
  enableIpv6: boolean;
  enableUpnp: boolean;
  peerRelayAssist: boolean;
  maxPeerRelayMbps: number;
}

/** Who may use a feature that reaches beyond the desktop picture. */
export type FeatureAccess = 'off' | 'same_account' | 'everyone';

export interface SecuritySettings {
  allowIncomingControl: boolean;
  allowSameAccountDirect: boolean;
  autoLockOnDisconnect: boolean;
  privacyModePreferred: boolean;
  require2fa: boolean;
  allowRemoteInput: boolean;
  allowClipboardSync: boolean;
  /** Browse folders and download. */
  allowFileRead: boolean;
  /** Upload and paste files. */
  allowFileWrite: boolean;
  terminalAccess: FeatureAccess;
  /** Forward to this computer's own ports. */
  localTunnelAccess: FeatureAccess;
  /** Forward to other computers, limited to `lanTunnelTargets`. */
  lanTunnelAccess: FeatureAccess;
  /** `host`, `host:port` or `host:first-last`; the host may be a network such as `10.0.0.0/8`. */
  lanTunnelTargets: string[];
  accessCodeMode?: AccessCodeMode;
  tempCodeRotation?: TempCodeRotation;
}

export interface Settings {
  schemaVersion: number;
  language: string;
  closeToTray: boolean;
  appearance: AppearanceSettings;
  network: NetworkSettings;
  security: SecuritySettings;
}

export interface PeerBookEntry {
  id: string;
  alias: string;
  protocol: ProtocolKind;
  address: string;
  platform: 'windows' | 'macos' | 'linux';
  online: boolean;
  tags: string[];
  lastConnectedAt?: number;
}

export interface SignalNodeMetrics {
  nodeId: string;
  region: string;
  rttMs: number;
  jitterMs: number;
  lossRatio: number;
  availableMbps: number;
  activeUsers: number;
  maxUsers: number;
  selected: boolean;
  online?: boolean;
}
