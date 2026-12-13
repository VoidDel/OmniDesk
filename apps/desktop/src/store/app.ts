import {
  formatDeviceId,
  parseConnectTarget,
  type ConnectionMode,
  type PeerBookEntry,
  type Settings,
  type SignalNodeMetrics,
} from '@omnidesk/ui-shared';
import type { Platform, ToastItem, ToastTone } from 'omni-ui';
import { create } from 'zustand';

import i18n, { systemLang } from '../i18n';
import { api, type DeviceRegistration, type VaultEntry, type VaultProtocol } from '../lib/api';
import {
  accountServerApi,
  ConsoleApiError,
  isAccessTokenFresh,
  mapNetMapToMetrics,
  type AccountUserProfile,
  type AccountWsEvent,
  type ManagedDevice,
  type PrivateRelayServer,
  type UpdateDevicePatch,
} from '../lib/consoleClient';
import { watchReconnect } from '../lib/reconnect';
import { hostErrorText } from '../lib/hostError';
import { applyTheme } from '../lib/theme';

export type NavSection = 'remote' | 'devices' | 'discovery' | 'monitor' | 'settings';

export type SettingsTab = 'general' | 'appearance' | 'network' | 'security' | 'about';

let nextToastId = 1;
/** Show the TUN-proxy DIRECT-rule hint at most once per app run. */
let tunHintShown = false;
export const LEGACY_ACCOUNT_STORAGE_KEY = 'omnidesk.desktop.account.v1';
const RECENT_CONNECTIONS_STORAGE_KEY = 'omnidesk.desktop.recent-connections.v1';
const LAST_ACTIVITY_STORAGE_KEY = 'omnidesk.desktop.last-activity.v1';
export const SESSION_INACTIVITY_LIMIT_MS = 7 * 24 * 60 * 60 * 1000;

let inFlightAccountRefresh: Promise<string | null> | null = null;
const handledBrowserAuthCodes = new Set<string>();

function loadLastActivityAt(): number {
  try {
    const raw = globalThis.localStorage?.getItem(LAST_ACTIVITY_STORAGE_KEY);
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  } catch {
    // Ignore storage unavailability
  }
  return Date.now();
}

function saveLastActivityAt(ts: number) {
  try {
    globalThis.localStorage?.setItem(LAST_ACTIVITY_STORAGE_KEY, String(ts));
  } catch {
    // Ignore storage unavailability
  }
}

export interface RecentConnectionRecord {
  id: string;
  alias: string;
  protocol: VaultProtocol;
  target: string;
  port: number;
  username: string;
  lastConnectedAt: number;
}

function loadRecentConnections(): RecentConnectionRecord[] {
  try {
    const raw = globalThis.localStorage?.getItem(RECENT_CONNECTIONS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as RecentConnectionRecord[]) : [];
  } catch {
    return [];
  }
}

function saveRecentConnections(list: RecentConnectionRecord[]) {
  try {
    globalThis.localStorage?.setItem(RECENT_CONNECTIONS_STORAGE_KEY, JSON.stringify(list));
  } catch {
    // Ignore storage unavailability in tests/private mode
  }
}

function parseUserHostPort(raw: string, defaultPort: number): { username: string; target: string; port: number } {
  const clean = raw.trim().replace(/^(omnidesk|rdp|ssh|sftp):\/\//i, '');
  const atIdx = clean.lastIndexOf('@');
  const username = atIdx > 0 ? clean.slice(0, atIdx) : '';
  const hostPort = atIdx > 0 ? clean.slice(atIdx + 1) : clean;
  let target = hostPort;
  let port = defaultPort;
  const colonIdx = hostPort.lastIndexOf(':');
  if (colonIdx > 0 && !hostPort.endsWith(']')) {
    const maybePort = Number(hostPort.slice(colonIdx + 1));
    if (Number.isInteger(maybePort) && maybePort > 0 && maybePort <= 65535) {
      target = hostPort.slice(0, colonIdx);
      port = maybePort;
    }
  }
  return { username, target, port };
}

export interface PersistedAccountSession {
  consoleUrl: string;
  accountToken: string;
  refreshToken?: string;
  accountUser: AccountUserProfile;
}

/** Derives a deterministic 256-bit account-bound vault encryption key silently with zero user setup. */
function deriveAutoVaultPassphrase(user: AccountUserProfile): string {
  return `omnidesk-vault-v1:${user.id}:${user.groupHashHex}`;
}

function isTokenExpiredError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return (
    msg.includes('token expired') ||
    msg.includes('access token rejected') ||
    msg.includes('invalid token') ||
    msg.includes('http 401') ||
    msg.includes('unauthorized')
  );
}

function buildSafeSshCommand(rawTarget: string): string | null {
  const trimmed = rawTarget.trim();
  if (!trimmed) return null;
  const atIdx = trimmed.lastIndexOf('@');
  const user = atIdx > 0 ? trimmed.slice(0, atIdx) : '';
  const hostPort = atIdx > 0 ? trimmed.slice(atIdx + 1) : trimmed;

  let host = hostPort;
  let port = '';
  const colonIdx = hostPort.lastIndexOf(':');
  if (colonIdx > 0 && !hostPort.endsWith(']')) {
    const maybePort = hostPort.slice(colonIdx + 1);
    if (/^\d{1,5}$/.test(maybePort)) {
      host = hostPort.slice(0, colonIdx);
      port = maybePort;
    }
  }

  if (user && !/^[a-zA-Z0-9._-]+$/.test(user)) return null;
  if (!host || !/^[a-zA-Z0-9._:\-[\]]+$/.test(host)) return null;
  const dest = user ? `${user}@${host}` : host;
  return port ? `ssh -p ${port} ${dest}\r` : `ssh ${dest}\r`;
}

export interface ActiveSession {
  sessionId: string;
  targetId: string;
}

export interface PendingAuthPrompt {
  targetId: string;
  connectionMode?: ConnectionMode;
  error?: string;
  busy?: boolean;
}

/** An RDP server certificate the user has to accept before the password is sent. */
export interface RdpCertPrompt {
  /** SHA-256 of the certificate the server showed, lowercase hex. */
  presented: string;
  /** The certificate this server used before, when it has changed. */
  expected?: string;
  /** `false`: the server has no NLA and would receive the password itself. */
  nla: boolean;
}

/** Reads the backend's `RDP_CERT_UNTRUSTED:<presented>|<expected>|<nla or tls>` error. */
export function parseRdpCertError(message: string): RdpCertPrompt | undefined {
  const m = /RDP_CERT_UNTRUSTED:([0-9a-f]{64})\|([0-9a-f]{64})?\|(nla|tls)/.exec(message);
  if (!m) return undefined;
  return { presented: m[1], expected: m[2] || undefined, nla: m[3] === 'nla' };
}

export interface PendingRdpPrompt {
  target: string;
  /** Waiting for the user to accept this certificate. */
  cert?: RdpCertPrompt;
  /** Accepted in this dialog; kept so that a mistyped password does not ask again. */
  acceptedCertSha256?: string;
  accessCode?: string;
  connectionMode?: ConnectionMode;
  error?: string;
  busy?: boolean;
}

export interface AppStore {
  version: string;
  platform: Platform;
  deviceId: string;
  identityPubkeyHex: string;
  hostname: string;
  oneTimeCode: string;
  directPort: number;
  natKind: string;
  observedAddr: string | null;
  /** True only after this device's host gets RegisterAck from a signal node. */
  hostRegistered: boolean;
  section: NavSection;
  settingsTab: SettingsTab;
  quickTarget: string;
  pendingSshCommand: string | null;
  pendingSshTarget: string | null;
  activeSession: ActiveSession | null;
  pendingAuth: PendingAuthPrompt | null;
  pendingRdp: PendingRdpPrompt | null;
  settings: Settings;
  peers: PeerBookEntry[];
  recentConnections: RecentConnectionRecord[];
  nodes: SignalNodeMetrics[];
  consoleUrl: string;
  accountToken: string | null;
  accountRefreshToken: string | null;
  accountUser: AccountUserProfile | null;
  accountDevices: ManagedDevice[];
  privateServers: PrivateRelayServer[];
  accountWsConnected: boolean;
  pendingBrowserAuthStates: string[];
  browserAuthWaiting: boolean;
  lastAccountRefreshAt: number;
  lastActivityAt: number;
  toasts: ToastItem[];
  recordRecentConnection: (entry: Omit<RecentConnectionRecord, 'id' | 'lastConnectedAt'>) => void;
  renameRecentConnection: (id: string, alias: string) => void;
  removeRecentConnection: (id: string) => void;
  setSection: (section: NavSection) => void;
  setSettingsTab: (tab: SettingsTab) => void;
  setQuickTarget: (text: string) => void;
  consumePendingSshCommand: () => string | null;
  consumePendingSshTarget: () => string | null;
  setConsoleUrl: (url: string) => void;
  startBrowserLogin: () => Promise<void>;
  completeBrowserAuth: (code: string, state: string) => Promise<void>;
  applyAccountSession: (
    consoleUrl: string,
    token: string,
    user: AccountUserProfile,
    refreshToken?: string | null,
  ) => Promise<void>;
  refreshAccountToken: (opts?: { silent?: boolean }) => Promise<string | null>;
  markUserActivity: () => void;
  withValidAccountToken: <T>(fn: (token: string) => Promise<T>) => Promise<T>;
  syncAccountDevices: (opts?: { silent?: boolean }) => Promise<ManagedDevice[] | null>;
  /** Adds the computer's system service to the signed-in account. */
  registerHostService: (registration: DeviceRegistration) => Promise<void>;
  updateAccountDevice: (deviceId: string, patch: UpdateDevicePatch) => Promise<ManagedDevice | null>;
  removeAccountDevice: (deviceId: string) => Promise<boolean>;
  syncCloudVault: (opts?: { silent?: boolean; pushLocal?: boolean }) => Promise<VaultEntry[] | null>;
  setAccountUser: (user: AccountUserProfile) => void;
  syncAccountNodes: () => Promise<void>;
  refreshNetworkStatus: () => Promise<void>;
  refreshHostRegistration: () => Promise<void>;
  handleAccountWsEvent: (evt: AccountWsEvent) => void;
  setAccountWsConnected: (connected: boolean) => void;
  signOutAccount: () => void;
  startRemoteSession: (
    targetId: string,
    accessCode?: string,
    connectionMode?: ConnectionMode,
  ) => Promise<void>;
  /** Smart address bar: an ID / host, `ssh://`, `sftp://` or `rdp://` target. */
  connectTo: (
    input: string,
    accessCode?: string,
    connectionMode?: ConnectionMode,
  ) => Promise<void>;
  cancelAuthPrompt: () => void;
  submitAuthCode: (code: string) => Promise<void>;
  cancelRdpPrompt: () => void;
  submitRdpConnect: (opts: {
    username: string;
    password: string;
    domain?: string;
    accessCode?: string;
    viaSessionId?: string;
    useNativeClient?: boolean;
    /** The user accepted the certificate shown in `pendingRdp.cert`. */
    trustCert?: boolean;
  }) => Promise<void>;
  endRemoteSession: () => Promise<void>;
  saveSettings: (mutator: (draft: Settings) => void) => Promise<void>;
  rotateCode: () => Promise<void>;
  notify: (text: string, tone?: ToastTone) => void;
  dismissToast: (id: number) => void;
}

/** The name the Console uses for a platform. */
function deskKey(target: string): string {
  return target.trim().replace(/\s+/g, '');
}

/** The password saved in the address book for a device, if any. */
async function findSavedDeskPassword(target: string): Promise<string | undefined> {
  const key = deskKey(target);
  const entries = await api.listVaultEntries().catch(() => [] as VaultEntry[]);
  const saved = entries.find((e) => e.protocol === 'desk' && deskKey(e.target) === key);
  return saved?.password?.trim() || undefined;
}

/**
 * Remembers the password a connection succeeded with, in the device's address book entry (made
 * if there is none), so the next connection needs no typing. A one-time 2FA code typed after
 * `::` is not kept.
 */
async function rememberDeskPassword(target: string, accessCode: string): Promise<void> {
  const password = accessCode.split('::')[0].trim();
  const key = deskKey(target);
  if (!password || !key) return;
  try {
    const entries = await api.listVaultEntries();
    const existing = entries.find((e) => e.protocol === 'desk' && deskKey(e.target) === key);
    if (existing?.password === password) return;
    await api.upsertVaultEntry(
      existing
        ? { ...existing, password }
        : {
            id: `desk-${Date.now()}`,
            alias: formatDeviceId(key),
            protocol: 'desk',
            target: key,
            port: 36588,
            username: '',
            password,
            privateKey: '',
            tags: ['desk'],
            favorite: false,
          },
    );
    if (useApp.getState().accountToken) {
      void useApp.getState().syncCloudVault({ silent: true, pushLocal: true });
    }
  } catch {
    // The connection works either way; it is asked for again next time.
  }
}

function consolePlatform(platform: Platform): string {
  return platform === 'win' ? 'windows' : platform === 'mac' ? 'macos' : platform;
}

export const useApp = create<AppStore>((set, get) => ({
  version: __APP_VERSION__,
  platform: 'linux',
  deviceId: '000000000',
  identityPubkeyHex: '',
  hostname: '',
  oneTimeCode: '------',
  directPort: 36588,
  natKind: 'lan_ready',
  observedAddr: null,
  hostRegistered: false,
  section: 'remote',
  settingsTab: 'general',
  quickTarget: '',
  pendingSshCommand: null,
  pendingSshTarget: null,
  activeSession: null,
  pendingAuth: null,
  pendingRdp: null,
  settings: {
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
  },
  peers: [],
  recentConnections: loadRecentConnections(),
  nodes: [],
  consoleUrl: 'https://omnidesk.omnikoi.com',
  accountToken: null,
  accountRefreshToken: null,
  accountUser: null,
  accountDevices: [],
  privateServers: [],
  accountWsConnected: false,
  pendingBrowserAuthStates: [],
  browserAuthWaiting: false,
  lastAccountRefreshAt: 0,
  lastActivityAt: loadLastActivityAt(),
  toasts: [],

  recordRecentConnection: (entry) => {
    const cleanTarget = entry.target.trim();
    if (!cleanTarget) return;
    const normTarget = entry.protocol === 'desk' ? cleanTarget.replace(/\s+/g, '') : cleanTarget;
    const key = `${entry.protocol}:${normTarget.toLowerCase()}`;
    const prev = get().recentConnections;
    const existing = prev.find((r) => r.id === key);
    const nextItem: RecentConnectionRecord = {
      id: key,
      alias: existing?.alias || entry.alias.trim() || normTarget,
      protocol: entry.protocol,
      target: normTarget,
      port: entry.port,
      username: entry.username || existing?.username || '',
      lastConnectedAt: Date.now(),
    };
    const next = [nextItem, ...prev.filter((r) => r.id !== key)].slice(0, 30);
    saveRecentConnections(next);
    set({ recentConnections: next });
  },

  renameRecentConnection: (id, alias) => {
    const trimmed = alias.trim();
    if (!trimmed) return;
    const next = get().recentConnections.map((r) => (r.id === id ? { ...r, alias: trimmed } : r));
    saveRecentConnections(next);
    set({ recentConnections: next });
  },

  removeRecentConnection: (id) => {
    const next = get().recentConnections.filter((r) => r.id !== id);
    saveRecentConnections(next);
    set({ recentConnections: next });
  },

  setSection: (section) => set({ section }),
  setSettingsTab: (settingsTab) => set({ section: 'settings', settingsTab }),
  setQuickTarget: (quickTarget) => set({ quickTarget }),
  consumePendingSshCommand: () => {
    const cmd = get().pendingSshCommand;
    if (cmd) set({ pendingSshCommand: null });
    return cmd;
  },
  consumePendingSshTarget: () => {
    const tgt = get().pendingSshTarget;
    if (tgt) set({ pendingSshTarget: null });
    return tgt;
  },
  setConsoleUrl: (consoleUrl) => set({ consoleUrl }),

  startBrowserLogin: async () => {
    const { consoleUrl, deviceId, notify } = get();
    const bytes = new Uint8Array(16);
    if (typeof globalThis.crypto?.getRandomValues === 'function') {
      globalThis.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    const authState = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    set((s) => ({
      pendingBrowserAuthStates: [...s.pendingBrowserAuthStates.slice(-4), authState],
      browserAuthWaiting: true,
    }));
    try {
      await api.beginBrowserAuth(consoleUrl, authState, `OmniDesk-${deviceId}`);
      notify(i18n.t('account.browserOpened'), 'info');
    } catch (err) {
      set({ browserAuthWaiting: false });
      notify(err instanceof Error ? err.message : String(err), 'error');
    }
  },

  completeBrowserAuth: async (code, state) => {
    const { consoleUrl, deviceId, pendingBrowserAuthStates, applyAccountSession, notify } = get();
    const cleanCode = code.trim();
    const cleanState = state.trim();
    if (!cleanCode || !cleanState) return;
    if (handledBrowserAuthCodes.has(cleanCode)) return;
    if (!pendingBrowserAuthStates.includes(cleanState)) {
      notify(i18n.t('account.stateMismatch'), 'error');
      return;
    }
    handledBrowserAuthCodes.add(cleanCode);
    if (handledBrowserAuthCodes.size > 32) {
      const oldest = handledBrowserAuthCodes.values().next().value;
      if (oldest) handledBrowserAuthCodes.delete(oldest);
    }
    set((s) => ({
      pendingBrowserAuthStates: s.pendingBrowserAuthStates.filter((st) => st !== cleanState),
      browserAuthWaiting: true,
    }));
    try {
      const tokens = await accountServerApi.exchangeDesktopAuth(
        consoleUrl,
        cleanCode,
        cleanState,
        `OmniDesk-${deviceId}`,
      );
      await applyAccountSession(
        consoleUrl,
        tokens.accessToken,
        tokens.user,
        tokens.refreshToken,
      );
      set({ pendingBrowserAuthStates: [], browserAuthWaiting: false });
      notify(
        i18n.t('account.welcome', { name: tokens.user.displayName || tokens.user.username }),
        'success',
      );
    } catch (err) {
      set({ browserAuthWaiting: false });
      notify(err instanceof Error ? err.message : i18n.t('account.browserFailed'), 'error');
    }
  },

  applyAccountSession: async (consoleUrl, accountToken, accountUser, refreshToken) => {
    const nextRefresh = refreshToken !== undefined ? refreshToken : get().accountRefreshToken;
    const now = Date.now();
    saveLastActivityAt(now);
    await api.saveAccountSession<PersistedAccountSession>({
      consoleUrl,
      accountToken,
      ...(nextRefresh ? { refreshToken: nextRefresh } : {}),
      accountUser,
    });
    set({
      consoleUrl,
      accountToken,
      accountRefreshToken: nextRefresh ?? null,
      accountUser,
      lastAccountRefreshAt: now,
      lastActivityAt: now,
    });
    await get().syncAccountNodes();
    void get().syncAccountDevices({ silent: true });
    void get().syncCloudVault({ silent: true });
  },

  markUserActivity: () => {
    const now = Date.now();
    if (now - get().lastActivityAt < 30_000) return;
    saveLastActivityAt(now);
    set({ lastActivityAt: now });
  },

  refreshAccountToken: async (opts) => {
    if (inFlightAccountRefresh) {
      return inFlightAccountRefresh;
    }
    const { consoleUrl, accountRefreshToken, activeSession, lastActivityAt } = get();
    if (!accountRefreshToken) return null;

    if (!activeSession && Date.now() - lastActivityAt >= SESSION_INACTIVITY_LIMIT_MS) {
      get().signOutAccount();
      get().notify(i18n.t('account.idleSignedOut'), 'warn');
      return null;
    }

    const task = (async () => {
      let usedRefreshToken = accountRefreshToken;
      try {
        const disk = await api.loadAccountSession<PersistedAccountSession>().catch(() => null);
        if (
          disk?.accountToken &&
          disk.accountToken !== get().accountToken &&
          isAccessTokenFresh(disk.accountToken, 5 * 60 * 1000)
        ) {
          set({
            accountToken: disk.accountToken,
            accountRefreshToken: disk.refreshToken ?? accountRefreshToken,
            accountUser: disk.accountUser ?? get().accountUser,
            lastAccountRefreshAt: Date.now(),
          });
          return disk.accountToken;
        }
        if (disk?.refreshToken) {
          usedRefreshToken = disk.refreshToken;
        }

        const refreshed = await accountServerApi.refresh(consoleUrl, usedRefreshToken);
        const now = Date.now();
        await api.saveAccountSession<PersistedAccountSession>({
          consoleUrl,
          accountToken: refreshed.accessToken,
          refreshToken: refreshed.refreshToken,
          accountUser: refreshed.user,
        });
        set({
          accountToken: refreshed.accessToken,
          accountRefreshToken: refreshed.refreshToken,
          accountUser: refreshed.user,
          lastAccountRefreshAt: now,
        });
        return refreshed.accessToken;
      } catch (err) {
        if (err instanceof ConsoleApiError && (err.status === 401 || err.status === 403)) {
          // If another window or fast dev reload rotated the refresh token concurrently,
          // adopt the newer on-disk session instead of falsely signing the user out.
          const latest = await api.loadAccountSession<PersistedAccountSession>().catch(() => null);
          if (
            latest?.accountToken &&
            latest.refreshToken &&
            latest.refreshToken !== usedRefreshToken
          ) {
            set({
              accountToken: latest.accountToken,
              accountRefreshToken: latest.refreshToken,
              accountUser: latest.accountUser ?? get().accountUser,
              lastAccountRefreshAt: Date.now(),
            });
            return latest.accountToken;
          }
          get().signOutAccount();
          if (!opts?.silent || err.status === 401 || err.status === 403) {
            get().notify(i18n.t('account.sessionExpiredSignedOut'), 'warn');
          }
        }
        return null;
      } finally {
        inFlightAccountRefresh = null;
      }
    })();

    inFlightAccountRefresh = task;
    return task;
  },

  withValidAccountToken: async (fn) => {
    const token = get().accountToken;
    if (!token) {
      throw new Error(i18n.t('account.notSignedIn'));
    }
    try {
      return await fn(token);
    } catch (err) {
      if (!isTokenExpiredError(err)) throw err;
      const hadRefreshToken = Boolean(get().accountRefreshToken);
      const renewed = await get().refreshAccountToken({ silent: true });
      if (renewed) {
        return await fn(renewed);
      }
      if (!hadRefreshToken && get().accountToken) {
        get().signOutAccount();
        get().notify(i18n.t('account.expired'), 'warn');
      }
      throw err;
    }
  },

  syncAccountDevices: async (opts) => {
    const {
      consoleUrl,
      accountToken,
      accountUser,
      deviceId,
      identityPubkeyHex,
      hostname,
      platform,
      version,
      withValidAccountToken,
      notify,
    } = get();
    if (!accountToken || !accountUser) return null;
    try {
      const devices = await withValidAccountToken(async (tok) => {
        const list = await accountServerApi.listDevices(consoleUrl, tok);
        const cleanSelfId = deviceId.replace(/\s+/g, '');
        const hasSelf =
          Boolean(cleanSelfId) &&
          list.some((d) => d.deviceId.replace(/\s+/g, '') === cleanSelfId && !d.revoked);
        // The system service belongs to the whole computer: it joins an account only when
        // someone binds it in the settings.
        const ownHost = (await api.hostServiceStatus()).state !== 'running';
        if (
          !hasSelf &&
          ownHost &&
          cleanSelfId &&
          /^[0-9a-fA-F]{64}$/.test(identityPubkeyHex)
        ) {
          try {
            const registered = await accountServerApi.registerDevice(consoleUrl, tok, {
              deviceId: cleanSelfId,
              identityPubkeyHex,
              alias: hostname || `omnidesk-${cleanSelfId}`,
              hostname: hostname || `omnidesk-${cleanSelfId}`,
              platform: consolePlatform(platform),
              clientVersion: version,
            });
            return [registered, ...list.filter((d) => d.deviceId !== registered.deviceId)];
          } catch {
            // Host daemon may already be registering or quota reached; return server list
          }
        }
        return list;
      });
      set({ accountDevices: devices });
      return devices;
    } catch (err) {
      if (!opts?.silent && !isTokenExpiredError(err)) {
        notify(err instanceof Error ? err.message : String(err), 'error');
      }
      return null;
    }
  },

  registerHostService: async (registration) => {
    const { consoleUrl, hostname, platform, version, withValidAccountToken, syncAccountDevices } =
      get();
    const name = hostname || `omnidesk-${registration.deviceId}`;
    await withValidAccountToken((tok) =>
      accountServerApi.registerDevice(consoleUrl, tok, {
        ...registration,
        alias: name,
        hostname: name,
        platform: consolePlatform(platform),
        clientVersion: version,
      }),
    );
    await syncAccountDevices({ silent: true });
  },

  updateAccountDevice: async (targetDeviceId, patch) => {
    const { consoleUrl, accountToken, withValidAccountToken, notify } = get();
    if (!accountToken) return null;
    try {
      const updated = await withValidAccountToken((tok) =>
        accountServerApi.updateDevice(consoleUrl, tok, targetDeviceId, patch),
      );
      set((s) => ({
        accountDevices: s.accountDevices.map((d) =>
          d.deviceId === updated.deviceId ? updated : d,
        ),
      }));
      return updated;
    } catch (err) {
      if (!isTokenExpiredError(err)) {
        notify(err instanceof Error ? err.message : String(err), 'error');
      }
      return null;
    }
  },

  removeAccountDevice: async (targetDeviceId) => {
    const { consoleUrl, accountToken, withValidAccountToken, notify } = get();
    if (!accountToken) return false;
    try {
      await withValidAccountToken((tok) =>
        accountServerApi.revokeDevice(consoleUrl, tok, targetDeviceId),
      );
      set((s) => ({
        accountDevices: s.accountDevices.filter((d) => d.deviceId !== targetDeviceId),
      }));
      return true;
    } catch (err) {
      if (!isTokenExpiredError(err)) {
        notify(err instanceof Error ? err.message : String(err), 'error');
      }
      return false;
    }
  },

  syncCloudVault: async (opts) => {
    const { consoleUrl, accountToken, accountUser, withValidAccountToken, notify } = get();
    if (!accountToken || !accountUser) return null;
    const passphrase = deriveAutoVaultPassphrase(accountUser);
    try {
      return await withValidAccountToken(async (tok) => {
        let snap = await accountServerApi.getCloudVault(consoleUrl, tok);
        let latestList: VaultEntry[] = await api.listVaultEntries();
        if (snap.ciphertextB64 && !opts?.pushLocal) {
          try {
            latestList = await api.importEncryptedVaultBlob(snap.ciphertextB64, passphrase);
          } catch {
            // If legacy cloud blob used an older manual passphrase, overwrite with auto-synced local vault on push
          }
        }
        if (opts?.pushLocal || latestList.length > 0) {
          const b64 = await api.exportEncryptedVaultBlob(passphrase);
          try {
            await accountServerApi.putCloudVault(consoleUrl, tok, snap.revision, b64);
          } catch (putErr) {
            if (putErr instanceof ConsoleApiError && putErr.status === 409) {
              snap = await accountServerApi.getCloudVault(consoleUrl, tok);
              if (snap.ciphertextB64 && !opts?.pushLocal) {
                try {
                  latestList = await api.importEncryptedVaultBlob(snap.ciphertextB64, passphrase);
                } catch {
                  // Ignore unreadable conflicting blob
                }
              }
              const retryB64 = await api.exportEncryptedVaultBlob(passphrase);
              await accountServerApi.putCloudVault(consoleUrl, tok, snap.revision, retryB64);
            } else {
              throw putErr;
            }
          }
        }
        if (!opts?.silent) {
          notify(i18n.t('account.devicesSynced'), 'success');
        }
        return latestList;
      });
    } catch (err) {
      if (!opts?.silent && !isTokenExpiredError(err)) {
        notify(err instanceof Error ? err.message : String(err), 'error');
      }
      return null;
    }
  },

  setAccountUser: (accountUser) => {
    const { consoleUrl, accountToken, accountRefreshToken } = get();
    if (accountToken) {
      void api.saveAccountSession<PersistedAccountSession>({
        consoleUrl,
        accountToken,
        ...(accountRefreshToken ? { refreshToken: accountRefreshToken } : {}),
        accountUser,
      });
    }
    set({ accountUser });
  },

  syncAccountNodes: async () => {
    const { consoleUrl, accountToken, withValidAccountToken } = get();
    try {
      if (accountToken) {
        const [netmap, privateServers] = await withValidAccountToken(async (tok) => {
          const [nm, srvs] = await Promise.all([
            accountServerApi.getAccountNetMap(consoleUrl, tok),
            accountServerApi.listMyServers(consoleUrl, tok).catch(() => [] as PrivateRelayServer[]),
          ]);
          return [nm, srvs] as const;
        });
        const mapped = mapNetMapToMetrics(netmap, privateServers);
        set((s) => ({
          privateServers,
          nodes: mapped.length > 0 ? mapped : s.nodes,
        }));
      } else {
        const netmap = await accountServerApi.getPublicNetMap(consoleUrl);
        const mapped = mapNetMapToMetrics(netmap, []);
        set((s) => ({
          privateServers: [],
          nodes: mapped.length > 0 ? mapped : s.nodes,
        }));
      }
    } catch {
      // Ignore transient network errors when offline
    }
  },

  refreshHostRegistration: async () => {
    try {
      const snap = await api.getHostListenStatus();
      set({ hostRegistered: snap.registered });
    } catch {
      set({ hostRegistered: false });
    }
  },

  refreshNetworkStatus: async () => {
    try {
      const snap = await api.getNetworkStatus();
      set((s) => ({
        natKind: snap.natKind,
        observedAddr: snap.observedAddr,
        directPort: snap.directPort,
        nodes: s.privateServers.length > 0 && s.nodes.length > 0 ? s.nodes : snap.nodes,
      }));
    } catch {
      // Ignore transient IPC errors
    }
  },

  handleAccountWsEvent: (evt) => {
    if (evt.type === 'device_updated') {
      set((s) => {
        if (evt.device.revoked) {
          return {
            accountDevices: s.accountDevices.filter((x) => x.deviceId !== evt.device.deviceId),
          };
        }
        const exists = s.accountDevices.some((x) => x.deviceId === evt.device.deviceId);
        const next = exists
          ? s.accountDevices.map((x) => (x.deviceId === evt.device.deviceId ? evt.device : x))
          : [evt.device, ...s.accountDevices];
        return { accountDevices: next };
      });
    } else if (evt.type === 'device_removed') {
      set((s) => ({
        accountDevices: s.accountDevices.filter((x) => x.deviceId !== evt.device_id),
      }));
    } else if (evt.type === 'user_server_updated') {
      set((s) => {
        const exists = s.privateServers.some((x) => x.serverId === evt.server.serverId);
        const next = exists
          ? s.privateServers.map((x) => (x.serverId === evt.server.serverId ? evt.server : x))
          : [evt.server, ...s.privateServers];
        return { privateServers: next };
      });
    } else if (evt.type === 'user_server_removed') {
      set((s) => ({
        privateServers: s.privateServers.filter((x) => x.serverId !== evt.server_id),
      }));
    } else if (evt.type === 'account_netmap_updated') {
      set((s) => {
        const mapped = mapNetMapToMetrics(evt.netmap, s.privateServers);
        return mapped.length > 0 ? { nodes: mapped } : {};
      });
      get().notify(
        i18n.t('network.toast.netmapSynced', {
          rev: evt.netmap.payload.revision,
          count: evt.netmap.payload.signal_nodes.length,
        }),
        'info',
      );
    }
  },

  setAccountWsConnected: (accountWsConnected) => set({ accountWsConnected }),

  signOutAccount: () => {
    void api.saveAccountSession(null);
    set({
      accountToken: null,
      accountRefreshToken: null,
      accountUser: null,
      accountDevices: [],
      privateServers: [],
      accountWsConnected: false,
      pendingBrowserAuthStates: [],
      browserAuthWaiting: false,
    });
    void get().syncAccountNodes();
    void get().refreshNetworkStatus();
  },

  startRemoteSession: async (targetId, accessCode, connectionMode) => {
    get().markUserActivity();
    const { consoleUrl, accountToken, accountUser, accountDevices, notify } = get();
    const cleanId = targetId.replace(/\s+/g, '');
    const matchedDevice = accountDevices.find(
      (d) => d.deviceId.replace(/\s+/g, '') === cleanId && !d.revoked,
    );
    // The window opens at once and shows the connection under way: connecting can take seconds
    // (hole punching, a relay, the remote user's consent), and nothing appeared until it was up.
    const connectingId = await api.openConnectingWindow(cleanId).catch(() => null);
    let sessionId: string;
    try {
      sessionId = await api.openRemoteSession(targetId, accessCode, {
        consoleUrl,
        accessToken: accountToken ?? undefined,
        groupHashHex: accountUser?.groupHashHex ?? undefined,
        connectionMode,
        preferredNodeId: matchedDevice?.connectedNodeId ?? undefined,
      });
    } catch (err) {
      if (connectingId) {
        const msg = err instanceof Error ? err.message : String(err);
        // A password prompt in the main window takes over; any other failure shows here too.
        const reason = /AUTH_REQUIRED:|AUTH_REJECTED:/.test(msg)
          ? null
          : msg.replace(/^.*?CONTROL_DISABLED:/, '').trim() || msg;
        void api.failSessionWindow(connectingId, reason).catch(() => {});
      }
      throw err;
    }
    get().recordRecentConnection({
      alias: cleanId,
      protocol: 'desk',
      target: cleanId,
      port: 36588,
      username: '',
    });
    if (accessCode?.trim()) void rememberDeskPassword(cleanId, accessCode);
    if (connectingId) {
      const accountId = accountUser?.id;
      const usePassword = Boolean(accessCode?.trim());
      const sameAccount = () =>
        get().accountUser?.id === accountId && get().consoleUrl === consoleUrl;
      const unwatch = await watchReconnect(connectingId, sessionId, async () => {
        const code = usePassword ? await findSavedDeskPassword(cleanId) : undefined;
        const current = get();
        if (!sameAccount() || (usePassword && !code)) {
          throw new Error(i18n.t('session.ended'));
        }
        const next = await api.openRemoteSession(cleanId, code, {
          consoleUrl,
          accessToken: current.accountToken ?? undefined,
          groupHashHex: current.accountUser?.groupHashHex ?? undefined,
          connectionMode,
          preferredNodeId: current.accountDevices.find(
            (d) => deskKey(d.deviceId) === cleanId && !d.revoked,
          )?.connectedNodeId ?? undefined,
        });
        if (!sameAccount()) {
          await api.closeRemoteSession(next).catch(() => {});
          throw new Error(i18n.t('session.ended'));
        }
        return next;
      }).catch(() => undefined);
      try {
        await api.attachSessionWindow(connectingId, sessionId);
      } catch {
        unwatch?.();
        // Closed while connecting: nobody wants this session any more.
        await api.closeRemoteSession(sessionId).catch(() => {});
        return;
      }
    } else {
      await api.openSessionWindow(sessionId, targetId);
    }
    const modeTag =
      connectionMode === 'force_direct'
        ? ` · ${i18n.t('connect.route.directOnly')}`
        : connectionMode === 'peer_relay'
          ? ` · ${i18n.t('connect.route.relayOnly')}`
          : '';
    notify(i18n.t('connect.toast.sessionWindow', { target: targetId, mode: modeTag }), 'success');
    if (!tunHintShown) {
      tunHintShown = true;
      void api.detectTunProxy().then((tun) => {
        if (tun) {
          notify(
            i18n.t('connect.toast.tunProxy'),
            'warn',
          );
        }
      });
    }
  },

  connectTo: async (input, accessCode, connectionMode) => {
    const raw = input.trim();
    if (!raw) return;
    const { protocol, target } = parseConnectTarget(raw);
    if (!target) return;
    if (protocol === 'ssh') {
      const sshCmd = buildSafeSshCommand(target);
      set({
        pendingSshTarget: target,
        pendingSshCommand: sshCmd,
      });
      if (!sshCmd) {
        get().notify(i18n.t('connect.toast.sshInvalid'), 'error');
        return;
      }
      try {
        const opened = await api.openSshWindow(target, sshCmd);
        if (opened) {
          const parsed = parseUserHostPort(target, 22);
          get().recordRecentConnection({
            alias: parsed.target,
            protocol: 'ssh',
            target: parsed.target,
            port: parsed.port,
            username: parsed.username,
          });
          get().notify(i18n.t('connect.toast.sshWindow', { target }), 'success');
          return;
        }
      } catch (err) {
        get().notify(err instanceof Error ? err.message : String(err), 'error');
      }
      return;
    }
    if (protocol === 'sftp') {
      try {
        const opened = await api.openTransferWindow(undefined, `sftp://${target}`);
        if (opened) {
          get().notify(i18n.t('connect.toast.transferWindow', { target }), 'success');
          return;
        }
      } catch (err) {
        get().notify(err instanceof Error ? err.message : String(err), 'error');
      }
      return;
    }
    if (protocol === 'rdp') {
      set({
        pendingRdp: {
          target,
          accessCode: accessCode?.trim() || undefined,
          connectionMode,
        },
      });
      return;
    }

    const isDemo = target.toLowerCase() === 'demo' || target.toLowerCase() === 'loopback';
    const typedCode = accessCode?.trim();
    // Without a password given, the one remembered from the last successful connection. Sent
    // with the same-account proof too: the host checks that first, the password only after.
    const savedCode = !isDemo && !typedCode ? await findSavedDeskPassword(target) : undefined;
    const trimmedCode = typedCode || savedCode;
    const hasAccount = Boolean(get().accountToken && get().accountUser?.groupHashHex);

    // If not signed in and no access code was typed or saved, prompt immediately;
    // if signed in, attempt same-account passwordless direct connect first!
    if (!isDemo && !trimmedCode && !hasAccount) {
      set({ pendingAuth: { targetId: target, connectionMode } });
      return;
    }

    try {
      await get().startRemoteSession(target, trimmedCode, connectionMode);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (savedCode && msg.includes('AUTH_REJECTED:')) {
        // The remembered password no longer works (changed, or a one-time code that rotated).
        set({
          pendingAuth: { targetId: target, connectionMode, error: i18n.t('auth.savedRejected') },
        });
      } else if (msg.includes('CONTROL_DISABLED:')) {
        const clean = msg.replace(/^.*?CONTROL_DISABLED:/, '').trim();
        get().notify(clean || i18n.t('auth.controlDisabled'), 'error');
      } else if (msg.includes('AUTH_REQUIRED:') || msg.includes('AUTH_REJECTED:')) {
        const clean = msg.replace(/^.*?(AUTH_REQUIRED:|AUTH_REJECTED:)/, '').trim();
        set({
          pendingAuth: {
            targetId: target,
            connectionMode,
            error: clean || i18n.t('auth.wrongCode'),
          },
        });
      } else {
        get().notify(i18n.t('connect.toast.failed', { reason: msg }), 'error');
      }
    }
  },

  cancelAuthPrompt: () => set({ pendingAuth: null }),

  submitAuthCode: async (code) => {
    const cur = get().pendingAuth;
    if (!cur) return;
    const trimmed = code.trim();
    if (!trimmed) {
      set({ pendingAuth: { ...cur, error: i18n.t('auth.emptyCode') } });
      return;
    }
    set({ pendingAuth: { ...cur, busy: true, error: undefined } });
    try {
      await get().startRemoteSession(cur.targetId, trimmed, cur.connectionMode);
      set({ pendingAuth: null });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes('CONTROL_DISABLED:')) {
        const clean = msg.replace(/^.*?CONTROL_DISABLED:/, '').trim();
        set({ pendingAuth: null });
        get().notify(clean || i18n.t('auth.controlDisabled'), 'error');
      } else {
        const clean = msg.replace(/^.*?(AUTH_REQUIRED:|AUTH_REJECTED:)/, '').trim();
        set({
          pendingAuth: {
            targetId: cur.targetId,
            connectionMode: cur.connectionMode,
            busy: false,
            error: clean || msg,
          },
        });
      }
    }
  },

  cancelRdpPrompt: () => set({ pendingRdp: null }),

  submitRdpConnect: async ({ trustCert, ...opts }) => {
    const cur = get().pendingRdp;
    if (!cur) return;
    const acceptedCertSha256 = (trustCert && cur.cert?.presented) || cur.acceptedCertSha256;
    const effectiveCode = opts.accessCode?.trim() || cur.accessCode?.trim() || undefined;
    set({
      pendingRdp: {
        ...cur,
        accessCode: effectiveCode,
        busy: true,
        error: undefined,
      },
    });
    try {
      const { consoleUrl, accountToken, accountUser } = get();
      const res = await api.launchRdpSession(cur.target, {
        ...opts,
        acceptedCertSha256,
        accessCode: effectiveCode,
        consoleUrl,
        accessToken: accountToken ?? undefined,
        groupHashHex: accountUser?.groupHashHex ?? undefined,
        connectionMode: cur.connectionMode,
      });
      const parsed = parseUserHostPort(cur.target, 3389);
      get().recordRecentConnection({
        alias: parsed.target,
        protocol: 'rdp',
        target: parsed.target,
        port: parsed.port,
        username: opts.username || parsed.username,
      });
      set({ pendingRdp: null });
      get().notify(i18n.t('rdp.started', { info: res }), 'success');
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      const msg = rawMsg
        .replace(/^.*?(AUTH_REQUIRED:|AUTH_REJECTED:|CONTROL_DISABLED:)/, '')
        .trim();
      const cert = parseRdpCertError(rawMsg);
      set({
        pendingRdp: {
          target: cur.target,
          accessCode: effectiveCode,
          connectionMode: cur.connectionMode,
          busy: false,
          cert,
          acceptedCertSha256,
          error: cert ? undefined : msg || rawMsg,
        },
      });
    }
  },

  endRemoteSession: async () => {
    const cur = get().activeSession;
    set({ activeSession: null });
    if (cur) {
      await api.closeRemoteSession(cur.sessionId);
    }
  },

  saveSettings: async (mutator) => {
    const prev = get().settings;
    const draft = structuredClone(prev);
    mutator(draft);
    let saved: Settings;
    try {
      saved = await api.saveSettings(draft);
    } catch (err) {
      // The host refused, e.g. because the administrator prompt was closed: nothing changed.
      get().notify(hostErrorText(err), 'error');
      return;
    }
    set({ settings: saved });
    const lang = saved.language === 'auto' ? systemLang() : saved.language;
    void i18n.changeLanguage(lang);
    applyTheme(saved.appearance, get().platform, true);
  },

  rotateCode: async () => {
    const oneTimeCode = await api.rotateOneTimeCode();
    set({ oneTimeCode });
  },

  notify: (text, tone = 'info') => {
    const id = nextToastId++;
    set((s) => ({ toasts: [...s.toasts, { id, text, tone }] }));
  },

  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
}));
