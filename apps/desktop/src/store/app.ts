import {
  parseConnectTarget,
  type PeerBookEntry,
  type Settings,
  type SignalNodeMetrics,
} from '@omnidesk/ui-shared';
import type { Platform, ToastItem, ToastTone } from 'omni-ui';
import { create } from 'zustand';

import i18n, { systemLang } from '../i18n';
import { api } from '../lib/api';
import {
  accountServerApi,
  mapNetMapToMetrics,
  type AccountUserProfile,
  type AccountWsEvent,
  type PrivateRelayServer,
} from '../lib/consoleClient';
import { applyTheme } from '../lib/theme';

export type NavSection = 'remote' | 'devices' | 'terminals' | 'transfers' | 'network' | 'settings';

export type SettingsTab = 'general' | 'appearance' | 'network' | 'security' | 'about';

let nextToastId = 1;
export const LEGACY_ACCOUNT_STORAGE_KEY = 'omnidesk.desktop.account.v1';

export interface PersistedAccountSession {
  consoleUrl: string;
  accountToken: string;
  accountUser: AccountUserProfile;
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

export interface AppStore {
  version: string;
  platform: Platform;
  deviceId: string;
  oneTimeCode: string;
  directPort: number;
  natKind: string;
  observedAddr: string | null;
  section: NavSection;
  settingsTab: SettingsTab;
  quickTarget: string;
  pendingSshCommand: string | null;
  activeSession: ActiveSession | null;
  settings: Settings;
  peers: PeerBookEntry[];
  nodes: SignalNodeMetrics[];
  consoleUrl: string;
  accountToken: string | null;
  accountUser: AccountUserProfile | null;
  privateServers: PrivateRelayServer[];
  accountWsConnected: boolean;
  toasts: ToastItem[];
  setSection: (section: NavSection) => void;
  setSettingsTab: (tab: SettingsTab) => void;
  setQuickTarget: (text: string) => void;
  consumePendingSshCommand: () => string | null;
  setConsoleUrl: (url: string) => void;
  applyAccountSession: (consoleUrl: string, token: string, user: AccountUserProfile) => Promise<void>;
  setAccountUser: (user: AccountUserProfile) => void;
  syncAccountNodes: () => Promise<void>;
  refreshNetworkStatus: () => Promise<void>;
  handleAccountWsEvent: (evt: AccountWsEvent) => void;
  setAccountWsConnected: (connected: boolean) => void;
  signOutAccount: () => void;
  startRemoteSession: (targetId: string, accessCode?: string) => Promise<void>;
  /** Smart address bar: an ID / host, `ssh://`, `sftp://` or `rdp://` target. */
  connectTo: (input: string, accessCode?: string) => Promise<void>;
  endRemoteSession: () => Promise<void>;
  saveSettings: (mutator: (draft: Settings) => void) => Promise<void>;
  rotateCode: () => Promise<void>;
  notify: (text: string, tone?: ToastTone) => void;
  dismissToast: (id: number) => void;
}

export const useApp = create<AppStore>((set, get) => ({
  version: __APP_VERSION__,
  platform: 'linux',
  deviceId: '000000000',
  oneTimeCode: '------',
  directPort: 36588,
  natKind: 'lan_ready',
  observedAddr: null,
  section: 'remote',
  settingsTab: 'general',
  quickTarget: '',
  pendingSshCommand: null,
  activeSession: null,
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
      allowRemoteInput: true,
      allowClipboardSync: true,
      allowFileTransfer: true,
    },
  },
  peers: [],
  nodes: [],
  consoleUrl: 'https://omnidesk.omnikoi.com',
  accountToken: null,
  accountUser: null,
  privateServers: [],
  accountWsConnected: false,
  toasts: [],

  setSection: (section) => set({ section }),
  setSettingsTab: (settingsTab) => set({ section: 'settings', settingsTab }),
  setQuickTarget: (quickTarget) => set({ quickTarget }),
  consumePendingSshCommand: () => {
    const cmd = get().pendingSshCommand;
    if (cmd) set({ pendingSshCommand: null });
    return cmd;
  },
  setConsoleUrl: (consoleUrl) => set({ consoleUrl }),

  applyAccountSession: async (consoleUrl, accountToken, accountUser) => {
    await api.saveAccountSession<PersistedAccountSession>({
      consoleUrl,
      accountToken,
      accountUser,
    });
    set({ consoleUrl, accountToken, accountUser });
    await get().syncAccountNodes();
  },

  setAccountUser: (accountUser) => {
    const { consoleUrl, accountToken } = get();
    if (accountToken) {
      void api.saveAccountSession<PersistedAccountSession>({
        consoleUrl,
        accountToken,
        accountUser,
      });
    }
    set({ accountUser });
  },

  syncAccountNodes: async () => {
    const { consoleUrl, accountToken } = get();
    if (!accountToken) return;
    try {
      const [privateServers, netmap] = await Promise.all([
        accountServerApi.listPrivateServers(consoleUrl, accountToken),
        accountServerApi.getAccountNetMap(consoleUrl, accountToken),
      ]);
      const mapped = mapNetMapToMetrics(netmap, privateServers);
      set((s) => ({
        privateServers,
        nodes: mapped.length > 0 ? mapped : s.nodes,
      }));

      const activeAddrs = privateServers
        .filter((srv) => srv.status !== 'offline')
        .map((srv) => srv.publicAddr);
      if (activeAddrs.length > 0) {
        await get().saveSettings((draft) => {
          const merged = Array.from(new Set([...activeAddrs, ...draft.network.bootstrapServers]));
          draft.network.bootstrapServers = merged;
        });
      }
    } catch {
      // Ignore transient network errors when offline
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
    if (evt.type === 'user_server_updated') {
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
      accountUser: null,
      privateServers: [],
      accountWsConnected: false,
    });
  },

  startRemoteSession: async (targetId, accessCode) => {
    const { consoleUrl, accountToken, accountUser } = get();
    const sessionId = await api.openRemoteSession(targetId, accessCode, {
      consoleUrl,
      accessToken: accountToken ?? undefined,
      groupHashHex: accountUser?.groupHashHex ?? undefined,
    });
    set({ activeSession: { sessionId, targetId }, section: 'remote' });
  },

  connectTo: async (input, accessCode) => {
    const raw = input.trim();
    if (!raw) return;
    const { protocol, target } = parseConnectTarget(raw);
    if (!target) return;
    if (protocol === 'ssh' || protocol === 'sftp') {
      const sshCmd = buildSafeSshCommand(target);
      set({
        section: 'terminals',
        activeSession: null,
        pendingSshCommand: sshCmd,
      });
      get().notify(i18n.t('connect.toast.ssh', { target }), 'info');
      return;
    }
    if (protocol === 'rdp') {
      try {
        await api.launchRdpSession(target);
        get().notify(i18n.t('connect.toast.rdp', { target }), 'info');
      } catch (err) {
        get().notify(i18n.t('connect.toast.failed', { reason: String(err) }), 'error');
      }
      return;
    }
    try {
      await get().startRemoteSession(target, accessCode);
    } catch (err) {
      get().notify(i18n.t('connect.toast.failed', { reason: String(err) }), 'error');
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
    const saved = await api.saveSettings(draft);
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
