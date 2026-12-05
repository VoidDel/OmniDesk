import type { PeerBookEntry, Settings, SignalNodeMetrics } from '@omnidesk/ui-shared';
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

export type NavSection =
  | 'remote'
  | 'devices'
  | 'servers'
  | 'recent'
  | 'lan'
  | 'terminals'
  | 'transfers'
  | 'diagnostics'
  | 'settings';

export type SettingsTab =
  | 'general'
  | 'appearance'
  | 'network'
  | 'security'
  | 'display'
  | 'about';

let nextToastId = 1;
export const DEFAULT_CONSOLE_URL = 'https://omnidesk.omnikoi.com';
const ACCOUNT_STORAGE_KEY = 'omnidesk.desktop.account.v1';

interface PersistedAccountSession {
  consoleUrl: string;
  accountToken: string;
  accountUser: AccountUserProfile;
}

function readStoredAccount(): PersistedAccountSession | null {
  try {
    const raw = globalThis.localStorage?.getItem(ACCOUNT_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as PersistedAccountSession) : null;
  } catch {
    return null;
  }
}

function writeStoredAccount(data: PersistedAccountSession | null) {
  try {
    if (!data) globalThis.localStorage?.removeItem(ACCOUNT_STORAGE_KEY);
    else globalThis.localStorage?.setItem(ACCOUNT_STORAGE_KEY, JSON.stringify(data));
  } catch {
    // Ignore storage quota errors
  }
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
  section: NavSection;
  settingsTab: SettingsTab;
  quickTarget: string;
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
  setConsoleUrl: (url: string) => void;
  applyAccountSession: (consoleUrl: string, token: string, user: AccountUserProfile) => Promise<void>;
  setAccountUser: (user: AccountUserProfile) => void;
  syncAccountNodes: () => Promise<void>;
  handleAccountWsEvent: (evt: AccountWsEvent) => void;
  setAccountWsConnected: (connected: boolean) => void;
  signOutAccount: () => void;
  startRemoteSession: (targetId: string) => Promise<void>;
  endRemoteSession: () => Promise<void>;
  saveSettings: (mutator: (draft: Settings) => void) => Promise<void>;
  rotateCode: () => Promise<void>;
  notify: (text: string, tone?: ToastTone) => void;
  dismissToast: (id: number) => void;
}

const storedAccount = readStoredAccount();

export const useApp = create<AppStore>((set, get) => ({
  version: __APP_VERSION__,
  platform: 'linux',
  deviceId: '000000000',
  oneTimeCode: '------',
  section: 'remote',
  settingsTab: 'general',
  quickTarget: '',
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
    },
  },
  peers: [],
  nodes: [
    {
      nodeId: 'sig-local-01',
      region: 'Local / Primary',
      rttMs: 12,
      jitterMs: 1.4,
      lossRatio: 0,
      availableMbps: 940,
      activeUsers: 18,
      maxUsers: 5000,
      selected: true,
    },
  ],
  consoleUrl:
    storedAccount?.consoleUrl && storedAccount.consoleUrl !== 'http://127.0.0.1:36590'
      ? storedAccount.consoleUrl
      : DEFAULT_CONSOLE_URL,
  accountToken: storedAccount?.accountToken ?? null,
  accountUser: storedAccount?.accountUser ?? null,
  privateServers: [],
  accountWsConnected: false,
  toasts: [],

  setSection: (section) => set({ section }),
  setSettingsTab: (settingsTab) => set({ section: 'settings', settingsTab }),
  setQuickTarget: (quickTarget) => set({ quickTarget }),
  setConsoleUrl: (consoleUrl) => set({ consoleUrl }),

  applyAccountSession: async (consoleUrl, accountToken, accountUser) => {
    writeStoredAccount({ consoleUrl, accountToken, accountUser });
    set({ consoleUrl, accountToken, accountUser });
    await get().syncAccountNodes();
  },

  setAccountUser: (accountUser) => {
    const { consoleUrl, accountToken } = get();
    if (accountToken) {
      writeStoredAccount({ consoleUrl, accountToken, accountUser });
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

      // Automatically push active private server endpoints into local bootstrapServers!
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
        `Synced AccountNetMap rev #${evt.netmap.payload.revision} (${evt.netmap.payload.signal_nodes.length} nodes)`,
        'info',
      );
    }
  },

  setAccountWsConnected: (accountWsConnected) => set({ accountWsConnected }),

  signOutAccount: () => {
    writeStoredAccount(null);
    set({
      accountToken: null,
      accountUser: null,
      privateServers: [],
      accountWsConnected: false,
    });
  },

  startRemoteSession: async (targetId) => {
    const { consoleUrl, accountToken, accountUser, notify } = get();
    try {
      const sessionId = await api.openRemoteSession(targetId, {
        consoleUrl,
        accessToken: accountToken ?? undefined,
        groupHashHex: accountUser?.groupHashHex ?? undefined,
      });
      set({ activeSession: { sessionId, targetId } });
    } catch (err) {
      notify(err instanceof Error ? err.message : String(err), 'error');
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
