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

export type NavSection =
  | 'remote'
  | 'devices'
  | 'terminals'
  | 'transfers'
  | 'monitor'
  | 'network'
  | 'settings';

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

export interface PendingAuthPrompt {
  targetId: string;
  error?: string;
  busy?: boolean;
}

export interface PendingRdpPrompt {
  target: string;
  error?: string;
  busy?: boolean;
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
  pendingSshTarget: string | null;
  activeSession: ActiveSession | null;
  pendingAuth: PendingAuthPrompt | null;
  pendingRdp: PendingRdpPrompt | null;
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
  consumePendingSshTarget: () => string | null;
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
  cancelAuthPrompt: () => void;
  submitAuthCode: (code: string) => Promise<void>;
  cancelRdpPrompt: () => void;
  submitRdpConnect: (opts: {
    username: string;
    password: string;
    domain?: string;
    viaSessionId?: string;
    useNativeClient?: boolean;
  }) => Promise<void>;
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
      bootstrapServers: ['127.0.0.1:36580'],
      enableIpv6: true,
      enableUpnp: true,
      peerRelayAssist: true,
      maxPeerRelayMbps: 4,
    },
    security: {
      allowIncomingControl: true,
      allowSameAccountDirect: true,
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
  consumePendingSshTarget: () => {
    const tgt = get().pendingSshTarget;
    if (tgt) set({ pendingSshTarget: null });
    return tgt;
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
    try {
      const netmap = accountToken
        ? await accountServerApi.getAccountNetMap(consoleUrl, accountToken)
        : await accountServerApi.getPublicNetMap(consoleUrl);
      const mapped = mapNetMapToMetrics(netmap, []);
      set((s) => ({
        privateServers: [],
        nodes: mapped.length > 0 ? mapped : s.nodes,
      }));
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
    const { consoleUrl, accountToken, accountUser, notify } = get();
    const sessionId = await api.openRemoteSession(targetId, accessCode, {
      consoleUrl,
      accessToken: accountToken ?? undefined,
      groupHashHex: accountUser?.groupHashHex ?? undefined,
    });
    await api.openSessionWindow(sessionId, targetId);
    notify(`已弹出独立远程控制窗口 (${targetId})`, 'success');
  },

  connectTo: async (input, accessCode) => {
    const raw = input.trim();
    if (!raw) return;
    const { protocol, target } = parseConnectTarget(raw);
    if (!target) return;
    if (protocol === 'ssh') {
      const sshCmd = buildSafeSshCommand(target);
      try {
        const opened = await api.openSshWindow(target);
        if (opened) {
          get().notify(`已弹出独立 SSH 终端窗口 (${target})`, 'success');
          return;
        }
      } catch {
        // Fallback to embedded terminal
      }
      set({
        section: 'terminals',
        activeSession: null,
        pendingSshTarget: target,
        pendingSshCommand: sshCmd,
      });
      get().notify(i18n.t('connect.toast.ssh', { target }), 'info');
      return;
    }
    if (protocol === 'sftp') {
      try {
        const opened = await api.openTransferWindow(undefined, `sftp://${target}`);
        if (opened) {
          get().notify(`已弹出独立 SFTP 文件传输窗口 (${target})`, 'success');
          return;
        }
      } catch {
        // Fallback to embedded transfers
      }
      set({ section: 'transfers' });
      return;
    }
    if (protocol === 'rdp') {
      set({ pendingRdp: { target } });
      return;
    }

    const isDemo = target.toLowerCase() === 'demo' || target.toLowerCase() === 'loopback';
    const trimmedCode = accessCode?.trim();
    const hasAccount = Boolean(get().accountToken && get().accountUser?.groupHashHex);

    // If not signed in and no access code was typed, prompt immediately;
    // if signed in, attempt same-account passwordless direct connect first!
    if (!isDemo && !trimmedCode && !hasAccount) {
      set({ pendingAuth: { targetId: target } });
      return;
    }

    try {
      await get().startRemoteSession(target, trimmedCode);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes('CONTROL_DISABLED:')) {
        const clean = msg.replace(/^.*?CONTROL_DISABLED:/, '').trim();
        get().notify(clean || '对方设备已禁止远程控制', 'error');
      } else if (msg.includes('AUTH_REQUIRED:') || msg.includes('AUTH_REJECTED:')) {
        const clean = msg.replace(/^.*?(AUTH_REQUIRED:|AUTH_REJECTED:)/, '').trim();
        set({ pendingAuth: { targetId: target, error: clean || '验证码或访问密码错误' } });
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
      set({ pendingAuth: { ...cur, error: '请输入对方设备的验证码或访问密码' } });
      return;
    }
    set({ pendingAuth: { ...cur, busy: true, error: undefined } });
    try {
      await get().startRemoteSession(cur.targetId, trimmed);
      set({ pendingAuth: null });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes('CONTROL_DISABLED:')) {
        const clean = msg.replace(/^.*?CONTROL_DISABLED:/, '').trim();
        set({ pendingAuth: null });
        get().notify(clean || '对方设备已禁止远程控制', 'error');
      } else {
        const clean = msg.replace(/^.*?(AUTH_REQUIRED:|AUTH_REJECTED:)/, '').trim();
        set({ pendingAuth: { targetId: cur.targetId, busy: false, error: clean || msg } });
      }
    }
  },

  cancelRdpPrompt: () => set({ pendingRdp: null }),

  submitRdpConnect: async (opts) => {
    const cur = get().pendingRdp;
    if (!cur) return;
    set({ pendingRdp: { ...cur, busy: true, error: undefined } });
    try {
      const res = await api.launchRdpSession(cur.target, opts);
      set({ pendingRdp: null });
      get().notify(`RDP 会话已启动: ${res}`, 'success');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      set({ pendingRdp: { target: cur.target, busy: false, error: msg } });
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
