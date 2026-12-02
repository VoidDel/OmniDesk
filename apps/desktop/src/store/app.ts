import type { PeerBookEntry, Settings, SignalNodeMetrics } from '@omnidesk/ui-shared';
import type { Platform, ToastItem, ToastTone } from 'omni-ui';
import { create } from 'zustand';

import i18n, { systemLang } from '../i18n';
import { api } from '../lib/api';
import { applyTheme } from '../lib/theme';

export type NavSection =
  | 'remote'
  | 'devices'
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
  toasts: ToastItem[];
  setSection: (section: NavSection) => void;
  setSettingsTab: (tab: SettingsTab) => void;
  setQuickTarget: (text: string) => void;
  startRemoteSession: (targetId: string) => Promise<void>;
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
  toasts: [],

  setSection: (section) => set({ section }),
  setSettingsTab: (settingsTab) => set({ section: 'settings', settingsTab }),
  setQuickTarget: (quickTarget) => set({ quickTarget }),

  startRemoteSession: async (targetId) => {
    const sessionId = await api.openRemoteSession(targetId);
    set({ activeSession: { sessionId, targetId } });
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
