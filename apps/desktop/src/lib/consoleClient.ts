import type { SignalNodeMetrics } from '@omnidesk/ui-shared';

export interface AccountUserProfile {
  id: string;
  customerUid: string;
  serverDeployKey: string;
  username: string;
  email: string;
  displayName: string;
  groupHashHex: string;
}

export interface AccountAuthTokens {
  accessToken: string;
  refreshToken: string;
  sessionId: string;
  user: AccountUserProfile;
}

export type AccountLoginResult =
  | ({ status: 'authenticated' } & AccountAuthTokens)
  | { status: 'mfa_required'; mfaTicket: string; username: string };

export interface PrivateRelayServer {
  serverId: string;
  ownerUserId: string;
  customerUid: string;
  alias: string;
  hostname: string;
  regionId: string;
  hostDomain: string;
  publicAddr: string;
  stunAltPort: number;
  relayPort: number;
  wsPort: number;
  preferredPort: number | null;
  portFixed: boolean;
  lastPortError: string | null;
  nodePubkeyHex: string;
  relayEnabled: boolean;
  maxRelayMbps: number;
  weight: number;
  status: 'online' | 'draining' | 'offline';
  activeRelays: number;
  activePeers: number;
  usedBandwidthBps: number;
  cpuUsageRatio: number;
  online: boolean;
  lastSeenAt: number;
  createdAt: number;
}

export interface NetMapNodeWire {
  node_id: string;
  region_id: string;
  host_domain: string;
  ipv4_addrs: string[];
  ipv6_addrs: string[];
  stun_alt_port: number;
  ws_port: number;
  status: 'online' | 'draining' | 'offline';
  weight: number;
  telemetry?: {
    active_users: number;
    max_users: number;
    used_bandwidth_bps: number;
    max_bandwidth_bps: number;
    server_egress_loss: number;
  };
}

export interface SignedNetMapWire {
  payload: {
    revision: number;
    issued_at_unix: number;
    expires_at_unix: number;
    signal_nodes: NetMapNodeWire[];
  };
  signature: number[];
}

export type DevicePresence = 'online' | 'in_session' | 'offline';

export interface ManagedDevice {
  deviceId: string;
  userId: string;
  groupId: string | null;
  identityPubkeyHex: string;
  alias: string;
  hostname: string;
  platform: string;
  osVersion: string;
  arch: string;
  clientVersion: string;
  lanIp: string | null;
  publicIp: string | null;
  tags: string[];
  favorite: boolean;
  sameAccountOnly: boolean;
  unattendedActive: boolean;
  peerRelayAssist: boolean;
  connectedNodeId: string | null;
  rttMs: number | null;
  natKind: string;
  activeSessions: number;
  presence: DevicePresence;
  lastSeenAt: number;
  revoked: boolean;
  createdAt: number;
}

export interface RegisterDevicePayload {
  deviceId: string;
  identityPubkeyHex: string;
  alias: string;
  hostname: string;
  platform: string;
  osVersion?: string;
  arch?: string;
  clientVersion?: string;
  /** Signed with the device key: proves that the caller speaks for this device. */
  deviceProof?: string;
}

export interface UpdateDevicePatch {
  alias?: string;
  groupId?: string | null;
  tags?: string[];
  favorite?: boolean;
  sameAccountOnly?: boolean;
}

export interface CloudVaultSnapshot {
  revision: number;
  ciphertextB64: string;
  blake3Hex: string;
  updatedAt: number;
}

export type AccountWsEvent =
  | { type: 'connected'; user_id: string; online_devices: number }
  | { type: 'device_updated'; device: ManagedDevice }
  | { type: 'device_removed'; device_id: string }
  | { type: 'user_server_updated'; server: PrivateRelayServer }
  | { type: 'user_server_removed'; server_id: string }
  | { type: 'account_netmap_updated'; netmap: SignedNetMapWire };

export function normalizeBaseUrl(raw: string): string {
  return raw.trim().replace(/\/+$/, '');
}

/** Extracts Unix millisecond expiration from an OmniDesk Ed25519 signed token (`payload_b64.sig_b64`). */
export function getAccessTokenExpiryMs(token: string | null | undefined): number | null {
  if (!token) return null;
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  try {
    const b64 = token.slice(0, dot).replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
    const decoded =
      typeof globalThis.atob === 'function'
        ? globalThis.atob(b64 + pad)
        : Buffer.from(b64 + pad, 'base64').toString('utf8');
    const parsed = JSON.parse(decoded) as { exp?: unknown };
    if (typeof parsed.exp === 'number' && Number.isFinite(parsed.exp) && parsed.exp > 0) {
      return parsed.exp * 1000;
    }
  } catch {
    // Non-standard or test token
  }
  return null;
}

export function isAccessTokenFresh(
  token: string | null | undefined,
  minRemainingMs = 3 * 60 * 1000,
): boolean {
  const expMs = getAccessTokenExpiryMs(token);
  return expMs !== null && expMs - Date.now() > minRemainingMs;
}

export function buildAccountWsUrl(baseUrl: string, accessToken: string): string {
  const clean = normalizeBaseUrl(baseUrl);
  const wsBase = clean.startsWith('https://')
    ? `wss://${clean.slice('https://'.length)}`
    : clean.startsWith('http://')
      ? `ws://${clean.slice('http://'.length)}`
      : `ws://${clean}`;
  return `${wsBase}/api/v1/console/ws?token=${encodeURIComponent(accessToken)}`;
}

export function mapNetMapToMetrics(
  netmap: SignedNetMapWire,
  privateServers: PrivateRelayServer[],
): SignalNodeMetrics[] {
  const privById = new Map(privateServers.map((s) => [s.serverId, s]));
  const activeNodes = netmap.payload.signal_nodes.filter((n) => n.status !== 'offline');
  if (activeNodes.length === 0) return [];

  const sorted = [...activeNodes].sort((a, b) => {
    const aOnline = a.status === 'online' ? 1 : 0;
    const bOnline = b.status === 'online' ? 1 : 0;
    if (bOnline !== aOnline) return bOnline - aOnline;
    return b.weight - a.weight;
  });

  return sorted.map((n, idx) => {
    const priv = privById.get(n.node_id);
    const maxBps = n.telemetry?.max_bandwidth_bps ?? (priv ? priv.maxRelayMbps * 1_000_000 : 1_000_000_000);
    const usedBps = n.telemetry?.used_bandwidth_bps ?? (priv ? priv.usedBandwidthBps : 0);
    const availMbps = Math.max(1, Math.round(Math.max(0, maxBps - usedBps) / 1_000_000));
    const label = priv ? `${priv.alias} (${n.region_id})` : n.region_id;
    return {
      nodeId: n.node_id,
      region: label,
      rttMs: priv ? 8 : 16,
      jitterMs: 1.1,
      lossRatio: n.telemetry?.server_egress_loss ?? 0,
      availableMbps: availMbps,
      activeUsers: n.telemetry?.active_users ?? (priv ? priv.activePeers + priv.activeRelays : 0),
      maxUsers: n.telemetry?.max_users ?? 10_000,
      selected: idx === 0,
    };
  });
}

export class ConsoleApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'ConsoleApiError';
    this.status = status;
    this.code = code;
  }
}

async function fetchAccountJson<T>(
  baseUrl: string,
  path: string,
  options: RequestInit = {},
  token?: string | null,
): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const resp = await fetch(`${normalizeBaseUrl(baseUrl)}${path}`, {
    ...options,
    headers,
  });
  if (resp.status === 204) {
    return undefined as T;
  }
  const body = await resp.json().catch(() => ({ error: resp.statusText }));
  if (!resp.ok) {
    throw new ConsoleApiError(body?.error ?? `HTTP ${resp.status}`, resp.status, body?.code);
  }
  return body as T;
}

export const accountServerApi = {
  login: (baseUrl: string, identifier: string, password: string, deviceName: string) =>
    fetchAccountJson<AccountLoginResult>(baseUrl, '/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        identifier,
        password,
        clientKind: 'desktop_client',
        deviceName,
      }),
    }),

  verify2fa: (baseUrl: string, mfaTicket: string, code: string, deviceName: string) =>
    fetchAccountJson<AccountAuthTokens>(baseUrl, '/api/v1/auth/verify-2fa', {
      method: 'POST',
      body: JSON.stringify({
        mfaTicket,
        code,
        clientKind: 'desktop_client',
        deviceName,
      }),
    }),

  refresh: (baseUrl: string, refreshToken: string) =>
    fetchAccountJson<AccountAuthTokens>(baseUrl, '/api/v1/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({ refreshToken }),
    }),

  exchangeDesktopAuth: (baseUrl: string, code: string, state: string, deviceName: string) =>
    fetchAccountJson<AccountAuthTokens>(baseUrl, '/api/v1/auth/desktop-exchange', {
      method: 'POST',
      body: JSON.stringify({ code, state, deviceName }),
    }),

  listMyServers: (baseUrl: string, token: string) =>
    fetchAccountJson<PrivateRelayServer[]>(baseUrl, '/api/v1/user-servers', {}, token),

  listDevices: (baseUrl: string, token: string) =>
    fetchAccountJson<ManagedDevice[]>(baseUrl, '/api/v1/devices', {}, token),

  registerDevice: (baseUrl: string, token: string, payload: RegisterDevicePayload) =>
    fetchAccountJson<ManagedDevice>(
      baseUrl,
      '/api/v1/devices/register',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token,
    ),

  updateDevice: (baseUrl: string, token: string, deviceId: string, patch: UpdateDevicePatch) =>
    fetchAccountJson<ManagedDevice>(
      baseUrl,
      `/api/v1/devices/${encodeURIComponent(deviceId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(patch),
      },
      token,
    ),

  revokeDevice: (baseUrl: string, token: string, deviceId: string) =>
    fetchAccountJson<void>(
      baseUrl,
      `/api/v1/devices/${encodeURIComponent(deviceId)}`,
      {
        method: 'DELETE',
      },
      token,
    ),

  reportSessionEvent: (
    baseUrl: string,
    token: string,
    payload: {
      targetDeviceId: string;
      eventKind: string;
      transportMode?: string;
      summary: string;
    },
  ) =>
    fetchAccountJson<unknown>(
      baseUrl,
      '/api/v1/sessions/report',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token,
    ),

  getProfile: (baseUrl: string, token: string) =>
    fetchAccountJson<AccountUserProfile>(baseUrl, '/api/v1/account/profile', {}, token),

  getPublicNetMap: (baseUrl: string) =>
    fetchAccountJson<SignedNetMapWire>(baseUrl, '/api/v1/netmap', {}),

  getAccountNetMap: (baseUrl: string, token: string) =>
    fetchAccountJson<SignedNetMapWire>(baseUrl, '/api/v1/account/netmap', {}, token),

  getCloudVault: (baseUrl: string, token: string) =>
    fetchAccountJson<CloudVaultSnapshot>(baseUrl, '/api/v1/vault', {}, token),

  putCloudVault: (
    baseUrl: string,
    token: string,
    expectedRevision: number,
    ciphertextB64: string,
  ) =>
    fetchAccountJson<CloudVaultSnapshot>(
      baseUrl,
      '/api/v1/vault',
      {
        method: 'PUT',
        body: JSON.stringify({ expectedRevision, ciphertextB64 }),
      },
      token,
    ),
};
