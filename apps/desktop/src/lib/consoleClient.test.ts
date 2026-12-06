import { describe, expect, it } from 'vitest';

import {
  buildAccountWsUrl,
  getAccessTokenExpiryMs,
  isAccessTokenFresh,
  mapNetMapToMetrics,
  type PrivateRelayServer,
  type SignedNetMapWire,
} from './consoleClient';

describe('account server NetMap & WSS helpers', () => {
  it('parses Ed25519 access token expiration and checks freshness accurately', () => {
    const futureExp = Math.floor(Date.now() / 1000) + 600;
    const freshPayload = Buffer.from(JSON.stringify({ sub: 'u1', exp: futureExp })).toString('base64url');
    const freshTok = `${freshPayload}.dummySig`;
    expect(getAccessTokenExpiryMs(freshTok)).toBe(futureExp * 1000);
    expect(isAccessTokenFresh(freshTok, 3 * 60 * 1000)).toBe(true);

    const soonExp = Math.floor(Date.now() / 1000) + 60;
    const soonPayload = Buffer.from(JSON.stringify({ sub: 'u1', exp: soonExp })).toString('base64url');
    expect(isAccessTokenFresh(`${soonPayload}.dummySig`, 3 * 60 * 1000)).toBe(false);
  });

  it('converts HTTPS management URLs to WSS stream endpoints cleanly', () => {
    expect(buildAccountWsUrl('https://acct.example.com/', 'tok_123')).toBe(
      'wss://acct.example.com/api/v1/console/ws?token=tok_123',
    );
    expect(buildAccountWsUrl('http://127.0.0.1:36590', 'tok_abc')).toBe(
      'ws://127.0.0.1:36590/api/v1/console/ws?token=tok_abc',
    );
  });

  it('prioritizes highest-weight online private relay server in client node selector', () => {
    const priv: PrivateRelayServer = {
      serverId: 'priv-hk-01',
      ownerUserId: 'u1',
      customerUid: 'U-83920415',
      alias: 'HK Dedicated Relay',
      hostname: 'hk-vm',
      regionId: 'ap-east',
      hostDomain: '203.0.113.50',
      publicAddr: '203.0.113.50:48219',
      stunAltPort: 48219,
      relayPort: 48219,
      wsPort: 48219,
      preferredPort: null,
      portFixed: false,
      lastPortError: null,
      nodePubkeyHex: '11'.repeat(32),
      relayEnabled: true,
      maxRelayMbps: 300,
      weight: 250,
      status: 'online',
      activeRelays: 2,
      activePeers: 4,
      usedBandwidthBps: 20_000_000,
      cpuUsageRatio: 0.1,
      online: true,
      lastSeenAt: 1_750_000_000,
      createdAt: 1_750_000_000,
    };

    const netmap: SignedNetMapWire = {
      payload: {
        revision: 4,
        issued_at_unix: 1_750_000_000,
        expires_at_unix: 1_750_086_400,
        signal_nodes: [
          {
            node_id: 'pub-eu-01',
            region_id: 'eu-central',
            host_domain: 'eu.example.org',
            ipv4_addrs: ['198.51.100.10:36580'],
            ipv6_addrs: [],
            stun_alt_port: 36581,
            ws_port: 36580,
            status: 'online',
            weight: 100,
          },
          {
            node_id: 'priv-hk-01',
            region_id: 'ap-east',
            host_domain: '203.0.113.50',
            ipv4_addrs: ['203.0.113.50:48219'],
            ipv6_addrs: [],
            stun_alt_port: 48219,
            ws_port: 48219,
            status: 'online',
            weight: 250,
            telemetry: {
              active_users: 6,
              max_users: 10000,
              used_bandwidth_bps: 20_000_000,
              max_bandwidth_bps: 300_000_000,
              server_egress_loss: 0,
            },
          },
        ],
      },
      signature: [],
    };

    const metrics = mapNetMapToMetrics(netmap, [priv]);
    expect(metrics).toHaveLength(2);
    expect(metrics[0]?.nodeId).toBe('priv-hk-01');
    expect(metrics[0]?.selected).toBe(true);
    expect(metrics[0]?.region).toBe('HK Dedicated Relay (ap-east)');
    expect(metrics[0]?.availableMbps).toBe(280);
  });
});
