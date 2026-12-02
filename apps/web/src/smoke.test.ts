import { WebRtcSessionConnector, parseConnectTarget } from '@omnidesk/ui-shared';
import { describe, expect, it } from 'vitest';

describe('omnidesk-web client', () => {
  it('parses remote desk and ssh targets cleanly', () => {
    expect(parseConnectTarget('123 456 789')).toEqual({ protocol: 'desk', target: '123456789' });
    expect(parseConnectTarget('ssh://devops@10.0.0.5')).toEqual({
      protocol: 'ssh',
      target: 'devops@10.0.0.5',
    });
  });

  it('falls back gracefully to WSS blind PeerRelay when RTCPeerConnection is absent in Node test env', () => {
    const conn = new WebRtcSessionConnector();
    const res = conn.createPeerOffer({
      stunUrls: ['stun:127.0.0.1:36580'],
      wssRelayUrl: 'wss://127.0.0.1:36580/ws',
    });
    expect(res.supported).toBe(false);
    expect(conn.getPath()).toBe('wss-blind-peer-relay');
    conn.close();
  });
});
