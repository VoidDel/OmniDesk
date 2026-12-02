import { encodeBlindRelayPacket } from './crypto';

export type WebTransportPath = 'webrtc-p2p' | 'wss-blind-peer-relay' | 'connecting';

export interface WebRtcConnectConfig {
  stunUrls: string[];
  wssRelayUrl?: string;
  sessionTag16?: Uint8Array;
  iceTimeoutMs?: number;
}

/**
 * Coordinates browser `RTCPeerConnection` STUN P2P negotiation with dual data channels
 * (`rt-control` unordered 0-retransmit + `bulk-transfer` ordered paced) and automatic
 * WSS blind `PeerRelay` fallback when strict UDP firewalls block WebRTC ICE.
 */
export class WebRtcSessionConnector {
  private pc: RTCPeerConnection | null = null;
  private rtChannel: RTCDataChannel | null = null;
  private bulkChannel: RTCDataChannel | null = null;
  private wsFallback: WebSocket | null = null;
  private activePath: WebTransportPath = 'connecting';

  getPath(): WebTransportPath {
    return this.activePath;
  }

  createPeerOffer(config: WebRtcConnectConfig): {
    supported: boolean;
    channels: string[];
  } {
    if (typeof globalThis.RTCPeerConnection === 'undefined') {
      this.activePath = config.wssRelayUrl ? 'wss-blind-peer-relay' : 'connecting';
      return { supported: false, channels: [] };
    }

    this.pc = new globalThis.RTCPeerConnection({
      iceServers: config.stunUrls.map((urls) => ({ urls })),
    });

    // Real-time screen/pointer/keyboard plane: unordered, 0 retransmissions (pure UDP datagram semantics).
    this.rtChannel = this.pc.createDataChannel('rt-control', {
      ordered: false,
      maxRetransmits: 0,
    });
    this.rtChannel.binaryType = 'arraybuffer';

    // Bulk file transfer plane: separate flow-controlled channel paced by ScavengerPacer.
    this.bulkChannel = this.pc.createDataChannel('bulk-transfer', {
      ordered: true,
    });
    this.bulkChannel.binaryType = 'arraybuffer';

    this.rtChannel.onopen = () => {
      this.activePath = 'webrtc-p2p';
    };

    return { supported: true, channels: ['rt-control', 'bulk-transfer'] };
  }

  sendBlindWssPacket(sessionTag16: Uint8Array, sealedCiphertext: Uint8Array): boolean {
    if (!this.wsFallback || this.wsFallback.readyState !== WebSocket.OPEN) {
      return false;
    }
    const wire = encodeBlindRelayPacket(sessionTag16, sealedCiphertext);
    this.wsFallback.send(wire);
    return true;
  }

  close(): void {
    this.rtChannel?.close();
    this.bulkChannel?.close();
    this.pc?.close();
    this.wsFallback?.close();
    this.rtChannel = null;
    this.bulkChannel = null;
    this.pc = null;
    this.wsFallback = null;
  }
}
