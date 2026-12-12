import { blake3 } from '@noble/hashes/blake3';

import {
  BLIND_RELAY_MAGIC,
  WebAeadSessionCipher,
  clientCompleteHandshakeWithIdentity,
  computeAuthProof,
  decodeBlindRelayPacket,
  derivePasswordVerifier,
  encodeBlindRelayPacket,
  generateIdentityKeypair,
  signConnectIntent,
  signRegisterPop,
} from './crypto';
import { decompressLz4PrependSize } from './webcodecs';
import {
  MAX_UDP_CHUNK_PAYLOAD,
  type DisplayInfoWireDto,
  type IncomingSessionMessage,
  type OutgoingSessionMessage,
  type RemoteDirEntryWireDto,
  type WireChroma,
  type WireCodecFormat,
  type WireMouseButton,
  decodeSessionMessageFrame,
  decodeSignalEnvelopeFrame,
  encodeConnectIntentFrame,
  encodePeerRelayRequestFrame,
  encodeRegisterPeerFrame,
  encodeSessionMessageFrame,
} from './wire';

function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.trim();
  if (clean.length === 0 || clean.length % 2 !== 0) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(v)) return null;
    out[i] = v;
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) {
    out += b.toString(16).padStart(2, '0');
  }
  return out;
}

function randomBytes(len: number): Uint8Array {
  const buf = new Uint8Array(len);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export interface DiscoveredWebNode {
  nodeId: string;
  regionId: string;
  hostDomain: string;
  wsSessionUrl: string;
  nodePubkeyHex: string;
  status: string;
  weight: number;
}

interface RawSignalNodeJson {
  node_id?: string;
  region_id?: string;
  host_domain?: string;
  ipv4_addrs?: string[];
  ws_port?: number;
  node_pubkey?: number[] | string;
  status?: string;
  weight?: number;
}

/**
 * Discovers active `SignedNetMap` signal nodes from a Console or Server base URL
 * (or accepts a direct `ws://` / `wss://` `/ws/session` endpoint).
 */
export async function resolveNodeWsSessionUrl(
  endpointUrl: string,
  accessToken?: string | null,
  preferredNodeId?: string | null,
): Promise<{
  primary: DiscoveredWebNode;
  nodes: DiscoveredWebNode[];
}> {
  const trimmed = endpointUrl.trim().replace(/\/+$/, '');
  if (trimmed.startsWith('ws://') || trimmed.startsWith('wss://')) {
    const wsSessionUrl = trimmed.endsWith('/ws/session')
      ? trimmed
      : trimmed.endsWith('/ws')
        ? `${trimmed}/session`
        : `${trimmed}/ws/session`;
    const direct: DiscoveredWebNode = {
      nodeId: 'direct-ws',
      regionId: 'direct',
      hostDomain: trimmed,
      wsSessionUrl,
      nodePubkeyHex: '',
      status: 'online',
      weight: 100,
    };
    return { primary: direct, nodes: [direct] };
  }

  const base = trimmed || (typeof window !== 'undefined' ? window.location.origin : '');
  const paths = accessToken ? ['/api/v1/account/netmap', '/api/v1/netmap'] : ['/api/v1/netmap'];

  let rawNodes: RawSignalNodeJson[] = [];
  for (const p of paths) {
    try {
      const headers: Record<string, string> = {};
      if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
      const res = await fetch(`${base}${p}`, { headers });
      if (!res.ok) continue;
      const json = (await res.json()) as { payload?: { signal_nodes?: RawSignalNodeJson[] } };
      if (Array.isArray(json?.payload?.signal_nodes) && json.payload.signal_nodes.length > 0) {
        rawNodes = json.payload.signal_nodes;
        break;
      }
    } catch {
      // Try next path
    }
  }

  const securePage =
    base.startsWith('https://') ||
    (typeof window !== 'undefined' && window.location?.protocol === 'https:');
  const scheme = securePage ? 'wss' : 'ws';

  const mapped: DiscoveredWebNode[] = rawNodes.map((n) => {
    const firstIpPort = n.ipv4_addrs?.[0] ?? '';
    const ipHost = firstIpPort.includes(':') ? firstIpPort.split(':')[0]! : firstIpPort;
    const udpPort = firstIpPort.includes(':') ? Number(firstIpPort.split(':')[1]) : 36580;
    const host =
      n.host_domain && n.host_domain !== 'localhost' ? n.host_domain : ipHost || '127.0.0.1';
    const wsPort = n.ws_port && n.ws_port > 0 ? n.ws_port : udpPort;
    const nodePubkeyHex = Array.isArray(n.node_pubkey)
      ? bytesToHex(new Uint8Array(n.node_pubkey))
      : typeof n.node_pubkey === 'string'
        ? n.node_pubkey
        : '';
    return {
      nodeId: n.node_id ?? 'sig-node',
      regionId: n.region_id ?? 'default',
      hostDomain: host,
      wsSessionUrl: `${scheme}://${host}:${wsPort}/ws/session`,
      nodePubkeyHex,
      status: n.status ?? 'online',
      weight: n.weight ?? 100,
    };
  });

  const online = mapped.filter((n) => n.status === 'online');
  const candidates = online.length > 0 ? online : mapped;
  if (candidates.length === 0) {
    throw new Error('No active signal nodes found in SignedNetMap');
  }
  candidates.sort((a, b) => {
    if (preferredNodeId) {
      if (a.nodeId === preferredNodeId && b.nodeId !== preferredNodeId) return -1;
      if (b.nodeId === preferredNodeId && a.nodeId !== preferredNodeId) return 1;
    }
    return b.weight - a.weight;
  });
  return { primary: candidates[0]!, nodes: mapped };
}

export interface BrowserSessionConnectOptions {
  /** Signal node WebSocket session bridge URL, e.g. `ws://127.0.0.1:36580/ws/session`. */
  wsSessionUrl: string;
  /** Target 9-digit device ID (formatting spaces stripped automatically). */
  targetDeviceId: string;
  /** Optional pinned server Ed25519 root/node public key (hex). */
  nodePubkeyHex?: string | null;
  /** Optional one-time verification code or unattended password. */
  accessCode?: string | null;
  /** Optional 32-byte account `groupHash` (hex) enabling same-account passwordless auth. */
  groupHashHex?: string | null;
  /** Initial preferred video codec (`tilelz4` works universally even without WebCodecs GPU). */
  initialCodec?: WireCodecFormat;
}

export interface BrowserSessionCallbacks {
  onVideoFrame?: (frame: Extract<IncomingSessionMessage, { type: 'VideoFrame' }>) => void;
  onCursorShape?: (shape: Extract<IncomingSessionMessage, { type: 'CursorShape' }>) => void;
  onCursorMove?: (move: Extract<IncomingSessionMessage, { type: 'CursorMove' }>) => void;
  onPrivacyStatus?: (enabled: boolean, detail?: string) => void;
  onChatMessage?: (sender: string, text: string, sentAtMs: number) => void;
  /** Text copied on the host, sent as its clipboard changes. */
  onClipboardText?: (text: string) => void;
  onPtyOpened?: (terminalId: string, shell: string, error?: string) => void;
  onPtyOutput?: (terminalId: string, data: Uint8Array, nextCursor: number, active: boolean) => void;
  onWindowsSessions?: (
    sessions: Extract<IncomingSessionMessage, { type: 'WindowsSessions' }>['sessions'],
  ) => void;
  onWindowsSessionStatus?: (
    status: Extract<IncomingSessionMessage, { type: 'WindowsSessionStatus' }>,
  ) => void;
  onDisconnect?: (reason: string) => void;
}

/**
 * End-to-end encrypted (`Ed25519 + X25519 + ChaCha20-Poly1305`) browser remote session client.
 * Speaks the exact binary wire protocol of Rust `omnidesk-service` over `/ws/session` BlindRelay,
 * supporting real-time desktop video, cursor sync, remote persistent PTY, and BLAKE3 file transfer.
 */
export class BrowserRemoteSessionClient {
  private ws: WebSocket | null = null;
  private sessionTag: Uint8Array | null = null;
  private cipher: WebAeadSessionCipher | null = null;
  private nextMsgId = 1;
  private reassembly = new Map<number, { received: number; slots: Array<Uint8Array | null> }>();
  private encryptedBytesVerified = 0;
  private lastRttMs = 0;
  private probeSentAt = new Map<number, number>();
  private dirWaiters = new Map<
    number,
    (res: Extract<IncomingSessionMessage, { type: 'DirectoryListResponse' }>) => void
  >();
  private activeDownloads = new Map<
    string,
    {
      fileName: string;
      expectedHex: string;
      chunks: Map<number, Uint8Array>;
      resolve: (v: { fileName: string; bytes: Uint8Array; blake3Hex: string }) => void;
      reject: (e: Error) => void;
    }
  >();
  private uploadWaiters = new Map<
    string,
    (res: { success: boolean; message?: string }) => void
  >();
  private reqCounter = 1;

  public localDeviceId = '';
  public targetDeviceId = '';
  public displays: DisplayInfoWireDto[] = [];
  public negotiatedCodec: WireCodecFormat = 'h264';

  constructor(private readonly callbacks: BrowserSessionCallbacks = {}) {}

  getEncryptedBytes(): number {
    return this.encryptedBytesVerified;
  }

  getRttMs(): number {
    return this.lastRttMs;
  }

  async connect(opts: BrowserSessionConnectOptions): Promise<{
    displays: DisplayInfoWireDto[];
    negotiatedCodec: WireCodecFormat;
  }> {
    this.close();
    const cleanTarget = opts.targetDeviceId.replace(/\D/g, '');
    if (cleanTarget.length !== 9) {
      throw new Error('Target device ID must be 9 digits');
    }
    this.targetDeviceId = cleanTarget;

    const id = generateIdentityKeypair();
    this.localDeviceId = id.deviceId;
    const groupHash = opts.groupHashHex ? hexToBytes(opts.groupHashHex) : null;
    const rootPk = opts.nodePubkeyHex ? hexToBytes(opts.nodePubkeyHex) : null;

    const ws = new WebSocket(opts.wsSessionUrl);
    ws.binaryType = 'arraybuffer';
    this.ws = ws;

    const inbox: Uint8Array[] = [];
    let inboxNotify: (() => void) | null = null;

    await new Promise<void>((resolve, reject) => {
      const timer = globalThis.setTimeout(
        () => reject(new Error(`Timed out connecting to ${opts.wsSessionUrl}`)),
        7000,
      );
      ws.onopen = () => {
        globalThis.clearTimeout(timer);
        resolve();
      };
      ws.onerror = () => {
        globalThis.clearTimeout(timer);
        reject(new Error(`WebSocket connection failed: ${opts.wsSessionUrl}`));
      };
    });

    ws.onmessage = (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) return;
      const pkt = new Uint8Array(ev.data);
      if (this.cipher && this.sessionTag) {
        this.handleEncryptedDatagram(pkt);
      } else {
        inbox.push(pkt);
        if (inboxNotify) {
          const fn = inboxNotify;
          inboxNotify = null;
          fn();
        }
      }
    };
    ws.onclose = () => {
      this.callbacks.onDisconnect?.('WebSocket transport closed');
    };

    const popPacket = async (timeoutMs: number): Promise<Uint8Array> => {
      if (inbox.length > 0) return inbox.shift()!;
      return new Promise<Uint8Array>((resolve, reject) => {
        const t = globalThis.setTimeout(() => {
          inboxNotify = null;
          reject(new Error('Signaling/handshake stage timed out'));
        }, timeoutMs);
        inboxNotify = () => {
          globalThis.clearTimeout(t);
          resolve(inbox.shift()!);
        };
      });
    };

    // 1. Register ephemeral browser controller identity with PoP signature
    const nowSec = BigInt(Math.floor(Date.now() / 1000));
    const popSig = signRegisterPop(id.secretKey, id.deviceId, nowSec);
    ws.send(
      encodeRegisterPeerFrame({
        deviceId: id.deviceId,
        identityPubkey: id.publicKey,
        issuedAtUnix: nowSec,
        popSignature: popSig,
        groupHash,
      }),
    );

    while (true) {
      const env = decodeSignalEnvelopeFrame(await popPacket(6000));
      if (env.kind === 'RegisterAck') break;
      if (env.kind === 'Error') throw new Error(`${env.code}: ${env.message}`);
    }

    // 2. Send signed ConnectIntent (PeerRelay mode) -> HostCandidatesAck
    const sessionId16 = randomBytes(16);
    const intentSig = signConnectIntent(id.secretKey, sessionId16, id.deviceId, cleanTarget);
    ws.send(
      encodeConnectIntentFrame({
        sessionId16,
        fromDeviceId: id.deviceId,
        fromPubkey: id.publicKey,
        intentSignature: intentSig,
        targetDeviceId: cleanTarget,
        groupHash,
      }),
    );

    while (true) {
      const env = decodeSignalEnvelopeFrame(await popPacket(6000));
      if (env.kind === 'HostCandidatesAck') break;
      if (env.kind === 'Error') throw new Error(`${env.code}: ${env.message}`);
    }

    // 3. Allocate zero-knowledge BlindRelay slot -> PeerRelayReady
    ws.send(
      encodePeerRelayRequestFrame({
        sessionId16,
        requesterDeviceId: id.deviceId,
        targetDeviceId: cleanTarget,
        groupHash,
      }),
    );

    let sessionTag: Uint8Array | null = null;
    while (!sessionTag) {
      const env = decodeSignalEnvelopeFrame(await popPacket(6000));
      if (env.kind === 'PeerRelayReady') {
        sessionTag = env.sessionTag;
      } else if (env.kind === 'Error') {
        throw new Error(`${env.code}: ${env.message}`);
      }
    }

    // Prime blind relay slot Leg A
    ws.send(encodeBlindRelayPacket(sessionTag, new TextEncoder().encode('prime-web')));

    // 4. Receive Host SignedHello & complete mutually authenticated X25519 E2EE handshake!
    let signedHello: Extract<IncomingSessionMessage, { type: 'SignedHello' }> | null = null;
    while (!signedHello) {
      const raw = await popPacket(7000);
      if (raw[0] !== BLIND_RELAY_MAGIC) continue;
      const { sessionTag: rxTag, encryptedPayload } = decodeBlindRelayPacket(raw);
      if (!equalBytes(rxTag, sessionTag)) continue;
      try {
        const msg = decodeSessionMessageFrame(encryptedPayload);
        if (msg.type === 'SignedHello') {
          signedHello = msg;
        }
      } catch {
        // Ignore peer prime packet
      }
    }

    const { keys, kxReply } = clientCompleteHandshakeWithIdentity(
      rootPk,
      cleanTarget,
      id.secretKey,
      signedHello.hello,
    );
    ws.send(
      encodeBlindRelayPacket(
        sessionTag,
        encodeSessionMessageFrame({ type: 'ClientKeyExchange', kx: kxReply }),
      ),
    );

    // Activate ChaCha20-Poly1305 cipher for all subsequent session frames!
    const tempCipher = new WebAeadSessionCipher(keys.txRtKey, keys.rxRtKey);
    const readEarlyEncrypted = async (): Promise<IncomingSessionMessage> => {
      while (true) {
        const raw = await popPacket(10000);
        if (raw[0] !== BLIND_RELAY_MAGIC) continue;
        const { sessionTag: rxTag, encryptedPayload } = decodeBlindRelayPacket(raw);
        if (!equalBytes(rxTag, sessionTag!)) continue;
        const assembled = this.decryptAndReassembleWith(tempCipher, encryptedPayload);
        if (assembled) {
          return decodeSessionMessageFrame(assembled);
        }
      }
    };

    // 5. Authenticate via Argon2id + BLAKE3 challenge-response (or same-account groupHash proof)
    const chalMsg = await readEarlyEncrypted();
    if (chalMsg.type === 'AuthResult' && !chalMsg.accepted) {
      throw new Error(chalMsg.reason ?? 'Host rejected remote connection');
    }
    if (chalMsg.type !== 'AuthChallenge') {
      throw new Error(`Unexpected post-handshake message: ${chalMsg.type}`);
    }

    const trimmedCode = opts.accessCode?.trim() ?? '';
    const proof = trimmedCode
      ? computeAuthProof(
          derivePasswordVerifier(trimmedCode, chalMsg.salt),
          chalMsg.challenge,
          keys.transcriptHash,
        )
      : new Uint8Array(32);
    const trustedDeviceToken = groupHash
      ? computeAuthProof(groupHash, chalMsg.challenge, keys.transcriptHash)
      : null;

    this.sessionTag = sessionTag;
    this.cipher = tempCipher;

    this.sendSessionMessage({
      type: 'AuthResponse',
      proof,
      usePermanentPassword: false,
      totpCode: null,
      trustedDeviceToken,
    });

    // Wait temporarily before switching ws.onmessage live: drain inbox for AuthResult
    // Note: since this.cipher & this.sessionTag were just set, route incoming via a promise!
    const authRes = await new Promise<Extract<IncomingSessionMessage, { type: 'AuthResult' }>>(
      (resolve, reject) => {
        const prevHandler = ws.onmessage;
        const timer = globalThis.setTimeout(
          () => reject(new Error('Timed out waiting for AuthResult')),
          10000,
        );
        const checkRaw = (pkt: Uint8Array): boolean => {
          if (pkt[0] !== BLIND_RELAY_MAGIC) return false;
          const { sessionTag: rxTag, encryptedPayload } = decodeBlindRelayPacket(pkt);
          if (!equalBytes(rxTag, sessionTag!)) return false;
          const assembled = this.decryptAndReassembleWith(tempCipher, encryptedPayload);
          if (!assembled) return false;
          const decoded = decodeSessionMessageFrame(assembled);
          if (decoded.type === 'AuthResult') {
            globalThis.clearTimeout(timer);
            ws.onmessage = prevHandler;
            resolve(decoded);
            return true;
          }
          return false;
        };
        while (inbox.length > 0) {
          if (checkRaw(inbox.shift()!)) return;
        }
        ws.onmessage = (ev) => {
          if (ev.data instanceof ArrayBuffer) {
            checkRaw(new Uint8Array(ev.data));
          }
        };
      },
    );

    if (!authRes.accepted) {
      this.close();
      throw new Error(authRes.reason ?? 'Authentication rejected by host');
    }

    this.displays = authRes.displays;
    this.negotiatedCodec = opts.initialCodec ?? authRes.negotiatedCodec;

    if (opts.initialCodec) {
      this.setVideoCodec(opts.initialCodec, 'yuv420', 3500);
    }

    return {
      displays: this.displays,
      negotiatedCodec: this.negotiatedCodec,
    };
  }

  private decryptAndReassembleWith(
    cipher: WebAeadSessionCipher,
    ciphertext: Uint8Array,
  ): Uint8Array | null {
    let plain: Uint8Array;
    try {
      plain = cipher.openPacket(ciphertext);
    } catch {
      return null;
    }
    this.encryptedBytesVerified += ciphertext.length;
    if (plain.length < 8) return null;

    const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
    const msgId = view.getUint32(0, false);
    const chunkIdx = view.getUint16(4, false);
    const totalChunks = view.getUint16(6, false);
    const chunkData = plain.subarray(8);

    if (totalChunks <= 1) {
      return chunkData;
    }
    if (chunkIdx >= totalChunks) return null;
    if (this.reassembly.size > 24) {
      this.reassembly.clear();
    }
    let entry = this.reassembly.get(msgId);
    if (!entry || entry.slots.length !== totalChunks) {
      entry = { received: 0, slots: new Array<Uint8Array | null>(totalChunks).fill(null) };
      this.reassembly.set(msgId, entry);
    }
    if (entry.slots[chunkIdx] === null) {
      entry.slots[chunkIdx] = chunkData;
      entry.received += 1;
    }
    if (entry.received === totalChunks) {
      this.reassembly.delete(msgId);
      let totalLen = 0;
      for (const part of entry.slots) totalLen += part!.length;
      const out = new Uint8Array(totalLen);
      let off = 0;
      for (const part of entry.slots) {
        out.set(part!, off);
        off += part!.length;
      }
      return out;
    }
    return null;
  }

  private handleEncryptedDatagram(pkt: Uint8Array): void {
    if (!this.cipher || !this.sessionTag || pkt[0] !== BLIND_RELAY_MAGIC) return;
    let decodedOuter: { sessionTag: Uint8Array; encryptedPayload: Uint8Array };
    try {
      decodedOuter = decodeBlindRelayPacket(pkt);
    } catch {
      return;
    }
    if (!equalBytes(decodedOuter.sessionTag, this.sessionTag)) return;

    const assembled = this.decryptAndReassembleWith(this.cipher, decodedOuter.encryptedPayload);
    if (!assembled) return;

    let msg: IncomingSessionMessage;
    try {
      msg = decodeSessionMessageFrame(assembled);
    } catch {
      return;
    }

    switch (msg.type) {
      case 'VideoFrame':
        this.callbacks.onVideoFrame?.(msg);
        break;
      case 'FrameTimingAck': {
        const t0 = this.probeSentAt.get(msg.probeId);
        if (t0 !== undefined) {
          this.probeSentAt.delete(msg.probeId);
          this.lastRttMs = Math.max(1, performance.now() - t0);
        }
        break;
      }
      case 'CursorShape':
        this.callbacks.onCursorShape?.(msg);
        break;
      case 'CursorMove':
        this.callbacks.onCursorMove?.(msg);
        break;
      case 'PrivacyModeStatus':
        this.callbacks.onPrivacyStatus?.(msg.enabled, msg.detail);
        break;
      case 'ChatMessage':
        this.callbacks.onChatMessage?.(msg.sender, msg.text, msg.sentAtMs);
        break;
      case 'ClipboardText':
        this.callbacks.onClipboardText?.(msg.text);
        break;
      case 'DirectoryListResponse': {
        const waiter = this.dirWaiters.get(msg.requestId);
        if (waiter) {
          this.dirWaiters.delete(msg.requestId);
          waiter(msg);
        }
        break;
      }
      case 'FileTransferOffer': {
        // Match pending download waiter keyed by 'pending'
        const pending = this.activeDownloads.get('pending');
        if (pending) {
          this.activeDownloads.delete('pending');
          pending.fileName = msg.relativePath;
          pending.expectedHex = msg.fileBlake3Hex;
          this.activeDownloads.set(msg.transferId, pending);
        }
        break;
      }
      case 'FileTransferChunk': {
        const dl = this.activeDownloads.get(msg.transferId);
        if (dl) {
          const raw = msg.compressed ? decompressLz4PrependSize(msg.payload) : msg.payload;
          const plainBytes = new Uint8Array(raw.buffer, raw.byteOffset, msg.uncompressedLen);
          if (equalBytes(blake3(plainBytes), msg.chunkBlake3)) {
            const copy = new Uint8Array(msg.uncompressedLen);
            copy.set(plainBytes);
            dl.chunks.set(msg.chunkIndex, copy);
          }
        }
        break;
      }
      case 'FileTransferComplete': {
        const dl = this.activeDownloads.get(msg.transferId);
        if (dl) {
          this.activeDownloads.delete(msg.transferId);
          if (!msg.success) {
            dl.reject(new Error(msg.message ?? 'Download failed'));
          } else {
            const ordered = [...dl.chunks.entries()].sort((a, b) => a[0] - b[0]);
            let total = 0;
            for (const [, c] of ordered) total += c.length;
            const merged = new Uint8Array(total);
            let off = 0;
            for (const [, c] of ordered) {
              merged.set(c, off);
              off += c.length;
            }
            const actualHex = bytesToHex(blake3(merged));
            if (dl.expectedHex && actualHex !== dl.expectedHex) {
              dl.reject(new Error('BLAKE3 integrity mismatch on downloaded file'));
            } else {
              dl.resolve({ fileName: dl.fileName, bytes: merged, blake3Hex: actualHex });
            }
          }
        }
        const up = this.uploadWaiters.get(msg.transferId);
        if (up) {
          this.uploadWaiters.delete(msg.transferId);
          up({ success: msg.success, message: msg.message });
        }
        break;
      }
      case 'PtyOpened':
        this.callbacks.onPtyOpened?.(msg.terminalId, msg.shell, msg.error);
        break;
      case 'PtyOutput':
        this.callbacks.onPtyOutput?.(msg.terminalId, msg.data, msg.nextCursor, msg.active);
        break;
      case 'SessionClose':
        this.callbacks.onDisconnect?.('Host closed remote session');
        this.close();
        break;
      case 'WindowsSessions':
        this.callbacks.onWindowsSessions?.(msg.sessions);
        break;
      case 'WindowsSessionStatus':
        this.callbacks.onWindowsSessionStatus?.(msg);
        break;
      default:
        break;
    }
  }

  sendSessionMessage(msg: OutgoingSessionMessage): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !this.cipher || !this.sessionTag) {
      return;
    }
    const framed = encodeSessionMessageFrame(msg);
    const msgId = this.nextMsgId;
    this.nextMsgId = (this.nextMsgId + 1) >>> 0;

    const totalChunks = Math.max(1, Math.ceil(framed.length / MAX_UDP_CHUNK_PAYLOAD));
    for (let idx = 0; idx < totalChunks; idx++) {
      const slice = framed.subarray(
        idx * MAX_UDP_CHUNK_PAYLOAD,
        Math.min(framed.length, (idx + 1) * MAX_UDP_CHUNK_PAYLOAD),
      );
      const plain = new Uint8Array(8 + slice.length);
      const view = new DataView(plain.buffer);
      view.setUint32(0, msgId, false);
      view.setUint16(4, idx, false);
      view.setUint16(6, totalChunks, false);
      plain.set(slice, 8);

      const sealed = this.cipher.sealPacket(plain);
      this.encryptedBytesVerified += sealed.length;
      const wire = encodeBlindRelayPacket(this.sessionTag, sealed);
      this.ws.send(wire);
    }
  }

  selectWindowsSession(sessionId: number): void {
    this.sendSessionMessage({ type: 'SelectWindowsSession', sessionId });
  }

  requestFrame(keyframe = false): void {
    this.sendSessionMessage({ type: 'RequestFrame', keyframe });
  }

  sendTimingProbe(targetBitrateKbps = 3500): void {
    const id = this.reqCounter++;
    this.probeSentAt.set(id, performance.now());
    this.sendSessionMessage({
      type: 'FrameTimingProbe',
      probeId: id,
      sentAtUs: Math.floor(performance.now() * 1000),
      targetBitrateKbps,
    });
  }

  setVideoCodec(codec: WireCodecFormat, chroma: WireChroma = 'yuv420', bitrateKbps = 3500): void {
    this.negotiatedCodec = codec;
    this.sendSessionMessage({
      type: 'SetVideoCodec',
      codec,
      chroma,
      targetBitrateKbps: bitrateKbps,
    });
  }

  selectDisplay(displayId: number): void {
    this.sendSessionMessage({ type: 'SelectDisplay', displayId });
  }

  setResolution(width: number, height: number, scale = 1): void {
    this.sendSessionMessage({ type: 'SetDisplayResolution', width, height, scale });
  }

  sendPointerMove(x: number, y: number, relative = false): void {
    this.sendSessionMessage({ type: 'PointerMove', x, y, relative });
  }

  sendPointerButton(button: WireMouseButton, pressed: boolean): void {
    this.sendSessionMessage({ type: 'PointerButton', button, pressed });
  }

  sendPointerWheel(deltaX: number, deltaY: number): void {
    this.sendSessionMessage({ type: 'PointerWheel', deltaX, deltaY });
  }

  sendKeyEvent(
    scancode: number,
    keysym: number | null,
    text: string | null,
    pressed: boolean,
  ): void {
    this.sendSessionMessage({ type: 'KeyEvent', scancode, keysym, text, pressed });
  }

  setPrivacyMode(enable: boolean): void {
    this.sendSessionMessage({ type: 'PrivacyModeToggle', enable });
  }

  sendChat(text: string): void {
    this.sendSessionMessage({
      type: 'ChatMessage',
      sender: this.localDeviceId || 'web',
      text,
      sentAtMs: Date.now(),
    });
  }

  /** Puts text on the host's clipboard (ignored there when clipboard sync is off). */
  sendClipboardText(text: string): void {
    this.sendSessionMessage({ type: 'ClipboardText', text });
  }

  openPty(terminalId: string, cols: number, rows: number, shell?: string): void {
    this.sendSessionMessage({ type: 'PtyOpen', terminalId, cols, rows, shell: shell ?? null });
  }

  writePty(terminalId: string, data: Uint8Array | string): void {
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    this.sendSessionMessage({ type: 'PtyInput', terminalId, data: bytes });
  }

  readPty(terminalId: string, cursor: number): void {
    this.sendSessionMessage({ type: 'PtyRead', terminalId, cursor });
  }

  resizePty(terminalId: string, cols: number, rows: number): void {
    this.sendSessionMessage({ type: 'PtyResize', terminalId, cols, rows });
  }

  closePty(terminalId: string): void {
    this.sendSessionMessage({ type: 'PtyClose', terminalId });
  }

  listDirectory(path?: string): Promise<{
    currentPath: string;
    entries: RemoteDirEntryWireDto[];
    error?: string;
  }> {
    const requestId = this.reqCounter++;
    return new Promise((resolve, reject) => {
      const timer = globalThis.setTimeout(() => {
        this.dirWaiters.delete(requestId);
        reject(new Error('Directory list request timed out'));
      }, 8000);
      this.dirWaiters.set(requestId, (msg) => {
        globalThis.clearTimeout(timer);
        resolve({ currentPath: msg.currentPath, entries: msg.entries, error: msg.error });
      });
      this.sendSessionMessage({
        type: 'DirectoryListRequest',
        requestId,
        path: path ?? null,
      });
    });
  }

  downloadFile(remotePath: string): Promise<{
    fileName: string;
    bytes: Uint8Array;
    blake3Hex: string;
  }> {
    const requestId = this.reqCounter++;
    return new Promise((resolve, reject) => {
      const timer = globalThis.setTimeout(() => {
        this.activeDownloads.delete('pending');
        reject(new Error('File download timed out'));
      }, 30000);
      this.activeDownloads.set('pending', {
        fileName: remotePath.split(/[\\/]/).pop() ?? 'download.bin',
        expectedHex: '',
        chunks: new Map(),
        resolve: (v) => {
          globalThis.clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          globalThis.clearTimeout(timer);
          reject(e);
        },
      });
      this.sendSessionMessage({ type: 'FileDownloadRequest', requestId, remotePath });
    });
  }

  uploadFile(
    fileName: string,
    bytes: Uint8Array,
  ): Promise<{ success: boolean; message?: string }> {
    const transferId = `web-up-${Date.now()}-${this.reqCounter++}`;
    const chunkSize = 16 * 1024;
    const totalChunks = Math.max(1, Math.ceil(bytes.length / chunkSize));
    const fileBlake3Hex = bytesToHex(blake3(bytes));

    return new Promise((resolve, reject) => {
      const timer = globalThis.setTimeout(() => {
        this.uploadWaiters.delete(transferId);
        reject(new Error('File upload confirmation timed out'));
      }, 30000);
      this.uploadWaiters.set(transferId, (res) => {
        globalThis.clearTimeout(timer);
        resolve(res);
      });

      this.sendSessionMessage({
        type: 'FileTransferOffer',
        transferId,
        relativePath: fileName,
        totalBytes: bytes.length,
        chunkSize,
        totalChunks,
        mtimeUnix: Math.floor(Date.now() / 1000),
        fileBlake3Hex,
        compressed: false,
      });

      void (async () => {
        for (let idx = 0; idx < totalChunks; idx++) {
          const part = bytes.subarray(
            idx * chunkSize,
            Math.min(bytes.length, (idx + 1) * chunkSize),
          );
          const chunkBlake3 = blake3(part);
          this.sendSessionMessage({
            type: 'FileTransferChunk',
            transferId,
            chunkIndex: idx,
            uncompressedLen: part.length,
            chunkBlake3,
            compressed: false,
            payload: part,
          });
          if (idx % 4 === 3) {
            await new Promise((r) => setTimeout(r, 4));
          }
        }

        this.sendSessionMessage({
          type: 'FileTransferComplete',
          transferId,
          success: true,
          message: null,
        });
      })();
    });
  }

  close(): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.cipher && this.sessionTag) {
      try {
        this.sendSessionMessage({ type: 'SessionClose' });
      } catch {
        // Ignore
      }
    }
    this.ws?.close();
    this.ws = null;
    this.cipher = null;
    this.sessionTag = null;
    this.reassembly.clear();
  }
}
