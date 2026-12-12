import { type ClientKeyExchangeWire, type HostCertificateWire, type SignedHelloWire } from './crypto';
import type { WebVideoCodecId } from './webcodecs';

export const WIRE_MAGIC_0 = 0x4f; // 'O'
export const WIRE_MAGIC_1 = 0x44; // 'D'
export const WIRE_VERSION = 1;
export const MAX_UDP_CHUNK_PAYLOAD = 1100;

const enc = new TextEncoder();
const dec = new TextDecoder();

export type WireCodecFormat = WebVideoCodecId | 'tilelz4';
export type WireChroma = 'yuv420' | 'yuv444';
export type WireMouseButton = 'left' | 'right' | 'middle' | 'back' | 'forward';

export interface DisplayInfoWireDto {
  id: number;
  name: string;
  x: number;
  y: number;
  width: number;
  height: number;
  scale: number;
  primary: boolean;
}

export interface VideoTileWireDto {
  x: number;
  y: number;
  width: number;
  height: number;
  lz4Rgba: Uint8Array;
}

export interface RemoteDirEntryWireDto {
  name: string;
  path: string;
  isDir: boolean;
  sizeBytes: number;
  modifiedMs: number;
}

export class BincodeWriter {
  private buf = new Uint8Array(512);
  private pos = 0;

  private reserve(extra: number): void {
    if (this.pos + extra <= this.buf.length) return;
    let nextCap = this.buf.length * 2;
    while (nextCap < this.pos + extra) nextCap *= 2;
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.pos));
    this.buf = next;
  }

  u8(v: number): this {
    this.reserve(1);
    this.buf[this.pos++] = v & 0xff;
    return this;
  }

  bool(v: boolean): this {
    return this.u8(v ? 1 : 0);
  }

  u16(v: number): this {
    this.reserve(2);
    new DataView(this.buf.buffer).setUint16(this.pos, v, true);
    this.pos += 2;
    return this;
  }

  i16(v: number): this {
    this.reserve(2);
    new DataView(this.buf.buffer).setInt16(this.pos, v, true);
    this.pos += 2;
    return this;
  }

  u32(v: number): this {
    this.reserve(4);
    new DataView(this.buf.buffer).setUint32(this.pos, v >>> 0, true);
    this.pos += 4;
    return this;
  }

  i32(v: number): this {
    this.reserve(4);
    new DataView(this.buf.buffer).setInt32(this.pos, v | 0, true);
    this.pos += 4;
    return this;
  }

  f32(v: number): this {
    this.reserve(4);
    new DataView(this.buf.buffer).setFloat32(this.pos, v, true);
    this.pos += 4;
    return this;
  }

  u64(v: bigint | number): this {
    this.reserve(8);
    new DataView(this.buf.buffer).setBigUint64(this.pos, BigInt(v), true);
    this.pos += 8;
    return this;
  }

  i64(v: bigint | number): this {
    this.reserve(8);
    new DataView(this.buf.buffer).setBigInt64(this.pos, BigInt(v), true);
    this.pos += 8;
    return this;
  }

  fixedBytes(bytes: Uint8Array, expectedLen: number): this {
    if (bytes.length !== expectedLen) {
      throw new Error(`Expected ${expectedLen} fixed bytes, got ${bytes.length}`);
    }
    this.reserve(expectedLen);
    this.buf.set(bytes, this.pos);
    this.pos += expectedLen;
    return this;
  }

  vecBytes(bytes: Uint8Array): this {
    this.u64(bytes.length);
    this.reserve(bytes.length);
    this.buf.set(bytes, this.pos);
    this.pos += bytes.length;
    return this;
  }

  str(s: string): this {
    return this.vecBytes(enc.encode(s));
  }

  uuid16(bytes16: Uint8Array): this {
    if (bytes16.length !== 16) throw new Error('UUID must be 16 bytes');
    return this.vecBytes(bytes16);
  }

  opt<T>(val: T | null | undefined, writeVal: (w: BincodeWriter, v: T) => void): this {
    if (val === null || val === undefined) {
      return this.u8(0);
    }
    this.u8(1);
    writeVal(this, val);
    return this;
  }

  finish(): Uint8Array {
    return this.buf.subarray(0, this.pos);
  }
}

export class BincodeReader {
  private pos = 0;
  private readonly view: DataView;

  constructor(private readonly buf: Uint8Array) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  u8(): number {
    if (this.pos + 1 > this.buf.length) throw new Error('Truncated bincode u8');
    return this.buf[this.pos++]!;
  }

  bool(): boolean {
    return this.u8() !== 0;
  }

  u16(): number {
    if (this.pos + 2 > this.buf.length) throw new Error('Truncated bincode u16');
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }

  i16(): number {
    if (this.pos + 2 > this.buf.length) throw new Error('Truncated bincode i16');
    const v = this.view.getInt16(this.pos, true);
    this.pos += 2;
    return v;
  }

  u32(): number {
    if (this.pos + 4 > this.buf.length) throw new Error('Truncated bincode u32');
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  i32(): number {
    if (this.pos + 4 > this.buf.length) throw new Error('Truncated bincode i32');
    const v = this.view.getInt32(this.pos, true);
    this.pos += 4;
    return v;
  }

  f32(): number {
    if (this.pos + 4 > this.buf.length) throw new Error('Truncated bincode f32');
    const v = this.view.getFloat32(this.pos, true);
    this.pos += 4;
    return v;
  }

  u64(): bigint {
    if (this.pos + 8 > this.buf.length) throw new Error('Truncated bincode u64');
    const v = this.view.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }

  i64(): bigint {
    if (this.pos + 8 > this.buf.length) throw new Error('Truncated bincode i64');
    const v = this.view.getBigInt64(this.pos, true);
    this.pos += 8;
    return v;
  }

  fixedBytes(len: number): Uint8Array {
    if (this.pos + len > this.buf.length) throw new Error('Truncated bincode fixedBytes');
    const out = this.buf.slice(this.pos, this.pos + len);
    this.pos += len;
    return out;
  }

  vecBytes(): Uint8Array {
    const len = Number(this.u64());
    if (len < 0 || this.pos + len > this.buf.length) {
      throw new Error(`Invalid bincode vec length ${len}`);
    }
    const out = this.buf.slice(this.pos, this.pos + len);
    this.pos += len;
    return out;
  }

  str(): string {
    return dec.decode(this.vecBytes());
  }

  uuid16(): Uint8Array {
    const b = this.vecBytes();
    if (b.length !== 16) throw new Error(`Expected 16-byte UUID, got ${b.length}`);
    return b;
  }

  socketAddr(): string {
    const tag = this.u32();
    if (tag === 0) {
      const ip = this.fixedBytes(4);
      const port = this.u16();
      return `${ip[0]}.${ip[1]}.${ip[2]}.${ip[3]}:${port}`;
    }
    const ip6 = this.fixedBytes(16);
    const port = this.u16();
    this.u32(); // flowinfo
    this.u32(); // scope_id
    const groups: string[] = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push(((ip6[i]! << 8) | ip6[i + 1]!).toString(16));
    }
    return `[${groups.join(':')}]:${port}`;
  }

  opt<T>(readVal: (r: BincodeReader) => T): T | undefined {
    const flag = this.u8();
    return flag === 0 ? undefined : readVal(this);
  }
}

export function encodeWireFrame(bincodePayload: Uint8Array): Uint8Array {
  const out = new Uint8Array(7 + bincodePayload.length);
  out[0] = WIRE_MAGIC_0;
  out[1] = WIRE_MAGIC_1;
  out[2] = WIRE_VERSION;
  new DataView(out.buffer).setUint32(3, bincodePayload.length >>> 0, false);
  out.set(bincodePayload, 7);
  return out;
}

export function decodeWireFrame(frame: Uint8Array): Uint8Array {
  if (
    frame.length < 7 ||
    frame[0] !== WIRE_MAGIC_0 ||
    frame[1] !== WIRE_MAGIC_1 ||
    frame[2] !== WIRE_VERSION
  ) {
    throw new Error('Invalid OmniDesk wire frame header');
  }
  const len = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(3, false);
  if (frame.length < 7 + len) {
    throw new Error('Incomplete OmniDesk wire frame');
  }
  return frame.subarray(7, 7 + len);
}

// ---------------------------------------------------------------------------
// SignalEnvelope encoding / decoding (matches `omnidesk_proto::SignalEnvelope`)
// ---------------------------------------------------------------------------

function writeEmptyNatProfile(w: BincodeWriter): void {
  w.u32(1); // NatMappingKind::EndpointIndependent
  w.u8(0); // public_v4 = None
  w.u8(0); // public_v6 = None
  w.u8(0); // upnp_mapped_v4 = None
  w.u64(0); // lan_addrs = []
}

function skipNatProfile(r: BincodeReader): void {
  const kind = r.u32();
  if (kind === 2) {
    r.i16(); // AddressDependentLinear { delta }
  }
  r.opt((rd) => rd.socketAddr());
  r.opt((rd) => rd.socketAddr());
  r.opt((rd) => rd.socketAddr());
  const lanCount = Number(r.u64());
  for (let i = 0; i < lanCount; i++) {
    r.socketAddr();
  }
}

function readHostCert(r: BincodeReader): HostCertificateWire {
  return {
    deviceId: r.str(),
    hostPubkey: r.fixedBytes(32),
    issuedAtUnix: r.i64(),
    rootSignature: r.vecBytes(),
  };
}

export function encodeRegisterPeerFrame(params: {
  deviceId: string;
  identityPubkey: Uint8Array;
  issuedAtUnix: bigint;
  popSignature: Uint8Array;
  groupHash?: Uint8Array | null;
}): Uint8Array {
  const w = new BincodeWriter();
  w.u32(0); // SignalEnvelope::RegisterPeer
  w.str(params.deviceId);
  w.fixedBytes(params.identityPubkey, 32);
  w.i64(params.issuedAtUnix);
  w.vecBytes(params.popSignature);
  writeEmptyNatProfile(w);
  w.bool(false); // peer_relay_assist
  w.u32(0); // max_relay_kbps
  w.opt(params.groupHash ?? null, (wr, gh) => wr.fixedBytes(gh, 32));
  return encodeWireFrame(w.finish());
}

export function encodeConnectIntentFrame(params: {
  sessionId16: Uint8Array;
  fromDeviceId: string;
  fromPubkey: Uint8Array;
  intentSignature: Uint8Array;
  targetDeviceId: string;
  groupHash?: Uint8Array | null;
}): Uint8Array {
  const w = new BincodeWriter();
  w.u32(4); // SignalEnvelope::ConnectIntent
  w.uuid16(params.sessionId16);
  w.str(params.fromDeviceId);
  w.fixedBytes(params.fromPubkey, 32);
  w.vecBytes(params.intentSignature);
  w.str(params.targetDeviceId);
  w.u32(2); // ConnectionMode::PeerRelay
  writeEmptyNatProfile(w);
  w.opt(params.groupHash ?? null, (wr, gh) => wr.fixedBytes(gh, 32));
  return encodeWireFrame(w.finish());
}

export function encodePeerRelayRequestFrame(params: {
  sessionId16: Uint8Array;
  requesterDeviceId: string;
  targetDeviceId: string;
  groupHash?: Uint8Array | null;
}): Uint8Array {
  const w = new BincodeWriter();
  w.u32(7); // SignalEnvelope::PeerRelayRequest
  w.uuid16(params.sessionId16);
  w.str(params.requesterDeviceId);
  w.str(params.targetDeviceId);
  w.opt(params.groupHash ?? null, (wr, gh) => wr.fixedBytes(gh, 32));
  return encodeWireFrame(w.finish());
}

export type DecodedSignalEnvelope =
  | { kind: 'RegisterAck'; observedAddr: string; hostCert: HostCertificateWire; revision: bigint }
  | { kind: 'HostCandidatesAck'; sessionId16: Uint8Array; targetDeviceId: string; hostCert: HostCertificateWire }
  | { kind: 'PeerRelayReady'; sessionId16: Uint8Array; relayAddr: string; sessionTag: Uint8Array }
  | { kind: 'Error'; code: string; message: string }
  | { kind: 'Other'; variant: number };

export function decodeSignalEnvelopeFrame(frame: Uint8Array): DecodedSignalEnvelope {
  const r = new BincodeReader(decodeWireFrame(frame));
  const variant = r.u32();
  switch (variant) {
    case 1: // RegisterAck
      return {
        kind: 'RegisterAck',
        observedAddr: r.socketAddr(),
        hostCert: readHostCert(r),
        revision: r.u64(),
      };
    case 6: {
      // HostCandidatesAck
      const sessionId16 = r.uuid16();
      const targetDeviceId = r.str();
      skipNatProfile(r);
      const hostCert = readHostCert(r);
      return { kind: 'HostCandidatesAck', sessionId16, targetDeviceId, hostCert };
    }
    case 9: {
      // PeerRelayReady
      const sessionId16 = r.uuid16();
      const relayAddr = r.socketAddr();
      const sessionTag = r.fixedBytes(16);
      return { kind: 'PeerRelayReady', sessionId16, relayAddr, sessionTag };
    }
    case 11: // Error
      return { kind: 'Error', code: r.str(), message: r.str() };
    default:
      return { kind: 'Other', variant };
  }
}

// ---------------------------------------------------------------------------
// SessionMessage encoding / decoding (matches `omnidesk_proto::SessionMessage`)
// ---------------------------------------------------------------------------

function codecToIndex(c: WireCodecFormat): number {
  switch (c) {
    case 'h265':
      return 0;
    case 'av1':
      return 1;
    case 'h264':
      return 2;
    case 'vp9':
      return 3;
    case 'tilelz4':
      return 4;
  }
}

function indexToCodec(idx: number): WireCodecFormat {
  switch (idx) {
    case 0:
      return 'h265';
    case 1:
      return 'av1';
    case 2:
      return 'h264';
    case 3:
      return 'vp9';
    default:
      return 'tilelz4';
  }
}

function buttonToIndex(b: WireMouseButton): number {
  switch (b) {
    case 'left':
      return 0;
    case 'right':
      return 1;
    case 'middle':
      return 2;
    case 'back':
      return 3;
    case 'forward':
      return 4;
  }
}

export type OutgoingSessionMessage =
  | { type: 'ClientKeyExchange'; kx: ClientKeyExchangeWire }
  | {
      type: 'AuthResponse';
      proof: Uint8Array;
      usePermanentPassword: boolean;
      totpCode?: string | null;
      trustedDeviceToken?: Uint8Array | null;
    }
  | { type: 'FrameTimingProbe'; probeId: number; sentAtUs: number; targetBitrateKbps: number }
  | { type: 'KeyEvent'; scancode: number; keysym?: number | null; text?: string | null; pressed: boolean }
  | { type: 'PointerMove'; x: number; y: number; relative: boolean }
  | { type: 'PointerButton'; button: WireMouseButton; pressed: boolean }
  | { type: 'PointerWheel'; deltaX: number; deltaY: number }
  | { type: 'SelectDisplay'; displayId: number }
  | { type: 'PrivacyModeToggle'; enable: boolean }
  | { type: 'ChatMessage'; sender: string; text: string; sentAtMs: number }
  | { type: 'ClipboardText'; text: string }
  | { type: 'DirectoryListRequest'; requestId: number; path?: string | null }
  | { type: 'FileDownloadRequest'; requestId: number; remotePath: string }
  | {
      type: 'FileTransferOffer';
      transferId: string;
      relativePath: string;
      totalBytes: number;
      chunkSize: number;
      totalChunks: number;
      mtimeUnix: number;
      fileBlake3Hex: string;
      compressed: boolean;
    }
  | {
      type: 'FileTransferChunk';
      transferId: string;
      chunkIndex: number;
      uncompressedLen: number;
      chunkBlake3: Uint8Array;
      compressed: boolean;
      payload: Uint8Array;
    }
  | { type: 'FileTransferComplete'; transferId: string; success: boolean; message?: string | null }
  | { type: 'RequestFrame'; keyframe: boolean }
  | { type: 'SetDisplayResolution'; width: number; height: number; scale: number }
  | { type: 'SetVideoCodec'; codec: WireCodecFormat; chroma: WireChroma; targetBitrateKbps: number }
  | { type: 'PtyOpen'; terminalId: string; cols: number; rows: number; shell?: string | null }
  | { type: 'PtyInput'; terminalId: string; data: Uint8Array }
  | { type: 'PtyRead'; terminalId: string; cursor: number }
  | { type: 'PtyResize'; terminalId: string; cols: number; rows: number }
  | { type: 'PtyClose'; terminalId: string }
  | { type: 'SessionClose' }
  | { type: 'SelectWindowsSession'; sessionId: number };

export function encodeSessionMessageFrame(msg: OutgoingSessionMessage): Uint8Array {
  const w = new BincodeWriter();
  switch (msg.type) {
    case 'ClientKeyExchange':
      w.u32(1);
      w.str(msg.kx.clientDeviceId);
      w.fixedBytes(msg.kx.clientIdentityPk, 32);
      w.fixedBytes(msg.kx.clientEphemeralPk, 32);
      w.vecBytes(msg.kx.clientSignature);
      break;
    case 'AuthResponse':
      w.u32(3);
      w.fixedBytes(msg.proof, 32);
      w.bool(msg.usePermanentPassword);
      w.opt(msg.totpCode ?? null, (wr, s) => wr.str(s));
      w.opt(msg.trustedDeviceToken ?? null, (wr, b) => wr.vecBytes(b));
      break;
    case 'FrameTimingProbe':
      w.u32(6);
      w.u64(msg.probeId);
      w.u64(msg.sentAtUs);
      w.u32(msg.targetBitrateKbps);
      break;
    case 'KeyEvent':
      w.u32(10);
      w.u32(msg.scancode);
      w.opt(msg.keysym ?? null, (wr, k) => wr.u32(k));
      w.opt(msg.text ?? null, (wr, t) => wr.str(t));
      w.bool(msg.pressed);
      break;
    case 'PointerMove':
      w.u32(11);
      w.i32(msg.x);
      w.i32(msg.y);
      w.bool(msg.relative);
      break;
    case 'PointerButton':
      w.u32(12);
      w.u32(buttonToIndex(msg.button));
      w.bool(msg.pressed);
      break;
    case 'PointerWheel':
      w.u32(13);
      w.i32(msg.deltaX);
      w.i32(msg.deltaY);
      break;
    case 'SelectDisplay':
      w.u32(14);
      w.u32(msg.displayId);
      break;
    case 'PrivacyModeToggle':
      w.u32(15);
      w.bool(msg.enable);
      break;
    case 'ChatMessage':
      w.u32(17);
      w.str(msg.sender);
      w.str(msg.text);
      w.i64(msg.sentAtMs);
      break;
    case 'ClipboardText':
      w.u32(18);
      w.str(msg.text);
      break;
    case 'DirectoryListRequest':
      w.u32(19);
      w.u64(msg.requestId);
      w.opt(msg.path ?? null, (wr, p) => wr.str(p));
      break;
    case 'FileDownloadRequest':
      w.u32(21);
      w.u64(msg.requestId);
      w.str(msg.remotePath);
      break;
    case 'FileTransferOffer':
      w.u32(22);
      w.str(msg.transferId);
      w.str(msg.relativePath);
      w.u64(msg.totalBytes);
      w.u32(msg.chunkSize);
      w.u32(msg.totalChunks);
      w.i64(msg.mtimeUnix);
      w.str(msg.fileBlake3Hex);
      w.bool(msg.compressed);
      break;
    case 'FileTransferChunk':
      w.u32(23);
      w.str(msg.transferId);
      w.u32(msg.chunkIndex);
      w.u32(msg.uncompressedLen);
      w.fixedBytes(msg.chunkBlake3, 32);
      w.bool(msg.compressed);
      w.vecBytes(msg.payload);
      break;
    case 'FileTransferComplete':
      w.u32(24);
      w.str(msg.transferId);
      w.bool(msg.success);
      w.opt(msg.message ?? null, (wr, m) => wr.str(m));
      break;
    case 'RequestFrame':
      w.u32(26);
      w.bool(msg.keyframe);
      break;
    case 'SetDisplayResolution':
      w.u32(27);
      w.u32(msg.width);
      w.u32(msg.height);
      w.f32(msg.scale);
      break;
    case 'SetVideoCodec':
      w.u32(32);
      w.u32(codecToIndex(msg.codec));
      w.u32(msg.chroma === 'yuv444' ? 1 : 0);
      w.u32(msg.targetBitrateKbps);
      break;
    case 'PtyOpen':
      w.u32(35);
      w.str(msg.terminalId);
      w.u16(msg.cols);
      w.u16(msg.rows);
      w.opt(msg.shell ?? null, (wr, s) => wr.str(s));
      break;
    case 'PtyInput':
      w.u32(37);
      w.str(msg.terminalId);
      w.vecBytes(msg.data);
      break;
    case 'PtyRead':
      w.u32(38);
      w.str(msg.terminalId);
      w.u64(msg.cursor);
      break;
    case 'PtyResize':
      w.u32(40);
      w.str(msg.terminalId);
      w.u16(msg.cols);
      w.u16(msg.rows);
      break;
    case 'PtyClose':
      w.u32(41);
      w.str(msg.terminalId);
      break;
    case 'SessionClose':
      w.u32(46);
      break;
    case 'SelectWindowsSession':
      w.u32(48);
      w.u32(msg.sessionId);
      break;
  }
  return encodeWireFrame(w.finish());
}

export type IncomingSessionMessage =
  | { type: 'SignedHello'; hello: SignedHelloWire }
  | { type: 'AuthChallenge'; salt: Uint8Array; challenge: Uint8Array; require2fa: boolean }
  | {
      type: 'AuthResult';
      accepted: boolean;
      reason?: string;
      displays: DisplayInfoWireDto[];
      negotiatedCodec: WireCodecFormat;
    }
  | {
      type: 'VideoFrame';
      seq: number;
      ptsUs: number;
      displayId: number;
      width: number;
      height: number;
      codec: WireCodecFormat;
      chroma: WireChroma;
      keyframe: boolean;
      tiles: VideoTileWireDto[];
      bitstream: Uint8Array;
    }
  | { type: 'FrameTimingAck'; probeId: number; sentAtUs: number }
  | {
      type: 'CursorShape';
      cursorId: bigint;
      hotX: number;
      hotY: number;
      width: number;
      height: number;
      rgba: Uint8Array;
    }
  | { type: 'CursorMove'; cursorId: bigint; x: number; y: number }
  | { type: 'PrivacyModeStatus'; enabled: boolean; backend: string; detail?: string }
  | { type: 'ChatMessage'; sender: string; text: string; sentAtMs: number }
  | { type: 'ClipboardText'; text: string }
  | {
      type: 'DirectoryListResponse';
      requestId: number;
      currentPath: string;
      entries: RemoteDirEntryWireDto[];
      error?: string;
    }
  | {
      type: 'FileTransferOffer';
      transferId: string;
      relativePath: string;
      totalBytes: number;
      chunkSize: number;
      totalChunks: number;
      fileBlake3Hex: string;
      compressed: boolean;
    }
  | {
      type: 'FileTransferChunk';
      transferId: string;
      chunkIndex: number;
      uncompressedLen: number;
      chunkBlake3: Uint8Array;
      compressed: boolean;
      payload: Uint8Array;
    }
  | { type: 'FileTransferComplete'; transferId: string; success: boolean; message?: string }
  | { type: 'PtyOpened'; terminalId: string; shell: string; error?: string }
  | { type: 'PtyOutput'; terminalId: string; data: Uint8Array; nextCursor: number; active: boolean }
  | { type: 'SessionClose' }
  | { type: 'WindowsSessions'; sessions: WindowsSessionWireDto[] }
  | {
      type: 'WindowsSessionStatus';
      sessionId: number;
      ok: boolean;
      detail: string;
      displays: DisplayInfoWireDto[];
    }
  | { type: 'Unhandled'; variant: number };

/** One Windows logon session. Field order matches Rust `WindowsSessionWire` bincode. */
export interface WindowsSessionWireDto {
  sessionId: number;
  station: string;
  username: string;
  state: string;
  isCurrent: boolean;
}

export function decodeSessionMessageFrame(frame: Uint8Array): IncomingSessionMessage {
  const r = new BincodeReader(decodeWireFrame(frame));
  const variant = r.u32();
  switch (variant) {
    case 0: {
      const cert = readHostCert(r);
      const hostEphemeralPk = r.fixedBytes(32);
      const transcriptNonce = r.fixedBytes(32);
      const dtlsFingerprint = r.opt((rd) => rd.fixedBytes(32));
      const hostSignature = r.vecBytes();
      return {
        type: 'SignedHello',
        hello: { cert, hostEphemeralPk, transcriptNonce, dtlsFingerprint, hostSignature },
      };
    }
    case 2:
      return {
        type: 'AuthChallenge',
        salt: r.fixedBytes(16),
        challenge: r.fixedBytes(32),
        require2fa: r.bool(),
      };
    case 4: {
      const accepted = r.bool();
      const reason = r.opt((rd) => rd.str());
      const dispCount = Number(r.u64());
      const displays: DisplayInfoWireDto[] = [];
      for (let i = 0; i < dispCount; i++) {
        displays.push({
          id: r.u32(),
          name: r.str(),
          x: r.i32(),
          y: r.i32(),
          width: r.u32(),
          height: r.u32(),
          scale: r.f32(),
          primary: r.bool(),
        });
      }
      const negotiatedCodec = indexToCodec(r.u32());
      r.opt((rd) => rd.vecBytes()); // new_trusted_device_token
      return { type: 'AuthResult', accepted, reason, displays, negotiatedCodec };
    }
    case 5: {
      const seq = Number(r.u64());
      const ptsUs = Number(r.u64());
      const displayId = r.u32();
      const width = r.u32();
      const height = r.u32();
      const codec = indexToCodec(r.u32());
      const chroma: WireChroma = r.u32() === 1 ? 'yuv444' : 'yuv420';
      const keyframe = r.bool();
      const tileCount = Number(r.u64());
      const tiles: VideoTileWireDto[] = [];
      for (let i = 0; i < tileCount; i++) {
        tiles.push({
          x: r.u16(),
          y: r.u16(),
          width: r.u16(),
          height: r.u16(),
          lz4Rgba: r.vecBytes(),
        });
      }
      const bitstream = r.vecBytes();
      return {
        type: 'VideoFrame',
        seq,
        ptsUs,
        displayId,
        width,
        height,
        codec,
        chroma,
        keyframe,
        tiles,
        bitstream,
      };
    }
    case 7:
      return {
        type: 'FrameTimingAck',
        probeId: Number(r.u64()),
        sentAtUs: Number(r.u64()),
      };
    case 8:
      return {
        type: 'CursorShape',
        cursorId: r.u64(),
        hotX: r.u16(),
        hotY: r.u16(),
        width: r.u16(),
        height: r.u16(),
        rgba: r.vecBytes(),
      };
    case 9:
      return {
        type: 'CursorMove',
        cursorId: r.u64(),
        x: r.i32(),
        y: r.i32(),
      };
    case 16:
      return {
        type: 'PrivacyModeStatus',
        enabled: r.bool(),
        backend: r.str(),
        detail: r.opt((rd) => rd.str()),
      };
    case 17:
      return {
        type: 'ChatMessage',
        sender: r.str(),
        text: r.str(),
        sentAtMs: Number(r.i64()),
      };
    case 18:
      return { type: 'ClipboardText', text: r.str() };
    case 20: {
      const requestId = Number(r.u64());
      const currentPath = r.str();
      const count = Number(r.u64());
      const entries: RemoteDirEntryWireDto[] = [];
      for (let i = 0; i < count; i++) {
        entries.push({
          name: r.str(),
          path: r.str(),
          isDir: r.bool(),
          sizeBytes: Number(r.u64()),
          modifiedMs: Number(r.u64()),
        });
      }
      const error = r.opt((rd) => rd.str());
      return { type: 'DirectoryListResponse', requestId, currentPath, entries, error };
    }
    case 22: {
      const transferId = r.str();
      const relativePath = r.str();
      const totalBytes = Number(r.u64());
      const chunkSize = r.u32();
      const totalChunks = r.u32();
      r.i64(); // mtime_unix
      const fileBlake3Hex = r.str();
      const compressed = r.bool();
      return {
        type: 'FileTransferOffer',
        transferId,
        relativePath,
        totalBytes,
        chunkSize,
        totalChunks,
        fileBlake3Hex,
        compressed,
      };
    }
    case 23:
      return {
        type: 'FileTransferChunk',
        transferId: r.str(),
        chunkIndex: r.u32(),
        uncompressedLen: r.u32(),
        chunkBlake3: r.fixedBytes(32),
        compressed: r.bool(),
        payload: r.vecBytes(),
      };
    case 24:
      return {
        type: 'FileTransferComplete',
        transferId: r.str(),
        success: r.bool(),
        message: r.opt((rd) => rd.str()),
      };
    case 36:
      return {
        type: 'PtyOpened',
        terminalId: r.str(),
        shell: r.str(),
        error: r.opt((rd) => rd.str()),
      };
    case 39:
      return {
        type: 'PtyOutput',
        terminalId: r.str(),
        data: r.vecBytes(),
        nextCursor: Number(r.u64()),
        active: r.bool(),
      };
    case 46:
      return { type: 'SessionClose' };
    case 47: {
      const count = Number(r.u64());
      const sessions: WindowsSessionWireDto[] = [];
      for (let i = 0; i < count; i++) {
        sessions.push({
          sessionId: r.u32(),
          station: r.str(),
          username: r.str(),
          state: r.str(),
          isCurrent: r.bool(),
        });
      }
      return { type: 'WindowsSessions', sessions };
    }
    case 49: {
      const sessionId = r.u32();
      const ok = r.bool();
      const detail = r.str();
      const dispCount = Number(r.u64());
      const displays: DisplayInfoWireDto[] = [];
      for (let i = 0; i < dispCount; i++) {
        displays.push({
          id: r.u32(),
          name: r.str(),
          x: r.i32(),
          y: r.i32(),
          width: r.u32(),
          height: r.u32(),
          scale: r.f32(),
          primary: r.bool(),
        });
      }
      return { type: 'WindowsSessionStatus', sessionId, ok, detail, displays };
    }
    default:
      return { type: 'Unhandled', variant };
  }
}
