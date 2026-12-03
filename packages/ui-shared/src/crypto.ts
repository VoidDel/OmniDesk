import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { blake3 } from '@noble/hashes/blake3';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';

export const BLIND_RELAY_MAGIC = 0x52;

const enc = new TextEncoder();

export interface HostCertificateWire {
  deviceId: string;
  hostPubkey: Uint8Array;
  issuedAtUnix: bigint;
  rootSignature: Uint8Array;
}

export interface SignedHelloWire {
  cert: HostCertificateWire;
  hostEphemeralPk: Uint8Array;
  transcriptNonce: Uint8Array;
  dtlsFingerprint?: Uint8Array;
  hostSignature: Uint8Array;
}

export interface DualPlaneSessionKeys {
  txRtKey: Uint8Array;
  rxRtKey: Uint8Array;
  txBulkKey: Uint8Array;
  rxBulkKey: Uint8Array;
  bulkChannelToken: Uint8Array;
  transcriptHash: Uint8Array;
}

export function deriveDeviceIdFromPubkey(pubkey: Uint8Array): string {
  let acc = 14695981039346656037n;
  const mask = (1n << 64n) - 1n;
  for (const b of pubkey) {
    acc ^= BigInt(b);
    acc = (acc * 1099511628211n) & mask;
  }
  const nine = 100_000_000n + (acc % 900_000_000n);
  return nine.toString().padStart(9, '0');
}

export function buildClientKxTranscript(
  hostDeviceId: string,
  clientDeviceId: string,
  transcriptNonce: Uint8Array,
  hostEphemeralPk: Uint8Array,
  clientEphemeralPk: Uint8Array,
): Uint8Array {
  return concatBytes(
    enc.encode('OMNIDESK_CLIENT_KX_V1:'),
    enc.encode(hostDeviceId),
    new Uint8Array([0]),
    enc.encode(clientDeviceId),
    new Uint8Array([0]),
    transcriptNonce,
    hostEphemeralPk,
    clientEphemeralPk,
  );
}

export function computeSessionTranscriptHash(
  hostDeviceId: string,
  clientDeviceId: string,
  transcriptNonce: Uint8Array,
  hostEphemeralPk: Uint8Array,
  clientEphemeralPk: Uint8Array,
): Uint8Array {
  return blake3(
    concatBytes(
      enc.encode(hostDeviceId),
      new Uint8Array([0]),
      enc.encode(clientDeviceId),
      new Uint8Array([0]),
      transcriptNonce,
      hostEphemeralPk,
      clientEphemeralPk,
    ),
  );
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function writeUint64Be(value: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setBigUint64(0, value, false);
  return buf;
}

function readUint64Be(bytes: Uint8Array, offset = 0): bigint {
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
  return view.getBigUint64(0, false);
}

function constantTimeEquals(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function buildHostCertMessage(
  deviceId: string,
  hostPubkey: Uint8Array,
  issuedAtUnix: bigint,
): Uint8Array {
  return concatBytes(
    enc.encode('OMNIDESK_HOST_CERT_V1:'),
    enc.encode(deviceId),
    new Uint8Array([0]),
    hostPubkey,
    writeUint64Be(issuedAtUnix),
  );
}

export function issueHostCertificate(
  rootSecretKey: Uint8Array,
  deviceId: string,
  hostPubkey: Uint8Array,
  issuedAtUnix: bigint,
): HostCertificateWire {
  const msg = buildHostCertMessage(deviceId, hostPubkey, issuedAtUnix);
  const rootSignature = ed25519.sign(msg, rootSecretKey);
  return { deviceId, hostPubkey, issuedAtUnix, rootSignature };
}

export function verifyHostCertificate(
  rootPublicKey: Uint8Array,
  expectedDeviceId: string,
  cert: HostCertificateWire,
): Uint8Array {
  if (cert.deviceId !== expectedDeviceId) {
    throw new Error('Host certificate device ID mismatch');
  }
  const msg = buildHostCertMessage(cert.deviceId, cert.hostPubkey, cert.issuedAtUnix);
  if (!ed25519.verify(cert.rootSignature, msg, rootPublicKey)) {
    throw new Error('Invalid root CA signature on host certificate');
  }
  return cert.hostPubkey;
}

export function buildHelloTranscript(
  deviceId: string,
  ephemeralPk: Uint8Array,
  nonce: Uint8Array,
  dtlsFp?: Uint8Array,
): Uint8Array {
  const fpTail = dtlsFp ? concatBytes(new Uint8Array([1]), dtlsFp) : new Uint8Array([0]);
  return concatBytes(
    enc.encode('OMNIDESK_SIGNED_HELLO_V1:'),
    enc.encode(deviceId),
    new Uint8Array([0]),
    ephemeralPk,
    nonce,
    fpTail,
  );
}

export function deriveDualPlaneKeys(
  sharedSecret: Uint8Array,
  transcriptHash: Uint8Array,
  isClient: boolean,
): DualPlaneSessionKeys {
  const c2hRt = hkdf(sha256, sharedSecret, transcriptHash, enc.encode('omnidesk-rt-c2h-v1'), 32);
  const h2cRt = hkdf(sha256, sharedSecret, transcriptHash, enc.encode('omnidesk-rt-h2c-v1'), 32);
  const c2hBulk = hkdf(
    sha256,
    sharedSecret,
    transcriptHash,
    enc.encode('omnidesk-bulk-udp-c2h-v1'),
    32,
  );
  const h2cBulk = hkdf(
    sha256,
    sharedSecret,
    transcriptHash,
    enc.encode('omnidesk-bulk-udp-h2c-v1'),
    32,
  );
  const bulkChannelToken = hkdf(
    sha256,
    sharedSecret,
    transcriptHash,
    enc.encode('omnidesk-bulk-token-v1'),
    16,
  );

  return isClient
    ? {
        txRtKey: c2hRt,
        rxRtKey: h2cRt,
        txBulkKey: c2hBulk,
        rxBulkKey: h2cBulk,
        bulkChannelToken,
        transcriptHash,
      }
    : {
        txRtKey: h2cRt,
        rxRtKey: c2hRt,
        txBulkKey: h2cBulk,
        rxBulkKey: c2hBulk,
        bulkChannelToken,
        transcriptHash,
      };
}

/**
 * Verifies a Rust host's `SignedHello` (including WebRTC DTLS fingerprint binding when present)
 * and derives byte-identical `RT-Plane` + `Bulk-UDP-Plane` AEAD keys.
 */
export function clientCompleteHandshake(
  rootPublicKey: Uint8Array,
  expectedHostId: string,
  hello: SignedHelloWire,
  observedDtlsFp?: Uint8Array,
  clientIdentitySk?: Uint8Array,
): {
  keys: DualPlaneSessionKeys;
  clientDeviceId: string;
  clientIdentityPk: Uint8Array;
  clientEphemeralPk: Uint8Array;
  clientSignature: Uint8Array;
} {
  if (observedDtlsFp) {
    if (!hello.dtlsFingerprint || !constantTimeEquals(hello.dtlsFingerprint, observedDtlsFp)) {
      throw new Error('WebRTC DTLS certificate fingerprint mismatch');
    }
  }
  const hostPubkey = verifyHostCertificate(rootPublicKey, expectedHostId, hello.cert);
  const toVerify = buildHelloTranscript(
    hello.cert.deviceId,
    hello.hostEphemeralPk,
    hello.transcriptNonce,
    hello.dtlsFingerprint,
  );
  if (!ed25519.verify(hello.hostSignature, toVerify, hostPubkey)) {
    throw new Error('Invalid ephemeral host signature in SignedHello');
  }

  const idSk = clientIdentitySk ?? ed25519.utils.randomPrivateKey();
  const clientIdentityPk = ed25519.getPublicKey(idSk);
  const clientDeviceId = deriveDeviceIdFromPubkey(clientIdentityPk);

  const clientSk = x25519.utils.randomPrivateKey();
  const clientPk = x25519.getPublicKey(clientSk);
  const shared = x25519.getSharedSecret(clientSk, hello.hostEphemeralPk);
  const kxTranscript = buildClientKxTranscript(
    hello.cert.deviceId,
    clientDeviceId,
    hello.transcriptNonce,
    hello.hostEphemeralPk,
    clientPk,
  );
  const clientSignature = ed25519.sign(kxTranscript, idSk);
  const transcriptHash = computeSessionTranscriptHash(
    hello.cert.deviceId,
    clientDeviceId,
    hello.transcriptNonce,
    hello.hostEphemeralPk,
    clientPk,
  );
  const keys = deriveDualPlaneKeys(shared, transcriptHash, true);
  return {
    keys,
    clientDeviceId,
    clientIdentityPk,
    clientEphemeralPk: clientPk,
    clientSignature,
  };
}

/** 64-packet sliding window replay detector matching `omnidesk_crypto::ReplayWindow`. */
export class ReplayWindow64 {
  private highestSeq: bigint | null = null;
  private bitmap = 0n;

  checkAndAccept(seq: bigint): void {
    if (this.highestSeq === null) {
      this.highestSeq = seq;
      this.bitmap = 1n;
      return;
    }
    if (seq > this.highestSeq) {
      const shift = seq - this.highestSeq;
      this.bitmap = shift >= 64n ? 1n : ((this.bitmap << shift) & ((1n << 64n) - 1n)) | 1n;
      this.highestSeq = seq;
      return;
    }
    const diff = this.highestSeq - seq;
    if (diff >= 64n) {
      throw new Error(`Packet sequence ${seq} outside 64-packet replay window`);
    }
    const mask = 1n << diff;
    if ((this.bitmap & mask) !== 0n) {
      throw new Error(`Replayed packet sequence ${seq} rejected`);
    }
    this.bitmap |= mask;
  }
}

/**
 * Byte-compatible `ChaCha20-Poly1305` packet cipher matching Rust `omnidesk_crypto::AeadSessionCipher`.
 * Wire layout: `seq_u64_be (8B) || ciphertext_with_poly1305_tag`, nonce: `0u32 (4B) || seq_u64_be (8B)`.
 */
export class WebAeadSessionCipher {
  private txSeq = 0n;
  private readonly replay = new ReplayWindow64();

  constructor(
    private readonly txKey: Uint8Array,
    private readonly rxKey: Uint8Array,
  ) {}

  sealPacket(plaintext: Uint8Array): Uint8Array {
    const seq = this.txSeq;
    this.txSeq += 1n;
    const seqBytes = writeUint64Be(seq);
    const nonce = new Uint8Array(12);
    nonce.set(seqBytes, 4);
    const cipher = chacha20poly1305(this.txKey, nonce);
    const ct = cipher.encrypt(plaintext);
    return concatBytes(seqBytes, ct);
  }

  openPacket(packet: Uint8Array): Uint8Array {
    if (packet.length < 8 + 16) {
      throw new Error('Truncated AEAD packet');
    }
    const seq = readUint64Be(packet, 0);
    const nonce = new Uint8Array(12);
    nonce.set(packet.subarray(0, 8), 4);
    const cipher = chacha20poly1305(this.rxKey, nonce);
    const pt = cipher.decrypt(packet.subarray(8));
    this.replay.checkAndAccept(seq);
    return pt;
  }
}

export function encodeBlindRelayPacket(
  sessionTag16: Uint8Array,
  encryptedPayload: Uint8Array,
): Uint8Array {
  if (sessionTag16.length !== 16) {
    throw new Error('PeerRelay sessionTag must be exactly 16 bytes');
  }
  const out = new Uint8Array(1 + 16 + encryptedPayload.length);
  out[0] = BLIND_RELAY_MAGIC;
  out.set(sessionTag16, 1);
  out.set(encryptedPayload, 17);
  return out;
}

export function decodeBlindRelayPacket(datagram: Uint8Array): {
  sessionTag: Uint8Array;
  encryptedPayload: Uint8Array;
} {
  if (datagram.length < 18 || datagram[0] !== BLIND_RELAY_MAGIC) {
    throw new Error('Invalid blind PeerRelay datagram header');
  }
  return {
    sessionTag: datagram.subarray(1, 17),
    encryptedPayload: datagram.subarray(17),
  };
}
