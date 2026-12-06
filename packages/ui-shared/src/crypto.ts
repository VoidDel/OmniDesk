import { gcm } from '@noble/ciphers/aes';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { argon2id } from '@noble/hashes/argon2';
import { blake3 } from '@noble/hashes/blake3';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';

export const BLIND_RELAY_MAGIC = 0x52;
export const DIRECT_E2EE_MAGIC = 0x45;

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

export interface ClientKeyExchangeWire {
  clientDeviceId: string;
  clientIdentityPk: Uint8Array;
  clientEphemeralPk: Uint8Array;
  clientSignature: Uint8Array;
}

export interface DualPlaneSessionKeys {
  txRtKey: Uint8Array;
  rxRtKey: Uint8Array;
  txBulkKey: Uint8Array;
  rxBulkKey: Uint8Array;
  bulkChannelToken: Uint8Array;
  transcriptHash: Uint8Array;
}

export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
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

function writeInt64Be(value: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setBigInt64(0, value, false);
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

/** Derives the canonical 9-digit device ID bound to a 32-byte Ed25519 public key (matches Rust `derive_device_id`). */
export function deriveDeviceId(pubkeyBytes: Uint8Array): string {
  const mask64 = 0xffff_ffff_ffff_ffffn;
  let acc = 14695981039346656037n;
  for (const b of pubkeyBytes) {
    acc ^= BigInt(b);
    acc = (acc * 1099511628211n) & mask64;
  }
  const nine = 100_000_000n + (acc % 900_000_000n);
  return nine.toString().padStart(9, '0');
}

export function generateIdentityKeypair(): {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
  deviceId: string;
} {
  const secretKey = ed25519.utils.randomPrivateKey();
  const publicKey = ed25519.getPublicKey(secretKey);
  return { secretKey, publicKey, deviceId: deriveDeviceId(publicKey) };
}

/** Signs `OMNIDESK_REGISTER_POP_V1:` proof-of-possession for `SignalEnvelope::RegisterPeer`. */
export function signRegisterPop(
  identitySecretKey: Uint8Array,
  deviceId: string,
  issuedAtUnix: bigint,
): Uint8Array {
  const pubkey = ed25519.getPublicKey(identitySecretKey);
  const msg = concatBytes(
    enc.encode('OMNIDESK_REGISTER_POP_V1:'),
    enc.encode(deviceId),
    new Uint8Array([0]),
    pubkey,
    writeInt64Be(issuedAtUnix),
  );
  return ed25519.sign(msg, identitySecretKey);
}

/** Signs `OMNIDESK_CONNECT_INTENT_V1:` envelope for `SignalEnvelope::ConnectIntent`. */
export function signConnectIntent(
  clientSecretKey: Uint8Array,
  sessionUuid16: Uint8Array,
  fromDeviceId: string,
  targetDeviceId: string,
): Uint8Array {
  const msg = concatBytes(
    enc.encode('OMNIDESK_CONNECT_INTENT_V1:'),
    sessionUuid16,
    enc.encode(fromDeviceId),
    new Uint8Array([0]),
    enc.encode(targetDeviceId),
  );
  return ed25519.sign(msg, clientSecretKey);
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
    writeInt64Be(issuedAtUnix),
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
  rootPublicKey: Uint8Array | null,
  expectedDeviceId: string,
  cert: HostCertificateWire,
): Uint8Array {
  if (cert.deviceId !== expectedDeviceId) {
    throw new Error('Host certificate device ID mismatch');
  }
  const msg = buildHostCertMessage(cert.deviceId, cert.hostPubkey, cert.issuedAtUnix);
  if (rootPublicKey) {
    if (!ed25519.verify(cert.rootSignature, msg, rootPublicKey)) {
      throw new Error('Invalid root CA signature on host certificate');
    }
  } else {
    if (deriveDeviceId(cert.hostPubkey) !== expectedDeviceId) {
      throw new Error('LAN TOFU host public key does not match device ID');
    }
    if (!ed25519.verify(cert.rootSignature, msg, cert.hostPubkey)) {
      throw new Error('Invalid self-signed host certificate');
    }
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
 * Completes the mutually authenticated Ed25519 + X25519 E2EE handshake matching
 * `omnidesk_crypto::client_complete_handshake_with_identity` byte-for-byte.
 */
export function clientCompleteHandshakeWithIdentity(
  rootPublicKey: Uint8Array | null,
  expectedHostId: string,
  clientIdentitySk: Uint8Array,
  hello: SignedHelloWire,
  observedDtlsFp?: Uint8Array,
): { keys: DualPlaneSessionKeys; kxReply: ClientKeyExchangeWire } {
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

  const clientIdentityPk = ed25519.getPublicKey(clientIdentitySk);
  const clientDeviceId = deriveDeviceId(clientIdentityPk);

  const clientEphSk = x25519.utils.randomPrivateKey();
  const clientEphPk = x25519.getPublicKey(clientEphSk);
  const shared = x25519.getSharedSecret(clientEphSk, hello.hostEphemeralPk);

  const kxToSign = buildClientKxTranscript(
    hello.cert.deviceId,
    clientDeviceId,
    hello.transcriptNonce,
    hello.hostEphemeralPk,
    clientEphPk,
  );
  const clientSignature = ed25519.sign(kxToSign, clientIdentitySk);
  const transcriptHash = computeSessionTranscriptHash(
    hello.cert.deviceId,
    clientDeviceId,
    hello.transcriptNonce,
    hello.hostEphemeralPk,
    clientEphPk,
  );
  const keys = deriveDualPlaneKeys(shared, transcriptHash, true);

  return {
    keys,
    kxReply: {
      clientDeviceId,
      clientIdentityPk,
      clientEphemeralPk: clientEphPk,
      clientSignature,
    },
  };
}

/**
 * Convenience wrapper generating an ephemeral Ed25519 client identity when none is supplied.
 */
export function clientCompleteHandshake(
  rootPublicKey: Uint8Array,
  expectedHostId: string,
  hello: SignedHelloWire,
  observedDtlsFp?: Uint8Array,
): {
  keys: DualPlaneSessionKeys;
  clientEphemeralPk: Uint8Array;
  clientDeviceId: string;
  kxReply: ClientKeyExchangeWire;
} {
  const clientSk = ed25519.utils.randomPrivateKey();
  const { keys, kxReply } = clientCompleteHandshakeWithIdentity(
    rootPublicKey,
    expectedHostId,
    clientSk,
    hello,
    observedDtlsFp,
  );
  return {
    keys,
    clientEphemeralPk: kxReply.clientEphemeralPk,
    clientDeviceId: kxReply.clientDeviceId,
    kxReply,
  };
}

/** Derives a 32-byte Argon2id (`m=19456 KiB, t=2, p=1`) password verifier matching Rust `derive_password_verifier`. */
export function derivePasswordVerifier(password: string, salt16: Uint8Array): Uint8Array {
  return argon2id(enc.encode(password), salt16, {
    m: 19 * 1024,
    t: 2,
    p: 1,
    dkLen: 32,
  });
}

/** Computes zero-cleartext BLAKE3 authentication proof bound to `transcriptHash` (matches Rust `compute_auth_proof`). */
export function computeAuthProof(
  verifier32: Uint8Array,
  challenge32: Uint8Array,
  transcriptHash32: Uint8Array,
): Uint8Array {
  return blake3(
    concatBytes(enc.encode('OMNIDESK_AUTH_PROOF_V1:'), verifier32, challenge32, transcriptHash32),
  );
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
  if (datagram.length < 17 || datagram[0] !== BLIND_RELAY_MAGIC) {
    throw new Error('Invalid blind PeerRelay datagram header');
  }
  return {
    sessionTag: datagram.subarray(1, 17),
    encryptedPayload: datagram.subarray(17),
  };
}

/**
 * Derives a 32-byte key via Argon2id (`m=19456 KiB, t=2, p=1`), matching Rust
 * `omnidesk_crypto::derive_password_verifier`.
 */
export function deriveVaultKeyArgon2id(masterPassword: string, salt16: Uint8Array): Uint8Array {
  if (salt16.length !== 16) {
    throw new Error('Vault salt must be exactly 16 bytes');
  }
  return argon2id(enc.encode(masterPassword), salt16, {
    m: 19 * 1024,
    t: 2,
    p: 1,
    dkLen: 32,
  });
}

/**
 * Zero-knowledge `AES-256-GCM` + `Argon2id` vault encryption, byte-compatible with
 * Rust `omnidesk_crypto::seal_vault_blob`.
 * Wire layout: `salt(16B) || nonce(12B) || aes256gcm_ciphertext_with_tag`.
 */
export function sealVaultBlob(masterPassword: string, plaintext: Uint8Array): Uint8Array {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = deriveVaultKeyArgon2id(masterPassword, salt);
  const ct = gcm(key, nonce).encrypt(plaintext);
  key.fill(0);
  return concatBytes(salt, nonce, ct);
}

/**
 * Decrypts a zero-knowledge vault blob produced by either Web `sealVaultBlob` or
 * Rust `omnidesk_crypto::seal_vault_blob`.
 */
export function openVaultBlob(masterPassword: string, blob: Uint8Array): Uint8Array {
  if (blob.length < 28 + 16) {
    throw new Error('Truncated vault ciphertext blob');
  }
  const salt = blob.subarray(0, 16);
  const nonce = blob.subarray(16, 28);
  const ct = blob.subarray(28);
  const key = deriveVaultKeyArgon2id(masterPassword, salt);
  try {
    return gcm(key, nonce).decrypt(ct);
  } finally {
    key.fill(0);
  }
}
