import { ed25519, x25519 } from '@noble/curves/ed25519';
import { describe, expect, it } from 'vitest';

import {
  WebAeadSessionCipher,
  buildClientKxTranscript,
  buildHelloTranscript,
  clientCompleteHandshake,
  computeSessionTranscriptHash,
  decodeBlindRelayPacket,
  deriveDualPlaneKeys,
  encodeBlindRelayPacket,
  issueHostCertificate,
} from './crypto';

describe('OmniDesk Web E2EE Crypto & Blind PeerRelay', () => {
  it('completes Ed25519 + X25519 + HKDF-SHA256 handshake and seals/opens AEAD packets with replay protection', () => {
    const rootSk = ed25519.utils.randomPrivateKey();
    const rootPk = ed25519.getPublicKey(rootSk);

    const hostSk = ed25519.utils.randomPrivateKey();
    const hostPk = ed25519.getPublicKey(hostSk);
    const hostId = '829401552';

    const cert = issueHostCertificate(rootSk, hostId, hostPk, 1_750_000_000n);

    const hostEphSk = x25519.utils.randomPrivateKey();
    const hostEphPk = x25519.getPublicKey(hostEphSk);
    const transcriptNonce = new Uint8Array(32).fill(7);
    const dtlsFp = new Uint8Array(32).fill(0xab);

    const helloTranscript = buildHelloTranscript(hostId, hostEphPk, transcriptNonce, dtlsFp);
    const hostSignature = ed25519.sign(helloTranscript, hostSk);

    const {
      keys: clientKeys,
      clientDeviceId,
      clientIdentityPk,
      clientEphemeralPk,
      clientSignature,
    } = clientCompleteHandshake(
      rootPk,
      hostId,
      {
        cert,
        hostEphemeralPk: hostEphPk,
        transcriptNonce,
        dtlsFingerprint: dtlsFp,
        hostSignature,
      },
      dtlsFp,
    );

    const expectedKx = buildClientKxTranscript(
      hostId,
      clientDeviceId,
      transcriptNonce,
      hostEphPk,
      clientEphemeralPk,
    );
    expect(ed25519.verify(clientSignature, expectedKx, clientIdentityPk)).toBe(true);

    const hostShared = x25519.getSharedSecret(hostEphSk, clientEphemeralPk);
    const transcriptHash = computeSessionTranscriptHash(
      hostId,
      clientDeviceId,
      transcriptNonce,
      hostEphPk,
      clientEphemeralPk,
    );
    const hostKeys = deriveDualPlaneKeys(hostShared, transcriptHash, false);

    expect(clientKeys.txRtKey).toEqual(hostKeys.rxRtKey);
    expect(clientKeys.rxRtKey).toEqual(hostKeys.txRtKey);
    expect(clientKeys.txBulkKey).toEqual(hostKeys.rxBulkKey);
    expect(clientKeys.bulkChannelToken).toEqual(hostKeys.bulkChannelToken);

    const clientCipher = new WebAeadSessionCipher(clientKeys.txRtKey, clientKeys.rxRtKey);
    const hostCipher = new WebAeadSessionCipher(hostKeys.txRtKey, hostKeys.rxRtKey);

    const p0 = clientCipher.sealPacket(new TextEncoder().encode('pointer-move-0'));
    const p1 = clientCipher.sealPacket(new TextEncoder().encode('pointer-move-1'));

    // Deliver out-of-order (p1 then p0) -> both accepted!
    expect(new TextDecoder().decode(hostCipher.openPacket(p1))).toBe('pointer-move-1');
    expect(new TextDecoder().decode(hostCipher.openPacket(p0))).toBe('pointer-move-0');

    // Replaying p1 must be rejected!
    expect(() => hostCipher.openPacket(p1)).toThrow(/Replayed/);

    // DTLS MITM mismatch must be rejected!
    const wrongFp = new Uint8Array(32).fill(0x11);
    expect(() =>
      clientCompleteHandshake(
        rootPk,
        hostId,
        {
          cert,
          hostEphemeralPk: hostEphPk,
          transcriptNonce,
          dtlsFingerprint: dtlsFp,
          hostSignature,
        },
        wrongFp,
      ),
    ).toThrow(/fingerprint mismatch/);
  });

  it('frames and decodes 0x52 blind PeerRelay datagrams without exposing identity', () => {
    const tag = new Uint8Array(16).fill(0x42);
    const ciphertext = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const wire = encodeBlindRelayPacket(tag, ciphertext);
    expect(wire[0]).toBe(0x52);
    const decoded = decodeBlindRelayPacket(wire);
    expect(decoded.sessionTag).toEqual(tag);
    expect(decoded.encryptedPayload).toEqual(ciphertext);
  });
});
