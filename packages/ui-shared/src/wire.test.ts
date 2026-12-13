import { describe, expect, it } from 'vitest';

import { computeAuthProof, derivePasswordVerifier } from './crypto';
import { decompressLz4PrependSize, unwrapOdhvHevcFrame } from './webcodecs';
import {
  BincodeWriter,
  decodeSessionMessageFrame,
  encodeSessionMessageFrame,
  encodeWireFrame,
} from './wire';

describe('OmniDesk Bincode Wire Codec, Argon2id Proof & LZ4/ODHV Helpers', () => {
  it('roundtrips SessionMessage frames with exact Rust bincode layout', () => {
    const chat = encodeSessionMessageFrame({
      type: 'ChatMessage',
      sender: '829401552',
      text: 'Hello Web E2EE!',
      sentAtMs: 1_750_000_123,
    });
    const decoded = decodeSessionMessageFrame(chat);
    expect(decoded).toEqual({
      type: 'ChatMessage',
      sender: '829401552',
      text: 'Hello Web E2EE!',
      sentAtMs: 1_750_000_123,
    });

    // Same fixed frame as omnidesk-proto::clipboard_wire_matches_browser_fixture.
    const frame = Uint8Array.of(79, 68, 1, 0, 0, 0, 13, 18, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 65);
    expect(encodeSessionMessageFrame({ type: 'ClipboardText', text: 'A' })).toEqual(frame);
    expect(decodeSessionMessageFrame(frame)).toEqual({ type: 'ClipboardText', text: 'A' });

    // ClipboardText (variant 18) goes both ways.
    const clip = encodeSessionMessageFrame({ type: 'ClipboardText', text: '复制 ✓' });
    expect(decodeSessionMessageFrame(clip)).toEqual({ type: 'ClipboardText', text: '复制 ✓' });

    // Simulate incoming PtyOutput (variant 39)
    const w = new BincodeWriter();
    w.u32(39);
    w.str('web-pty-1');
    w.vecBytes(new Uint8Array([0x6f, 0x6b, 0x0a]));
    w.u64(3);
    w.bool(true);
    const ptyOut = decodeSessionMessageFrame(encodeWireFrame(w.finish()));
    expect(ptyOut.type).toBe('PtyOutput');
    if (ptyOut.type === 'PtyOutput') {
      expect(ptyOut.terminalId).toBe('web-pty-1');
      expect(Array.from(ptyOut.data)).toEqual([0x6f, 0x6b, 0x0a]);
      expect(ptyOut.nextCursor).toBe(3);
      expect(ptyOut.active).toBe(true);
    }

    const select = encodeSessionMessageFrame({ type: 'SelectWindowsSession', sessionId: 2 });
    const selectView = new DataView(select.buffer, select.byteOffset, select.byteLength);
    expect(selectView.getUint32(7, true)).toBe(48);
    expect(selectView.getUint32(11, true)).toBe(2);

    const sessions = new BincodeWriter();
    sessions.u32(47);
    sessions.u64(1);
    sessions.u32(1);
    sessions.str('RDP-Tcp#0');
    sessions.str('Administrator');
    sessions.str('active');
    sessions.bool(true);
    const listed = decodeSessionMessageFrame(encodeWireFrame(sessions.finish()));
    expect(listed).toEqual({
      type: 'WindowsSessions',
      sessions: [
        {
          sessionId: 1,
          station: 'RDP-Tcp#0',
          username: 'Administrator',
          state: 'active',
          isCurrent: true,
        },
      ],
    });
  });

  it('decompresses lz4_flex prepend-size blocks and unwraps ODHV HEVC headers', () => {
    // 4 literal bytes "ABCD" followed by LZ4 match offset=4, len=4 -> "ABCDABCD" (total 8 bytes)
    const block = new Uint8Array([
      8, 0, 0, 0, // uncompressed_len = 8 (LE)
      0x40, // token: 4 literals, matchLen = 0 + 4 = 4
      65, 66, 67, 68, // "ABCD"
      4, 0, // offset = 4 (LE)
    ]);
    const out = decompressLz4PrependSize(block);
    expect(new TextDecoder().decode(out)).toBe('ABCDABCD');

    const odhv = new Uint8Array([
      0x4f, 0x44, 0x48, 0x56, // "ODHV"
      0, 0, 0, 3, // hvcc_len = 3
      0x01, 0x02, 0x03, // hvcc
      0xaa, 0xbb, // sample
    ]);
    const unwrapped = unwrapOdhvHevcFrame(odhv);
    expect(Array.from(unwrapped.hvcc ?? [])).toEqual([1, 2, 3]);
    expect(Array.from(unwrapped.sample)).toEqual([0xaa, 0xbb]);
  });

  it('computes Argon2id verifier and BLAKE3 session-bound auth proof deterministically', () => {
    const salt = new Uint8Array(16).fill(0x11);
    const challenge = new Uint8Array(32).fill(0x22);
    const transcript = new Uint8Array(32).fill(0x33);
    const verifier = derivePasswordVerifier('k7m4p9', salt);
    expect(verifier.length).toBe(32);
    const proof1 = computeAuthProof(verifier, challenge, transcript);
    const proof2 = computeAuthProof(verifier, challenge, transcript);
    expect(proof1).toEqual(proof2);
  });
});
