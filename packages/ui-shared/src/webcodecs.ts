export type WebVideoCodecId = 'av1' | 'h265' | 'h264' | 'vp9';

const ODHV_MAGIC = [0x4f, 0x44, 0x48, 0x56]; // "ODHV"

const WEBCODECS_MIME_MAP: Record<WebVideoCodecId, string> = {
  av1: 'av01.0.08M.08',
  h265: 'hvc1.1.6.L120.90',
  h264: 'avc1.42E01F',
  vp9: 'vp09.00.10.08',
};

export interface RgbaTilePatch {
  x: number;
  y: number;
  width: number;
  height: number;
  rgba: Uint8ClampedArray;
}

/** Decompresses an `lz4_flex::compress_prepend_size` block (`u32_le_uncompressed_len || lz4_block`). */
export function decompressLz4PrependSize(src: Uint8Array): Uint8ClampedArray {
  if (src.length < 4) {
    throw new Error('LZ4 tile buffer too short');
  }
  const expectedLen =
    (src[0]! | (src[1]! << 8) | (src[2]! << 16) | (src[3]! << 24)) >>> 0;
  const out = new Uint8ClampedArray(expectedLen);
  let ip = 4;
  let op = 0;

  while (ip < src.length && op < expectedLen) {
    const token = src[ip++]!;
    let litLen = token >>> 4;
    if (litLen === 15) {
      while (ip < src.length) {
        const extra = src[ip++]!;
        litLen += extra;
        if (extra !== 255) break;
      }
    }
    if (litLen > 0) {
      out.set(src.subarray(ip, ip + litLen), op);
      ip += litLen;
      op += litLen;
    }
    if (ip >= src.length || op >= expectedLen) {
      break;
    }

    const offset = src[ip]! | (src[ip + 1]! << 8);
    ip += 2;
    if (offset === 0 || offset > op) {
      throw new Error(`Invalid LZ4 match offset ${offset} at op=${op}`);
    }

    let matchLen = (token & 0x0f) + 4;
    if ((token & 0x0f) === 15) {
      while (ip < src.length) {
        const extra = src[ip++]!;
        matchLen += extra;
        if (extra !== 255) break;
      }
    }

    let matchPos = op - offset;
    for (let i = 0; i < matchLen && op < expectedLen; i++) {
      out[op++] = out[matchPos++]!;
    }
  }

  return out;
}

/** Extracts `avc1.PPCCLL` codec string from an Annex-B H.264 SPS NAL unit when present. */
function detectAvcCodecString(annexB: Uint8Array): string {
  for (let i = 0; i + 7 < annexB.length; i++) {
    let startLen = 0;
    if (annexB[i] === 0 && annexB[i + 1] === 0 && annexB[i + 2] === 1) {
      startLen = 3;
    } else if (
      annexB[i] === 0 &&
      annexB[i + 1] === 0 &&
      annexB[i + 2] === 0 &&
      annexB[i + 3] === 1
    ) {
      startLen = 4;
    }
    if (startLen > 0) {
      const nalPos = i + startLen;
      const nalType = annexB[nalPos]! & 0x1f;
      if (nalType === 7 && nalPos + 3 < annexB.length) {
        const p = annexB[nalPos + 1]!.toString(16).padStart(2, '0').toUpperCase();
        const c = annexB[nalPos + 2]!.toString(16).padStart(2, '0').toUpperCase();
        const l = annexB[nalPos + 3]!.toString(16).padStart(2, '0').toUpperCase();
        return `avc1.${p}${c}${l}`;
      }
      i = nalPos;
    }
  }
  return WEBCODECS_MIME_MAP.h264;
}

/** Unpacks OmniDesk `ODHV` inline-`hvcC` HEVC framing (`[b"ODHV" | hvcc_len_u32_be | hvcc | sample]`). */
export function unwrapOdhvHevcFrame(bitstream: Uint8Array): {
  hvcc?: Uint8Array;
  sample: Uint8Array;
} {
  if (
    bitstream.length >= 8 &&
    bitstream[0] === ODHV_MAGIC[0] &&
    bitstream[1] === ODHV_MAGIC[1] &&
    bitstream[2] === ODHV_MAGIC[2] &&
    bitstream[3] === ODHV_MAGIC[3]
  ) {
    const view = new DataView(bitstream.buffer, bitstream.byteOffset, bitstream.byteLength);
    const hvccLen = view.getUint32(4, false);
    if (bitstream.length >= 8 + hvccLen) {
      return {
        hvcc: bitstream.subarray(8, 8 + hvccLen),
        sample: bitstream.subarray(8 + hvccLen),
      };
    }
  }
  return { sample: bitstream };
}

export async function probeSupportedWebCodecs(): Promise<WebVideoCodecId[]> {
  if (typeof globalThis.VideoDecoder === 'undefined') {
    return [];
  }
  const supported: WebVideoCodecId[] = [];
  for (const [id, codecString] of Object.entries(WEBCODECS_MIME_MAP) as [
    WebVideoCodecId,
    string,
  ][]) {
    try {
      const res = await globalThis.VideoDecoder.isConfigSupported({
        codec: codecString,
        hardwareAcceleration: 'prefer-hardware',
        optimizeForLatency: true,
      });
      if (res.supported) {
        supported.push(id);
      }
    } catch {
      // Codec unsupported on current browser/GPU
    }
  }
  return supported;
}

/**
 * Hardware-accelerated `WebCodecs VideoDecoder` canvas renderer supporting H.265 (`ODHV` `hvcC`),
 * H.264 (Annex-B auto-profile), AV1, VP9, and pure-TS `TileLz4` RGBA dirty-tile software fallback.
 */
export class WebCodecsCanvasPlayer {
  private decoder: VideoDecoder | null = null;
  private configuredKey = '';
  private framesRendered = 0;

  constructor(private readonly canvas: HTMLCanvasElement) {}

  ensureCanvasSize(width: number, height: number): void {
    if (width > 0 && height > 0 && (this.canvas.width !== width || this.canvas.height !== height)) {
      this.canvas.width = width;
      this.canvas.height = height;
    }
  }

  configureHardwareDecoder(
    codec: WebVideoCodecId,
    width: number,
    height: number,
    description?: Uint8Array,
    explicitCodecMime?: string,
  ): boolean {
    if (typeof globalThis.VideoDecoder === 'undefined') {
      return false;
    }
    const codecMime = explicitCodecMime ?? WEBCODECS_MIME_MAP[codec];
    const sig = `${codecMime}:${width}x${height}:${description?.byteLength ?? 0}`;
    if (this.decoder && this.decoder.state === 'configured' && this.configuredKey === sig) {
      return true;
    }

    this.close();
    this.ensureCanvasSize(width, height);
    const ctx = this.canvas.getContext('2d', { desynchronized: true });

    this.decoder = new globalThis.VideoDecoder({
      output: (frame: VideoFrame) => {
        try {
          ctx?.drawImage(frame, 0, 0, this.canvas.width, this.canvas.height);
          this.framesRendered += 1;
        } finally {
          frame.close();
        }
      },
      error: () => {
        this.close();
      },
    });

    const cfg: VideoDecoderConfig = {
      codec: codecMime,
      codedWidth: width,
      codedHeight: height,
      hardwareAcceleration: 'prefer-hardware',
      optimizeForLatency: true,
    };
    if (description && description.byteLength > 0) {
      const descCopy = new Uint8Array(description.byteLength);
      descCopy.set(description);
      cfg.description = descCopy;
    }
    this.decoder.configure(cfg);
    this.configuredKey = sig;
    return true;
  }

  decodeBitstreamChunk(
    data: Uint8Array,
    timestampUs: number,
    keyframe: boolean,
    codec: WebVideoCodecId = 'h264',
    width = this.canvas.width || 1280,
    height = this.canvas.height || 720,
  ): boolean {
    if (typeof globalThis.VideoDecoder === 'undefined') {
      return false;
    }
    let payload = data;
    let desc: Uint8Array | undefined;
    let mime: string | undefined;

    if (codec === 'h265') {
      const unwrapped = unwrapOdhvHevcFrame(data);
      payload = unwrapped.sample;
      desc = unwrapped.hvcc;
      mime = 'hvc1.1.6.L120.90';
    } else if (codec === 'h264' && keyframe) {
      mime = detectAvcCodecString(data);
    }

    if (!this.decoder || this.decoder.state !== 'configured' || (keyframe && (desc || mime))) {
      if (!this.configureHardwareDecoder(codec, width, height, desc, mime)) {
        return false;
      }
    }
    if (!this.decoder || this.decoder.state !== 'configured') {
      return false;
    }
    try {
      const copy = new Uint8Array(payload.byteLength);
      copy.set(payload);
      const chunk = new globalThis.EncodedVideoChunk({
        type: keyframe ? 'key' : 'delta',
        timestamp: timestampUs,
        data: copy,
      });
      this.decoder.decode(chunk);
      return true;
    } catch {
      return false;
    }
  }

  renderLz4Tiles(
    width: number,
    height: number,
    tiles: Array<{ x: number; y: number; width: number; height: number; lz4Rgba: Uint8Array }>,
  ): void {
    this.ensureCanvasSize(width, height);
    const patches: RgbaTilePatch[] = [];
    for (const t of tiles) {
      const rgba = decompressLz4PrependSize(t.lz4Rgba);
      const needed = t.width * t.height * 4;
      if (rgba.length >= needed) {
        patches.push({
          x: t.x,
          y: t.y,
          width: t.width,
          height: t.height,
          rgba: rgba.subarray(0, needed),
        });
      }
    }
    if (patches.length > 0) {
      this.renderDirtyTiles(patches);
    }
  }

  renderDirtyTiles(tiles: RgbaTilePatch[]): void {
    const ctx = this.canvas.getContext('2d');
    if (!ctx) return;
    for (const tile of tiles) {
      const copy = new Uint8ClampedArray(tile.rgba.length);
      copy.set(tile.rgba);
      const img = new ImageData(copy, tile.width, tile.height);
      ctx.putImageData(img, tile.x, tile.y);
    }
    this.framesRendered += 1;
  }

  getRenderedFrameCount(): number {
    return this.framesRendered;
  }

  close(): void {
    this.configuredKey = '';
    if (this.decoder && this.decoder.state !== 'closed') {
      try {
        this.decoder.close();
      } catch {
        // Ignore close errors
      }
    }
    this.decoder = null;
  }
}
