export type WebVideoCodecId = 'av1' | 'h265' | 'h264' | 'vp9';

const WEBCODECS_MIME_MAP: Record<WebVideoCodecId, string> = {
  av1: 'av01.0.08M.08',
  h265: 'hev1.1.6.L120.90',
  h264: 'avc1.640032',
  vp9: 'vp09.00.10.08',
};

export interface RgbaTilePatch {
  x: number;
  y: number;
  width: number;
  height: number;
  rgba: Uint8ClampedArray;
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
 * Hardware-accelerated `WebCodecs VideoDecoder` canvas renderer with automatic 2D dirty-tile fallback.
 */
export class WebCodecsCanvasPlayer {
  private decoder: VideoDecoder | null = null;
  private framesRendered = 0;

  constructor(private readonly canvas: HTMLCanvasElement) {}

  configureHardwareDecoder(codec: WebVideoCodecId, width: number, height: number): boolean {
    if (typeof globalThis.VideoDecoder === 'undefined') {
      return false;
    }
    this.close();
    this.canvas.width = width;
    this.canvas.height = height;
    const ctx = this.canvas.getContext('2d', { desynchronized: true });

    this.decoder = new globalThis.VideoDecoder({
      output: (frame: VideoFrame) => {
        try {
          ctx?.drawImage(frame, 0, 0, this.canvas.width, this.canvas.height);
          this.framesRendered += 1;
        } finally {
          // Critical: release GPU texture handle immediately after blit.
          frame.close();
        }
      },
      error: () => {
        this.close();
      },
    });

    this.decoder.configure({
      codec: WEBCODECS_MIME_MAP[codec],
      codedWidth: width,
      codedHeight: height,
      hardwareAcceleration: 'prefer-hardware',
      optimizeForLatency: true,
    });
    return true;
  }

  decodeBitstreamChunk(data: Uint8Array, timestampUs: number, keyframe: boolean): void {
    if (!this.decoder || this.decoder.state !== 'configured') return;
    const chunk = new globalThis.EncodedVideoChunk({
      type: keyframe ? 'key' : 'delta',
      timestamp: timestampUs,
      data,
    });
    this.decoder.decode(chunk);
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
