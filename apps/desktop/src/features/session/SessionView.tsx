import { useEffect, useRef, useState } from 'react';

import { Icon } from '../../components/Icon';
import { Select } from '../../components/ui';
import { api, type CodecFormat, type ChromaSubsampling, type KeyboardMode, type SessionTelemetry } from '../../lib/api';

export function SessionView({
  sessionId,
  targetId,
  onClose,
}: {
  sessionId: string;
  targetId: string;
  onClose: () => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [telemetry, setTelemetry] = useState<SessionTelemetry | null>(null);
  const [codec, setCodec] = useState<CodecFormat>('h265');
  const [chroma, setChroma] = useState<ChromaSubsampling>('yuv420');
  const [kbMode, setKbMode] = useState<KeyboardMode>('auto');

  useEffect(() => {
    let active = true;
    const timer = window.setInterval(async () => {
      try {
        const frame = await api.pollSessionFrame(sessionId);
        if (!active) return;
        setTelemetry(frame.telemetry);
        const canvas = canvasRef.current;
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        const raw = atob(frame.rgbaBase64);
        const bytes = new Uint8ClampedArray(raw.length);
        for (let i = 0; i < raw.length; i++) {
          bytes[i] = raw.charCodeAt(i);
        }
        const img = new ImageData(bytes, frame.telemetry.width, frame.telemetry.height);
        ctx.putImageData(img, 0, 0);
      } catch {
        // Ignore transient poll errors while closing
      }
    }, 50);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [sessionId]);

  const applyMedia = (nextCodec: CodecFormat, nextChroma: ChromaSubsampling, nextKb: KeyboardMode) => {
    setCodec(nextCodec);
    setChroma(nextChroma);
    setKbMode(nextKb);
    void api.configureSessionMedia(sessionId, nextCodec, nextChroma, nextKb);
  };

  return (
    <div className="desk-session-stage">
      <div className="desk-hud-bar" role="toolbar" aria-label="Remote session controls">
        <span className="desk-hud-badge">
          <span className="desk-dot ok" />
          E2EE · {targetId}
        </span>
        {telemetry && (
          <span className="desk-hud-stats">
            {telemetry.rttMs.toFixed(1)} ms · {telemetry.targetFps} FPS ·{' '}
            {(telemetry.targetBitrateKbps / 1000).toFixed(1)} Mbps
          </span>
        )}
        <Select<CodecFormat>
          label="Video Codec"
          value={codec}
          onChange={(v) => applyMedia(v, chroma, kbMode)}
          options={[
            ['h265', 'H.265'],
            ['av1', 'AV1'],
            ['h264', 'H.264'],
            ['vp9', 'VP9'],
            ['tilelz4', 'Tile-LZ4'],
          ]}
        />
        <Select<ChromaSubsampling>
          label="Color Chroma"
          value={chroma}
          onChange={(v) => applyMedia(codec, v, kbMode)}
          options={[
            ['yuv420', '4:2:0 Balanced'],
            ['yuv444', '4:4:4 Lossless Text'],
          ]}
        />
        <Select<KeyboardMode>
          label="Keyboard Mapping"
          value={kbMode}
          onChange={(v) => applyMedia(codec, chroma, v)}
          options={[
            ['auto', 'Keymap: Auto'],
            ['map', 'Keymap: Scancode'],
            ['translate', 'Keymap: Translate'],
          ]}
        />
        <button type="button" className="btn danger" onClick={onClose}>
          <Icon name="x" />
          <span>Disconnect</span>
        </button>
      </div>
      <div className="desk-canvas-wrap">
        <canvas
          ref={canvasRef}
          width={telemetry?.width ?? 640}
          height={telemetry?.height ?? 360}
          className="desk-remote-canvas"
          onPointerMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            const w = telemetry?.width ?? 640;
            const h = telemetry?.height ?? 360;
            const x = Math.round(((e.clientX - rect.left) / Math.max(1, rect.width)) * w);
            const y = Math.round(((e.clientY - rect.top) / Math.max(1, rect.height)) * h);
            void api.sendSessionPointer(sessionId, x, y);
          }}
        />
      </div>
    </div>
  );
}
