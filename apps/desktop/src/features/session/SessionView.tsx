import { useEffect, useRef, useState } from 'react';

import { Icon } from '../../components/Icon';
import { Select } from '../../components/ui';
import {
  api,
  type ChatMessage,
  type ChromaSubsampling,
  type CodecFormat,
  type KeyboardMode,
  type SessionTelemetry,
} from '../../lib/api';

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
  const [privacyOn, setPrivacyOn] = useState(false);
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([]);

  useEffect(() => {
    let active = true;
    const pump = async () => {
      while (active) {
        try {
          const frame = await api.pollSessionFrame(sessionId);
          if (!active) return;
          setTelemetry(frame.telemetry);
          setPrivacyOn(frame.privacyActive);
          const canvas = canvasRef.current;
          if (canvas) {
            if (canvas.width !== frame.telemetry.width) canvas.width = frame.telemetry.width;
            if (canvas.height !== frame.telemetry.height) canvas.height = frame.telemetry.height;
            const ctx = canvas.getContext('2d');
            if (ctx) {
              const raw = atob(frame.rgbaBase64);
              const bytes = new Uint8ClampedArray(raw.length);
              for (let i = 0; i < raw.length; i++) {
                bytes[i] = raw.charCodeAt(i);
              }
              const img = new ImageData(bytes, frame.telemetry.width, frame.telemetry.height);
              ctx.putImageData(img, 0, 0);
            }
          }
        } catch {
          // Ignore transient poll errors while closing
        }
        await new Promise((r) => window.setTimeout(r, 35));
      }
    };
    void pump();
    return () => {
      active = false;
    };
  }, [sessionId]);

  const applyMedia = (nextCodec: CodecFormat, nextChroma: ChromaSubsampling, nextKb: KeyboardMode) => {
    setCodec(nextCodec);
    setChroma(nextChroma);
    setKbMode(nextKb);
    void api.configureSessionMedia(sessionId, nextCodec, nextChroma, nextKb);
  };

  const togglePrivacy = async () => {
    const next = await api.setSessionPrivacy(sessionId, !privacyOn);
    setPrivacyOn(next);
  };

  const submitChat = async () => {
    if (!chatInput.trim()) return;
    const updated = await api.sendSessionChat(sessionId, chatInput.trim());
    setMessages(updated);
    setChatInput('');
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
        <button
          type="button"
          className={privacyOn ? 'btn primary' : 'btn'}
          onClick={() => void togglePrivacy()}
          title="Toggle controlled-side privacy desktop curtain"
        >
          <Icon name="eyeOff" />
          <span>{privacyOn ? 'Privacy On' : 'Privacy'}</span>
        </button>
        <button
          type="button"
          className={chatOpen ? 'btn primary' : 'btn'}
          onClick={() => setChatOpen((v) => !v)}
          title="In-session encrypted chat"
        >
          <Icon name="chat" />
          <span>Chat</span>
        </button>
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
          onPointerDown={(e) => {
            void api.sendSessionButton(sessionId, e.button, true);
          }}
          onPointerUp={(e) => {
            void api.sendSessionButton(sessionId, e.button, false);
          }}
          onContextMenu={(e) => e.preventDefault()}
          onWheel={(e) => {
            void api.sendSessionWheel(sessionId, e.deltaY < 0 ? 1 : -1);
          }}
        />
        {chatOpen && (
          <aside className="desk-card" style={{ width: '260px', marginLeft: '12px' }}>
            <div className="desk-card-head">
              <Icon name="chat" />
              <h2>Session Chat</h2>
            </div>
            <div className="desk-node-list" style={{ maxHeight: '180px', overflowY: 'auto' }}>
              {messages.length === 0 ? (
                <span className="desk-muted">No messages yet.</span>
              ) : (
                messages.map((m, idx) => (
                  <div key={idx} className="desk-node-row">
                    <span>{m.body}</span>
                  </div>
                ))
              )}
            </div>
            <form
              className="desk-connect-form"
              style={{ marginTop: '8px' }}
              onSubmit={(e) => {
                e.preventDefault();
                void submitChat();
              }}
            >
              <input
                type="text"
                className="desk-input"
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                placeholder="Send message…"
              />
            </form>
          </aside>
        )}
      </div>
    </div>
  );
}
