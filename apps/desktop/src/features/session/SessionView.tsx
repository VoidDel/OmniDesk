import { formatDeviceId } from '@omnidesk/ui-shared';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { Panel, Pill } from '../../components/layout';
import { Select } from '../../components/ui';
import {
  api,
  type ChatMessage,
  type ChromaSubsampling,
  type CodecFormat,
  type DisplayInfoWire,
  type KeyboardMode,
  type MouseButtonWire,
  type SessionTelemetry,
} from '../../lib/api';
import { useApp } from '../../store/app';

const DOM_CODE_TO_SCANCODE: Record<string, number> = {
  Escape: 0x01,
  Digit1: 0x02,
  Digit2: 0x03,
  Digit3: 0x04,
  Digit4: 0x05,
  Digit5: 0x06,
  Digit6: 0x07,
  Digit7: 0x08,
  Digit8: 0x09,
  Digit9: 0x0a,
  Digit0: 0x0b,
  Minus: 0x0c,
  Equal: 0x0d,
  Backspace: 0x0e,
  Tab: 0x0f,
  KeyQ: 0x10,
  KeyW: 0x11,
  KeyE: 0x12,
  KeyR: 0x13,
  KeyT: 0x14,
  KeyY: 0x15,
  KeyU: 0x16,
  KeyI: 0x17,
  KeyO: 0x18,
  KeyP: 0x19,
  BracketLeft: 0x1a,
  BracketRight: 0x1b,
  Enter: 0x1c,
  ControlLeft: 0x1d,
  KeyA: 0x1e,
  KeyS: 0x1f,
  KeyD: 0x20,
  KeyF: 0x21,
  KeyG: 0x22,
  KeyH: 0x23,
  KeyJ: 0x24,
  KeyK: 0x25,
  KeyL: 0x26,
  Semicolon: 0x27,
  Quote: 0x28,
  Backquote: 0x29,
  ShiftLeft: 0x2a,
  Backslash: 0x2b,
  KeyZ: 0x2c,
  KeyX: 0x2d,
  KeyC: 0x2e,
  KeyV: 0x2f,
  KeyB: 0x30,
  KeyN: 0x31,
  KeyM: 0x32,
  Comma: 0x33,
  Period: 0x34,
  Slash: 0x35,
  ShiftRight: 0x36,
  AltLeft: 0x38,
  Space: 0x39,
  CapsLock: 0x3a,
  ArrowUp: 0xe048,
  ArrowLeft: 0xe04b,
  ArrowRight: 0xe04d,
  ArrowDown: 0xe050,
  Delete: 0xe053,
};

function mapDomButton(button: number): MouseButtonWire | null {
  if (button === 0) return 'left';
  if (button === 1) return 'middle';
  if (button === 2) return 'right';
  if (button === 3) return 'back';
  if (button === 4) return 'forward';
  return null;
}

export function SessionView({
  sessionId,
  targetId,
  onClose,
}: {
  sessionId: string;
  targetId: string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const localDeviceId = useApp((s) => s.deviceId);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const chatLogRef = useRef<HTMLDivElement>(null);
  const [telemetry, setTelemetry] = useState<SessionTelemetry | null>(null);
  const [displays, setDisplays] = useState<DisplayInfoWire[]>([]);
  const [selectedDisplay, setSelectedDisplay] = useState('0');
  const [codec, setCodec] = useState<CodecFormat>('tilelz4');
  const [chroma, setChroma] = useState<ChromaSubsampling>('yuv420');
  const [kbMode, setKbMode] = useState<KeyboardMode>('auto');
  const [privacyOn, setPrivacyOn] = useState(false);
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([]);

  useEffect(() => {
    let active = true;
    const timer = window.setInterval(async () => {
      try {
        const frame = await api.pollSessionFrame(sessionId);
        if (!active) return;
        setTelemetry(frame.telemetry);
        setPrivacyOn(frame.privacyActive);
        if (frame.displays.length > 0) {
          setDisplays(frame.displays);
        }
        setMessages((prev) =>
          frame.messages.length !== prev.length ? frame.messages : prev,
        );
        if (!frame.rgbaBase64) return;
        const ctx = canvasRef.current?.getContext('2d');
        if (!ctx) return;
        const raw = atob(frame.rgbaBase64);
        if (raw.length !== frame.telemetry.width * frame.telemetry.height * 4) return;
        const bytes = new Uint8ClampedArray(raw.length);
        for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        ctx.putImageData(
          new ImageData(bytes, frame.telemetry.width, frame.telemetry.height),
          0,
          0,
        );
      } catch {
        // Transient poll errors while the session closes.
      }
    }, 45);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [sessionId]);

  useEffect(() => {
    chatLogRef.current?.scrollTo({ top: chatLogRef.current.scrollHeight });
  }, [messages]);

  const applyMedia = (
    nextCodec: CodecFormat,
    nextChroma: ChromaSubsampling,
    nextKb: KeyboardMode,
  ) => {
    setCodec(nextCodec);
    setChroma(nextChroma);
    setKbMode(nextKb);
    void api.configureSessionMedia(sessionId, nextCodec, nextChroma, nextKb);
  };

  const switchDisplay = (nextId: string) => {
    setSelectedDisplay(nextId);
    void api.selectSessionDisplay(sessionId, Number(nextId));
  };

  const togglePrivacy = async () => {
    setPrivacyOn(await api.setSessionPrivacy(sessionId, !privacyOn));
  };

  const submitChat = async () => {
    if (!chatInput.trim()) return;
    setMessages(await api.sendSessionChat(sessionId, chatInput.trim()));
    setChatInput('');
  };

  const forwardKey = (e: React.KeyboardEvent<HTMLCanvasElement>, pressed: boolean) => {
    e.preventDefault();
    e.stopPropagation();
    const scancode = DOM_CODE_TO_SCANCODE[e.code] ?? 0;
    const keysym = e.keyCode > 0 ? e.keyCode : null;
    const text = pressed && e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey ? e.key : null;
    void api.sendSessionKey(sessionId, { scancode, keysym, text, pressed });
  };

  const quality = !telemetry
    ? 'muted'
    : telemetry.rttMs < 40
      ? 'ok'
      : telemetry.rttMs < 120
        ? 'warn'
        : 'danger';

  return (
    <div className="session">
      <div className="hud" role="toolbar" aria-label={t('session.toolbar')}>
        <div className="hud-peer">
          <span className="lrow-ico accent" aria-hidden="true">
            <Icon name="monitor" />
          </span>
          <b>{formatDeviceId(targetId)}</b>
          <Pill tone="ok" dot={false}>
            <Icon name="lock" />
            {t('session.encrypted')}
          </Pill>
          {telemetry && (
            <Pill tone={quality} dot>
              <span className="num">
                {t('session.stats', {
                  rtt: telemetry.rttMs.toFixed(0),
                  fps: telemetry.targetFps,
                  mbps: (telemetry.targetBitrateKbps / 1000).toFixed(1),
                })}
              </span>
            </Pill>
          )}
        </div>

        <div className="hud-group">
          {displays.length > 1 && (
            <Select<string>
              label={t('session.display')}
              value={selectedDisplay}
              onChange={switchDisplay}
              options={displays.map((d, idx): [string, string] => [
                String(d.id),
                t('session.displayItem', {
                  index: idx + 1,
                  w: d.width,
                  h: d.height,
                }),
              ])}
            />
          )}
          <Select<CodecFormat>
            label={t('session.codec')}
            value={codec}
            onChange={(v) => applyMedia(v, chroma, kbMode)}
            options={[['tilelz4', t('session.codecLossless')]]}
          />
          <Select<ChromaSubsampling>
            label={t('session.quality')}
            value={chroma}
            onChange={(v) => applyMedia(codec, v, kbMode)}
            options={[
              ['yuv420', t('session.chroma420')],
              ['yuv444', t('session.chroma444')],
            ]}
          />
          <Select<KeyboardMode>
            label={t('session.keyboard')}
            value={kbMode}
            onChange={(v) => applyMedia(codec, chroma, v)}
            options={[
              ['auto', t('session.kb.auto')],
              ['map', t('session.kb.map')],
              ['translate', t('session.kb.translate')],
            ]}
          />
        </div>

        <div className="hud-group">
          <button
            type="button"
            className="iconbtn"
            aria-pressed={privacyOn}
            onClick={() => void togglePrivacy()}
            title={privacyOn ? t('session.privacyOff') : t('session.privacyOn')}
            aria-label={privacyOn ? t('session.privacyOff') : t('session.privacyOn')}
          >
            <Icon name="eyeOff" />
          </button>
          <button
            type="button"
            className="iconbtn"
            aria-pressed={chatOpen}
            onClick={() => setChatOpen((v) => !v)}
            title={t('session.chat')}
            aria-label={t('session.chat')}
          >
            <Icon name="chat" />
          </button>
          <button type="button" className="btn danger" onClick={onClose}>
            <Icon name="power" />
            <span>{t('session.disconnect')}</span>
          </button>
        </div>
      </div>

      <div className="stage">
        <div className="stage-canvas">
          <canvas
            ref={canvasRef}
            tabIndex={0}
            width={telemetry?.width ?? 640}
            height={telemetry?.height ?? 360}
            aria-label={t('session.screen', { id: formatDeviceId(targetId) })}
            onContextMenu={(e) => e.preventDefault()}
            onPointerMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect();
              const w = telemetry?.width ?? 640;
              const h = telemetry?.height ?? 360;
              const x = Math.round(((e.clientX - rect.left) / Math.max(1, rect.width)) * w);
              const y = Math.round(((e.clientY - rect.top) / Math.max(1, rect.height)) * h);
              void api.sendSessionPointer(sessionId, x, y);
            }}
            onPointerDown={(e) => {
              e.currentTarget.focus();
              const btn = mapDomButton(e.button);
              if (btn) void api.sendSessionButton(sessionId, btn, true);
            }}
            onPointerUp={(e) => {
              const btn = mapDomButton(e.button);
              if (btn) void api.sendSessionButton(sessionId, btn, false);
            }}
            onWheel={(e) => {
              const dx = e.deltaX === 0 ? 0 : Math.sign(e.deltaX);
              const dy = e.deltaY === 0 ? 0 : Math.sign(e.deltaY);
              if (dx !== 0 || dy !== 0) {
                void api.sendSessionWheel(sessionId, dx, dy);
              }
            }}
            onKeyDown={(e) => forwardKey(e, true)}
            onKeyUp={(e) => forwardKey(e, false)}
          />
        </div>
        {chatOpen && (
          <Panel
            className="chat"
            icon="chat"
            title={t('session.chat')}
            desc={t('session.chatDesc')}
            actions={
              <button
                type="button"
                className="iconbtn sm"
                onClick={() => setChatOpen(false)}
                aria-label={t('common.close')}
              >
                <Icon name="x" />
              </button>
            }
          >
            <div className="chat-log" ref={chatLogRef}>
              {messages.length === 0 ? (
                <p className="hint">{t('session.chatEmpty')}</p>
              ) : (
                messages.map((m, idx) => {
                  const mine = m.senderId === localDeviceId || m.senderId === 'local';
                  return (
                    <div
                      key={`${m.timestampMs}-${idx}`}
                      className={mine ? 'bubble' : 'bubble theirs'}
                    >
                      {m.body}
                      <time>
                        {new Date(m.timestampMs).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </time>
                    </div>
                  );
                })
              )}
            </div>
            <form
              className="grow-input inline-field"
              onSubmit={(e) => {
                e.preventDefault();
                void submitChat();
              }}
            >
              <input
                className="inp"
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                placeholder={t('session.chatPlaceholder')}
                aria-label={t('session.chatPlaceholder')}
              />
              <button type="submit" className="btn primary" disabled={!chatInput.trim()}>
                {t('session.send')}
              </button>
            </form>
          </Panel>
        )}
      </div>
    </div>
  );
}
