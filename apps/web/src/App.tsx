import '@xterm/xterm/css/xterm.css';

import appIcon from '@icons/app-icon.svg';
import {
  BrowserRemoteSessionClient,
  WebCodecsCanvasPlayer,
  formatBytes,
  formatDeviceId,
  parseConnectTarget,
  probeSupportedWebCodecs,
  remoteCursorBox,
  resolveNodeWsSessionUrl,
  type DiscoveredWebNode,
  type DisplayInfoWireDto,
  type RemoteDirEntryWireDto,
  type WebVideoCodecId,
  type WireCodecFormat,
  type WireMouseButton,
} from '@omnidesk/ui-shared';
import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import {
  FileIcon,
  Icon,
  Segmented,
  Select,
  builtinTheme,
  builtinThemes,
  resolveTheme,
  summarize,
  writeTheme,
} from 'omni-ui';
import { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

type WebSection = 'remote' | 'terminal' | 'files' | 'nodes';

const THEME_LIST = builtinThemes.map((t) => summarize(t, true));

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

function mapDomButton(button: number): WireMouseButton | null {
  if (button === 0) return 'left';
  if (button === 1) return 'middle';
  if (button === 2) return 'right';
  if (button === 3) return 'back';
  if (button === 4) return 'forward';
  return null;
}

/** How long Ctrl+V waits for the paste event it raises, before pressing the keys without it. */
const PASTE_EVENT_WAIT_MS = 150;
/** How long Ctrl+V waits after sending fresh clipboard text, so it lands before the keys. */
const CLIPBOARD_SETTLE_MS = 120;
/** Longest clipboard text sent, as from the host and the desktop app. */
const MAX_CLIPBOARD_BYTES = 64 * 1024;

/** Puts host text waiting in `pending` on the local clipboard; it stays there if refused. */
function writePendingClipboard(pending: { current: string | null }) {
  const text = pending.current;
  if (text === null || !navigator.clipboard?.writeText) return;
  navigator.clipboard.writeText(text).then(
    () => {
      if (pending.current === text) pending.current = null;
    },
    () => {},
  );
}

/** A remote cursor shape as a picture, in the remote screen's pixels. */
interface RemoteCursorPicture {
  hotX: number;
  hotY: number;
  width: number;
  height: number;
  url: string;
}

function rgbaToCursorDataUrl(width: number, height: number, rgba: Uint8Array): string | null {
  if (width <= 0 || height <= 0 || rgba.length < width * height * 4) return null;
  const c = document.createElement('canvas');
  c.width = width;
  c.height = height;
  const ctx = c.getContext('2d');
  if (!ctx) return null;
  const clamped = new Uint8ClampedArray(width * height * 4);
  clamped.set(rgba.subarray(0, width * height * 4));
  ctx.putImageData(new ImageData(clamped, width, height), 0, 0);
  return c.toDataURL('image/png');
}

function WebTerminalPanel({ session }: { session: BrowserRemoteSessionClient | null }) {
  const hostRef = useRef<HTMLDivElement>(null);
  const cursorRef = useRef(0);

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      theme: { background: '#0d1117', foreground: '#e6edf3' },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    fit.fit();

    if (!session) {
      term.writeln('OmniDesk E2EE Web Terminal');
      term.writeln('Connect to a remote 9-digit OmniDesk host first to attach its persistent PTY.');
      return () => term.dispose();
    }

    const terminalId = `web-pty-${session.targetDeviceId}`;
    cursorRef.current = 0;
    session.openPty(terminalId, term.cols || 80, term.rows || 24);

    const sub = term.onData((data) => {
      session.writePty(terminalId, data);
    });
    const poll = window.setInterval(() => {
      session.readPty(terminalId, cursorRef.current);
    }, 80);

    const prevOnPty = (tid: string, bytes: Uint8Array, nextCursor: number) => {
      if (tid !== terminalId) return;
      if (bytes.length > 0 && nextCursor > cursorRef.current) {
        term.write(bytes);
      }
      cursorRef.current = nextCursor;
    };
    const origCb = (session as unknown as { callbacks: { onPtyOutput?: typeof prevOnPty } })
      .callbacks;
    origCb.onPtyOutput = prevOnPty;

    const onResize = () => {
      fit.fit();
      session.resizePty(terminalId, term.cols || 80, term.rows || 24);
    };
    window.addEventListener('resize', onResize);

    return () => {
      window.removeEventListener('resize', onResize);
      window.clearInterval(poll);
      origCb.onPtyOutput = undefined;
      sub.dispose();
      term.dispose();
    };
  }, [session]);

  return (
    <div className="web-stage">
      <article className="web-card" style={{ flex: 1 }}>
        <div className="web-card-head">
          <Icon name="terminal" />
          <h2>
            Browser E2EE Persistent PTY{' '}
            {session ? `· ${formatDeviceId(session.targetDeviceId)}` : '(Not Connected)'}
          </h2>
        </div>
        <div
          ref={hostRef}
          style={{
            minHeight: '420px',
            borderRadius: '8px',
            overflow: 'hidden',
            padding: '6px',
            background: '#0d1117',
          }}
        />
      </article>
    </div>
  );
}

function WebFilesPanel({
  session,
  pacerMode,
  onPacerModeChange,
}: {
  session: BrowserRemoteSessionClient | null;
  pacerMode: 'auto' | 'unlimited';
  onPacerModeChange: (m: 'auto' | 'unlimited') => void;
}) {
  const [currentPath, setCurrentPath] = useState('.');
  const [entries, setEntries] = useState<RemoteDirEntryWireDto[]>([]);
  const [statusText, setStatusText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadDir = async (path?: string) => {
    if (!session) return;
    setBusy(true);
    try {
      const res = await session.listDirectory(path);
      if (res.error) {
        setStatusText(res.error);
      } else {
        setCurrentPath(res.currentPath);
        setEntries(res.entries);
        setStatusText(null);
      }
    } catch (err) {
      setStatusText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (session) {
      void loadDir('.');
    } else {
      setEntries([]);
    }
  }, [session]);

  const handleDownload = async (entry: RemoteDirEntryWireDto) => {
    if (!session || entry.isDir) return;
    setBusy(true);
    setStatusText(`Downloading ${entry.name}...`);
    try {
      const dl = await session.downloadFile(entry.path);
      const copy = new Uint8Array(dl.bytes.byteLength);
      copy.set(dl.bytes);
      const blob = new Blob([copy.buffer], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = dl.fileName;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 2000);
      setStatusText(`Verified BLAKE3 (${dl.blake3Hex.slice(0, 12)}…) · Saved ${dl.fileName}`);
    } catch (err) {
      setStatusText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async (file: File) => {
    if (!session) return;
    setBusy(true);
    setStatusText(`Uploading ${file.name} (${formatBytes(file.size)})...`);
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const res = await session.uploadFile(file.name, buf);
      setStatusText(res.success ? `Uploaded ${file.name} (${res.message ?? 'OK'})` : (res.message ?? 'Upload failed'));
      await loadDir(currentPath);
    } catch (err) {
      setStatusText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="web-stage">
      <article className="web-card">
        <div className="web-card-head">
          <Icon name="folderOpen" />
          <h2>Browser E2EE File Transfer (BLAKE3 Verified)</h2>
        </div>
        <Segmented<'auto' | 'unlimited'>
          label="Browser Transfer Pacer"
          value={pacerMode}
          onChange={onPacerModeChange}
          options={[
            ['auto', 'Auto Scavenger (8 ms Queue Budget)'],
            ['unlimited', 'Max Throughput'],
          ]}
        />
        {!session ? (
          <p className="web-muted">
            Connect to a remote OmniDesk host in the Remote Desktop tab to browse, upload, and
            download remote files end-to-end encrypted.
          </p>
        ) : (
          <>
            <div className="web-row" style={{ gap: '8px', flexWrap: 'wrap' }}>
              <code style={{ flex: 1 }}>{currentPath}</code>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => void loadDir(`${currentPath}/..`)}
              >
                <span>Up (..)</span>
              </button>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => void loadDir(currentPath)}
              >
                <Icon name="refresh" />
                <span>Refresh</span>
              </button>
              <label className="btn primary" style={{ cursor: 'pointer' }}>
                <Icon name="upload" />
                <span>Upload File</span>
                <input
                  type="file"
                  style={{ display: 'none' }}
                  disabled={busy}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void handleUpload(f);
                    e.currentTarget.value = '';
                  }}
                />
              </label>
            </div>
            {statusText && <p className="web-muted">{statusText}</p>}
            {entries.map((entry) => (
              <div key={entry.path} className="web-row">
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <FileIcon name={entry.name} isDir={entry.isDir} />
                  {entry.isDir ? (
                    <button
                      type="button"
                      className="btn"
                      onClick={() => void loadDir(entry.path)}
                    >
                      <span>{entry.name}/</span>
                    </button>
                  ) : (
                    <span>{entry.name}</span>
                  )}
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span className="web-muted">
                    {entry.isDir ? 'Folder' : formatBytes(entry.sizeBytes)}
                  </span>
                  {!entry.isDir && (
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void handleDownload(entry)}
                    >
                      <Icon name="download" />
                      <span>Download</span>
                    </button>
                  )}
                </div>
              </div>
            ))}
          </>
        )}
      </article>
    </div>
  );
}

function WebRemoteCanvasStage({
  session,
  codec,
  displays,
  onCodecChange,
  onDisconnect,
}: {
  session: BrowserRemoteSessionClient;
  codec: WireCodecFormat;
  displays: DisplayInfoWireDto[];
  onCodecChange: (c: WireCodecFormat) => void;
  onDisconnect: () => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const lastMoveRef = useRef(0);
  const cursorMapRef = useRef<Map<bigint, RemoteCursorPicture>>(new Map());
  /**
   * The remote cursor, drawn as a picture at the pointer rather than as a CSS cursor: browsers
   * draw a CSS cursor at one picture pixel per CSS pixel, whatever the remote screen's scale,
   * and Chrome hides ones over 32 pixels near its own UI. `hidden` when the remote hides it.
   */
  const [remoteCursor, setRemoteCursor] = useState<RemoteCursorPicture | 'hidden' | null>(null);
  const cursorImgRef = useRef<HTMLImageElement>(null);
  const lastPointerRef = useRef<{ x: number; y: number } | null>(null);
  /** The clipboard text last passed either way, so Ctrl+V does not send the same text again. */
  const clipboardSeenRef = useRef<string | null>(null);
  /** Host text the browser refused to put on the clipboard yet (no focus or user gesture). */
  const clipboardPendingRef = useRef<string | null>(null);
  /** Resolves with the text of the paste event a Ctrl+V raises, or `null` without one. */
  const pasteWaitRef = useRef<((text: string | null) => void) | null>(null);
  /** Ctrl+V in progress: resolves once its key press went out, so the release follows it. */
  const pasteKeyRef = useRef<Promise<void> | null>(null);
  const [encryptedBytes, setEncryptedBytes] = useState(0);
  const [rttMs, setRttMs] = useState(0);
  const [frameSize, setFrameSize] = useState({ w: 1280, h: 720 });
  const [selectedDisplay, setSelectedDisplay] = useState('0');
  const [privacyOn, setPrivacyOn] = useState(false);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const player = new WebCodecsCanvasPlayer(canvas);
    let inFlight = false;
    let needKeyframe = true;

    const cbs = (
      session as unknown as {
        callbacks: {
          onVideoFrame?: (f: {
            width: number;
            height: number;
            codec: WireCodecFormat;
            keyframe: boolean;
            ptsUs: number;
            tiles: Array<{ x: number; y: number; width: number; height: number; lz4Rgba: Uint8Array }>;
            bitstream: Uint8Array;
          }) => void;
          onCursorShape?: (s: {
            cursorId: bigint;
            hotX: number;
            hotY: number;
            width: number;
            height: number;
            rgba: Uint8Array;
          }) => void;
          onCursorMove?: (m: { cursorId: bigint }) => void;
          onPrivacyStatus?: (enabled: boolean) => void;
          onClipboardText?: (text: string) => void;
        };
      }
    ).callbacks;

    cbs.onVideoFrame = (frame) => {
      inFlight = false;
      setFrameSize({ w: frame.width, h: frame.height });
      setEncryptedBytes(session.getEncryptedBytes());
      if (session.getRttMs() > 0) setRttMs(session.getRttMs());

      if (frame.codec === 'tilelz4' || frame.bitstream.length === 0) {
        player.renderLz4Tiles(frame.width, frame.height, frame.tiles);
      } else {
        const ok = player.decodeBitstreamChunk(
          frame.bitstream,
          frame.ptsUs,
          frame.keyframe,
          frame.codec,
          frame.width,
          frame.height,
        );
        if (!ok) {
          // Browser lacks hardware WebCodecs for this codec -> automatically fall back to TileLz4!
          session.setVideoCodec('tilelz4', 'yuv420', 4000);
          onCodecChange('tilelz4');
          needKeyframe = true;
        }
      }
    };

    cbs.onCursorShape = (s) => {
      const url = rgbaToCursorDataUrl(s.width, s.height, s.rgba);
      if (url) {
        const picture = { hotX: s.hotX, hotY: s.hotY, width: s.width, height: s.height, url };
        cursorMapRef.current.set(s.cursorId, picture);
        setRemoteCursor(picture);
      }
    };
    cbs.onCursorMove = (m) => {
      if (m.cursorId === 0n) {
        setRemoteCursor('hidden');
      } else {
        const picture = cursorMapRef.current.get(m.cursorId);
        if (picture) setRemoteCursor(picture);
      }
    };
    cbs.onPrivacyStatus = (enabled) => setPrivacyOn(enabled);
    cbs.onClipboardText = (text) => {
      clipboardSeenRef.current = text;
      clipboardPendingRef.current = text;
      writePendingClipboard(clipboardPendingRef);
    };
    // Browsers write the clipboard only with the page focused, some only during a user gesture:
    // text refused on arrival goes on at the next click, key or return to the page.
    const retryClipboard = () => writePendingClipboard(clipboardPendingRef);
    window.addEventListener('pointerdown', retryClipboard, true);
    window.addEventListener('keydown', retryClipboard, true);
    window.addEventListener('focus', retryClipboard);

    let tickCount = 0;
    const pump = window.setInterval(() => {
      tickCount += 1;
      if (tickCount % 30 === 1) {
        session.sendTimingProbe(3500);
      }
      if (!inFlight || tickCount % 15 === 0) {
        inFlight = true;
        session.requestFrame(needKeyframe);
        needKeyframe = false;
      }
    }, 45);

    session.requestFrame(true);

    return () => {
      window.clearInterval(pump);
      cbs.onVideoFrame = undefined;
      cbs.onCursorShape = undefined;
      cbs.onCursorMove = undefined;
      cbs.onPrivacyStatus = undefined;
      cbs.onClipboardText = undefined;
      window.removeEventListener('pointerdown', retryClipboard, true);
      window.removeEventListener('keydown', retryClipboard, true);
      window.removeEventListener('focus', retryClipboard);
      player.close();
    };
  }, [session]);

  /**
   * Puts the remote cursor picture at the pointer, scaled as the remote screen is shown, or hides
   * it when the pointer is off the picture or the remote has no cursor to show.
   */
  const placeRemoteCursor = useCallback(() => {
    const img = cursorImgRef.current;
    const canvas = canvasRef.current;
    if (!img) return;
    const pointer = lastPointerRef.current;
    const box =
      pointer && canvas && remoteCursor && remoteCursor !== 'hidden'
        ? remoteCursorBox(
            remoteCursor,
            pointer.x,
            pointer.y,
            canvas.getBoundingClientRect().width,
            frameSize.w,
            window.devicePixelRatio || 1,
          )
        : null;
    if (!box || !remoteCursor || remoteCursor === 'hidden') {
      img.style.display = 'none';
      return;
    }
    if (img.getAttribute('src') !== remoteCursor.url) img.src = remoteCursor.url;
    img.style.left = `${box.x}px`;
    img.style.top = `${box.y}px`;
    img.style.width = `${box.width}px`;
    img.style.height = `${box.height}px`;
    img.style.imageRendering = box.smooth ? 'auto' : 'pixelated';
    img.style.display = 'block';
  }, [remoteCursor, frameSize.w]);

  // A new shape, or a new remote screen size, redraws the cursor where the pointer already is.
  useEffect(() => {
    placeRemoteCursor();
  }, [placeRemoteCursor]);

  const forwardKey = (e: React.KeyboardEvent<HTMLCanvasElement>, pressed: boolean) => {
    e.stopPropagation();
    const scancode = DOM_CODE_TO_SCANCODE[e.code] ?? 0;
    const keysym = e.keyCode > 0 ? e.keyCode : null;
    // Ctrl+V first sends the local clipboard text, when it is new, then presses the keys. The
    // key press is left to the browser for that: it raises a paste event carrying the text,
    // which reading the clipboard directly would ask permission for.
    if (e.code === 'KeyV' && (e.ctrlKey || e.metaKey) && !e.altKey) {
      if (!pressed) {
        e.preventDefault();
        const pending = pasteKeyRef.current ?? Promise.resolve();
        pasteKeyRef.current = null;
        void pending.then(() => session.sendKeyEvent(scancode, keysym, null, false));
        return;
      }
      if (e.repeat) {
        e.preventDefault();
        return;
      }
      const pasted = new Promise<string | null>((resolve) => {
        pasteWaitRef.current = resolve;
        window.setTimeout(() => resolve(null), PASTE_EVENT_WAIT_MS);
      });
      pasteKeyRef.current = (async () => {
        const text = await pasted;
        pasteWaitRef.current = null;
        if (
          text &&
          text !== clipboardSeenRef.current &&
          new TextEncoder().encode(text).length <= MAX_CLIPBOARD_BYTES
        ) {
          clipboardSeenRef.current = text;
          session.sendClipboardText(text);
          await new Promise((resolve) => window.setTimeout(resolve, CLIPBOARD_SETTLE_MS));
        }
        session.sendKeyEvent(scancode, keysym, null, true);
      })();
      return;
    }
    e.preventDefault();
    const text =
      pressed && e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey ? e.key : null;
    session.sendKeyEvent(scancode, keysym, text, pressed);
  };

  return (
    <div className="web-session-wrap">
      <div className="web-hud" role="toolbar" aria-label="Web session controls">
        <strong>E2EE · {formatDeviceId(session.targetDeviceId)}</strong>
        <span className="web-muted" style={{ marginRight: 'auto' }}>
          {frameSize.w}×{frameSize.h} · ChaCha20-Poly1305 ({formatBytes(encryptedBytes)})
          {rttMs > 0 ? ` · ${rttMs.toFixed(0)} ms` : ''}
        </span>
        {displays.length > 1 && (
          <Select<string>
            label="Display"
            value={selectedDisplay}
            onChange={(v) => {
              setSelectedDisplay(v);
              session.selectDisplay(Number(v));
              session.requestFrame(true);
            }}
            options={displays.map((d, idx) => [String(d.id), `#${idx + 1} (${d.width}×${d.height})`])}
          />
        )}
        <Select<WireCodecFormat>
          label="Codec"
          value={codec}
          onChange={(next) => {
            onCodecChange(next);
            session.setVideoCodec(next, 'yuv420', 3500);
            session.requestFrame(true);
          }}
          options={[
            ['h264', 'H.264 (WebCodecs)'],
            ['h265', 'H.265 / HEVC'],
            ['av1', 'AV1'],
            ['vp9', 'VP9'],
            ['tilelz4', 'TileLZ4 (Universal)'],
          ]}
        />
        <button
          type="button"
          className="btn"
          aria-pressed={privacyOn}
          onClick={() => {
            const next = !privacyOn;
            setPrivacyOn(next);
            session.setPrivacyMode(next);
          }}
        >
          <Icon name="eyeOff" />
          <span>{privacyOn ? 'Privacy On' : 'Privacy'}</span>
        </button>
        <button type="button" className="btn danger" onClick={onDisconnect}>
          <Icon name="x" />
          <span>Disconnect</span>
        </button>
      </div>
      <div className="web-canvas-box">
        <canvas
          ref={canvasRef}
          width={1280}
          height={720}
          tabIndex={0}
          className="web-canvas"
          // Until the remote sends a cursor, the browser's own one shows where the pointer is.
          style={{ cursor: remoteCursor ? 'none' : 'default', outline: 'none' }}
          onContextMenu={(e) => e.preventDefault()}
          onPointerLeave={() => {
            lastPointerRef.current = null;
            placeRemoteCursor();
          }}
          onPointerMove={(e) => {
            lastPointerRef.current = { x: e.clientX, y: e.clientY };
            placeRemoteCursor();
            const now = performance.now();
            if (now - lastMoveRef.current < 16) return;
            lastMoveRef.current = now;
            const rect = e.currentTarget.getBoundingClientRect();
            const x = Math.round(
              ((e.clientX - rect.left) / Math.max(1, rect.width)) * frameSize.w,
            );
            const y = Math.round(
              ((e.clientY - rect.top) / Math.max(1, rect.height)) * frameSize.h,
            );
            session.sendPointerMove(x, y, false);
          }}
          onPointerDown={(e) => {
            e.currentTarget.focus();
            const btn = mapDomButton(e.button);
            if (btn) session.sendPointerButton(btn, true);
          }}
          onPointerUp={(e) => {
            const btn = mapDomButton(e.button);
            if (btn) session.sendPointerButton(btn, false);
          }}
          onWheel={(e) => {
            const dx = e.deltaX === 0 ? 0 : Math.sign(e.deltaX);
            const dy = e.deltaY === 0 ? 0 : Math.sign(e.deltaY);
            if (dx !== 0 || dy !== 0) session.sendPointerWheel(dx, dy);
          }}
          onPaste={(e) => {
            e.preventDefault();
            pasteWaitRef.current?.(e.clipboardData.getData('text/plain'));
          }}
          onKeyDown={(e) => forwardKey(e, true)}
          onKeyUp={(e) => forwardKey(e, false)}
        />
      </div>
      {/* On the page itself, so no ancestor's filter or transform can move a fixed position. */}
      {createPortal(
        <img ref={cursorImgRef} className="web-remote-cursor" alt="" aria-hidden="true" />,
        document.body,
      )}
    </div>
  );
}

export function App() {
  const [section, setSection] = useState<WebSection>('remote');
  const [themeId, setThemeId] = useState('midnight');
  const [serverEndpoint, setServerEndpoint] = useState(() =>
    typeof window !== 'undefined' && window.location.port !== '5173'
      ? window.location.origin
      : 'https://omnidesk.omnikoi.com',
  );
  const [target, setTarget] = useState('');
  const [accessCode, setAccessCode] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [connectError, setConnectError] = useState<string | null>(null);

  const [session, setSession] = useState<BrowserRemoteSessionClient | null>(null);
  const [displays, setDisplays] = useState<DisplayInfoWireDto[]>([]);
  const [codec, setCodec] = useState<WireCodecFormat>('h264');
  const [hwCodecs, setHwCodecs] = useState<WebVideoCodecId[]>([]);
  const [nodes, setNodes] = useState<DiscoveredWebNode[]>([]);
  const [pacerMode, setPacerMode] = useState<'auto' | 'unlimited'>('auto');

  const parsed = parseConnectTarget(target);

  useEffect(() => {
    void probeSupportedWebCodecs().then((supported) => {
      setHwCodecs(supported);
      if (supported.length === 0) {
        setCodec('tilelz4');
      } else if (supported.includes('h264')) {
        setCodec('h264');
      } else {
        setCodec(supported[0]!);
      }
    });
  }, []);

  const refreshNodes = async (url = serverEndpoint) => {
    try {
      const res = await resolveNodeWsSessionUrl(url);
      setNodes(res.nodes);
    } catch {
      setNodes([]);
    }
  };

  useEffect(() => {
    void refreshNodes(serverEndpoint);
  }, []);

  const switchTheme = (id: string) => {
    setThemeId(id);
    const th = builtinTheme(id);
    if (th) {
      writeTheme(resolveTheme(th, { accent: 'theme', systemAccent: null, material: false }), {
        platform: 'linux',
        density: 'comfortable',
        iconStyle: 'duotone',
        material: false,
        fontSize: 14,
      });
    }
  };

  const handleConnect = async () => {
    if (!parsed.target) return;
    setConnecting(true);
    setConnectError(null);
    try {
      const resolved = await resolveNodeWsSessionUrl(serverEndpoint);
      setNodes(resolved.nodes);
      const initialCodec: WireCodecFormat = hwCodecs.length > 0 ? codec : 'tilelz4';
      const candidateNodes =
        resolved.nodes.length > 0
          ? [
              resolved.primary,
              ...resolved.nodes.filter((n) => n.nodeId !== resolved.primary.nodeId),
            ]
          : [resolved.primary];

      let connectedClient: BrowserRemoteSessionClient | null = null;
      let connectedInfo: Awaited<ReturnType<BrowserRemoteSessionClient['connect']>> | null = null;
      let lastErr: unknown = null;

      for (let i = 0; i < candidateNodes.length; i++) {
        const cand = candidateNodes[i]!;
        const attemptClient = new BrowserRemoteSessionClient({
          onDisconnect: (reason) => {
            setSession(null);
            setConnectError(reason);
          },
        });
        try {
          connectedInfo = await attemptClient.connect({
            wsSessionUrl: cand.wsSessionUrl,
            nodePubkeyHex: cand.nodePubkeyHex || null,
            targetDeviceId: parsed.target,
            accessCode: accessCode.trim() || null,
            initialCodec,
          });
          connectedClient = attemptClient;
          break;
        } catch (err) {
          attemptClient.close();
          lastErr = err;
          const msg = err instanceof Error ? err.message : String(err);
          const shouldFailover =
            i + 1 < candidateNodes.length &&
            (msg.includes('PEER_OFFLINE') ||
              msg.includes('NODE_DRAINING') ||
              msg.includes('timed out') ||
              msg.includes('WebSocket'));
          if (!shouldFailover) {
            throw err;
          }
        }
      }
      if (!connectedClient || !connectedInfo) {
        throw lastErr instanceof Error ? lastErr : new Error('Target device is offline');
      }
      setDisplays(connectedInfo.displays);
      setCodec(connectedInfo.negotiatedCodec);
      setSession(connectedClient);
      if (parsed.protocol === 'ssh') {
        setSection('terminal');
      } else {
        setSection('remote');
      }
    } catch (err) {
      setConnectError(err instanceof Error ? err.message : String(err));
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnect = () => {
    session?.close();
    setSession(null);
  };

  return (
    <div className="window">
      <aside className="sidebar">
        <div className="sb-top">
          <img className="logo" src={appIcon} width={22} height={22} alt="" draggable={false} />
          <span className="brandname">
            OmniDesk Web<span className="ver">{__APP_VERSION__}</span>
          </span>
        </div>
        <nav className="sb-nav" aria-label="Web navigation">
          <button
            type="button"
            className="nav-item"
            aria-current={section === 'remote'}
            onClick={() => setSection('remote')}
          >
            <Icon name="monitor" />
            <span className="lbl">Remote Desktop</span>
          </button>
          <button
            type="button"
            className="nav-item"
            aria-current={section === 'terminal'}
            onClick={() => setSection('terminal')}
          >
            <Icon name="terminal" />
            <span className="lbl">Web SSH / PTY</span>
          </button>
          <button
            type="button"
            className="nav-item"
            aria-current={section === 'files'}
            onClick={() => setSection('files')}
          >
            <Icon name="folderOpen" />
            <span className="lbl">File Transfer</span>
          </button>
          <button
            type="button"
            className="nav-item"
            aria-current={section === 'nodes'}
            onClick={() => {
              setSection('nodes');
              void refreshNodes();
            }}
          >
            <Icon name="globe" />
            <span className="lbl">NetMap Nodes</span>
          </button>
        </nav>
      </aside>
      <div className="maincol">
        <header className="titlebar">
          <div className="tb-side">
            <div className="ttl">
              <b>OmniDesk Web Client</b>
            </div>
          </div>
          <div className="tb-side end">
            <Select<string>
              label="Theme"
              value={themeId}
              onChange={switchTheme}
              options={THEME_LIST.map((t) => [t.id, t.name['en-US'] ?? t.id])}
            />
          </div>
        </header>
        <main className="content">
          {section === 'terminal' ? (
            <WebTerminalPanel session={session} />
          ) : section === 'files' ? (
            <WebFilesPanel
              session={session}
              pacerMode={pacerMode}
              onPacerModeChange={setPacerMode}
            />
          ) : section === 'nodes' ? (
            <div className="web-stage">
              <article className="web-card">
                <div className="web-card-head">
                  <Icon name="globe" />
                  <h2>Signed NetMap WSS & BlindRelay Nodes</h2>
                </div>
                <div className="web-row" style={{ gap: '8px' }}>
                  <input
                    className="inp"
                    style={{ flex: 1 }}
                    value={serverEndpoint}
                    onChange={(e) => setServerEndpoint(e.target.value)}
                    placeholder="https://omnidesk.omnikoi.com or ws://127.0.0.1:36580/ws/session"
                  />
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => void refreshNodes(serverEndpoint)}
                  >
                    <Icon name="refresh" />
                    <span>Probe NetMap</span>
                  </button>
                </div>
                {nodes.length === 0 ? (
                  <p className="web-muted">
                    No nodes discovered yet from <code>{serverEndpoint}</code>. Enter your Console
                    or Signal Server URL above.
                  </p>
                ) : (
                  nodes.map((n) => (
                    <div key={n.nodeId} className="web-row">
                      <div>
                        <strong>
                          {n.nodeId} ({n.regionId})
                        </strong>
                        <div className="web-muted">{n.wsSessionUrl}</div>
                      </div>
                      <span>
                        {n.status.toUpperCase()} · weight {n.weight}
                      </span>
                    </div>
                  ))
                )}
              </article>
            </div>
          ) : session ? (
            <WebRemoteCanvasStage
              session={session}
              codec={codec}
              displays={displays}
              onCodecChange={setCodec}
              onDisconnect={handleDisconnect}
            />
          ) : (
            <div className="web-stage">
              <div className="web-grid">
                <article className="web-card">
                  <div className="web-card-head">
                    <Icon name="monitor" />
                    <h2>Zero-Install Browser E2EE Remote Control</h2>
                  </div>
                  <p className="web-muted">
                    End-to-end encrypted in browser memory with Ed25519 + X25519 + ChaCha20-Poly1305
                    and Argon2id zero-cleartext authentication.
                  </p>
                  <label htmlFor="web-endpoint">Console or Signal Server Endpoint</label>
                  <input
                    id="web-endpoint"
                    className="inp"
                    value={serverEndpoint}
                    onChange={(e) => setServerEndpoint(e.target.value)}
                    placeholder="https://omnidesk.omnikoi.com or ws://127.0.0.1:36580/ws/session"
                  />
                  <label htmlFor="web-target">Target 9-Digit OmniDesk ID</label>
                  <input
                    id="web-target"
                    className="inp"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    placeholder="e.g. 829 401 552"
                  />
                  <label htmlFor="web-code">Access Password / One-Time Code</label>
                  <input
                    id="web-code"
                    type="password"
                    className="inp"
                    value={accessCode}
                    onChange={(e) => setAccessCode(e.target.value)}
                    placeholder="6-char one-time code or unattended password"
                  />
                  {connectError && (
                    <p style={{ color: 'var(--danger, #f85149)', margin: '4px 0' }}>
                      {connectError}
                    </p>
                  )}
                  <div>
                    <button
                      type="button"
                      className="btn primary"
                      disabled={!parsed.target || connecting}
                      onClick={() => void handleConnect()}
                    >
                      <Icon name="play" />
                      <span>
                        {connecting
                          ? 'Negotiating E2EE Session...'
                          : `Connect (${parsed.protocol.toUpperCase()})`}
                      </span>
                    </button>
                  </div>
                </article>

                <article className="web-card">
                  <div className="web-card-head">
                    <Icon name="cpu" />
                    <h2>Browser Hardware Capabilities</h2>
                  </div>
                  <div className="web-row">
                    <span>WSS Zero-Knowledge BlindRelay + WebRTC</span>
                    <strong>Ready</strong>
                  </div>
                  <div className="web-row">
                    <span>WebCodecs GPU VideoDecoder</span>
                    <strong>
                      {hwCodecs.length > 0 ? hwCodecs.join(', ').toUpperCase() : 'TileLZ4 Canvas'}
                    </strong>
                  </div>
                  <div className="web-row">
                    <span>E2EE Handshake & Auth</span>
                    <strong>Ed25519 + X25519 + Argon2id</strong>
                  </div>
                  <div className="web-row">
                    <span>Discovered Signal Nodes</span>
                    <strong>{nodes.length}</strong>
                  </div>
                </article>
              </div>
            </div>
          )}
        </main>
        <footer className="statusbar">
          <div className="lft">
            {session
              ? `Connected to ${formatDeviceId(session.targetDeviceId)}`
              : 'WSS BlindRelay & WebCodecs Ready'}
          </div>
          <div className="mid">12 Themes · Zero-Knowledge E2EE</div>
          <div className="rgt">v{__APP_VERSION__}</div>
        </footer>
      </div>
    </div>
  );
}
