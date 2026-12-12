import { formatBytes, formatDeviceId, remoteCursorBox } from '@omnidesk/ui-shared';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { Panel } from '../../components/layout';
import { ProgressBar } from '../../components/ui';
import {
  api,
  TRANSFER_CANCELLED,
  type ChatMessage,
  type ChromaSubsampling,
  type CodecFormat,
  type DisplayInfoWire,
  type KeyboardMode,
  type MouseButtonWire,
  type RemoteCursorSnapshot,
  type SessionLinkInfo,
  type SessionTelemetry,
  type VideoQualityPreset,
  type ViewportRect,
  type WindowsSessionInfo,
} from '../../lib/api';
import { useApp } from '../../store/app';
import { describeLocalPaths, isOldHostError, stageFilesForPaste } from '../transfers/transferOps';
import {
  HudIconButton,
  HudMenu,
  MenuAction,
  MenuInfo,
  MenuRadio,
  MenuSection,
  MenuToggle,
  SignalBars,
} from './SessionToolbar';
import { WebGlTileRenderer } from './WebGlCanvasRenderer';
import { WheelAxis } from './wheel';

/** Files dropped or pasted into the session, on their way to the remote clipboard. */
interface PasteJob {
  files: number;
  bytesTotal: number;
  bytesDone: number;
  phase: 'preparing' | 'sending' | 'done' | 'failed';
  /** `true`: pasted where the remote focus is; `false`: only put on the remote clipboard. */
  paste: boolean;
  message?: string;
}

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

function placeLocalCursor(
  img: HTMLImageElement | null,
  cur: RemoteCursorSnapshot | null,
  clientX: number,
  clientY: number,
  rect: DOMRect,
  frameWidth: number,
) {
  if (!img) return;
  const box =
    cur?.visible && cur.pngDataUrl
      ? remoteCursorBox(
          cur,
          clientX - rect.left,
          clientY - rect.top,
          rect.width,
          frameWidth,
          window.devicePixelRatio || 1,
        )
      : null;
  if (!box) {
    img.style.display = 'none';
    return;
  }
  img.style.display = 'block';
  img.style.width = `${box.width}px`;
  img.style.height = `${box.height}px`;
  img.style.imageRendering = box.smooth ? 'auto' : 'pixelated';
  img.style.transform = `translate(${box.x}px, ${box.y}px)`;
}

function sameRemoteCursor(prev: RemoteCursorSnapshot | null, next: RemoteCursorSnapshot | null): boolean {
  if (prev === next) return true;
  if (!prev || !next) return false;
  return (
    prev.cursorId === next.cursorId &&
    prev.visible === next.visible &&
    prev.hotX === next.hotX &&
    prev.hotY === next.hotY &&
    prev.pngDataUrl === next.pngDataUrl
  );
}

// Best first, as the backend ranks them; the session narrows this to codecs with hardware on
// both sides (H.264 and TileLZ4 always stay).
/** How long Ctrl+V waits after sending fresh clipboard text, before pressing the keys. */
const CLIPBOARD_SETTLE_MS = 120;

const ALL_CODECS: CodecFormat[] =['h265', 'av1', 'h264', 'vp9', 'tilelz4'];
const CODEC_LABELS: Record<CodecFormat, string> = {
  h265: 'H.265 / HEVC',
  av1: 'AV1',
  h264: 'H.264 / AVC',
  vp9: 'VP9',
  tilelz4: 'TileLZ4',
};

const LINK_LABEL_KEY: Record<SessionLinkInfo['kind'], string> = {
  lan: 'linkLan',
  direct: 'linkDirect',
  relay: 'linkRelay',
  rdp: 'linkRdp',
  loopback: 'linkLoopback',
};

type ScaleMode = 'hidpi' | 'fit' | '75' | '100' | '125' | '150' | '200';
type ResolutionPreset =
  | 'native'
  | 'window'
  | '3840x2160'
  | '2560x1440'
  | '1920x1080'
  | '1600x900'
  | '1440x900'
  | '1280x720'
  | '1024x768';
type HudMenuId = 'conn' | 'display' | 'view' | 'quality' | 'input' | 'tools';

export function SessionView({
  sessionId,
  targetId,
  standalone = false,
  onClose,
}: {
  sessionId: string;
  targetId: string;
  standalone?: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const localDeviceId = useApp((s) => s.deviceId);
  const stageRef = useRef<HTMLDivElement>(null);
  const viewportRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const glRendererRef = useRef<WebGlTileRenderer | null>(null);
  const chatLogRef = useRef<HTMLDivElement>(null);
  const lastMoveSentRef = useRef<number>(0);
  const lastSentCoordsRef = useRef<{ x: number; y: number } | null>(null);
  const pendingMoveTimerRef = useRef<number | null>(null);
  const remoteDimRef = useRef<{ w: number; h: number }>({ w: 1280, h: 720 });
  const wheelXRef = useRef(new WheelAxis());
  const wheelYRef = useRef(new WheelAxis());

  const [wgpuBackend, setWgpuBackend] = useState<string | null>(null);
  const [telemetry, setTelemetry] = useState<SessionTelemetry | null>(null);
  const [netRttMs, setNetRttMs] = useState<number | null>(null);
  const [frameMs, setFrameMs] = useState<number | null>(null);
  const [link, setLink] = useState<SessionLinkInfo | null>(null);
  const [displays, setDisplays] = useState<DisplayInfoWire[]>([]);
  const [selectedDisplay, setSelectedDisplay] = useState('0');
  const [osSessions, setOsSessions] = useState<WindowsSessionInfo[]>([]);
  const [osSessionDetail, setOsSessionDetail] = useState<string | null>(null);
  const [osSessionOk, setOsSessionOk] = useState(true);
  const [chosenOs, setChosenOs] = useState<string | null>(null);
  const [codec, setCodec] = useState<CodecFormat>('h264');
  const [codecOptions, setCodecOptions] = useState<CodecFormat[]>(ALL_CODECS);
  const [h264Software, setH264Software] = useState(false);
  const [chroma, setChroma] = useState<ChromaSubsampling>('yuv420');
  const [audioMuted, setAudioMuted] = useState(false);
  const [kbMode, setKbMode] = useState<KeyboardMode>('auto');
  const [resPreset, setResPreset] = useState<ResolutionPreset>('native');
  const [autoFitResolution, setAutoFitResolution] = useState(false);
  const [qualityPreset, setQualityPreset] = useState<VideoQualityPreset>('balanced');
  const [customFps, setCustomFps] = useState<number>(60);
  const [customBitrateMbps, setCustomBitrateMbps] = useState<number>(12);
  const [scaleMode, setScaleMode] = useState<ScaleMode>('hidpi');
  const [dpr, setDpr] = useState<number>(() => window.devicePixelRatio || 1);
  const [stageSize, setStageSize] = useState<{ w: number; h: number }>({ w: 1200, h: 700 });
  const [fullscreen, setFullscreen] = useState(false);
  const [hudPinned, setHudPinned] = useState(false);
  const [hudHover, setHudHover] = useState(false);
  const hudHideTimerRef = useRef<number | null>(null);
  const hudPointerInsideRef = useRef(false);
  const [openMenu, setOpenMenu] = useState<HudMenuId | null>(null);
  const openMenuRef = useRef<HudMenuId | null>(null);
  openMenuRef.current = openMenu;
  const [privacyOn, setPrivacyOn] = useState(false);
  const [viewOnly, setViewOnly] = useState(false);
  const [whiteboardOn, setWhiteboardOn] = useState(false);
  const [recording, setRecording] = useState(false);
  const wbCanvasRef = useRef<HTMLCanvasElement>(null);
  const wbStrokePtsRef = useRef<[number, number][]>([]);
  const wbDrawingRef = useRef(false);
  const wbStrokeIdRef = useRef(1);
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [remoteCursor, setRemoteCursor] = useState<RemoteCursorSnapshot | null>(null);
  const [hudNotice, setHudNotice] = useState<string | null>(null);
  const [hasFrame, setHasFrame] = useState(false);
  const [frameError, setFrameError] = useState<string | null>(null);
  const [sessionEnded, setSessionEnded] = useState<string | null>(null);
  // The heartbeat watcher reports a vanished peer even while this window's pump is throttled.
  useEffect(() => {
    let off: (() => void) | null = null;
    let disposed = false;
    void api
      .onSessionClosed((ev) => {
        if (ev.sessionId === sessionId) setSessionEnded(ev.reason || t('session.ended'));
      })
      .then((fn) => {
        if (disposed) fn();
        else off = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      off?.();
    };
  }, [sessionId, t]);

  useEffect(() => {
    const syncDpr = () => setDpr(window.devicePixelRatio || 1);
    window.addEventListener('resize', syncDpr);
    const el = stageRef.current;
    let ro: ResizeObserver | null = null;
    if (el && typeof ResizeObserver !== 'undefined') {
      const update = () => {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.height > 0) {
          setStageSize({ w: r.width, h: r.height });
        }
      };
      update();
      ro = new ResizeObserver(update);
      ro.observe(el);
    }
    return () => {
      window.removeEventListener('resize', syncDpr);
      ro?.disconnect();
    };
  }, []);

  // Connection type for the toolbar. Polled because a relayed session can upgrade to direct.
  useEffect(() => {
    let active = true;
    const refresh = () => {
      void api
        .getSessionLink(sessionId)
        .then((next) => {
          if (!active) return;
          setLink((prev) =>
            prev?.kind === next?.kind &&
            prev?.transport === next?.transport &&
            prev?.endpoint === next?.endpoint
              ? prev
              : next,
          );
        })
        .catch(() => {});
    };
    refresh();
    const timer = window.setInterval(refresh, 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [sessionId]);

  // Codecs with hardware on both sides (plus H.264 and TileLZ4), and the one in use. Polled because the
  // host reports its encoders after connecting and the session may fall back on its own.
  useEffect(() => {
    let active = true;
    const refresh = () => {
      void api
        .getSessionCodecOptions(sessionId)
        .then((next) => {
          if (!active || !next) return;
          setCodecOptions((prev) =>
            prev.length === next.options.length && prev.every((c, i) => c === next.options[i])
              ? prev
              : next.options,
          );
          if (next.current) setCodec(next.current);
          setH264Software(next.h264_software);
        })
        .catch(() => {});
    };
    refresh();
    const timer = window.setInterval(refresh, 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [sessionId]);

  const flashNotice =(msg: string, ms = 2200) => {
    setHudNotice(msg);
    window.setTimeout(() => {
      setHudNotice((cur) => (cur === msg ? null : cur));
    }, ms);
  };

  // ---- Local files into the remote session (drop from Explorer, Ctrl+V, clipboard sync) ----
  const [pasteJob, setPasteJob] = useState<PasteJob | null>(null);
  const [fileDragOver, setFileDragOver] = useState(false);
  /** transferId -> bytes, for the running paste job's progress. */
  const pasteProgressRef = useRef(new Map<string, { total: number; done: number }>());
  const pasteBusyRef = useRef(false);
  const pasteHideTimerRef = useRef<number | null>(null);
  /** Pending Ctrl+V check: resolves `true` when the key was turned into a file paste. */
  const pasteKeyRef = useRef<Promise<boolean> | null>(null);

  /** Remote pixel coordinates of a point in the window, or null outside the remote screen. */
  const remotePointAt = (clientX: number, clientY: number) => {
    const el = viewportRef.current;
    if (!el) return null;
    const rect = el.getBoundingClientRect();
    if (
      clientX < rect.left ||
      clientX > rect.right ||
      clientY < rect.top ||
      clientY > rect.bottom
    ) {
      return null;
    }
    const { w, h } = remoteDimRef.current;
    return {
      x: Math.round(((clientX - rect.left) / Math.max(1, rect.width)) * w),
      y: Math.round(((clientY - rect.top) / Math.max(1, rect.height)) * h),
    };
  };

  /**
   * Uploads local files to the remote paste staging folder, then puts them on the remote
   * clipboard. With `paste`, also pastes them: after a click at `at` (a drop) or where the
   * remote focus already is (Ctrl+V).
   */
  const sendLocalFiles = async (
    paths: string[],
    opts: { paste: boolean; at?: { x: number; y: number } },
  ) => {
    if (viewOnly || paths.length === 0 || pasteBusyRef.current) return;
    pasteBusyRef.current = true;
    if (pasteHideTimerRef.current !== null) window.clearTimeout(pasteHideTimerRef.current);
    const progress = pasteProgressRef.current;
    progress.clear();
    setPasteJob({
      files: paths.length,
      bytesTotal: 0,
      bytesDone: 0,
      phase: 'preparing',
      paste: opts.paste,
    });
    try {
      const items = await describeLocalPaths(paths);
      const tops = await stageFilesForPaste(sessionId, items, (staged) => {
        for (const f of staged) progress.set(f.transferId, { total: f.file.sizeBytes, done: 0 });
        setPasteJob({
          files: staged.length,
          bytesTotal: staged.reduce((acc, f) => acc + f.file.sizeBytes, 0),
          bytesDone: 0,
          phase: 'sending',
          paste: opts.paste,
        });
      });
      if (opts.paste && opts.at) {
        // Focus what is under the drop point, so the paste lands in that window or folder.
        const left = mapDomButton(0);
        await api.sendSessionPointer(sessionId, opts.at.x, opts.at.y);
        if (left) {
          await api.sendSessionButton(sessionId, left, true);
          await api.sendSessionButton(sessionId, left, false);
        }
        await new Promise((r) => window.setTimeout(r, 150));
      }
      await api.sendSessionClipboardFiles(sessionId, tops, opts.paste);
      setPasteJob((job) => job && { ...job, bytesDone: job.bytesTotal, phase: 'done' });
    } catch (err) {
      const reason = String(err);
      setPasteJob((job) => ({
        files: job?.files ?? paths.length,
        bytesTotal: job?.bytesTotal ?? 0,
        bytesDone: job?.bytesDone ?? 0,
        paste: opts.paste,
        phase: 'failed',
        message: isOldHostError(reason)
          ? t('session.files.oldHost')
          : reason.includes(TRANSFER_CANCELLED)
            ? t('session.files.cancelled')
            : t('session.files.failed', { reason }),
      }));
    } finally {
      pasteBusyRef.current = false;
      pasteHideTimerRef.current = window.setTimeout(() => {
        pasteHideTimerRef.current = null;
        setPasteJob((job) => (job && (job.phase === 'done' || job.phase === 'failed') ? null : job));
      }, 5000);
    }
  };
  const sendLocalFilesRef = useRef(sendLocalFiles);
  sendLocalFilesRef.current = sendLocalFiles;

  const cancelPasteJob = () => {
    for (const id of pasteProgressRef.current.keys()) {
      void api.cancelFileTransfer(id).catch(() => {});
    }
  };

  // Byte progress of the paste job's uploads.
  useEffect(() => {
    let off: (() => void) | null = null;
    let disposed = false;
    void api
      .onTransferProgress((entry) => {
        const progress = pasteProgressRef.current;
        const cur = progress.get(entry.transferId);
        if (!cur) return;
        progress.set(entry.transferId, {
          total: entry.bytesTotal || cur.total,
          done: entry.status === 'completed' ? entry.bytesTotal || cur.total : entry.bytesTransferred,
        });
        let total = 0;
        let done = 0;
        for (const v of progress.values()) {
          total += v.total;
          done += v.done;
        }
        setPasteJob((job) =>
          job && job.phase === 'sending' ? { ...job, bytesTotal: total, bytesDone: done } : job,
        );
      })
      .then((fn) => {
        if (disposed) fn();
        else off = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      off?.();
    };
  }, []);

  // Files dragged in from Explorer / Finder and dropped on the remote screen are copied there.
  useEffect(() => {
    let off: (() => void) | null = null;
    let disposed = false;
    void import('@tauri-apps/api/webview')
      .then(({ getCurrentWebview }) =>
        getCurrentWebview().onDragDropEvent((ev) => {
          const p = ev.payload;
          if (p.type === 'leave') {
            setFileDragOver(false);
            return;
          }
          const scale = window.devicePixelRatio || 1;
          const at = remotePointAt(p.position.x / scale, p.position.y / scale);
          if (p.type === 'drop') {
            setFileDragOver(false);
            if (at) void sendLocalFilesRef.current(p.paths, { paste: true, at });
          } else {
            setFileDragOver(at !== null);
          }
        }),
      )
      .then((fn) => {
        if (disposed) fn();
        else off = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      off?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const menuProps = (id: HudMenuId) => ({
    open: openMenu === id,
    onOpenChange: (open: boolean) =>
      setOpenMenu((cur) => (open ? id : cur === id ? null : cur)),
  });

  const computeViewportRect = (isFs = fullscreen): ViewportRect => {
    const scale = window.devicePixelRatio || 1;
    const el = viewportRef.current ?? stageRef.current;
    const r = el?.getBoundingClientRect();
    const surfaceWidth = Math.max(1, Math.round(window.innerWidth * scale));
    const surfaceHeight = Math.max(1, Math.round(window.innerHeight * scale));
    if (!r || r.width <= 0 || r.height <= 0) {
      return {
        x: 0,
        y: Math.round(44 * scale),
        width: surfaceWidth,
        height: Math.max(1, surfaceHeight - Math.round(44 * scale)),
        surfaceWidth,
        surfaceHeight,
        fullscreen: isFs,
      };
    }
    return {
      x: Math.max(0, Math.round(r.left * scale)),
      y: Math.max(0, Math.round(r.top * scale)),
      width: Math.max(1, Math.round(r.width * scale)),
      height: Math.max(1, Math.round(r.height * scale)),
      surfaceWidth,
      surfaceHeight,
      fullscreen: isFs,
    };
  };

  useEffect(() => {
    if (!wgpuBackend) return;
    const syncVp = () => {
      void api.setSessionViewport(sessionId, computeViewportRect()).catch(() => {});
    };
    syncVp();
    const vpEl = viewportRef.current;
    let ro: ResizeObserver | null = null;
    if (vpEl && typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(syncVp);
      ro.observe(vpEl);
    }
    window.addEventListener('resize', syncVp);
    return () => {
      window.removeEventListener('resize', syncVp);
      ro?.disconnect();
    };
  }, [
    wgpuBackend,
    sessionId,
    fullscreen,
    scaleMode,
    dpr,
    stageSize.w,
    stageSize.h,
    chatOpen,
    telemetry?.width,
    telemetry?.height,
  ]);

  useEffect(() => {
    if (chosenOs == null && osSessions.length > 0) {
      const cur = osSessions.find((s) => s.isCurrent) ?? osSessions[0];
      setChosenOs(String(cur.sessionId));
    }
  }, [osSessions, chosenOs]);

  const applyOsSessions = (src: {
    windowsSessions?: WindowsSessionInfo[];
    windowsSessionDetail?: string | null;
    windowsSessionOk?: boolean;
  }) => {
    if (src.windowsSessions && src.windowsSessions.length > 0) {
      setOsSessions(src.windowsSessions);
    }
    if (src.windowsSessionDetail !== undefined) {
      setOsSessionDetail(src.windowsSessionDetail ?? null);
    }
    if (typeof src.windowsSessionOk === 'boolean') {
      setOsSessionOk(src.windowsSessionOk);
    }
  };

  const osSessionLabel = (s: WindowsSessionInfo) => {
    const station = s.station.toLowerCase().includes('console')
      ? t('session.os.console')
      : s.station.toLowerCase().includes('rdp')
        ? 'RDP'
        : s.station || t('session.os.session');
    const state =
      s.state === 'active'
        ? t('session.os.active')
        : s.state === 'connected'
          ? t('session.os.connected')
          : s.state === 'disconnected'
            ? t('session.os.disconnected')
            : s.state;
    const user = s.username || t('session.os.noUser');
    return `${station} · ${user} · ${state}${s.isCurrent ? t('session.os.current') : ''}`;
  };

  useEffect(() => {
    let active = true;
    let renderer: WebGlTileRenderer | null = null;
    let attachedWgpu = false;
    setHasFrame(false);
    setFrameError(null);

    const pump = async () => {
      await api.requestSessionKeyframe(sessionId).catch(() => {});

      // Primary path on macOS/Linux (Plan C): Native Rust wgpu surface bound directly to the OS
      // window handle. On Windows, attachSessionWgpu returns `active: false` so WebView2's
      // hardware-accelerated WebGL2 (ANGLE D3D11) planar-YUV pipeline renders directly without
      // DWM/DirectComposition occlusion.
      try {
        const info = await api.attachSessionWgpu(sessionId, computeViewportRect());
        if (active && info.active) {
          attachedWgpu = true;
          setWgpuBackend(info.backend);
          document.documentElement.dataset.wgpuSession = 'true';

          while (active) {
            try {
              const hud = await api.getSessionHudSnapshot(sessionId);
              if (!active) return;
              if (hud.telemetry) {
                remoteDimRef.current = { w: hud.telemetry.width, h: hud.telemetry.height };
                setTelemetry(hud.telemetry);
                setHasFrame(true);
                setFrameError(null);
              }
              if (hud.netRttMs > 0) setNetRttMs(hud.netRttMs);
              if (hud.frameMs > 0) setFrameMs(hud.frameMs);
              setPrivacyOn(hud.privacyActive);
              if (hud.displays.length > 0) {
                setDisplays(hud.displays);
              }
              applyOsSessions(hud);
              setMessages((prev) =>
                hud.messages.length !== prev.length ? hud.messages : prev,
              );
              if (hud.remoteCursor !== undefined) {
                setRemoteCursor((prev) => {
                  const next = hud.remoteCursor ?? null;
                  return sameRemoteCursor(prev, next) ? prev : next;
                });
              }
            } catch {
              // Transient snapshot error
            }
            await new Promise((r) => window.setTimeout(r, 120));
          }
          return;
        }
      } catch {
        // Fallback path (Plan B): Binary WebGL2 texture upload (zero Base64) if wgpu is unavailable.
      }

      setWgpuBackend(null);
      delete document.documentElement.dataset.wgpuSession;

      let consecutiveErrors = 0;
      let lastHudCommitAt = 0;
      let lastDisplayKey = '';
      let lastOsSessionKey = '';
      while (active) {
        const cycleStart = performance.now();
        try {
          const frame = await api.pollSessionFrameBinary(sessionId);
          if (!active) return;
          if (frame.telemetry.width > 0 && frame.telemetry.height > 0) {
            remoteDimRef.current = { w: frame.telemetry.width, h: frame.telemetry.height };
          }
          const canvas = canvasRef.current;
          let drewSomething = false;
          if (canvas) {
            if (!renderer) {
              renderer = new WebGlTileRenderer(canvas);
              glRendererRef.current = renderer;
            }
            if (frame.i420) {
              drewSomething = renderer.renderI420(frame.i420);
            } else {
              const needResize = renderer.ensureSize(frame.telemetry.width, frame.telemetry.height);
              if (frame.tiles.length > 0) {
                drewSomething = renderer.renderTiles(frame.tiles);
              } else if (needResize) {
                await api.requestSessionKeyframe(sessionId).catch(() => {});
              }
            }
          }
          consecutiveErrors = 0;
          if (drewSomething) {
            setHasFrame((prev) => (prev ? prev : true));
            setFrameError((prev) => (prev === null ? prev : null));
          }
          const nowPerf = performance.now();
          if (lastHudCommitAt === 0 || nowPerf - lastHudCommitAt >= 200) {
            lastHudCommitAt = nowPerf;
            setTelemetry(frame.telemetry);
            if (typeof frame.netRttMs === 'number') setNetRttMs(frame.netRttMs);
            if (typeof frame.frameMs === 'number') setFrameMs(frame.frameMs);
          }
          setPrivacyOn((prev) => (prev === frame.privacyActive ? prev : frame.privacyActive));
          if (frame.displays.length > 0) {
            const dKey = frame.displays.map((d) => `${d.id}:${d.width}x${d.height}`).join('|');
            if (dKey !== lastDisplayKey) {
              lastDisplayKey = dKey;
              setDisplays(frame.displays);
            }
          }
          const osKey = `${frame.windowsSessionId ?? 0}:${frame.windowsSessionOk ?? true}:${frame.windowsSessionDetail ?? ''}:${frame.windowsSessions?.length ?? 0}`;
          if (osKey !== lastOsSessionKey) {
            lastOsSessionKey = osKey;
            applyOsSessions(frame);
          }
          setMessages((prev) =>
            frame.messages.length !== prev.length ? frame.messages : prev,
          );
          if (frame.remoteCursor !== undefined) {
            setRemoteCursor((prev) => {
              const next = frame.remoteCursor ?? null;
              return sameRemoteCursor(prev, next) ? prev : next;
            });
          }
          // VSync-aligned frame pacing: sync active motion frames to `requestAnimationFrame`
          // instead of coarse `setTimeout` sleeps so Rust's UDP socket stays polled continuously
          // for Opus audio, selective NACKs, and instant input dispatch.
          const cycleElapsedMs = performance.now() - cycleStart;
          const budgetMs = drewSomething
            ? 1000 / Math.max(15, frame.telemetry.targetFps || 60)
            : 12;
          const remainMs = budgetMs - cycleElapsedMs;
          if (drewSomething) {
            if (remainMs > 2) {
              await new Promise<void>((r) => window.requestAnimationFrame(() => r()));
            }
          } else if (remainMs > 1.5) {
            await new Promise((r) => window.setTimeout(r, Math.round(remainMs)));
          } else {
            await new Promise((r) => window.setTimeout(r, 4));
          }
        } catch (err) {
          if (!active) return;
          consecutiveErrors += 1;
          const msg = err instanceof Error ? err.message : String(err);
          if (msg.startsWith('SESSION_CLOSED:') || msg.includes('session not found')) {
            // Remote host ended the session (or it timed out): stop polling instead of
            // spinning forever on keyframe requests.
            setSessionEnded(
              msg.startsWith('SESSION_CLOSED:') ? msg.slice('SESSION_CLOSED:'.length) : t('session.ended'),
            );
            return;
          }
          if (consecutiveErrors >= 2) {
            setFrameError(msg);
          }
          if (consecutiveErrors === 2 || consecutiveErrors % 4 === 0) {
            await api.requestSessionKeyframe(sessionId).catch(() => {});
          }
          const backoffMs = Math.min(800, 150 * consecutiveErrors);
          await new Promise((r) => window.setTimeout(r, backoffMs));
        }
      }
    };
    void pump();
    return () => {
      active = false;
      if (pendingMoveTimerRef.current !== null) {
        window.clearTimeout(pendingMoveTimerRef.current);
        pendingMoveTimerRef.current = null;
      }
      if (attachedWgpu) {
        void api.detachSessionWgpu(sessionId).catch(() => {});
      }
      delete document.documentElement.dataset.wgpuSession;
      renderer?.dispose();
      renderer = null;
      glRendererRef.current = null;
    };
  }, [sessionId]);

  useEffect(() => {
    chatLogRef.current?.scrollTo({ top: chatLogRef.current.scrollHeight });
  }, [messages]);

  const applyResolution = async (next: ResolutionPreset) => {
    setResPreset(next);
    let targetW = 0;
    let targetH = 0;
    if (next === 'native') {
      targetW = 0;
      targetH = 0;
    } else if (next === 'window') {
      const rect = stageRef.current?.getBoundingClientRect();
      const scale = window.devicePixelRatio || 1;
      targetW = Math.max(640, Math.round((rect?.width ?? 1280) * scale));
      targetH = Math.max(400, Math.round((rect?.height ?? 720) * scale));
    } else {
      const [ws, hs] = next.split('x');
      targetW = Number(ws) || 0;
      targetH = Number(hs) || 0;
    }
    try {
      await api.setSessionResolution(sessionId, targetW, targetH, dpr);
      flashNotice(
        targetW === 0
          ? t('session.notice.resNative')
          : t('session.notice.resRequested', { w: targetW, h: targetH }),
      );
    } catch {
      flashNotice(t('session.notice.resFailed'));
    }
  };

  useEffect(() => {
    if (!autoFitResolution) return;
    let timer: number | null = null;
    const syncToWindow = () => {
      const rect = stageRef.current?.getBoundingClientRect();
      const scale = window.devicePixelRatio || 1;
      const w = Math.max(640, Math.round((rect?.width ?? 1280) * scale));
      const h = Math.max(400, Math.round((rect?.height ?? 720) * scale));
      void api.setSessionResolution(sessionId, w, h, scale);
    };
    const scheduleSync = () => {
      if (timer !== null) window.clearTimeout(timer);
      timer = window.setTimeout(syncToWindow, 500);
    };
    scheduleSync();
    window.addEventListener('resize', scheduleSync);
    return () => {
      if (timer !== null) window.clearTimeout(timer);
      window.removeEventListener('resize', scheduleSync);
    };
  }, [autoFitResolution, sessionId]);

  const applyQuality = async (
    nextPreset: VideoQualityPreset,
    nextFps = customFps,
    nextMbps = customBitrateMbps,
  ) => {
    setQualityPreset(nextPreset);
    const fps = Math.max(15, Math.min(144, Math.round(nextFps)));
    const mbps = Math.max(0.5, Math.min(100, nextMbps));
    setCustomFps(fps);
    setCustomBitrateMbps(mbps);
    try {
      await api.setSessionQuality(
        sessionId,
        nextPreset,
        nextPreset === 'custom' ? fps : undefined,
        nextPreset === 'custom' ? Math.round(mbps * 1000) : undefined,
      );
      flashNotice(t('session.notice.qualitySet', { preset: nextPreset }));
    } catch {
      flashNotice(t('session.notice.qualityFailed'));
    }
  };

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

  const toggleAutoFit = (next: boolean) => {
    setAutoFitResolution(next);
    if (!next) {
      void applyResolution('native');
    } else {
      setResPreset('window');
      flashNotice(t('session.notice.autoFitOn'));
    }
  };

  const toggleViewOnly = (next: boolean) => {
    setViewOnly(next);
    flashNotice(next ? t('session.notice.viewOnlyOn') : t('session.notice.viewOnlyOff'));
  };

  const setWhiteboard = (next: boolean) => {
    setWhiteboardOn(next);
    if (next) return;
    const c = wbCanvasRef.current;
    c?.getContext('2d')?.clearRect(0, 0, c.width, c.height);
    void api.sendSessionWhiteboardStroke({
      sessionId,
      strokeId: wbStrokeIdRef.current++,
      colorRgba: 0xef4444ff,
      widthPx: 3,
      points: [],
      clearAll: true,
    });
  };

  const toggleRecording = () => {
    if (!recording) {
      void api
        .startSessionRecording(sessionId)
        .then((path) => {
          setRecording(true);
          flashNotice(t('session.notice.recStarted', { path }), 6000);
        })
        .catch((err) => flashNotice(String(err), 6000));
    } else {
      void api
        .stopSessionRecording(sessionId)
        .then((saved) => {
          setRecording(false);
          flashNotice(
            saved ? t('session.notice.recSaved', { path: saved }) : t('session.notice.recStopped'),
            8000,
          );
        })
        .catch((err) => {
          setRecording(false);
          flashNotice(String(err), 6000);
        });
    }
  };

  const togglePrivacy = async () => {
    setPrivacyOn(await api.setSessionPrivacy(sessionId, !privacyOn));
  };

  const toggleAudioMute = async () => {
    const next = await api.setSessionAudioMuted(sessionId, !audioMuted);
    setAudioMuted(next);
    flashNotice(next ? t('session.notice.audioMuted') : t('session.notice.audioOn'));
  };

  const showFloatingHud = () => {
    if (hudHideTimerRef.current !== null) {
      window.clearTimeout(hudHideTimerRef.current);
      hudHideTimerRef.current = null;
    }
    setHudHover(true);
  };

  const scheduleHideFloatingHud = () => {
    if (hudPinned) return;
    if (hudHideTimerRef.current !== null) {
      window.clearTimeout(hudHideTimerRef.current);
    }
    hudHideTimerRef.current = window.setTimeout(() => {
      hudHideTimerRef.current = null;
      // Keep the floating bar up while the pointer is on it or one of its menus is open.
      if (hudPointerInsideRef.current || openMenuRef.current !== null) return;
      setHudHover(false);
    }, 600);
  };

  useEffect(() => {
    if (fullscreen && openMenu === null) scheduleHideFloatingHud();
  }, [openMenu]);

  const toggleFullscreen = async () => {
    const next = !fullscreen;
    try {
      await api.setWindowFullscreen(next);
      setFullscreen(next);
      setHudHover(false);
    } catch {
      try {
        await getCurrentWindow().setFullscreen(next);
        setFullscreen(next);
        setHudHover(false);
      } catch {
        if (next) {
          await document.documentElement.requestFullscreen?.().catch(() => {});
        } else {
          await document.exitFullscreen?.().catch(() => {});
        }
        setFullscreen(next);
      }
    }
  };

  useEffect(() => {
    const onGlobalKey = (e: KeyboardEvent) => {
      if (e.key === 'F11' || (e.ctrlKey && e.altKey && e.key.toLowerCase() === 'f')) {
        e.preventDefault();
        void toggleFullscreen();
      }
    };
    window.addEventListener('keydown', onGlobalKey);
    return () => window.removeEventListener('keydown', onGlobalKey);
  }, [fullscreen]);

  const handleRefreshFrame = async () => {
    await api.requestSessionKeyframe(sessionId).catch(() => {});
    flashNotice(t('session.notice.keyframe'));
  };

  const sendCombo = async (scancodes: number[], label: string) => {
    for (const sc of scancodes) {
      await api.sendSessionKey(sessionId, { scancode: sc, keysym: null, text: null, pressed: true });
    }
    for (const sc of [...scancodes].reverse()) {
      await api.sendSessionKey(sessionId, { scancode: sc, keysym: null, text: null, pressed: false });
    }
    flashNotice(t('session.notice.sent', { label }));
  };

  const syncClipboard = async () => {
    try {
      const files = await api.readLocalClipboardFiles().catch(() => [] as string[]);
      if (files.length > 0) {
        await sendLocalFiles(files, { paste: false });
        return;
      }
      const text = await navigator.clipboard.readText();
      if (!text) {
        flashNotice(t('session.notice.clipboardEmpty'));
        return;
      }
      await api.sendSessionClipboard(sessionId, text);
      flashNotice(t('session.notice.clipboardSynced', { count: text.length }));
    } catch {
      flashNotice(t('session.notice.clipboardFailed'));
    }
  };

  const takeScreenshot = async () => {
    if (wgpuBackend) {
      try {
        const pngBytes = await api.captureSessionScreenshotPng(sessionId);
        const blob = new Blob([pngBytes.buffer as ArrayBuffer], { type: 'image/png' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `omnidesk-${targetId}-${Date.now()}.png`;
        a.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 2000);
        flashNotice(t('session.notice.shotSavedGpu'));
        return;
      } catch {
        flashNotice(t('session.notice.shotNoFrame'));
        return;
      }
    }
    const png = glRendererRef.current?.snapshotPng() ?? canvasRef.current?.toDataURL('image/png');
    if (!png) return;
    const a = document.createElement('a');
    a.href = png;
    a.download = `omnidesk-${targetId}-${Date.now()}.png`;
    a.click();
    flashNotice(t('session.notice.shotSaved'));
  };

  const submitChat = async () => {
    if (!chatInput.trim()) return;
    setMessages(await api.sendSessionChat(sessionId, chatInput.trim()));
    setChatInput('');
  };

  const forwardKey = (e: React.KeyboardEvent<HTMLElement>, pressed: boolean) => {
    if (
      (e.key === 'F11' || (e.ctrlKey && e.altKey && e.key.toLowerCase() === 'f')) &&
      pressed
    ) {
      e.preventDefault();
      void toggleFullscreen();
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    const scancode = DOM_CODE_TO_SCANCODE[e.code] ?? 0;
    const keysym = e.keyCode > 0 ? e.keyCode : null;
    // Ctrl+V with files copied locally pastes those files on the remote side; with anything else
    // it is an ordinary key press, after local text copied a moment ago (before the session's
    // own clipboard check) is sent. The V key events wait for that so they stay in order.
    if (e.code === 'KeyV' && (e.ctrlKey || e.metaKey) && !e.altKey) {
      if (pressed) {
        if (e.repeat) return;
        pasteKeyRef.current = (async () => {
          const paths = await api.readLocalClipboardFiles().catch(() => [] as string[]);
          if (paths.length > 0) {
            void sendLocalFilesRef.current(paths, { paste: true });
            return true;
          }
          if (await api.syncSessionClipboard(sessionId).catch(() => false)) {
            // The text and the key travel apart (a reliable stream and datagrams): let the text
            // land on the remote clipboard first.
            await new Promise((resolve) => window.setTimeout(resolve, CLIPBOARD_SETTLE_MS));
          }
          void api.sendSessionKey(sessionId, { scancode, keysym, text: null, pressed: true });
          return false;
        })();
      } else {
        const pending = pasteKeyRef.current ?? Promise.resolve(false);
        pasteKeyRef.current = null;
        void pending.then((swallowed) => {
          if (!swallowed) {
            void api.sendSessionKey(sessionId, { scancode, keysym, text: null, pressed: false });
          }
        });
      }
      return;
    }
    const text = pressed && e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey ? e.key : null;
    void api.sendSessionKey(sessionId, { scancode, keysym, text, pressed });
  };

  const quality = !telemetry
    ? 'muted'
    : telemetry.rttMs < 60
      ? 'ok'
      : telemetry.rttMs < 180
        ? 'warn'
        : 'danger';

  const hudShown = !fullscreen || hudPinned || hudHover || openMenu !== null;
  const pingMs = telemetry ? Math.round(netRttMs ?? telemetry.rttMs) : null;
  const dprLabel = dpr.toFixed(dpr % 1 === 0 ? 0 : 2);
  const linkLabel = link
    ? `${t(`session.tb.${LINK_LABEL_KEY[link.kind]}`)} · ${link.transport}`
    : '—';
  const linkShort =
    link?.kind === 'lan'
      ? t('session.tb.shortLan')
      : link?.kind === 'direct' || link?.kind === 'rdp'
        ? t('session.tb.shortDirect')
        : link?.kind === 'relay'
          ? t('session.tb.shortRelay')
          : null;
  const placeholderCapture = displays.some(
    (d) => d.name === 'Primary Virtual Display' || d.name === 'Virtual Display',
  );
  const cursorImgRef = useRef<HTMLImageElement>(null);
  const remoteCursorRef = useRef(remoteCursor);
  remoteCursorRef.current = remoteCursor;
  const frameWidthRef = useRef(0);
  frameWidthRef.current = telemetry?.width ?? 0;
  /** Last pointer position over the viewport, or null once it has left. */
  const lastPointerRef = useRef<{ x: number; y: number } | null>(null);
  // A new cursor picture has its own size and hotspot: place it now, not at the next move.
  useEffect(() => {
    const p = lastPointerRef.current;
    const vp = viewportRef.current;
    if (!p || !vp) return;
    placeLocalCursor(
      cursorImgRef.current,
      remoteCursor,
      p.x,
      p.y,
      vp.getBoundingClientRect(),
      frameWidthRef.current,
    );
  }, [remoteCursor, telemetry?.width]);
  const localCursor =
    remoteCursor?.visible === false || (remoteCursor?.visible && remoteCursor.pngDataUrl)
      ? 'none'
      : undefined;

  return (
    <div
      className={[
        'session',
        standalone ? 'standalone' : '',
        fullscreen ? 'is-fullscreen' : '',
        wgpuBackend ? 'wgpu-active' : '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {fullscreen && !hudShown && (
        <div
          className="fs-edge-trigger"
          onMouseEnter={showFloatingHud}
          onClick={showFloatingHud}
          title={t('session.hud.edgeHint')}
        >
          <span className="fs-handle-pill" />
        </div>
      )}
      <div
        className={`hud${fullscreen ? ' fs-floating' : ''}${hudShown ? ' visible' : ' hidden'}`}
        role="toolbar"
        aria-label={t('session.toolbar')}
        onMouseEnter={
          fullscreen
            ? () => {
                hudPointerInsideRef.current = true;
                showFloatingHud();
              }
            : undefined
        }
        onMouseLeave={
          fullscreen
            ? () => {
                hudPointerInsideRef.current = false;
                scheduleHideFloatingHud();
              }
            : undefined
        }
      >
        <div className="hud-left">
          <HudMenu
            {...menuProps('conn')}
            className="hud-peer"
            title={t('session.tb.connection')}
            width={300}
            trigger={
              <>
                <Icon name="monitor" />
                <b>{formatDeviceId(targetId)}</b>
                <span className="hud-lock" title={t('session.encrypted')}>
                  <Icon name="lock" />
                </span>
                {linkShort && (
                  <span
                    className={`hud-link${link?.kind === 'relay' ? ' relay' : ''}`}
                    title={linkLabel}
                  >
                    {linkShort}
                  </span>
                )}
                <SignalBars tone={quality} />
                <span className="num hud-ping">{pingMs !== null ? `${pingMs} ms` : '—'}</span>
                <Icon name="chevronDown" className="hud-chev" />
              </>
            }
          >
            <MenuSection title={t('session.tb.connection')}>
              <MenuInfo
                rows={[
                  [t('session.tb.device'), formatDeviceId(targetId)],
                  [t('session.tb.linkType'), linkLabel],
                  ...(link?.endpoint
                    ? [
                        [
                          t(
                            link.kind === 'relay'
                              ? 'session.tb.relayServer'
                              : 'session.tb.peerAddress',
                          ),
                          link.endpoint,
                        ] as [string, string],
                      ]
                    : []),
                  [t('session.tb.encryption'), t('session.tb.e2e')],
                  [t('session.tb.renderer'), wgpuBackend ?? 'WebGL2'],
                  [t('session.codec'), telemetry ? telemetry.codec.toUpperCase() : '—'],
                  [
                    t('session.hud.resolution'),
                    telemetry ? `${telemetry.width} × ${telemetry.height}` : '—',
                  ],
                  [t('session.tb.latency'), pingMs !== null ? `${pingMs} ms` : '—'],
                  [t('session.tb.frameTime'), frameMs !== null ? `${frameMs.toFixed(0)} ms` : '—'],
                  [t('session.tb.localScale'), `${dprLabel}x`],
                ]}
              />
            </MenuSection>
          </HudMenu>
          {recording && (
            <span className="hud-tag rec" title={t('session.hud.recordTitle')}>
              <i />
              REC
            </span>
          )}
          {viewOnly && <span className="hud-tag">{t('session.hud.viewOnlyOn')}</span>}
          {whiteboardOn && <span className="hud-tag">{t('session.hud.whiteboard')}</span>}
          {placeholderCapture && (
            <span className="hud-tag warn" title={t('session.hud.noCapture')}>
              {t('session.hud.noCapture')}
            </span>
          )}
          {hudNotice && (
            <span className="hud-notice" role="status" title={hudNotice}>
              {hudNotice}
            </span>
          )}
        </div>

        <div className="hud-right">
          {(displays.length > 1 || osSessions.length > 0) && (
            <HudMenu
              {...menuProps('display')}
              icon="monitor"
              label={
                displays.length > 1
                  ? t('session.tb.displayShort', {
                      index: Math.max(0, displays.findIndex((d) => String(d.id) === selectedDisplay)) + 1,
                    })
                  : t('session.os.label')
              }
              title={t('session.display')}
              width={300}
            >
              {displays.length > 1 && (
                <MenuSection title={t('session.display')}>
                  <MenuRadio<string>
                    value={selectedDisplay}
                    onChange={switchDisplay}
                    options={displays.map((d, idx): [string, string] => [
                      String(d.id),
                      t('session.displayItem', { index: idx + 1, w: d.width, h: d.height }),
                    ])}
                  />
                </MenuSection>
              )}
              {osSessions.length > 0 && (
                <MenuSection title={t('session.os.label')}>
                  <MenuRadio<string>
                    value={
                      chosenOs ??
                      String(osSessions.find((s) => s.isCurrent)?.sessionId ?? osSessions[0].sessionId)
                    }
                    onChange={(v) => {
                      setChosenOs(v);
                      void api.selectWindowsSession(sessionId, Number(v));
                    }}
                    options={osSessions.map((s): [string, string] => [
                      String(s.sessionId),
                      osSessionLabel(s),
                    ])}
                  />
                </MenuSection>
              )}
            </HudMenu>
          )}

          <HudMenu
            {...menuProps('view')}
            icon="layout"
            label={t('session.tb.view')}
            title={t('session.tb.viewTitle')}
            active={autoFitResolution}
            width={280}
          >
            <MenuSection title={t('session.hud.scale')}>
              <MenuRadio<ScaleMode>
                value={scaleMode}
                onChange={setScaleMode}
                options={[
                  ['hidpi', t('session.hud.scaleHidpi', { x: dprLabel })],
                  ['fit', t('session.hud.scaleFit')],
                  ['75', t('session.hud.scalePct', { pct: 75 })],
                  ['100', t('session.hud.scale100')],
                  ['125', t('session.hud.scalePct', { pct: 125 })],
                  ['150', t('session.hud.scalePct', { pct: 150 })],
                  ['200', t('session.hud.scalePct', { pct: 200 })],
                ]}
              />
            </MenuSection>
            <MenuSection title={t('session.hud.resolution')}>
              <MenuToggle
                label={t('session.hud.autoFit')}
                desc={t('session.hud.autoFitTitle')}
                checked={autoFitResolution}
                onChange={toggleAutoFit}
              />
              <MenuRadio<ResolutionPreset>
                value={resPreset}
                onChange={(v) => {
                  if (autoFitResolution && v !== 'window') setAutoFitResolution(false);
                  void applyResolution(v);
                }}
                options={[
                  ['native', t('session.hud.resNative')],
                  ['window', t('session.hud.resWindow')],
                  ['3840x2160', '3840 × 2160 (4K)'],
                  ['2560x1440', '2560 × 1440 (2K)'],
                  ['1920x1080', '1920 × 1080 (1080P)'],
                  ['1600x900', '1600 × 900'],
                  ['1440x900', '1440 × 900'],
                  ['1280x720', '1280 × 720 (720P)'],
                  ['1024x768', '1024 × 768'],
                ]}
              />
            </MenuSection>
          </HudMenu>

          <HudMenu
            {...menuProps('quality')}
            icon="gauge"
            label={t('session.tb.quality')}
            title={t('session.tb.qualityTitle')}
            width={280}
          >
            <MenuSection title={t('session.hud.preset')}>
              <MenuRadio<VideoQualityPreset>
                value={qualityPreset}
                onChange={(v) => void applyQuality(v)}
                options={[
                  ['balanced', t('session.hud.presetBalanced')],
                  ['ultra', t('session.hud.presetUltra')],
                  ['low_latency', t('session.hud.presetLowLatency')],
                  ['custom', t('session.hud.presetCustom')],
                ]}
              />
              {qualityPreset === 'custom' && (
                <div className="hud-inline">
                  <label>
                    <span>FPS</span>
                    <input
                      className="inp"
                      type="number"
                      min={15}
                      max={144}
                      step={5}
                      value={customFps}
                      onChange={(e) => {
                        const v = Number(e.target.value) || 60;
                        void applyQuality('custom', v, customBitrateMbps);
                      }}
                    />
                  </label>
                  <label>
                    <span>Mbps</span>
                    <input
                      className="inp"
                      type="number"
                      min={0.5}
                      max={100}
                      step={0.5}
                      value={customBitrateMbps}
                      onChange={(e) => {
                        const v = Number(e.target.value) || 12;
                        void applyQuality('custom', customFps, v);
                      }}
                    />
                  </label>
                </div>
              )}
            </MenuSection>
            {codecOptions.length > 0 && (
              <MenuSection title={t('session.codec')}>
                <MenuRadio<CodecFormat>
                  value={codec}
                  onChange={(v) => {
                    applyMedia(v, chroma, kbMode);
                    flashNotice(t('session.notice.codecSet', { codec: v.toUpperCase() }));
                  }}
                  options={codecOptions.map((c): [CodecFormat, string] => [
                    c,
                    c === 'h264' && h264Software
                      ? t('session.codecSoftware', { codec: CODEC_LABELS[c] })
                      : CODEC_LABELS[c],
                  ])}
                />
              </MenuSection>
            )}
            <MenuSection title={t('session.tb.chroma')}>
              <MenuRadio<ChromaSubsampling>
                value={chroma}
                onChange={(v) => applyMedia(codec, v, kbMode)}
                options={[
                  ['yuv420', t('session.chroma420')],
                  ['yuv444', t('session.chroma444')],
                ]}
              />
            </MenuSection>
          </HudMenu>

          <HudMenu
            {...menuProps('input')}
            icon="keyboard"
            label={t('session.tb.input')}
            title={t('session.tb.inputTitle')}
            active={viewOnly}
            width={290}
          >
            <MenuSection>
              <MenuAction
                icon="keyboard"
                label="Ctrl + Alt + Del"
                desc={t('session.hud.cad')}
                onClick={() => {
                  setOpenMenu(null);
                  void sendCombo([0x1d, 0x38, 0xe053], 'Ctrl+Alt+Del');
                }}
              />
              <MenuAction
                icon="clipboard"
                label={t('session.tb.clipboard')}
                desc={t('session.hud.clipboard')}
                onClick={() => {
                  setOpenMenu(null);
                  void syncClipboard();
                }}
              />
              <MenuToggle
                icon="eye"
                label={t('session.hud.viewOnly')}
                desc={t('session.hud.viewOnlyTitle')}
                checked={viewOnly}
                onChange={toggleViewOnly}
              />
            </MenuSection>
            <MenuSection title={t('session.keyboard')}>
              <MenuRadio<KeyboardMode>
                value={kbMode}
                onChange={(v) => applyMedia(codec, chroma, v)}
                options={[
                  ['auto', t('session.tb.kbAuto')],
                  ['map', t('session.tb.kbMap')],
                  ['translate', t('session.tb.kbTranslate')],
                ]}
              />
            </MenuSection>
          </HudMenu>

          <HudMenu
            {...menuProps('tools')}
            icon="grid"
            label={t('session.tb.tools')}
            title={t('session.tb.toolsTitle')}
            active={recording || whiteboardOn || privacyOn}
            align="end"
            width={300}
          >
            <MenuSection>
              <MenuAction
                icon="camera"
                label={t('session.tb.screenshot')}
                desc={t('session.hud.screenshot')}
                onClick={() => {
                  setOpenMenu(null);
                  void takeScreenshot();
                }}
              />
              <MenuAction
                icon="refresh"
                label={t('session.tb.keyframe')}
                desc={t('session.hud.keyframe')}
                onClick={() => {
                  setOpenMenu(null);
                  void handleRefreshFrame();
                }}
              />
            </MenuSection>
            <MenuSection>
              <MenuToggle
                icon="record"
                label={t('session.hud.record')}
                desc={t('session.hud.recordTitle')}
                checked={recording}
                onChange={() => toggleRecording()}
                tone="danger"
              />
              <MenuToggle
                icon="pencil"
                label={t('session.hud.whiteboard')}
                desc={t('session.hud.whiteboardTitle')}
                checked={whiteboardOn}
                onChange={setWhiteboard}
              />
              <MenuToggle
                icon="eyeOff"
                label={t('session.tb.privacy')}
                desc={t('session.tb.privacyDesc')}
                checked={privacyOn}
                onChange={() => void togglePrivacy()}
              />
            </MenuSection>
          </HudMenu>

          <span className="hud-div" aria-hidden="true" />

          <HudIconButton
            icon={audioMuted ? 'volumeOff' : 'volume'}
            title={audioMuted ? t('session.hud.unmuteTitle') : t('session.hud.muteTitle')}
            pressed={audioMuted}
            onClick={() => void toggleAudioMute()}
          />
          <HudIconButton
            icon="chat"
            title={t('session.chat')}
            pressed={chatOpen}
            onClick={() => setChatOpen((v) => !v)}
          />
          <HudIconButton
            icon="folderOpen"
            title={t('session.hud.openTransfer')}
            onClick={() => void api.openTransferWindow(sessionId, targetId)}
          />
          <HudIconButton
            icon="terminal"
            title={t('session.hud.openTerminal')}
            onClick={() => void api.openSshWindow(targetId, undefined, sessionId)}
          />

          <span className="hud-div" aria-hidden="true" />

          {fullscreen && (
            <HudIconButton
              icon="pin"
              title={hudPinned ? t('session.hud.unpinTitle') : t('session.hud.pinTitle')}
              pressed={hudPinned}
              onClick={() => setHudPinned((v) => !v)}
            />
          )}
          <HudIconButton
            icon={fullscreen ? 'minimize' : 'maximize'}
            title={fullscreen ? t('session.hud.exitFsTitle') : t('session.hud.enterFsTitle')}
            pressed={fullscreen}
            onClick={() => void toggleFullscreen()}
          />
          <button
            type="button"
            className="hud-btn hud-disconnect"
            onClick={onClose}
            title={t('session.disconnect')}
            aria-label={t('session.disconnect')}
          >
            <Icon name="power" />
            <span className="hud-btn-lbl">{t('session.disconnect')}</span>
          </button>
        </div>
      </div>

      {osSessionDetail && !osSessionOk && (
        <div
          role="status"
          style={{
            margin: '0 16px 8px',
            padding: '8px 12px',
            borderRadius: 8,
            background: 'color-mix(in srgb, #c47b00 18%, transparent)',
            fontSize: 13,
            lineHeight: 1.45,
          }}
        >
          {osSessionDetail}
        </div>
      )}

      <div className="stage">
        <div
          ref={stageRef}
          className={`stage-canvas ${scaleMode === 'fit' ? 'fit' : scaleMode === 'hidpi' ? 'hidpi' : 'zoom'}`}
        >
          <div
            id="remote-viewport"
            ref={viewportRef}
            className={`remote-viewport${wgpuBackend ? ' is-wgpu' : ''}${localCursor === 'none' ? ' hide-system-cursor' : ''}`}
            tabIndex={0}
            role="application"
            style={(() => {
              const fw = telemetry?.width ?? 1280;
              const fh = telemetry?.height ?? 720;
              const sw = Math.max(100, stageSize.w);
              const sh = Math.max(100, stageSize.h);
              const cursor = localCursor;
              if (scaleMode === 'fit') {
                const factor = Math.min(sw / fw, sh / fh);
                return {
                  width: `${Math.max(1, Math.round(fw * factor))}px`,
                  height: `${Math.max(1, Math.round(fh * factor))}px`,
                  cursor,
                };
              }
              // Unrounded CSS sizes: at 125 % / 150 % display scaling, rounding to whole CSS
              // pixels made a 1:1 view a pixel or two off the remote size, which then had to be
              // resampled.
              if (scaleMode === 'hidpi') {
                const lw = fw / dpr;
                const lh = fh / dpr;
                const factor = Math.min(1, sw / lw, sh / lh);
                return {
                  width: `${Math.max(1, lw * factor)}px`,
                  height: `${Math.max(1, lh * factor)}px`,
                  cursor,
                };
              }
              const pct = Number(scaleMode) / 100;
              return {
                width: `${Math.max(1, (fw * pct) / dpr)}px`,
                height: `${Math.max(1, (fh * pct) / dpr)}px`,
                maxWidth: 'none',
                maxHeight: 'none',
                cursor,
              };
            })()}
            aria-label={t('session.screen', { id: formatDeviceId(targetId) })}
            onContextMenu={(e) => e.preventDefault()}
            onPointerMove={(e) => {
              lastPointerRef.current = { x: e.clientX, y: e.clientY };
              placeLocalCursor(
                cursorImgRef.current,
                remoteCursorRef.current,
                e.clientX,
                e.clientY,
                e.currentTarget.getBoundingClientRect(),
                frameWidthRef.current,
              );
              if (whiteboardOn) {
                if (!wbDrawingRef.current) return;
                const rect = e.currentTarget.getBoundingClientRect();
                const nx = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
                const ny = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
                const pts = wbStrokePtsRef.current;
                pts.push([nx, ny]);
                const c = wbCanvasRef.current;
                const ctx = c?.getContext('2d');
                if (c && ctx && pts.length >= 2) {
                  const prev = pts[pts.length - 2]!;
                  ctx.strokeStyle = '#ef4444';
                  ctx.lineWidth = 3;
                  ctx.lineCap = 'round';
                  ctx.beginPath();
                  ctx.moveTo(prev[0] * c.width, prev[1] * c.height);
                  ctx.lineTo(nx * c.width, ny * c.height);
                  ctx.stroke();
                }
                return;
              }
              if (viewOnly) return;
              const rect = e.currentTarget.getBoundingClientRect();
              const { w, h } = remoteDimRef.current;
              const x = Math.round(((e.clientX - rect.left) / Math.max(1, rect.width)) * w);
              const y = Math.round(((e.clientY - rect.top) / Math.max(1, rect.height)) * h);
              const prev = lastSentCoordsRef.current;
              if (prev && prev.x === x && prev.y === y) return;
              const now = performance.now();
              const elapsed = now - lastMoveSentRef.current;
              if (elapsed >= 8) {
                if (pendingMoveTimerRef.current !== null) {
                  window.clearTimeout(pendingMoveTimerRef.current);
                  pendingMoveTimerRef.current = null;
                }
                lastMoveSentRef.current = now;
                lastSentCoordsRef.current = { x, y };
                void api.sendSessionPointer(sessionId, x, y);
              } else {
                if (pendingMoveTimerRef.current !== null) {
                  window.clearTimeout(pendingMoveTimerRef.current);
                }
                pendingMoveTimerRef.current = window.setTimeout(() => {
                  pendingMoveTimerRef.current = null;
                  lastMoveSentRef.current = performance.now();
                  lastSentCoordsRef.current = { x, y };
                  void api.sendSessionPointer(sessionId, x, y);
                }, Math.max(1, Math.round(8 - elapsed)));
              }
            }}
            onPointerLeave={() => {
              lastPointerRef.current = null;
              if (cursorImgRef.current) cursorImgRef.current.style.display = 'none';
            }}
            onPointerDown={(e) => {
              e.currentTarget.focus();
              if (whiteboardOn) {
                const rect = e.currentTarget.getBoundingClientRect();
                const c = wbCanvasRef.current;
                if (c && (c.width !== Math.round(rect.width) || c.height !== Math.round(rect.height))) {
                  c.width = Math.max(1, Math.round(rect.width));
                  c.height = Math.max(1, Math.round(rect.height));
                }
                const nx = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
                const ny = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
                wbDrawingRef.current = true;
                wbStrokePtsRef.current = [[nx, ny]];
                return;
              }
              if (viewOnly) return;
              const btn = mapDomButton(e.button);
              if (btn) {
                if (pendingMoveTimerRef.current !== null) {
                  window.clearTimeout(pendingMoveTimerRef.current);
                  pendingMoveTimerRef.current = null;
                }
                const rect = e.currentTarget.getBoundingClientRect();
                const { w, h } = remoteDimRef.current;
                const x = Math.round(((e.clientX - rect.left) / Math.max(1, rect.width)) * w);
                const y = Math.round(((e.clientY - rect.top) / Math.max(1, rect.height)) * h);
                const prev = lastSentCoordsRef.current;
                if (!prev || prev.x !== x || prev.y !== y) {
                  lastMoveSentRef.current = performance.now();
                  lastSentCoordsRef.current = { x, y };
                  void api.sendSessionPointer(sessionId, x, y);
                }
                void api.sendSessionButton(sessionId, btn, true);
              }
            }}
            onPointerUp={(e) => {
              if (whiteboardOn) {
                if (wbDrawingRef.current && wbStrokePtsRef.current.length > 0) {
                  void api.sendSessionWhiteboardStroke({
                    sessionId,
                    strokeId: wbStrokeIdRef.current++,
                    colorRgba: 0xef4444ff,
                    widthPx: 3,
                    points: wbStrokePtsRef.current,
                    clearAll: false,
                  });
                }
                wbDrawingRef.current = false;
                wbStrokePtsRef.current = [];
                return;
              }
              if (viewOnly) return;
              const btn = mapDomButton(e.button);
              if (btn) {
                if (pendingMoveTimerRef.current !== null) {
                  window.clearTimeout(pendingMoveTimerRef.current);
                  pendingMoveTimerRef.current = null;
                }
                const rect = e.currentTarget.getBoundingClientRect();
                const { w, h } = remoteDimRef.current;
                const x = Math.round(((e.clientX - rect.left) / Math.max(1, rect.width)) * w);
                const y = Math.round(((e.clientY - rect.top) / Math.max(1, rect.height)) * h);
                const prev = lastSentCoordsRef.current;
                if (!prev || prev.x !== x || prev.y !== y) {
                  lastMoveSentRef.current = performance.now();
                  lastSentCoordsRef.current = { x, y };
                  void api.sendSessionPointer(sessionId, x, y);
                }
                void api.sendSessionButton(sessionId, btn, false);
              }
            }}
            onWheel={(e) => {
              if (viewOnly || whiteboardOn) return;
              const now = performance.now();
              const page = e.currentTarget.getBoundingClientRect();
              const dx = wheelXRef.current.push(e.deltaX, e.deltaMode, now, page.width);
              const dy = wheelYRef.current.push(e.deltaY, e.deltaMode, now, page.height);
              if (dx !== 0 || dy !== 0) {
                void api.sendSessionWheel(sessionId, dx, dy);
              }
            }}
            onKeyDown={(e) => {
              if (!viewOnly) forwardKey(e, true);
            }}
            onKeyUp={(e) => {
              if (!viewOnly) forwardKey(e, false);
            }}
          >
            {fileDragOver && (
              <div className="file-drop-hint" aria-hidden="true">
                <Icon name="copy" />
                <span>{t('session.files.dropHint')}</span>
              </div>
            )}
            {pasteJob && (
              <div
                className={`paste-job ${pasteJob.phase}`}
                role="status"
                aria-live="polite"
                onPointerDown={(e) => e.stopPropagation()}
                onPointerUp={(e) => e.stopPropagation()}
              >
                <Icon
                  name={
                    pasteJob.phase === 'failed'
                      ? 'alert'
                      : pasteJob.phase === 'done'
                        ? 'checkCircle'
                        : 'upload'
                  }
                />
                <div className="paste-job-main">
                  <span className="paste-job-title">
                    {pasteJob.phase === 'failed'
                      ? pasteJob.message
                      : pasteJob.phase === 'done'
                        ? t(pasteJob.paste ? 'session.files.pasted' : 'session.files.onClipboard', {
                            count: pasteJob.files,
                          })
                        : t('session.files.sending', { count: pasteJob.files })}
                  </span>
                  {(pasteJob.phase === 'preparing' || pasteJob.phase === 'sending') && (
                    <>
                      <ProgressBar
                        value={
                          pasteJob.bytesTotal > 0 ? pasteJob.bytesDone / pasteJob.bytesTotal : 0
                        }
                        indeterminate={pasteJob.phase === 'preparing'}
                      />
                      <span className="paste-job-meta num">
                        {formatBytes(pasteJob.bytesDone)} / {formatBytes(pasteJob.bytesTotal)}
                        {pasteJob.bytesTotal > 0 &&
                          ` · ${Math.floor((pasteJob.bytesDone / pasteJob.bytesTotal) * 100)}%`}
                      </span>
                    </>
                  )}
                </div>
                {pasteJob.phase === 'sending' || pasteJob.phase === 'preparing' ? (
                  <button
                    type="button"
                    className="iconbtn sm"
                    title={t('transfers.queue.cancel')}
                    aria-label={t('transfers.queue.cancel')}
                    onClick={cancelPasteJob}
                  >
                    <Icon name="stop" />
                  </button>
                ) : (
                  <button
                    type="button"
                    className="iconbtn sm"
                    title={t('common.close')}
                    aria-label={t('common.close')}
                    onClick={() => setPasteJob(null)}
                  >
                    <Icon name="x" />
                  </button>
                )}
              </div>
            )}
            <img
              ref={cursorImgRef}
              className="local-cursor"
              alt=""
              draggable={false}
              src={remoteCursor?.visible ? (remoteCursor.pngDataUrl ?? undefined) : undefined}
            />
            {!wgpuBackend && (
              <canvas
                ref={canvasRef}
                style={{ width: '100%', height: '100%', display: 'block' }}
              />
            )}
            {(!hasFrame || sessionEnded) && (
              <div className="remote-viewport-status" role="status" aria-live="polite">
                <div className="remote-viewport-status-card">
                  <strong>
                    {sessionEnded
                      ? t('session.status.ended')
                      : frameError
                        ? t('session.status.waiting')
                        : t('session.status.syncing')}
                  </strong>
                  <span>
                    {sessionEnded
                      ? sessionEnded
                      : frameError
                        ? frameError
                        : t('session.status.encrypted', { id: formatDeviceId(targetId) })}
                  </span>
                  {sessionEnded ? (
                    <button
                      type="button"
                      className="btn sm primary"
                      onClick={(e) => {
                        e.stopPropagation();
                        onClose();
                      }}
                    >
                      {t('common.close')}
                    </button>
                  ) : (
                    frameError && (
                      <button
                        type="button"
                        className="btn sm primary"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleRefreshFrame();
                        }}
                      >
                        {t('session.status.retryFrame')}
                      </button>
                    )
                  )}
                </div>
              </div>
            )}
            {whiteboardOn && (
              <canvas
                ref={wbCanvasRef}
                style={{
                  position: 'absolute',
                  inset: 0,
                  width: '100%',
                  height: '100%',
                  pointerEvents: 'none',
                  zIndex: 5,
                }}
              />
            )}
          </div>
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
