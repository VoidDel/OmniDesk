import { formatBytes, formatDeviceId } from '@omnidesk/ui-shared';
import { useVirtualizer } from '@tanstack/react-virtual';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import { FileIcon, Icon } from '../../components/Icon';
import { EmptyState, Field, Panel, Pill } from '../../components/layout';
import { SshHostKeyDialog } from '../../components/SshHostKeyDialog';
import { PasswordInput, ProgressBar, Segmented } from '../../components/ui';
import {
  api,
  DRIVES_PATH,
  TRANSFER_CANCELLED,
  type DirectoryEntryInfo,
  type TransferMonitorEntry,
  type TransferSpeed,
  type TransferSpeedStatus,
} from '../../lib/api';
import { parseSshHostKeyError, type SshHostKeyPrompt } from '../../lib/sshHostKey';
import { useApp } from '../../store/app';
import {
  describeLocalPaths,
  isOldHostError,
  joinPath,
  listLocal,
  listRemote,
  newTransferId,
  runPool,
  walkFolder,
} from './transferOps';

type SpeedChoice = 'auto' | 'cap20' | 'unlimited';

const SPEEDS: Record<SpeedChoice, TransferSpeed> = {
  auto: { mode: 'auto' },
  cap20: { mode: 'cap_kbps', kbps: 20_000 },
  unlimited: { mode: 'unlimited' },
};

const ACTIVE_STATUSES = new Set(['preparing', 'running', 'verifying']);

/** Parent of `currentPath`; a Windows drive root goes up to the drive list, `/` has no parent. */
function parentDirOf(currentPath: string): string | null {
  if (!currentPath || currentPath === DRIVES_PATH) return null;
  const normalized = currentPath.replace(/[/\\]+$/, '');
  if (/^[A-Za-z]:$/.test(normalized)) return DRIVES_PATH;
  if (!normalized) return null;
  const slashIdx = Math.max(normalized.lastIndexOf('/'), normalized.lastIndexOf('\\'));
  if (slashIdx < 0) return null;
  if (slashIdx === 0) return '/';
  const parent = normalized.slice(0, slashIdx);
  if (/^[A-Za-z]:$/.test(parent)) return `${parent}\\`;
  return parent;
}

type Side = 'local' | 'remote';

/** Where a dragged item would land: a pane, and a folder row in it when over one. */
interface DropTarget {
  side: Side;
  dir: string | null;
}

/** The pane (and folder row) under a point; panes and folder rows carry `data-xfer-*`. */
function dropTargetAt(x: number, y: number): DropTarget | null {
  const el = document.elementFromPoint(x, y);
  const pane = el?.closest<HTMLElement>('[data-xfer-pane]');
  if (!pane) return null;
  const row = el?.closest<HTMLElement>('[data-xfer-dir]');
  return { side: pane.dataset.xferPane as Side, dir: row?.dataset.xferDir ?? null };
}

function formatEta(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '';
  const s = Math.ceil(seconds);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, '0')}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, '0')}m`;
}

function placeholderEntry(
  transferId: string,
  direction: 'upload' | 'download',
  item: DirectoryEntryInfo,
  sessionId: string,
  peerDeviceId: string,
): TransferMonitorEntry {
  return {
    transferId,
    sessionId,
    peerDeviceId,
    direction,
    fileName: item.name,
    sourcePath: item.path,
    targetPath: '',
    bytesTotal: item.sizeBytes,
    bytesTransferred: 0,
    status: 'preparing',
    startedAtMs: Date.now(),
    rateBps: 0,
  };
}

export function FileTransferView({
  standalone = false,
  sessionId: propSessionId,
  targetId: propTargetId,
}: {
  standalone?: boolean;
  sessionId?: string;
  targetId?: string;
} = {}) {
  const { t } = useTranslation();
  const notify = useApp((s) => s.notify);
  const storeSession = useApp((s) => s.activeSession);
  const setSection = useApp((s) => s.setSection);
  const localScrollRef = useRef<HTMLDivElement>(null);
  const remoteScrollRef = useRef<HTMLDivElement>(null);
  const [discoveredSession, setDiscoveredSession] = useState<{
    sessionId: string;
    targetId: string;
  } | null>(null);
  const [sftpSession, setSftpSession] = useState<{
    sessionId: string;
    targetId: string;
  } | null>(null);
  const [sftpHost, setSftpHost] = useState(() =>
    propTargetId?.startsWith('sftp://')
      ? propTargetId.replace(/^sftp:\/\//i, '').replace(/^.*@/, '').replace(/:\d+$/, '')
      : '',
  );
  const [sftpPort, setSftpPort] = useState(() => {
    const m = propTargetId?.match(/:(\d+)$/);
    return m ? m[1] : '22';
  });
  const [sftpUser, setSftpUser] = useState(() => {
    const cleaned = propTargetId?.replace(/^sftp:\/\//i, '') ?? '';
    const at = cleaned.lastIndexOf('@');
    return at > 0 ? cleaned.slice(0, at) : 'root';
  });
  const [sftpPassword, setSftpPassword] = useState('');
  const [sftpConnecting, setSftpConnecting] = useState(false);
  const [sftpHostKey, setSftpHostKey] = useState<SshHostKeyPrompt | null>(null);

  // Follow only a replacement of this window's exact session, never another open device.
  const [boundSession, setBoundSession] = useState(propSessionId);
  useEffect(() => {
    setBoundSession(propSessionId);
    if (!propSessionId || !propTargetId) return;
    const listener = api.onTransferSessionReplaced((previous, next, target) => {
      if (target === propTargetId) setBoundSession((id) => id === previous ? next : id);
    });
    return () => { void listener.then((off) => off()); };
  }, [propSessionId, propTargetId]);

  // Memoized on the ids: a fresh object every render made `loadRemote` change every render, so
  // the initial-listing effect re-listed the default folder after each render. That overrode
  // every click (drive, folder, up) and flooded the host and the session lock with listings.
  const activeSession = useMemo(
    () =>
      sftpSession ??
      (boundSession && propTargetId
        ? { sessionId: boundSession, targetId: propTargetId }
        : storeSession ?? discoveredSession),
    [sftpSession, boundSession, propTargetId, storeSession, discoveredSession],
  );
  const activeSessionId = activeSession?.sessionId;
  const isSftpMode = Boolean(activeSession?.sessionId.startsWith('ssh-'));

  useEffect(() => {
    if (propSessionId || storeSession) return;
    let alive = true;
    const discover = async () => {
      try {
        const snap = await api.getControlledMonitorSnapshot();
        if (!alive) return;
        const first = snap.controllers[0];
        // Keep the same object while the session is unchanged so polling does not reset browsing.
        setDiscoveredSession((prev) =>
          !first
            ? null
            : prev?.sessionId === first.sessionId && prev.targetId === first.peerDeviceId
              ? prev
              : { sessionId: first.sessionId, targetId: first.peerDeviceId },
        );
      } catch {
        // Ignore
      }
    };
    void discover();
    const timer = window.setInterval(() => void discover(), 2500);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [propSessionId, storeSession]);

  const [localPath, setLocalPath] = useState('');
  const [entries, setEntries] = useState<DirectoryEntryInfo[]>([]);
  const [remotePath, setRemotePath] = useState('');
  const [remoteEntries, setRemoteEntries] = useState<DirectoryEntryInfo[]>([]);
  /** Transfers started from this view, newest first, updated from `transfer-progress` events. */
  const [transfers, setTransfers] = useState<TransferMonitorEntry[]>([]);
  const retryJobs = useRef(new Map<string, {
    peer: string;
    direction: 'upload' | 'download';
    item: DirectoryEntryInfo;
    dir?: string;
    relDir?: string;
  }>());
  const ownIdsRef = useRef(new Set<string>());
  // Listings can resolve out of order (fast clicks, a slow drive); only the latest one may land.
  const localSeqRef = useRef(0);
  const remoteSeqRef = useRef(0);
  const [remoteLoading, setRemoteLoading] = useState(false);
  const [speedStatus, setSpeedStatus] = useState<TransferSpeedStatus>({
    speed: SPEEDS.auto,
    sending: null,
  });
  const choice: SpeedChoice =
    speedStatus.speed.mode === 'cap_kbps' ? 'cap20' : speedStatus.speed.mode;
  /** Selected rows: one pane at a time, Ctrl toggles and Shift extends like a file manager. */
  const [selection, setSelection] = useState<{ side: Side; paths: Set<string> }>({
    side: 'local',
    paths: new Set(),
  });
  const anchorRef = useRef<{ side: Side; index: number } | null>(null);
  /** A row drag in progress (pointer based: the webview's HTML drag and drop is off on Windows). */
  const dragRef = useRef<{
    side: Side;
    items: DirectoryEntryInfo[];
    x: number;
    y: number;
    active: boolean;
  } | null>(null);
  const [dragGhost, setDragGhost] = useState<{ x: number; y: number; label: string } | null>(
    null,
  );
  const [dropTarget, setDropTarget] = useState<DropTarget | null>(null);
  const dropTargetRef = useRef<DropTarget | null>(null);

  const loadLocal = useCallback(
    async (targetPath?: string) => {
      const seq = ++localSeqRef.current;
      try {
        const res = await api.browseLocalDirectory(targetPath);
        if (seq !== localSeqRef.current) return;
        setLocalPath(res.currentPath);
        setEntries(
          [...res.entries].sort(
            (a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name),
          ),
        );
      } catch (err) {
        if (seq !== localSeqRef.current) return;
        notify(t('transfers.toast.failed', { reason: String(err) }), 'error');
      }
    },
    [notify, t],
  );

  const loadRemote = useCallback(
    async (targetPath?: string) => {
      const seq = ++remoteSeqRef.current;
      if (!activeSessionId) {
        setRemotePath('');
        setRemoteEntries([]);
        setRemoteLoading(false);
        return;
      }
      setRemoteLoading(true);
      try {
        const res = await api.listRemoteDirectory(activeSessionId, targetPath);
        if (seq !== remoteSeqRef.current) return;
        setRemotePath(res.currentPath);
        setRemoteEntries(
          [...res.entries].sort(
            (a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name),
          ),
        );
      } catch (err) {
        if (seq !== remoteSeqRef.current) return;
        notify(t('transfers.toast.failed', { reason: String(err) }), 'error');
      } finally {
        if (seq === remoteSeqRef.current) setRemoteLoading(false);
      }
    },
    [activeSessionId, notify, t],
  );

  useEffect(() => {
    void loadLocal();
  }, [loadLocal]);

  // A new listing drops the selection made in the old one.
  useEffect(() => {
    setSelection((cur) => (cur.side === 'local' ? { side: 'local', paths: new Set() } : cur));
  }, [entries]);
  useEffect(() => {
    setSelection((cur) => (cur.side === 'remote' ? { side: 'remote', paths: new Set() } : cur));
  }, [remoteEntries]);

  useEffect(() => {
    void loadRemote();
  }, [loadRemote]);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void api
      .onTransferProgress((entry) => {
        if (!ownIdsRef.current.has(entry.transferId)) return;
        setTransfers((list) =>
          list.map((cur) =>
            // A late event must not revive a transfer the command already settled.
            cur.transferId === entry.transferId &&
            (ACTIVE_STATUSES.has(cur.status) || !ACTIVE_STATUSES.has(entry.status))
              ? entry
              : cur,
          ),
        );
      })
      .then((off) => {
        if (disposed) off();
        else unlisten = off;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  const activeTransfers = useMemo(
    () => transfers.filter((x) => ACTIVE_STATUSES.has(x.status)),
    [transfers],
  );
  const busyPaths = useMemo(
    () => new Set(activeTransfers.map((x) => x.sourcePath)),
    [activeTransfers],
  );
  const hasActive = activeTransfers.length > 0;

  // The choice is kept by the backend, so every window shows the same one.
  useEffect(() => {
    let alive = true;
    const refresh = async () => {
      const status = await api.transferSpeed(activeSessionId);
      if (alive) setSpeedStatus(status);
    };
    void refresh();
    const timer = window.setInterval(() => void refresh(), hasActive ? 1000 : 5000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [activeSessionId, hasActive]);

  const localVirtualizer = useVirtualizer({
    count: entries.length,
    getScrollElement: () => localScrollRef.current,
    estimateSize: () => 36,
    overscan: 8,
  });

  const remoteVirtualizer = useVirtualizer({
    count: remoteEntries.length,
    getScrollElement: () => remoteScrollRef.current,
    estimateSize: () => 36,
    overscan: 8,
  });

  const patchTransfer = (transferId: string, patch: Partial<TransferMonitorEntry>) =>
    setTransfers((list) =>
      list.map((cur) => (cur.transferId === transferId ? { ...cur, ...patch } : cur)),
    );

  /** Runs one send/pull with its own id so several can be in flight and each can be cancelled. */
  const runTransfer = async (
    direction: 'upload' | 'download',
    item: DirectoryEntryInfo,
    dir?: string,
    relDir?: string,
    quiet = false,
  ): Promise<boolean> => {
    if (!activeSession) return false;
    const transferId = newTransferId();
    ownIdsRef.current.add(transferId);
    setTransfers((list) => [
      placeholderEntry(
        transferId,
        direction,
        item,
        activeSession.sessionId,
        activeSession.targetId,
      ),
      ...list,
    ]);
    try {
      if (direction === 'upload') {
        await api.sendFileToRemote(activeSession.sessionId, item.path, dir, transferId, relDir);
      } else {
        await api.pullFileFromRemote(activeSession.sessionId, item.path, dir, transferId);
      }
      patchTransfer(transferId, { status: 'completed', rateBps: 0 });
      if (!quiet) {
        notify(
          t(direction === 'upload' ? 'transfers.toast.sent' : 'transfers.toast.pulled', {
            name: item.name,
          }),
          'success',
        );
      }

      return true;
    } catch (err) {
      const reason = String(err);
      if (!isSftpMode && ownIdsRef.current.has(transferId)) {
        retryJobs.current.set(transferId, { peer: activeSession.targetId, direction, item, dir, relDir });
      }
      if (reason.includes(TRANSFER_CANCELLED)) {
        patchTransfer(transferId, { status: 'cancelled', rateBps: 0 });
        if (!quiet) notify(t('transfers.toast.cancelled', { name: item.name }), 'info');
      } else {
        patchTransfer(transferId, { status: 'failed', rateBps: 0 });
        notify(
          isOldHostError(reason)
            ? t('transfers.toast.oldHost')
            : t('transfers.toast.failed', { reason }),
          'error',
        );
      }
      return false;
    }
  };

  /** A pane's open folder as a transfer destination; none at the drive list. */
  const destDir = (path: string) => (path && path !== DRIVES_PATH ? path : undefined);

  /**
   * Sends local files and folders to `dir` on the remote side (its open folder by default).
   * Folders are sent file by file, rebuilding their tree under `dir`.
   */
  const connectSftp = async (acceptedHostKey?: string) => {
    const username = sftpUser.trim() || 'root';
    const host = sftpHost.trim();
    const port = Number(sftpPort) || 22;
    setSftpHostKey(null);
    setSftpConnecting(true);
    try {
      const sessionId = await api.openSshSession({
        host,
        port,
        username,
        authKind: 'password',
        secret: sftpPassword,
        acceptedHostKey,
        cols: 80,
        rows: 24,
      });
      setSftpSession({ sessionId, targetId: `${username}@${host}:${port}` });
      notify(t('transfers.sftpConnected'), 'success');
    } catch (err) {
      const hostKey = parseSshHostKeyError(err);
      if (hostKey) setSftpHostKey(hostKey);
      else notify(String(err), 'error');
    } finally {
      setSftpConnecting(false);
    }
  };

  const uploadItems = async (items: DirectoryEntryInfo[], dir = destDir(remotePath)) => {
    if (!activeSession || items.length === 0) return;
    const jobs: { file: DirectoryEntryInfo; relDir?: string }[] = [];
    for (const item of items) {
      if (!item.isDir) {
        jobs.push({ file: item });
      } else if (isSftpMode) {
        notify(t('transfers.toast.folderSftp', { name: item.name }), 'info');
      } else {
        try {
          const files = await walkFolder(listLocal, item);
          jobs.push(...files.map((f) => ({ file: f, relDir: f.relDir })));
        } catch (err) {
          notify(t('transfers.toast.failed', { reason: String(err) }), 'error');
        }
      }
    }
    if (jobs.length === 0) return;
    const quiet = jobs.length > 1;
    let ok = 0;
    await runPool(jobs, 3, async ({ file, relDir }) => {
      const done = await runTransfer(
        'upload',
        file,
        dir,
        relDir,
        quiet,
      );
      if (done) ok += 1;
    });
    if (quiet && ok > 0) notify(t('transfers.toast.batchSent', { count: ok }), 'success');
    await loadRemote(remotePath || undefined);
  };

  /** Pulls remote files and folders into `dir` locally (the local pane's open folder by default). */
  const downloadItems = async (items: DirectoryEntryInfo[], dir = destDir(localPath)) => {
    if (!activeSession || items.length === 0) return;
    const sessionId = activeSession.sessionId;
    const jobs: { file: DirectoryEntryInfo; dest?: string }[] = [];
    for (const item of items) {
      if (!item.isDir) {
        jobs.push({ file: item, dest: dir });
        continue;
      }
      try {
        const files = await walkFolder(listRemote(sessionId), item);
        jobs.push(...files.map((f) => ({ file: f, dest: dir && joinPath(dir, f.relDir) })));
      } catch (err) {
        notify(t('transfers.toast.failed', { reason: String(err) }), 'error');
      }
    }
    if (jobs.length === 0) return;
    const quiet = jobs.length > 1;
    let ok = 0;
    await runPool(jobs, 3, async ({ file, dest }) => {
      const done = await runTransfer(
        'download',
        file,
        dest,
        undefined,
        quiet,
      );
      if (done) ok += 1;
    });
    if (quiet && ok > 0) notify(t('transfers.toast.batchPulled', { count: ok }), 'success');
    await loadLocal(localPath || undefined);
  };

  const sendFile = (item: DirectoryEntryInfo) => void uploadItems([item]);
  const pullFile = (item: DirectoryEntryInfo) => void downloadItems([item]);

  const selectRow = (side: Side, index: number, e: React.MouseEvent) => {
    const list = side === 'local' ? entries : remoteEntries;
    const item = list[index];
    if (!item) return;
    const anchor = anchorRef.current;
    if (e.shiftKey && anchor?.side === side) {
      const [lo, hi] = anchor.index < index ? [anchor.index, index] : [index, anchor.index];
      setSelection({ side, paths: new Set(list.slice(lo, hi + 1).map((x) => x.path)) });
      return;
    }
    anchorRef.current = { side, index };
    if (e.ctrlKey || e.metaKey) {
      setSelection((cur) => {
        const paths = new Set(cur.side === side ? cur.paths : []);
        if (paths.has(item.path)) paths.delete(item.path);
        else paths.add(item.path);
        return { side, paths };
      });
      return;
    }
    setSelection({ side, paths: new Set([item.path]) });
  };

  /** Double-click: a folder opens, a file goes to the folder open on the other side. */
  const openOrSend = (side: Side, item: DirectoryEntryInfo) => {
    if (side === 'local') {
      if (item.isDir) void loadLocal(item.path);
      else if (activeSession && !busyPaths.has(item.path)) sendFile(item);
    } else if (item.isDir) {
      void loadRemote(item.path);
    } else if (!busyPaths.has(item.path)) {
      pullFile(item);
    }
  };

  // Latest handlers for the window-level listeners below, which are attached once.
  const dropRef = useRef<(from: Side, items: DirectoryEntryInfo[], dir: string | null) => void>(
    () => {},
  );
  dropRef.current = (from, items, dir) => {
    if (from === 'local') void uploadItems(items, dir ?? destDir(remotePath));
    else void downloadItems(items, dir ?? destDir(localPath));
  };
  const externalDropRef = useRef<(paths: string[], dir: string | null) => void>(() => {});
  externalDropRef.current = (paths, dir) => {
    if (!activeSession || paths.length === 0) return;
    void describeLocalPaths(paths).then((items) =>
      uploadItems(items, dir ?? destDir(remotePath)),
    );
  };

  const beginRowDrag = (side: Side, item: DirectoryEntryInfo, e: React.PointerEvent) => {
    if (e.button !== 0 || (e.target as HTMLElement).closest('button')) return;
    if (!activeSession) return;
    const list = side === 'local' ? entries : remoteEntries;
    const items =
      selection.side === side && selection.paths.has(item.path)
        ? list.filter((x) => selection.paths.has(x.path))
        : [item];
    dragRef.current = { side, items, x: e.clientX, y: e.clientY, active: false };
  };

  const setDrop = (target: DropTarget | null) => {
    const cur = dropTargetRef.current;
    if (cur?.side === target?.side && cur?.dir === target?.dir) return;
    dropTargetRef.current = target;
    setDropTarget(target);
  };

  // Row drags between the two panes.
  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      const drag = dragRef.current;
      if (!drag) return;
      if (!drag.active) {
        if (Math.hypot(e.clientX - drag.x, e.clientY - drag.y) < 6) return;
        drag.active = true;
        document.body.classList.add('xfer-dragging');
      }
      setDragGhost({
        x: e.clientX,
        y: e.clientY,
        label:
          drag.items.length === 1
            ? drag.items[0].name
            : t('transfers.dragCount', { count: drag.items.length }),
      });
      const hit = dropTargetAt(e.clientX, e.clientY);
      setDrop(hit && hit.side !== drag.side ? hit : null);
    };
    const onUp = () => {
      const drag = dragRef.current;
      dragRef.current = null;
      if (!drag?.active) return;
      document.body.classList.remove('xfer-dragging');
      setDragGhost(null);
      const target = dropTargetRef.current;
      setDrop(null);
      if (target) dropRef.current(drag.side, drag.items, target.dir);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);
    return () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
      document.body.classList.remove('xfer-dragging');
    };
  }, [t]);

  // Files dragged in from Explorer / Finder: dropped on the remote pane, they are uploaded there.
  useEffect(() => {
    let off: (() => void) | null = null;
    let disposed = false;
    void import('@tauri-apps/api/webview')
      .then(({ getCurrentWebview }) =>
        getCurrentWebview().onDragDropEvent((ev) => {
          const p = ev.payload;
          if (p.type === 'leave') {
            setDrop(null);
            return;
          }
          const scale = window.devicePixelRatio || 1;
          const hit = dropTargetAt(p.position.x / scale, p.position.y / scale);
          const target = hit?.side === 'remote' ? hit : null;
          if (p.type === 'drop') {
            setDrop(null);
            if (target) externalDropRef.current(p.paths, target.dir);
          } else {
            setDrop(target);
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
  }, []);

  /** Ctrl+V on the remote pane uploads files copied in Explorer / Finder into its open folder. */
  const onRemotePaneKey = (e: React.KeyboardEvent) => {
    if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== 'v' || !activeSession) return;
    e.preventDefault();
    void api
      .readLocalClipboardFiles()
      .then((paths) => {
        if (paths.length === 0) notify(t('transfers.toast.clipboardNoFiles'), 'info');
        else externalDropRef.current(paths, null);
      })
      .catch((err) => notify(t('transfers.toast.failed', { reason: String(err) }), 'error'));
  };

  const rowClass = (side: Side, item: DirectoryEntryInfo) => {
    let cls = 'trow';
    if (item.isDir && dropTarget?.side === side && dropTarget.dir === item.path) cls += ' drop';
    return cls;
  };
  const isSelected = (side: Side, item: DirectoryEntryInfo) =>
    selection.side === side && selection.paths.has(item.path);
  const paneClass = (side: Side) =>
    dropTarget?.side === side && dropTarget.dir === null ? 'xfer-scroll drop' : 'xfer-scroll';

  const cancelTransfer = (transferId: string) => {
    void api.cancelFileTransfer(transferId).catch(() => {});
  };

  const dismissTransfer = (transferId: string) => {
    retryJobs.current.delete(transferId);
    ownIdsRef.current.delete(transferId);
    setTransfers((list) => list.filter((x) => x.transferId !== transferId));
  };

  const retryTransfer = async (id: string) => {
    const job = retryJobs.current.get(id);
    if (!job || isSftpMode || job.peer !== activeSession?.targetId) return;
    dismissTransfer(id);
    if (await runTransfer(job.direction, job.item, job.dir, job.relDir)) {
      if (job.direction === 'upload') await loadRemote(remotePath || undefined);
      else await loadLocal(localPath || undefined);
    }
  };

  const clearFinished = () => {
    retryJobs.current.clear();
    setTransfers((list) => {
      const keep = list.filter((x) => ACTIVE_STATUSES.has(x.status));
      ownIdsRef.current = new Set(keep.map((x) => x.transferId));
      return keep;
    });
  };

  const localParent = parentDirOf(localPath);
  const remoteParent = parentDirOf(remotePath);
  const atLocalDrives = localPath === DRIVES_PATH;
  const atRemoteDrives = remotePath === DRIVES_PATH;
  const statusTone = (status: string) =>
    status === 'completed'
      ? 'ok'
      : status === 'failed'
        ? 'danger'
        : status === 'cancelled'
          ? 'muted'
          : 'accent';

  return (
    <div className={standalone ? 'pg fill standalone-pg' : 'pg fill'}>
      <Panel
        icon="gauge"
        title={
          activeSession
            ? `${t('transfers.speed.title')} · ${formatDeviceId(activeSession.targetId)}`
            : t('transfers.speed.title')
        }
        desc={t(`transfers.speed.desc.${choice}`)}
        actions={
          <div className="pacer-stats">
            {activeSession && (
              <Pill tone="accent" dot={false}>
                {isSftpMode ? t('transfers.sftpChannel') : t('transfers.udpChannel')}
              </Pill>
            )}
            {speedStatus.sending && (
              <>
                <Pill tone="accent" dot={false}>
                  <span className="num">
                    {t('transfers.speed.rate', {
                      mbps: (speedStatus.sending.kbps / 1000).toFixed(1),
                    })}
                  </span>
                </Pill>
                {speedStatus.sending.givingWay ? (
                  <Pill tone="warn">{t('transfers.speed.yielding')}</Pill>
                ) : (
                  <Pill tone="ok">{t('transfers.speed.full')}</Pill>
                )}
              </>
            )}
            {!standalone && (
              <button
                type="button"
                className="btn outline"
                onClick={() =>
                  void api.openTransferWindow(activeSession?.sessionId, activeSession?.targetId)
                }
              >
                <Icon name="folderOpen" />
                <span>{t('common.openInWindow')}</span>
              </button>
            )}
          </div>
        }
        footer={
          <Segmented<SpeedChoice>
            label={t('transfers.speed.title')}
            value={choice}
            onChange={(next) =>
              void api.transferSpeed(activeSessionId, SPEEDS[next]).then(setSpeedStatus)
            }
            options={[
              ['auto', t('transfers.speed.auto')],
              ['cap20', t('transfers.speed.cap20')],
              ['unlimited', t('transfers.speed.unlimited')],
            ]}
          />
        }
      />

      <div className="xfer">
        <Panel
          className="grow"
          icon="drive"
          title={t('transfers.local.title')}
          desc={
            localPath
              ? `${atLocalDrives ? t('transfers.drives') : localPath} · ${t('transfers.local.count', { count: entries.length })}`
              : t('transfers.local.count', { count: entries.length })
          }
          actions={
            <>
              <button
                type="button"
                className="iconbtn sm"
                disabled={atLocalDrives}
                title={t('transfers.drives')}
                aria-label={t('transfers.drives')}
                onClick={() => void loadLocal(DRIVES_PATH)}
              >
                <Icon name="drive" />
              </button>
              <button
                type="button"
                className="iconbtn sm"
                disabled={!localParent}
                title={t('transfers.up')}
                aria-label={t('transfers.up')}
                onClick={() => localParent && void loadLocal(localParent)}
              >
                <Icon name="chevronUp" />
              </button>
              <button
                type="button"
                className="iconbtn sm"
                title={t('transfers.refresh')}
                aria-label={t('transfers.refresh')}
                onClick={() => void loadLocal(localPath || undefined)}
              >
                <Icon name="refresh" />
              </button>
            </>
          }
          list
        >
          <div className="thead" role="row">
            <span>{t('transfers.col.name')}</span>
            <span className="num">{t('transfers.col.size')}</span>
            <span />
          </div>
          <div ref={localScrollRef} className={paneClass('local')} data-xfer-pane="local">
            <div className="rows" style={{ height: localVirtualizer.getTotalSize() }}>
              {localVirtualizer.getVirtualItems().map((vRow) => {
                const item = entries[vRow.index];
                return (
                  <div
                    key={item.path}
                    className={rowClass('local', item)}
                    aria-selected={isSelected('local', item)}
                    data-xfer-dir={item.isDir ? item.path : undefined}
                    style={{ transform: `translateY(${vRow.start}px)`, height: vRow.size }}
                    onClick={(e) => selectRow('local', vRow.index, e)}
                    onDoubleClick={() => openOrSend('local', item)}
                    onPointerDown={(e) => beginRowDrag('local', item, e)}
                  >
                    <span className="nm">
                      <FileIcon name={item.name} isDir={item.isDir} />
                      <span className="ellipsis">{item.name}</span>
                    </span>
                    <span className="num dim">
                      {item.isDir ? '—' : formatBytes(item.sizeBytes)}
                    </span>
                    <span className="act">
                      {item.isDir ? (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => void loadLocal(item.path)}
                        >
                          <span>{t('transfers.openDir')}</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn outline"
                          disabled={!activeSession || busyPaths.has(item.path)}
                          title={activeSession ? undefined : t('transfers.needSession')}
                          onClick={() => sendFile(item)}
                        >
                          <Icon name="upload" />
                          <span>{t('transfers.send')}</span>
                        </button>
                      )}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </Panel>

        <Panel
          className="grow"
          icon="monitor"
          title={t('transfers.remote.title')}
          desc={
            activeSession
              ? remoteLoading
                ? t('transfers.remote.loading')
                : remotePath
                ? `${formatDeviceId(activeSession.targetId)} · ${atRemoteDrives ? t('transfers.drives') : remotePath}`
                : t('transfers.remote.connected', {
                    id: formatDeviceId(activeSession.targetId),
                  })
              : t('transfers.remote.idle')
          }
          actions={
            activeSession ? (
              <>
                {!isSftpMode && (
                  <button
                    type="button"
                    className="iconbtn sm"
                    disabled={atRemoteDrives}
                    title={t('transfers.drives')}
                    aria-label={t('transfers.drives')}
                    onClick={() => void loadRemote(DRIVES_PATH)}
                  >
                    <Icon name="drive" />
                  </button>
                )}
                <button
                  type="button"
                  className="iconbtn sm"
                  disabled={!remoteParent}
                  title={t('transfers.up')}
                  aria-label={t('transfers.up')}
                  onClick={() => remoteParent && void loadRemote(remoteParent)}
                >
                  <Icon name="chevronUp" />
                </button>
                <button
                  type="button"
                  className="iconbtn sm"
                  disabled={remoteLoading}
                  title={t('transfers.refresh')}
                  aria-label={t('transfers.refresh')}
                  onClick={() => void loadRemote(remotePath || undefined)}
                >
                  <Icon name="refresh" />
                </button>
              </>
            ) : undefined
          }
          list
        >
          {!activeSession ? (
            <div style={{ padding: '16px', display: 'grid', gap: '12px' }}>
              <EmptyState
                icon="monitor"
                title={t('transfers.remote.emptyTitle')}
                desc={t('transfers.sftpDesc')}
                action={
                  <button
                    type="button"
                    className="btn outline"
                    onClick={() => setSection('remote')}
                  >
                    <Icon name="play" />
                    <span>{t('transfers.remote.connect')}</span>
                  </button>
                }
              />
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: '1.3fr 0.5fr 0.8fr 1.2fr auto',
                  gap: '8px',
                  alignItems: 'end',
                }}
              >
                <Field label={t('transfers.sftpHost')}>
                  <input
                    className="inp mono"
                    value={sftpHost}
                    onChange={(e) => setSftpHost(e.target.value)}
                    placeholder="192.168.1.10"
                    spellCheck={false}
                  />
                </Field>
                <Field label={t('common.port')}>
                  <input
                    className="inp mono"
                    value={sftpPort}
                    onChange={(e) => setSftpPort(e.target.value.replace(/\D/g, ''))}
                    placeholder="22"
                  />
                </Field>
                <Field label={t('common.username')}>
                  <input
                    className="inp"
                    value={sftpUser}
                    onChange={(e) => setSftpUser(e.target.value)}
                    placeholder="root"
                    spellCheck={false}
                  />
                </Field>
                <Field label={t('common.password')}>
                  <PasswordInput
                    value={sftpPassword}
                    onChange={setSftpPassword}
                    label={t('common.password')}
                    toggleLabel={t('common.show')}
                  />
                </Field>
                <button
                  type="button"
                  className="btn primary"
                  disabled={sftpConnecting || !sftpHost.trim() || !sftpPassword}
                  onClick={() => void connectSftp()}
                >
                  <Icon name="lock" />
                  <span>{sftpConnecting ? t('common.connecting') : t('transfers.sftpConnect')}</span>
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className="thead" role="row">
                <span>{t('transfers.col.name')}</span>
                <span className="num">{t('transfers.col.size')}</span>
                <span />
              </div>
              <div
                ref={remoteScrollRef}
                className={paneClass('remote')}
                data-xfer-pane="remote"
                tabIndex={0}
                onKeyDown={onRemotePaneKey}
              >
                <div className="rows" style={{ height: remoteVirtualizer.getTotalSize() }}>
                  {remoteVirtualizer.getVirtualItems().map((vRow) => {
                    const item = remoteEntries[vRow.index];
                    return (
                      <div
                        key={`remote-${item.path}`}
                        className={rowClass('remote', item)}
                        aria-selected={isSelected('remote', item)}
                        data-xfer-dir={item.isDir ? item.path : undefined}
                        onClick={(e) => selectRow('remote', vRow.index, e)}
                        onDoubleClick={() => openOrSend('remote', item)}
                        onPointerDown={(e) => beginRowDrag('remote', item, e)}
                        style={{
                          transform: `translateY(${vRow.start}px)`,
                          height: vRow.size,
                        }}
                      >
                        <span className="nm">
                          <FileIcon name={item.name} isDir={item.isDir} />
                          <span className="ellipsis">{item.name}</span>
                        </span>
                        <span className="num dim">
                          {item.isDir ? '—' : formatBytes(item.sizeBytes)}
                        </span>
                        <span className="act">
                          {item.isDir ? (
                            <button
                              type="button"
                              className="btn"
                              onClick={() => void loadRemote(item.path)}
                            >
                              <span>{t('transfers.openDir')}</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn outline"
                              disabled={busyPaths.has(item.path)}
                              onClick={() => pullFile(item)}
                            >
                              <Icon name="download" />
                              <span>{t('transfers.pull')}</span>
                            </button>
                          )}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </>
          )}
        </Panel>
      </div>
      {activeSession && <p className="xfer-hint">{t('transfers.dragHint')}</p>}
      {dragGhost && (
        <div
          className="xfer-ghost"
          style={{ transform: `translate(${dragGhost.x + 12}px, ${dragGhost.y + 10}px)` }}
          aria-hidden="true"
        >
          <Icon name="copy" />
          <span className="ellipsis">{dragGhost.label}</span>
        </div>
      )}

      {transfers.length > 0 && (
        <Panel
          icon="history"
          title={t('transfers.queue.title')}
          desc={t('transfers.queue.desc', {
            active: activeTransfers.length,
            total: transfers.length,
          })}
          actions={
            <button
              type="button"
              className="btn outline"
              disabled={activeTransfers.length === transfers.length}
              onClick={clearFinished}
            >
              <Icon name="trash" />
              <span>{t('transfers.queue.clear')}</span>
            </button>
          }
          list
        >
          <div className="xfer-queue">
            {transfers.map((x) => {
              const active = ACTIVE_STATUSES.has(x.status);
              const retry = retryJobs.current.get(x.transferId);
              const fraction =
                x.status === 'completed'
                  ? 1
                  : x.bytesTotal > 0
                    ? x.bytesTransferred / x.bytesTotal
                    : 0;
              const eta =
                x.status === 'running' && x.rateBps > 0
                  ? formatEta((x.bytesTotal - x.bytesTransferred) / x.rateBps)
                  : '';
              return (
                <div key={x.transferId} className={`xq-row ${x.status}`}>
                  <Icon name={x.direction === 'upload' ? 'upload' : 'download'} />
                  <div className="xq-main">
                    <div className="xq-head">
                      <span className="ellipsis" title={x.sourcePath}>
                        {x.fileName}
                      </span>
                      {!active && retry && !isSftpMode && retry.peer === activeSession?.targetId && (
                        <button
                          type="button"
                          className="btn sm"
                          onClick={() => void retryTransfer(x.transferId)}
                        >
                          <Icon name="refresh" />
                          {t('common.retry')}
                        </button>
                      )}
                      <Pill tone={statusTone(x.status)} dot={active}>
                        {t(`transfers.status.${x.status}`, { defaultValue: x.status })}
                      </Pill>
                    </div>
                    <ProgressBar
                      value={fraction}
                      indeterminate={x.status === 'preparing' || x.status === 'verifying'}
                    />
                    <div className="xq-meta num dim">
                      <span>
                        {formatBytes(x.bytesTransferred)} / {formatBytes(x.bytesTotal)}
                      </span>
                      {x.status === 'running' && x.rateBps > 0 && (
                        <span>{formatBytes(x.rateBps)}/s</span>
                      )}
                      {eta && <span>{t('transfers.queue.eta', { time: eta })}</span>}
                    </div>
                  </div>
                  {active ? (
                    <button
                      type="button"
                      className="iconbtn sm"
                      title={t('transfers.queue.cancel')}
                      aria-label={t('transfers.queue.cancel')}
                      onClick={() => cancelTransfer(x.transferId)}
                    >
                      <Icon name="stop" />
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="iconbtn sm"
                      title={t('transfers.queue.dismiss')}
                      aria-label={t('transfers.queue.dismiss')}
                      onClick={() => dismissTransfer(x.transferId)}
                    >
                      <Icon name="x" />
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </Panel>
      )}
      {sftpHostKey && (
        <SshHostKeyDialog
          target={`${sftpHost.trim()}:${Number(sftpPort) || 22}`}
          prompt={sftpHostKey}
          onCancel={() => setSftpHostKey(null)}
          onTrust={() => void connectSftp(sftpHostKey.presented)}
        />
      )}
    </div>
  );
}
