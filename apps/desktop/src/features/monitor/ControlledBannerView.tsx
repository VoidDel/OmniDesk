import { formatBytes, formatDeviceId, type FeatureAccess } from '@omnidesk/ui-shared';
import { getCurrentWindow } from '@tauri-apps/api/window';
import type { TFunction } from 'i18next';
import { type ComponentProps, useCallback, useEffect, useRef, useState } from 'react';
import { Trans, useTranslation } from 'react-i18next';

import { Icon } from '../../components/Icon';
import { api, type ControlledMonitorSnapshot, type SessionLinkInfo } from '../../lib/api';

type IconName = ComponentProps<typeof Icon>['name'];

/** Finished transfers stay on the card this long after they are first seen finished. */
const FINISHED_TRANSFER_MS = 8000;

function formatClock(startedMs: number, nowMs: number): string {
  const sec = Math.max(0, Math.floor((nowMs - startedMs) / 1000));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  const mm = String(m).padStart(2, '0');
  const ss = String(s).padStart(2, '0');
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

function linkTag(link: SessionLinkInfo | null | undefined, t: TFunction) {
  if (!link) return null;
  if (link.kind === 'relay') return { label: t('session.tb.shortRelay'), relay: true };
  if (link.kind === 'lan') return { label: t('session.tb.shortLan'), relay: false };
  return { label: t('session.tb.shortDirect'), relay: false };
}

/**
 * Always-on-top connection card shown on this computer while it is being controlled
 * (`windowMode=banner`, `doc/07 #30`): who is connected and how, what they may do, live file
 * transfers, chat with the controller, and a one-click Disconnect.
 */
export function ControlledBannerView() {
  const { t } = useTranslation();
  /** `mini` collapses the card to a small pill so it does not cover the screen. */
  const [mode, setMode] = useState<'full' | 'mini'>('full');
  const [snap, setSnap] = useState<ControlledMonitorSnapshot | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [chatOpen, setChatOpen] = useState(false);
  const [draft, setDraft] = useState('');
  const [sending, setSending] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const [seenChatCount, setSeenChatCount] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);
  const chatListRef = useRef<HTMLDivElement>(null);
  /** transferId -> when it was first seen finished, so finished rows linger briefly. */
  const finishedAtRef = useRef(new Map<string, number>());
  /** Transfers already finished when the card opened: old news, never shown. */
  const staleRef = useRef<Set<string> | null>(null);
  /** transferId -> last (bytes, time) sample, for the transfer speed. */
  const rateRef = useRef(new Map<string, { bytes: number; at: number; bps: number }>());
  /** Running transfers already announced, so only a new one brings the card back. */
  const announcedXfersRef = useRef(new Set<string>());

  /** Shows the full card again (new message or transfer, or the user asked for it). */
  const reveal = useCallback(() => {
    setMode('full');
    const win = getCurrentWindow();
    void win
      .isVisible()
      .then((visible) => (visible ? undefined : win.show()))
      .catch(() => {});
  }, []);

  const refresh = useCallback(() => {
    void api
      .getControlledMonitorSnapshot()
      .then((next) => {
        const at = Date.now();
        if (staleRef.current === null) {
          staleRef.current = new Set(
            next.transfers.filter((tr) => tr.status !== 'in_progress').map((tr) => tr.transferId),
          );
        }
        for (const tr of next.transfers) {
          const prev = rateRef.current.get(tr.transferId);
          if (prev && at > prev.at && tr.bytesTransferred >= prev.bytes) {
            const instant = ((tr.bytesTransferred - prev.bytes) * 1000) / (at - prev.at);
            const bps = prev.bps > 0 ? prev.bps * 0.6 + instant * 0.4 : instant;
            rateRef.current.set(tr.transferId, { bytes: tr.bytesTransferred, at, bps });
          } else {
            rateRef.current.set(tr.transferId, { bytes: tr.bytesTransferred, at, bps: 0 });
          }
          if (tr.status !== 'in_progress' && !finishedAtRef.current.has(tr.transferId)) {
            finishedAtRef.current.set(tr.transferId, at);
          }
        }
        setSnap(next);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    refresh();
    const poll = window.setInterval(refresh, 1000);
    const clock = window.setInterval(() => setNow(Date.now()), 1000);
    return () => {
      window.clearInterval(poll);
      window.clearInterval(clock);
    };
  }, [refresh]);

  // The window is exactly the size of the card (or the pill), so nothing around it covers the
  // screen. Resizes keep the right edge in place: the card is docked top-right. Requests are
  // sent one at a time, always with the latest size.
  useEffect(() => {
    const el = rootRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    let sent = '';
    let busy = false;
    let want: { width: number; height: number } | null = null;
    const flush = async () => {
      if (busy) return;
      busy = true;
      while (want) {
        const next = want;
        want = null;
        const key = `${next.width}x${next.height}`;
        if (key === sent) continue;
        try {
          await api.fitControlledCard(next.width, next.height);
          sent = key;
        } catch {
          /* window closing */
        }
      }
      busy = false;
    };
    const ro = new ResizeObserver(() => {
      const rect = el.getBoundingClientRect();
      const width = Math.ceil(rect.width);
      const height = Math.ceil(rect.height);
      if (width <= 0 || height <= 0) return;
      want = { width, height };
      void flush();
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // The status watcher asks for attention when the card is hidden and something new arrives.
  useEffect(() => {
    let off: (() => void) | null = null;
    let disposed = false;
    void import('@tauri-apps/api/event')
      .then(({ listen }) => listen('cc-attention', () => reveal()))
      .then((fn) => {
        if (disposed) fn();
        else off = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      off?.();
    };
  }, [reveal]);

  const controllers = (snap?.controllers ?? []).filter((c) => c.incoming);
  const first = controllers[0];
  const sessionIds = new Set(controllers.map((c) => c.sessionId));
  const transfers = (snap?.transfers ?? []).filter((tr) => {
    if (!sessionIds.has(tr.sessionId)) return false;
    if (tr.status === 'in_progress') return true;
    // Finished before this card opened: not news.
    if (staleRef.current?.has(tr.transferId) !== false) return false;
    const doneAt = finishedAtRef.current.get(tr.transferId);
    return doneAt !== undefined && now - doneAt < FINISHED_TRANSFER_MS;
  });
  const chats = (snap?.chats ?? []).filter((m) => first && m.sessionId === first.sessionId);
  const incomingCount = chats.filter((m) => m.incoming).length;
  const unread = chatOpen ? 0 : Math.max(0, incomingCount - seenChatCount);

  // A new message from the controller opens the chat (and the card), so it is not missed.
  useEffect(() => {
    if (incomingCount > seenChatCount && !chatOpen) {
      setChatOpen(true);
      reveal();
    }
  }, [incomingCount, seenChatCount, chatOpen, reveal]);
  // So does a transfer that just started.
  const runningIds = transfers.filter((tr) => tr.status === 'in_progress').map((tr) => tr.transferId);
  const runningKey = runningIds.join('|');
  useEffect(() => {
    const fresh = runningIds.filter((id) => !announcedXfersRef.current.has(id));
    if (fresh.length === 0) return;
    for (const id of fresh) announcedXfersRef.current.add(id);
    reveal();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runningKey, reveal]);
  useEffect(() => {
    if (chatOpen) setSeenChatCount(incomingCount);
  }, [chatOpen, incomingCount]);
  useEffect(() => {
    const el = chatListRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [chats.length, chatOpen]);

  const send = async () => {
    const text = draft.trim();
    if (!first || !text || sending) return;
    setSending(true);
    setChatError(null);
    try {
      await api.sendControlledChat(first.sessionId, text);
      setDraft('');
      refresh();
    } catch (err) {
      setChatError(t('banner.chatFailed', { error: String(err) }));
    } finally {
      setSending(false);
    }
  };

  const tag = linkTag(first?.link, t);
  const ownDevice = !!first?.transportPath.endsWith('(same_account)');
  const reaches = (access?: FeatureAccess) => access === 'everyone' || (access === 'same_account' && ownDevice);
  const perms: { icon: IconName; label: string; on: boolean }[] = [
    { icon: 'keyboard', label: t('banner.permInput'), on: !!snap?.allowRemoteInput },
    { icon: 'clipboard', label: t('banner.permClipboard'), on: !!snap?.allowClipboardSync },
    { icon: 'folderOpen', label: t('banner.permFiles'), on: !!(snap?.allowFileRead || snap?.allowFileWrite) },
    { icon: 'terminal', label: t('banner.permTerminal'), on: reaches(snap?.terminalAccess) },
    {
      icon: 'shareNodes',
      label: t('banner.permTunnel'),
      on: reaches(snap?.localTunnelAccess) || reaches(snap?.lanTunnelAccess),
    },
  ];

  if (mode === 'mini') {
    const running = transfers.filter((tr) => tr.status === 'in_progress');
    const runTotal = running.reduce((acc, tr) => acc + tr.bytesTotal, 0);
    const runDone = running.reduce((acc, tr) => acc + tr.bytesTransferred, 0);
    const runPct = runTotal > 0 ? Math.floor((runDone / runTotal) * 100) : 0;
    return (
      <div className="cc-root cc-mini" ref={rootRef}>
        <div className="cc-pill" data-tauri-drag-region>
          <span className="cc-live" aria-hidden="true" />
          <span className="cc-pill-text" data-tauri-drag-region>
            {first ? t('banner.controlledShort') : t('banner.idle')}
            {first && <span className="num">{formatClock(first.connectedAtMs, now)}</span>}
          </span>
          {running.length > 0 && (
            <span className="cc-pill-xfer num" title={t('banner.transfersRunning', { count: running.length })}>
              <Icon name="download" />
              {runPct}%
            </span>
          )}
          {unread > 0 && <b className="cc-badge">{unread}</b>}
          <button
            type="button"
            className="cc-icon"
            title={t('banner.expand')}
            aria-label={t('banner.expand')}
            onClick={() => setMode('full')}
          >
            <Icon name="maximize" />
          </button>
          <button
            type="button"
            className="cc-icon"
            title={t('banner.hide')}
            aria-label={t('banner.hide')}
            onClick={() => void getCurrentWindow().hide().catch(() => {})}
          >
            <Icon name="x" />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="cc-root" ref={rootRef}>
      <div className="cc-card">
        <div className="cc-head" data-tauri-drag-region>
          <span className="cc-live" aria-hidden="true" />
          <div className="cc-head-text" data-tauri-drag-region>
            <strong data-tauri-drag-region>
              {first ? t('banner.controlled') : t('banner.idle')}
            </strong>
            {first && (
              <span className="cc-sub" data-tauri-drag-region>
                <span className="mono">{formatDeviceId(first.peerDeviceId)}</span>
                <span className="num">{formatClock(first.connectedAtMs, now)}</span>
              </span>
            )}
          </div>
          {tag && (
            <span
              className={`cc-link${tag.relay ? ' relay' : ''}`}
              title={first?.link ? `${tag.label} · ${first.link.transport}` : undefined}
            >
              {tag.label}
            </span>
          )}
          <div className="cc-winbtns">
            <button
              type="button"
              className="cc-icon"
              title={t('banner.minimize')}
              aria-label={t('banner.minimize')}
              onClick={() => setMode('mini')}
            >
              <Icon name="minus" />
            </button>
            <button
              type="button"
              className="cc-icon"
              title={t('banner.hide')}
              aria-label={t('banner.hide')}
              onClick={() => void getCurrentWindow().hide().catch(() => {})}
            >
              <Icon name="x" />
            </button>
          </div>
        </div>

        {first && (
          <div className="cc-perms">
            {perms.map((p) => (
              <span key={p.icon} className={`cc-perm${p.on ? '' : ' off'}`} title={p.label}>
                <Icon name={p.icon} />
                {p.label}
              </span>
            ))}
            {first.privacyActive && (
              <span className="cc-perm warn">
                <Icon name="eyeOff" />
                {t('banner.privacy')}
              </span>
            )}
            {controllers.length > 1 && (
              <span className="cc-more">{t('banner.moreSessions', { count: controllers.length - 1 })}</span>
            )}
          </div>
        )}

        {transfers.length > 0 && (
          <div className="cc-section">
            {transfers.map((tr) => {
              const pct =
                tr.bytesTotal > 0 ? Math.min(100, (tr.bytesTransferred / tr.bytesTotal) * 100) : 0;
              const bps = rateRef.current.get(tr.transferId)?.bps ?? 0;
              const receiving = tr.direction === 'upload';
              const state =
                tr.status === 'in_progress'
                  ? bps > 0
                    ? `${formatBytes(Math.round(bps))}/s`
                    : t('monitor.transfers.preparing')
                  : tr.status === 'completed'
                    ? t('monitor.transfers.completed')
                    : tr.status === 'cancelled'
                      ? t('banner.cancelled')
                      : t('monitor.transfers.failed');
              const tone =
                tr.status === 'completed' ? ' ok' : tr.status === 'in_progress' ? '' : ' bad';
              return (
                <div key={tr.transferId} className={`cc-xfer${tone}`}>
                  <Icon name={receiving ? 'download' : 'upload'} />
                  <div className="cc-xfer-main">
                    <div className="cc-xfer-top">
                      <span className="cc-xfer-name" title={tr.fileName}>
                        {tr.fileName}
                      </span>
                      <span className="cc-xfer-state">{state}</span>
                    </div>
                    <div className="cc-bar">
                      <i style={{ width: `${tr.status === 'completed' ? 100 : pct}%` }} />
                    </div>
                    <div className="cc-xfer-meta">
                      {receiving ? t('banner.receiving') : t('banner.sending')} ·{' '}
                      <span className="num">
                        {formatBytes(tr.bytesTransferred)} / {formatBytes(tr.bytesTotal)}
                      </span>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {first && chatOpen && (
          <div className="cc-section cc-chat">
            <div className="cc-chat-list" ref={chatListRef}>
              {chats.length === 0 ? (
                <div className="cc-chat-empty">{t('banner.chatEmpty')}</div>
              ) : (
                chats.map((m, i) => (
                  <div key={`${m.sentAtMs}-${i}`} className={`cc-msg${m.incoming ? '' : ' mine'}`}>
                    <span>{m.text}</span>
                    <time>{new Date(m.sentAtMs).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</time>
                  </div>
                ))
              )}
            </div>
            <form
              className="cc-chat-input"
              onSubmit={(e) => {
                e.preventDefault();
                void send();
              }}
            >
              <input
                value={draft}
                maxLength={4000}
                placeholder={t('banner.chatPlaceholder')}
                onChange={(e) => setDraft(e.target.value)}
              />
              <button type="submit" className="btn primary sm" disabled={!draft.trim() || sending}>
                {t('banner.send')}
              </button>
            </form>
            {chatError && <div className="cc-chat-error">{chatError}</div>}
          </div>
        )}

        <div className="cc-actions">
          {first && (
            <button
              type="button"
              className={`btn sm cc-chat-btn${chatOpen ? ' on' : ''}`}
              onClick={() => setChatOpen((v) => !v)}
            >
              <Icon name="chat" />
              <span>{t('banner.chat')}</span>
              {unread > 0 && <b className="cc-badge">{unread}</b>}
            </button>
          )}
          <button type="button" className="btn sm" onClick={() => void api.openConnectionManagerWindow()}>
            <Icon name="shield" />
            <span>{t('common.details')}</span>
          </button>
          <button
            type="button"
            className="btn danger sm cc-disconnect"
            onClick={() => {
              void api.disconnectAllControlledPeers().finally(() => {
                void getCurrentWindow().close().catch(() => {});
              });
            }}
          >
            <Icon name="power" />
            <span>{t('common.disconnect')}</span>
          </button>
        </div>
      </div>
    </div>
  );
}

/**
 * Always-on-top compact `.mini` incoming consent dialog (`windowMode=consent`, `doc/07 #13`).
 */
export function IncomingConsentView() {
  const { t } = useTranslation();
  const [snap, setSnap] = useState<ControlledMonitorSnapshot | null>(null);
  const [allowInput, setAllowInput] = useState(true);
  const [allowClipboard, setAllowClipboard] = useState(true);
  const [allowFiles, setAllowFiles] = useState(true);
  const [allowTerminal, setAllowTerminal] = useState(false);
  const [allowTunnel, setAllowTunnel] = useState(false);

  useEffect(() => {
    const refresh = () => {
      void api.getControlledMonitorSnapshot().then(setSnap).catch(() => {});
    };
    refresh();
    const t = window.setInterval(refresh, 1000);
    return () => window.clearInterval(t);
  }, []);
  // The window opens hidden so it does not flash white before this page is drawn (lib.rs).
  useEffect(() => {
    const win = getCurrentWindow();
    void win
      .show()
      .then(() => win.setFocus())
      .catch(() => {});
  }, []);

  const pending = snap?.pendingConsent;
  // What is ticked only narrows the settings, so there is nothing to ask about the rest.
  const terminalOffered = snap?.terminalAccess === 'everyone';
  const tunnelOffered = snap?.localTunnelAccess === 'everyone' || snap?.lanTunnelAccess === 'everyone';

  const respond = async (accepted: boolean) => {
    if (!pending) return;
    await api.respondIncomingConsent({
      requestId: pending.requestId,
      accepted,
      allowInput,
      allowClipboard,
      allowFileTransfer: allowFiles,
      allowTerminal,
      allowTunnel,
    });
    await getCurrentWindow().close().catch(() => {});
  };

  return (
    <div style={{ padding: 18, display: 'flex', flexDirection: 'column', gap: 12, height: '100vh' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <Icon name="shield" />
        <strong style={{ fontSize: 15 }}>{t('banner.requestTitle')}</strong>
      </div>
      <p style={{ margin: 0, fontSize: 13, opacity: 0.85 }}>
        <Trans
          i18nKey="banner.requestBody"
          values={{
            id: pending ? formatDeviceId(pending.peerDeviceId) : '—',
            method: pending ? ` (${pending.authMethod})` : '',
          }}
          components={{ code: <code className="mono" /> }}
        />
      </p>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13 }}>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <input type="checkbox" checked={allowInput} onChange={(e) => setAllowInput(e.target.checked)} />
          <span>{t('banner.allowInput')}</span>
        </label>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <input type="checkbox" checked={allowClipboard} onChange={(e) => setAllowClipboard(e.target.checked)} />
          <span>{t('banner.allowClipboard')}</span>
        </label>
        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <input type="checkbox" checked={allowFiles} onChange={(e) => setAllowFiles(e.target.checked)} />
          <span>{t('banner.allowFiles')}</span>
        </label>
        {terminalOffered && (
          <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <input type="checkbox" checked={allowTerminal} onChange={(e) => setAllowTerminal(e.target.checked)} />
            <span>{t('banner.allowTerminal')}</span>
          </label>
        )}
        {tunnelOffered && (
          <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <input type="checkbox" checked={allowTunnel} onChange={(e) => setAllowTunnel(e.target.checked)} />
            <span>{t('banner.allowTunnel')}</span>
          </label>
        )}
      </div>
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 'auto' }}>
        <button type="button" className="btn danger" onClick={() => void respond(false)}>
          {t('banner.deny')}
        </button>
        <button type="button" className="btn primary" disabled={!pending} onClick={() => void respond(true)}>
          {t('banner.accept')}
        </button>
      </div>
    </div>
  );
}
