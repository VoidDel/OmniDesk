//! The controlling side of OmniDesk, without any user interface.
//!
//! [`Controller`] holds the sessions this computer opened and everything attached to them:
//! video frames, input, transfers, tunnels, terminals. An application creates one, hands it a
//! [`Frontend`], and calls the functions of this module. The desktop app is such an application;
//! nothing here knows about windows or Tauri.

mod clipboard;
mod connect;
mod frames;
mod input;
mod lan;
mod media;
mod pins;
mod session;
mod terminal;
mod transfer;
mod tunnel;
mod video_order;

pub use clipboard::{ClipboardSync, sync_session_clipboard_now};
pub use connect::*;
pub use frames::*;
pub use input::*;
pub use lan::*;
pub use media::*;
pub use session::*;
pub use terminal::*;
pub use transfer::*;
pub use tunnel::*;
pub use video_order::RemoteCursorSnapshot;

use crate::bulk_link::{BulkLink, TransferSpeed};
use crate::{AuditLogRing, ChatMessage, SessionTelemetry};
use chrono::Utc;
use omnidesk_input::KeyboardMode;
use omnidesk_net::{DaemonLanPeer, NodeScheduler, SessionLinkSummary as SessionLinkInfo};
use omnidesk_privacy::PrivacyManager;
use omnidesk_proto::{ConnectionMode, DisplayInfoWire, SessionMessage, WindowsSessionWire};
use omnidesk_ssh::{
    DEFAULT_PTY_RING_BYTES, PersistentPtyManager, RingScrollback, SshSessionManager,
};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Weak};
use std::time::Instant;
use tokio::sync::mpsc;

/// Network settings that apply when a call does not say otherwise.
#[derive(Debug, Clone)]
pub struct NetworkDefaults {
    pub console_url: String,
    pub connection_mode: ConnectionMode,
    pub enable_ipv6: bool,
    pub enable_upnp: bool,
}

/// The signed-in account, for connections that start without the caller naming one.
#[derive(Debug, Clone)]
pub struct SavedAccount {
    pub console_url: String,
    pub access_token: Option<String>,
    pub group_hash: Option<[u8; 32]>,
}

/// What a [`Controller`] needs from the application around it.
pub trait Frontend: Send + Sync {
    /// Current network settings.
    fn network(&self) -> NetworkDefaults;

    /// Current account.
    fn account(&self) -> SavedAccount;

    /// A session ended without the user closing it; `reason` is shown to them.
    fn session_closed(&self, session_id: &str, reason: &str);

    /// A transfer started, moved on or ended.
    fn transfer_progress(&self, transfer: &TransferMonitorEntry);

    /// Whether the application is polling frames of `session_id` by itself. Tunnels then leave
    /// receiving to that loop.
    fn drives_frames(&self, session_id: &str) -> bool;

    /// The session is gone: release what the application keeps for it.
    fn session_removed(&self, session_id: &str);
}

/// Sessions opened from this computer and everything attached to them.
pub struct Controller {
    /// The 9-digit ID of this computer.
    pub device_id: String,
    /// Where identity, known hosts, caches and default downloads live.
    pub data_dir: PathBuf,
    pub sessions: Mutex<HashMap<String, Arc<tokio::sync::Mutex<ActiveRemoteSession>>>>,
    pub hud_snapshots: Mutex<HashMap<String, SessionHudSnapshot>>,
    pub session_meta: Mutex<HashMap<String, SessionMonitorEntry>>,
    pub transfer_records: Mutex<Vec<TransferMonitorEntry>>,
    /// Cancel flags of running controller-side transfers, by transfer id.
    pub transfer_cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    pub ssh_records: Mutex<HashMap<String, SshMonitorEntry>>,
    pub privacy: PrivacyManager,
    pub audit: AuditLogRing,
    /// Last LAN peer list read from the host runtime; fallback when IPC is momentarily busy.
    pub lan_peers: RwLock<Vec<DaemonLanPeer>>,
    pub session_chats: Mutex<HashMap<String, Vec<ChatMessage>>>,
    pub scheduler: Mutex<NodeScheduler>,
    pub pty_manager: PersistentPtyManager,
    pub ssh_manager: SshSessionManager,
    pub remote_pty_map: Mutex<HashMap<String, (String, String)>>,
    remote_pty_rings: Mutex<HashMap<String, Arc<SharedPtyBuffer>>>,
    /// Cloned senders so mouse/keyboard/clipboard/terminal input can be queued without waiting on the session lock.
    session_cmd_tx: Mutex<HashMap<String, mpsc::UnboundedSender<SessionMessage>>>,
    /// Cached keyboard mode per P2P session so `send_session_key` never blocks on the frame poller lock.
    session_kb_modes: Mutex<HashMap<String, KeyboardMode>>,
    /// Clipboard state of each P2P session, readable while the frame pump holds the session.
    clipboard_syncs: Mutex<HashMap<String, Arc<ClipboardSync>>>,
    ssh_tunnel_leases: Mutex<HashMap<String, SshTunnelLease>>,
    /// P2P sessions opened only to carry SSH. Closed when the last SSH lease
    /// using them ends. Remote-control sessions are not in this set.
    ssh_created_p2p: Mutex<HashSet<String>>,
    /// Serializes device-id SSH dials so two clicks cannot each open a session.
    ssh_dial: tokio::sync::Mutex<()>,
    tunnel_listeners: Mutex<HashMap<u16, tokio::task::JoinHandle<()>>>,
    /// Shared with the [`BulkLink`] of every session.
    transfer_speed: Arc<RwLock<TransferSpeed>>,
    /// Links of the open sessions, readable while a transfer or the frame pump holds a session.
    bulk_links: Mutex<HashMap<String, Weak<BulkLink>>>,
    frontend: Box<dyn Frontend>,
    /// Background work also starts from functions called outside any runtime.
    runtime: tokio::runtime::Handle,
}

impl Controller {
    pub fn new(
        device_id: String,
        data_dir: PathBuf,
        runtime: tokio::runtime::Handle,
        frontend: Box<dyn Frontend>,
    ) -> Self {
        Self {
            device_id,
            data_dir,
            sessions: Mutex::new(HashMap::new()),
            hud_snapshots: Mutex::new(HashMap::new()),
            session_meta: Mutex::new(HashMap::new()),
            transfer_records: Mutex::new(Vec::new()),
            transfer_cancels: Mutex::new(HashMap::new()),
            ssh_records: Mutex::new(HashMap::new()),
            privacy: PrivacyManager::with_system_adapter(),
            audit: AuditLogRing::new(256),
            lan_peers: RwLock::new(Vec::new()),
            session_chats: Mutex::new(HashMap::new()),
            scheduler: Mutex::new(NodeScheduler::default()),
            pty_manager: PersistentPtyManager::new(),
            ssh_manager: SshSessionManager::new(),
            remote_pty_map: Mutex::new(HashMap::new()),
            remote_pty_rings: Mutex::new(HashMap::new()),
            session_cmd_tx: Mutex::new(HashMap::new()),
            session_kb_modes: Mutex::new(HashMap::new()),
            clipboard_syncs: Mutex::default(),
            ssh_tunnel_leases: Mutex::new(HashMap::new()),
            ssh_created_p2p: Mutex::new(HashSet::new()),
            ssh_dial: tokio::sync::Mutex::new(()),
            tunnel_listeners: Mutex::new(HashMap::new()),
            transfer_speed: Arc::default(),
            bulk_links: Mutex::default(),
            frontend,
            runtime,
        }
    }

    pub fn frontend(&self) -> &dyn Frontend {
        &*self.frontend
    }

    /// The device at the other end of a session.
    fn peer_of(&self, session_id: &str) -> String {
        self.session_meta
            .lock()
            .get(session_id)
            .map_or_else(|| session_id.to_owned(), |m| m.peer_device_id.clone())
    }

    /// Drops a session without telling the peer; for sessions whose other end was just cut off.
    pub fn forget_session(&self, session_id: &str) -> Option<SessionMonitorEntry> {
        let _ = self.privacy.deactivate(session_numeric_tag(session_id));
        self.sessions.lock().remove(session_id);
        self.session_chats.lock().remove(session_id);
        self.session_cmd_tx.lock().remove(session_id);
        self.session_kb_modes.lock().remove(session_id);
        self.clipboard_syncs.lock().remove(session_id);
        self.session_meta.lock().remove(session_id)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionMonitorEntry {
    pub session_id: String,
    pub peer_device_id: String,
    pub transport_path: String,
    pub width: u32,
    pub height: u32,
    pub rtt_ms: f64,
    pub connected_at_ms: u64,
    pub privacy_active: bool,
    /// How the session reaches the peer, for the session toolbar.
    pub link: Option<SessionLinkInfo>,
    /// For a session tunnelled through a P2P session (RDP over P2P): that session's id, whose
    /// link is the one to report.
    #[serde(skip)]
    pub link_via: Option<String>,
    /// `true` for a controller connected to this computer, `false` for a session this
    /// computer opened to control another one.
    pub incoming: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferMonitorEntry {
    pub transfer_id: String,
    pub session_id: String,
    pub peer_device_id: String,
    pub direction: String,
    pub file_name: String,
    pub source_path: String,
    pub target_path: String,
    pub bytes_total: u64,
    pub bytes_transferred: u64,
    pub status: String,
    pub started_at_ms: u64,
    /// Smoothed transfer rate while running (bytes/s); 0 otherwise.
    pub rate_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshMonitorEntry {
    pub pty_id: String,
    pub target: String,
    pub command: String,
    pub cols: u16,
    pub rows: u16,
    pub active: bool,
    pub started_at_ms: u64,
}

/// Local listener opened so one russh session can ride an E2EE P2P tunnel.
pub(super) struct SshTunnelLease {
    local_port: u16,
    p2p_session_id: String,
}

/// Remote PTY scrollback shared by the frame pump and the terminal view.
/// The frame pump can hold the session lock for seconds; the terminal must not.
pub(super) struct SharedPtyBuffer {
    ring: Mutex<RingScrollback>,
    read_sent_at: Mutex<Option<Instant>>,
}

impl SharedPtyBuffer {
    fn new() -> Self {
        Self {
            ring: Mutex::new(RingScrollback::new(DEFAULT_PTY_RING_BYTES)),
            read_sent_at: Mutex::new(None),
        }
    }
}

pub(super) fn enqueue_session_cmd(
    state: &Controller,
    p2p_sid: &str,
    msg: SessionMessage,
) -> Result<(), String> {
    let tx = state
        .session_cmd_tx
        .lock()
        .get(p2p_sid)
        .cloned()
        .ok_or_else(|| "P2P session is not accepting input commands".to_owned())?;
    tx.send(msg)
        .map_err(|_| "P2P session command queue closed".to_owned())
}

/// Zero-lock P2P input fast-path: transmits immediately if the session mutex is free, or wakes
/// `recv_matching`'s `tokio::select!` in 0.00 ms via `session_cmd_tx` when a frame wait holds the lock.
pub(super) async fn try_dispatch_p2p_input_fast(
    state: &Controller,
    session_id: &str,
    msg: SessionMessage,
) -> Option<Result<(), String>> {
    let tx = state.session_cmd_tx.lock().get(session_id).cloned()?;
    let handle = state.sessions.lock().get(session_id).cloned()?;
    if let Ok(mut guard) = handle.try_lock()
        && let ActiveRemoteSession::P2p(live) = &mut *guard
    {
        live.flush_cmd_queue(None).await;
        return Some(live.session.send_message(&msg).await.map(|_| ()));
    }
    Some(
        tx.send(msg)
            .map_err(|_| "P2P session command queue closed".to_owned()),
    )
}

pub fn now_epoch_ms() -> u64 {
    u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0)
}

pub fn session_numeric_tag(session_id: &str) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for b in session_id.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(1099511628211);
    }
    h.max(1)
}

/// Zero-pixel lightweight HUD telemetry & session state snapshot (replaces legacy Base64 frame polling).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionHudSnapshot {
    pub renderer_backend: String,
    pub net_rtt_ms: f64,
    pub frame_ms: f64,
    pub telemetry: Option<SessionTelemetry>,
    pub privacy_active: bool,
    pub displays: Vec<DisplayInfoWire>,
    pub messages: Vec<ChatMessage>,
    pub remote_cursor: Option<RemoteCursorSnapshot>,
    pub windows_sessions: Vec<WindowsSessionWire>,
    pub windows_session_id: u32,
    pub windows_session_ok: bool,
    pub windows_session_detail: Option<String>,
}

pub fn cleanup_session_resources(state: &Arc<Controller>, session_id: &str) {
    state.frontend.session_removed(session_id);
    state.hud_snapshots.lock().remove(session_id);
    state.session_cmd_tx.lock().remove(session_id);
    state.session_kb_modes.lock().remove(session_id);
    state.clipboard_syncs.lock().remove(session_id);
    let stale_ptys: Vec<String> = state
        .remote_pty_map
        .lock()
        .iter()
        .filter(|(_, (sid, _))| sid == session_id)
        .map(|(id, _)| id.clone())
        .collect();
    for pty_id in stale_ptys {
        state.remote_pty_map.lock().remove(&pty_id);
        state.remote_pty_rings.lock().remove(&pty_id);
    }
    let tag = session_numeric_tag(session_id);
    let _ = state.privacy.deactivate(tag);
    let mut owned_p2p: Option<String> = None;
    let removed = state.sessions.lock().remove(session_id);
    if let Some(arc) = removed {
        if let Ok(guard) = arc.try_lock()
            && let ActiveRemoteSession::Rdp(rdp) = &*guard
        {
            if let Some(tp) = rdp.tunnel_port
                && let Some(abort) = state.tunnel_listeners.lock().remove(&tp)
            {
                abort.abort();
            }
            owned_p2p = rdp.owned_p2p_session_id.clone();
        }
        spawn_graceful_p2p_close(state, arc);
    }
    state.session_meta.lock().remove(session_id);
    state.session_chats.lock().remove(session_id);
    if let Some(p2p_sid) = owned_p2p {
        let removed_p2p = state.sessions.lock().remove(&p2p_sid);
        if let Some(arc) = removed_p2p {
            spawn_graceful_p2p_close(state, arc);
        }
        state.session_meta.lock().remove(&p2p_sid);
        state.session_chats.lock().remove(&p2p_sid);
    }
}

pub(super) fn release_ssh_tunnel_lease(state: &Arc<Controller>, ssh_session_id: &str) {
    let Some(lease) = state.ssh_tunnel_leases.lock().remove(ssh_session_id) else {
        return;
    };
    if let Some(abort) = state.tunnel_listeners.lock().remove(&lease.local_port) {
        abort.abort();
    }
    let still_used = state
        .ssh_tunnel_leases
        .lock()
        .values()
        .any(|other| other.p2p_session_id == lease.p2p_session_id);
    if !still_used && state.ssh_created_p2p.lock().remove(&lease.p2p_session_id) {
        cleanup_session_resources(state, &lease.p2p_session_id);
    }
}

pub(super) fn abort_ssh_tunnel_attempt(
    state: &Arc<Controller>,
    local_port: u16,
    owned_p2p: &Option<String>,
) {
    if let Some(abort) = state.tunnel_listeners.lock().remove(&local_port) {
        abort.abort();
    }
    if let Some(p2p_sid) = owned_p2p {
        cleanup_session_resources(state, p2p_sid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A front end without windows: it only notes which sessions are gone.
    pub(super) struct Headless(pub(super) Arc<Mutex<Vec<String>>>);

    impl Frontend for Headless {
        fn network(&self) -> NetworkDefaults {
            NetworkDefaults {
                console_url: String::new(),
                connection_mode: ConnectionMode::Auto,
                enable_ipv6: true,
                enable_upnp: false,
            }
        }

        fn account(&self) -> SavedAccount {
            SavedAccount {
                console_url: String::new(),
                access_token: None,
                group_hash: None,
            }
        }

        fn session_closed(&self, _: &str, _: &str) {}

        fn transfer_progress(&self, _: &TransferMonitorEntry) {}

        fn drives_frames(&self, _: &str) -> bool {
            false
        }

        fn session_removed(&self, session_id: &str) {
            self.0.lock().push(session_id.to_owned());
        }
    }

    #[test]
    fn controller_opens_shows_and_closes_a_session_without_a_user_interface() {
        let dir = tempfile::tempdir().unwrap();
        let removed = Arc::new(Mutex::new(Vec::new()));
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let controller = Arc::new(Controller::new(
            "123456789".to_owned(),
            dir.path().to_owned(),
            runtime.handle().clone(),
            Box::new(Headless(Arc::clone(&removed))),
        ));

        let session_id = runtime.block_on(async {
            let id =
                open_remote_session(&controller, "loopback", None, None, None, None, None, None)
                    .await
                    .unwrap();
            let frame = poll_session_frame_native(&controller, &id).await.unwrap();
            assert_eq!((frame.telemetry.width, frame.telemetry.height), (640, 360));
            id
        });

        // As from a window's close handler: outside any runtime.
        close_remote_session(&controller, session_id.clone());
        assert!(controller.sessions.lock().is_empty());
        assert!(controller.session_meta.lock().is_empty());
        assert_eq!(*removed.lock(), [session_id]);
    }
}
