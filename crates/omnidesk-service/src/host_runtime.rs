//! Embeddable unattended P2P host runtime shared by the standalone omnidesk-service daemon
//! and the omnidesk-desktop GUI (with automatic UDP-to-WebSocket /ws/session fallback and
//! 30s RegisterPeer keepalive).

use crate::host_access::{Feature, SessionAccess, SessionConsent};
use omnidesk_core::bulk_link::{BulkLink, BulkPacer, relay_screen_kbps};
use omnidesk_core::{LanDiscovery, LanIdentity};
use omnidesk_crypto::generate_one_time_code;
use omnidesk_fs::{
    FILE_PREPARING_HEARTBEAT, FILE_PREPARING_MARKER, FileTransferManifest, QUIC_STREAM_CHUNK_SIZE,
    ResumableReceiver, StreamingFileSender, TransferChunkWire, default_remote_browse_path,
    get_system_clipboard_text, incoming_file_name, list_directory_or_drives, paste_staging_dir,
    resolve_incoming_path, sanitize_relative_path, set_system_clipboard_files,
    set_system_clipboard_text,
};
use omnidesk_input::{InputSink, RecordedInputSink};
use omnidesk_media::{
    CursorShapeCache, FrameSource, SyntheticFrameSource, SystemAudioCapture, TileDeltaEncoder,
    UnifiedVideoEncoder,
};
#[cfg(not(unix))]
use omnidesk_net::DEFAULT_WINDOWS_IPC_ADDR;
use omnidesk_net::secret_store::{read_secret, write_secret};
#[cfg(unix)]
use omnidesk_net::unix_ipc_socket_path;
use omnidesk_net::{
    BulkUdpLane, ConsoleNetClient, DaemonChatMessage, DaemonControllerInfo, DaemonIpcEnvelope,
    DaemonIpcRequest, DaemonIpcResponse, DaemonLanPeer, DaemonLanStatus, DaemonPendingConsent,
    DaemonServiceInfo, DaemonServicePolicy, DaemonStatusSnapshot, DaemonTransferInfo,
    EncryptedUdpPeerSession, FixedPassword, HostAccount, HostAuthPolicy, HostFeatures,
    HostStateBundle, IPC_ELEVATION_REQUIRED, NodeScheduler, P2pTransportPath, QUIC_STREAM_TAG_FILE,
    QuicPeerSession, authenticate_host_session, load_or_generate_access_code,
    load_or_generate_device_identity, load_or_generate_ipc_token, local_ip_facing_peer,
    read_quic_stream_msg, resolve_peer_bulk_addr, verify_ipc_token, write_quic_stream_msg,
};
use omnidesk_net::{LAN_DIRECT_PORT, LanDirectListener};
use omnidesk_privacy::PrivacyManager;
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, RemoteDirEntryWire, SessionMessage,
};
use omnidesk_rdp::{INITIAL_CHANNEL_CREDITS, MuxFrame, PortForwardMux};
use omnidesk_ssh::PersistentPtyManager;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// End a remote session when the controller has sent nothing for this long (controllers send a
/// keepalive every 5s even when their window is minimized), so a vanished controller no longer
/// leaves the host unregistered from all signal nodes (`PEER_OFFLINE`) indefinitely.
/// A controller silent this long is gone (its keep-alive arrives every 2 s).
const HOST_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(not(unix))]
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

/// Configuration for running the unattended P2P host runtime (either standalone or embedded in desktop).
#[derive(Debug, Clone)]
pub struct HostDaemonConfig {
    pub console_url: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub access_token: Option<String>,
    pub shared_access_token: Option<Arc<RwLock<String>>>,
    pub group_hash: Option<[u8; 32]>,
    pub access_password: Option<String>,
    pub allow_control: bool,
    pub allow_same_account_direct: bool,
    pub auto_lock_on_disconnect: bool,
    pub data_dir: PathBuf,
    /// Set when this host is the session agent of the system service.
    pub agent: Option<AgentHooks>,
}

/// What the session agent adds around the host runtime.
#[derive(Debug, Clone)]
pub struct AgentHooks {
    #[cfg(windows)]
    pub pipe: String,
    pub account: Arc<RwLock<HostAccount>>,
    /// Bumped to restart the host with the state now on disk.
    pub reload: watch::Sender<u64>,
    /// Turns `true` when the agent is about to exit.
    pub shutdown: watch::Receiver<bool>,
}

/// File name of the account a service host is bound to, in its data folder.
pub const HOST_ACCOUNT_FILE: &str = "host_account";

/// Where files from a controller land. A session agent runs as SYSTEM and uses the folder of
/// whoever is logged in at that moment.
fn receive_dir(data_dir: &std::path::Path) -> PathBuf {
    #[cfg(windows)]
    if let Some(dir) = crate::win_service::user_receive_dir() {
        return dir;
    }
    data_dir.join("received-files")
}

/// What this host presents to the Console. Normally a token signed with the device key, so the
/// host works without the owner's login. The owner's login is used when the Console does not
/// accept device tokens (an older version, or a device not registered yet).
pub struct ConsoleCredential {
    device_key: ed25519_dalek::SigningKey,
    user_token: Option<Arc<RwLock<String>>>,
    device_token_rejected: AtomicBool,
}

impl ConsoleCredential {
    fn new(
        device_key: ed25519_dalek::SigningKey,
        user_token: Option<Arc<RwLock<String>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            device_key,
            user_token,
            device_token_rejected: AtomicBool::new(false),
        })
    }

    fn user_token(&self) -> Option<String> {
        self.user_token
            .as_ref()
            .map(|t| t.read().clone())
            .filter(|t| !t.trim().is_empty())
    }

    fn device_token(&self) -> String {
        omnidesk_crypto::sign_device_token(&self.device_key, now_unix())
    }

    fn bearer(&self) -> String {
        if self.device_token_rejected.load(Ordering::Relaxed)
            && let Some(user) = self.user_token()
        {
            return user;
        }
        self.device_token()
    }

    /// Records a refused call. Returns `true` when retrying with the other credential may help.
    fn note_unauthorized(&self) -> bool {
        self.user_token().is_some() && !self.device_token_rejected.swap(true, Ordering::Relaxed)
    }
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

pub struct ResolvedConsoleContext {
    pub node: omnidesk_net::DiscoveredSignalNode,
    pub backup_node: Option<omnidesk_net::DiscoveredSignalNode>,
    pub candidate_nodes: Vec<omnidesk_net::DiscoveredSignalNode>,
    pub healthy_host_nodes: Vec<omnidesk_net::DiscoveredSignalNode>,
    pub group_hash: Option<[u8; 32]>,
    pub auth_session: Option<omnidesk_net::ConsoleAuthSession>,
    pub root_vk: Option<ed25519_dalek::VerifyingKey>,
}

pub async fn resolve_console_node(
    cfg: &HostDaemonConfig,
    device_name: &str,
) -> Result<ResolvedConsoleContext, String> {
    let client = ConsoleNetClient::new(&cfg.console_url)?;
    let mut scheduler = NodeScheduler::default();
    let cache_path = cfg.data_dir.join("netmap.cache.bin");
    let root_vk = client.fetch_or_pin_root_vk(&cfg.data_dir).await;

    let (auth_session, mut group_hash) = if let (Some(user), Some(pass)) =
        (&cfg.username, &cfg.password)
    {
        match client.login(user, pass, device_name).await {
            Ok(auth) => {
                let gh = auth.group_hash;
                (Some(auth), gh)
            }
            Err(err) => {
                tracing::warn!(error = %err, "Console login failed; attempting L3 offline netmap cache");
                (None, cfg.group_hash)
            }
        }
    } else {
        (None, cfg.group_hash)
    };

    // Load persisted group hash from `--pair` if no account login was provided.
    if group_hash.is_none()
        && let Ok(hex_str) = std::fs::read_to_string(cfg.data_dir.join("account_group_hash.txt"))
        && let Ok(raw) = hex::decode(hex_str.trim())
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        group_hash = Some(arr);
    }

    let account_token = auth_session
        .as_ref()
        .map(|a| a.access_token.clone())
        .or_else(|| cfg.access_token.clone())
        .or_else(|| {
            // Paired without a login: the device key is enough.
            group_hash?;
            let (sk, _, _) = load_or_generate_device_identity(&cfg.data_dir).ok()?;
            Some(omnidesk_crypto::sign_device_token(&sk, now_unix()))
        });

    let netmap = if let Some(tok) = account_token.as_deref() {
        match client.fetch_account_netmap(tok).await {
            Ok(nm) => nm,
            Err(err) => {
                tracing::warn!(error = %err, "Account SignedNetMap fetch failed; falling back to public netmap / L3 cache");
                match client.fetch_public_netmap().await {
                    Ok(nm) => nm,
                    Err(_) => ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref())
                        .ok_or(err)?,
                }
            }
        }
    } else {
        match client.fetch_public_netmap().await {
            Ok(nm) => nm,
            Err(err) => {
                tracing::warn!(error = %err, "Public SignedNetMap fetch failed; falling back to L3 cache");
                ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref()).ok_or(err)?
            }
        }
    };

    let (node, backup_node, probes) = ConsoleNetClient::probe_and_select_nodes(
        &netmap,
        root_vk.as_ref(),
        Some(&cache_path),
        &mut scheduler,
    )
    .await?;
    let candidate_nodes =
        ConsoleNetClient::rank_candidate_nodes(&netmap, &node, backup_node.as_ref(), &probes, None);
    let healthy_host_nodes =
        ConsoleNetClient::healthy_host_nodes(&netmap, &node, backup_node.as_ref(), &probes, 4);
    Ok(ResolvedConsoleContext {
        node,
        backup_node,
        candidate_nodes,
        healthy_host_nodes,
        group_hash,
        auth_session,
        root_vk,
    })
}

/// Subscribes `omnidesk-service` to Console's real-time `/api/v1/console/ws` channel so this host
/// acts as a LAN Proxy Wake-on-LAN forwarder (`wake_on_lan_dispatched`) and receives L1
/// `account_netmap_updated` signed topology pushes without restarts.
fn spawn_console_ws_agent(
    console_url: String,
    credential: Arc<ConsoleCredential>,
    local_device_id: String,
    data_dir: PathBuf,
    root_vk: Option<ed25519_dalek::VerifyingKey>,
    live_netmap: Arc<RwLock<Option<omnidesk_proto::SignedNetMap>>>,
    netmap_notify: Arc<tokio::sync::Notify>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        use futures_util::StreamExt as _;
        let base = console_url.trim_end_matches('/');
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            format!("wss://{base}")
        };

        loop {
            let current_tok = credential.bearer();
            let ws_url = format!("{ws_base}/api/v1/console/ws?token={current_tok}");
            if let Ok((mut ws_stream, _)) = tokio_tungstenite::connect_async(&ws_url).await {
                tracing::info!(device_id = %local_device_id, "Connected host Console WS agent (Proxy WoL + L1 NetMap)");
                while let Some(Ok(msg)) = ws_stream.next().await {
                    let Ok(txt) = msg.into_text() else {
                        continue;
                    };
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
                        continue;
                    };
                    match val.get("type").and_then(|v| v.as_str()) {
                        Some("wake_on_lan_dispatched") => {
                            let via = val
                                .get("via_peer_device_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let mac_str = val
                                .get("mac_address")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let target = val
                                .get("target_device_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if (via.is_empty() || via == local_device_id)
                                && let Ok(mac) = omnidesk_core::parse_mac_address(mac_str)
                            {
                                match omnidesk_core::send_wol_magic_packet(
                                    mac,
                                    SocketAddr::from(([255, 255, 255, 255], 9)),
                                )
                                .await
                                {
                                    Ok(_) => {
                                        let _ = omnidesk_core::send_wol_magic_packet(
                                            mac,
                                            SocketAddr::from(([255, 255, 255, 255], 7)),
                                        )
                                        .await;
                                        tracing::info!(
                                            target_device_id = target,
                                            mac = mac_str,
                                            "Broadcast Proxy Wake-on-LAN magic packet onto local LAN"
                                        );
                                    }
                                    Err(err) => {
                                        tracing::warn!(error = %err, mac = mac_str, "Proxy WoL broadcast failed");
                                    }
                                }
                            }
                        }
                        Some("account_netmap_updated") => {
                            if let Some(nm_val) = val.get("netmap")
                                && let Ok(signed) = serde_json::from_value::<
                                    omnidesk_proto::SignedNetMap,
                                >(nm_val.clone())
                            {
                                let cache_path = data_dir.join("netmap.cache.bin");
                                if let Some(vk) = root_vk {
                                    let store = omnidesk_net::NetMapStore::new(vk);
                                    let now = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map_or(0, |d| d.as_secs() as i64);
                                    if store.apply_update(signed.clone(), now).is_ok() {
                                        let _ = store.save_cache(&cache_path);
                                        *live_netmap.write() = Some(signed.clone());
                                        netmap_notify.notify_waiters();
                                        tracing::debug!(
                                            revision = signed.payload.revision,
                                            "Verified, saved, and signaled L1 SignedNetMap hot-reload"
                                        );
                                    } else {
                                        tracing::warn!("Rejected unverified L1 SignedNetMap push");
                                    }
                                } else if let Ok(raw) = bincode::serialize(&signed) {
                                    let _ = std::fs::create_dir_all(&data_dir);
                                    let _ = std::fs::write(&cache_path, raw);
                                    *live_netmap.write() = Some(signed);
                                    netmap_notify.notify_waiters();
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    })
}

/// Registers this host in Console Fleet, sends 30s hardware/presence heartbeats, applies
/// `sameAccountOnly` policy directives, and, while the Console still needs the owner's login,
/// rotates its access token every 10 minutes.
#[allow(clippy::too_many_arguments)]
fn spawn_console_device_agent(
    console_url: String,
    credential: Arc<ConsoleCredential>,
    initial_refresh_token: Option<String>,
    runtime: Arc<HostRuntimeState>,
    identity_pubkey_hex: String,
    node_id: String,
    nat_kind_shared: Arc<RwLock<String>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(client) = ConsoleNetClient::new(&console_url) else {
            return;
        };
        let mut refresh_tok = initial_refresh_token;
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| format!("omnidesk-{}", runtime.device_id));
        let platform = std::env::consts::OS.to_owned();
        let arch = std::env::consts::ARCH.to_owned();
        let lan_cands = omnidesk_net::gather_lan_candidates(36588);
        let lan_ip = lan_cands
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| lan_cands.first())
            .map(|a| a.ip().to_string());
        let lan_subnet_hint = lan_ip.as_deref().and_then(|ip| {
            let parts: Vec<&str> = ip.split('.').collect();
            (parts.len() == 4).then(|| format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]))
        });

        let reg_payload = serde_json::json!({
            "deviceId": runtime.device_id,
            "identityPubkeyHex": identity_pubkey_hex,
            "alias": hostname,
            "hostname": hostname,
            "platform": platform,
            "osVersion": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
            "arch": arch,
            "clientVersion": env!("CARGO_PKG_VERSION"),
            "lanIp": lan_ip,
            "lanSubnetHint": lan_subnet_hint,
            "deviceProof": credential.device_token(),
        });
        // Only the owner can bind a device. Without a login it was bound by pairing before.
        if let Some(owner) = credential.user_token()
            && let Err(e) = client.register_device(&owner, &reg_payload).await
        {
            tracing::warn!(error = %e, "Console device registration failed");
        }

        let mut last_refresh = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        let presence_bump = Arc::clone(&runtime.presence_bump);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = presence_bump.notified() => {}
            }
            if let Some(rt) = refresh_tok.clone()
                && let Some(user_token) = &credential.user_token
                && last_refresh.elapsed() >= Duration::from_secs(10 * 60)
                && let Ok(refreshed) = client.refresh_session(&rt).await
            {
                *user_token.write() = refreshed.access_token;
                if let Some(next_rt) = refreshed.refresh_token {
                    refresh_tok = Some(next_rt);
                }
                last_refresh = Instant::now();
            }

            let active_sessions = runtime.controllers.read().len() as u32;
            let public_ip = runtime
                .observed_public_addr
                .read()
                .as_deref()
                .and_then(|s| s.split(':').next())
                .map(ToOwned::to_owned);
            let nat_kind = nat_kind_shared.read().clone();
            let hb = serde_json::json!({
                "deviceId": runtime.device_id,
                "hostname": hostname,
                "platform": platform,
                "arch": arch,
                "clientVersion": env!("CARGO_PKG_VERSION"),
                "lanIp": lan_ip,
                "lanSubnetHint": lan_subnet_hint,
                "publicIp": public_ip,
                "connectedNodeId": node_id,
                "natKind": nat_kind,
                "activeSessions": active_sessions,
                "unattendedActive": true,
                "peerRelayAssist": runtime.policy.read().peer_relay_assist,
            });
            let mut sent = client
                .send_device_heartbeat(&credential.bearer(), &hb)
                .await;
            if sent.as_ref().is_err_and(|e| e.contains("HTTP 401"))
                && credential.note_unauthorized()
            {
                tracing::info!("Console does not accept device tokens; using the account login");
                sent = client
                    .send_device_heartbeat(&credential.bearer(), &hb)
                    .await;
            }
            match sent {
                Ok(Some(same_acct_only)) => {
                    // Console's `sameAccountOnly` is the Zero-Trust Lock ("reject other accounts"),
                    // orthogonal to the host's local `allow_same_account_direct` ("skip code for same account").
                    runtime.policy.write().same_account_only = same_acct_only;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::debug!(error = %e, "Console device heartbeat failed");
                }
            }
        }
    })
}

fn open_host_capture_and_input() -> (Box<dyn FrameSource>, Box<dyn InputSink>, u32, u32, bool) {
    #[cfg(target_os = "windows")]
    {
        match omnidesk_media::WindowsFrameSource::open() {
            Ok(mut win_src) => {
                // DXGI's first AcquireNextFrame often times out, and the GDI seed can fail
                // once before this worker is attached to the input desktop. Discarding the
                // capturer here pinned the whole session on the synthetic bar.
                if let Err(err) = win_src.capture_rgba(0) {
                    tracing::warn!(
                        error = %err,
                        "First Windows capture probe failed; keeping the live capturer"
                    );
                }
                let displays = win_src.displays();
                let (w, h) = displays
                    .first()
                    .map_or((1920, 1080), |d| (d.width, d.height));
                let dxgi_active = win_src.is_dxgi_active();
                tracing::info!(
                    width = w,
                    height = h,
                    displays = displays.len(),
                    dxgi = dxgi_active,
                    "Opened live Windows desktop capture (DXGI Desktop Duplication + GDI fallback)"
                );
                let input: Box<dyn InputSink> =
                    Box::new(omnidesk_input::WindowsInputSink::open(w, h));
                return (Box::new(win_src), input, w, h, true);
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Windows desktop capture unavailable; this process has no interactive monitors (often a Session 0 service)"
                );
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(mac_src) = omnidesk_media::MacOsFrameSource::open() {
            let displays = mac_src.displays();
            let (w, h) = displays
                .first()
                .map_or((1920, 1080), |d| (d.width, d.height));
            tracing::info!(
                width = w,
                height = h,
                displays = displays.len(),
                "Opened live macOS CoreGraphics desktop capture + CGEvent input sink"
            );
            let input: Box<dyn InputSink> = Box::new(omnidesk_input::MacOsInputSink::open(w, h));
            return (Box::new(mac_src), input, w, h, true);
        }
    }
    #[cfg(target_os = "linux")]
    {
        // On Wayland, X11 is only a compatibility layer whose root window stays black.
        if omnidesk_media::is_wayland_session() {
            match open_wayland_capture() {
                Ok((source, input)) => {
                    let (w, h) = source
                        .displays()
                        .first()
                        .map_or((1920, 1080), |d| (d.width, d.height));
                    return (source, input, w, h, true);
                }
                Err(e) => tracing::warn!(error = %e, "Wayland desktop capture unavailable"),
            }
        } else if let Ok(x11_src) = omnidesk_media::X11FrameSource::open(0) {
            let (w, h) = x11_src.output_dimensions();
            let (nw, nh) = x11_src.native_dimensions();
            tracing::info!(
                native_w = nw,
                native_h = nh,
                stream_w = w,
                stream_h = h,
                "Opened live X11 desktop capture (native resolution)"
            );
            let input: Box<dyn InputSink> = match omnidesk_input::X11InputSink::open(w, h) {
                Ok(sink) => Box::new(sink),
                Err(_) => match omnidesk_input::LinuxUinputSink::open(w, h) {
                    Ok(uinput) => Box::new(uinput),
                    Err(e) => {
                        tracing::warn!(error = %e, "X11 & uinput sinks unavailable; using recorded fallback");
                        Box::new(RecordedInputSink::new())
                    }
                },
            };
            return (Box::new(x11_src), input, w, h, true);
        }
    }
    tracing::warn!("No live desktop capturer; streaming the 1920x1080 \"no signal\" placeholder");
    let src = SyntheticFrameSource::new(1920, 1080);
    (
        Box::new(src),
        Box::new(RecordedInputSink::new()),
        1920,
        1080,
        false,
    )
}

/// wlroots compositors let `grim` read the screen without asking; GNOME and KDE need the
/// desktop portal.
#[cfg(target_os = "linux")]
#[allow(clippy::type_complexity)]
fn open_wayland_capture() -> Result<(Box<dyn FrameSource>, Box<dyn InputSink>), String> {
    use omnidesk_media::portal_capture::{PortalDesktop, PortalFrameSource, permission_saved};

    let size = |source: &dyn FrameSource| {
        source
            .displays()
            .first()
            .map_or((1920, 1080), |d| (d.width, d.height))
    };
    let kernel_input = |(w, h): (u32, u32)| -> Box<dyn InputSink> {
        match omnidesk_input::LinuxUinputSink::open(w, h) {
            Ok(uinput) => Box::new(uinput),
            Err(e) => {
                tracing::warn!(error = %e, "No way to inject input on this Wayland desktop");
                Box::new(RecordedInputSink::new())
            }
        }
    };
    if let Ok(source) = omnidesk_media::WaylandFrameSource::open() {
        let input = kernel_input(size(&source));
        return Ok((Box::new(source), input));
    }
    // Without a saved permission somebody has to answer a dialog on this computer.
    let wait = Duration::from_secs(if permission_saved() { 8 } else { 25 });
    let desktop = PortalDesktop::open(wait)?;
    let source = PortalFrameSource::open(Arc::clone(&desktop))?;
    let (w, h) = size(&source);
    let input: Box<dyn InputSink> = if desktop.can_control() {
        Box::new(crate::portal_input::PortalInputSink::new(desktop, w, h))
    } else {
        kernel_input((w, h))
    };
    Ok((Box::new(source), input))
}

pub async fn bridge_tcp_over_session(
    session: &mut EncryptedUdpPeerSession,
    channel_id: u32,
    mut stream: TcpStream,
) -> Result<(), String> {
    let mut tcp_buf = vec![0u8; 4096];
    let mut seq: u32 = 0;
    loop {
        tokio::select! {
            read_res = stream.read(&mut tcp_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = session.send_message(&SessionMessage::TunnelClose { channel_id }).await;
                        break;
                    }
                    Ok(n) => {
                        seq = seq.wrapping_add(1);
                        session.send_message(&SessionMessage::TunnelData {
                            channel_id,
                            seq,
                            payload: tcp_buf[..n].to_vec(),
                        }).await?;
                    }
                    Err(e) => {
                        let _ = session.send_message(&SessionMessage::TunnelClose { channel_id }).await;
                        return Err(format!("TCP read error: {e}"));
                    }
                }
            }
            peer_res = session.recv_message(Duration::from_secs(60)) => {
                match peer_res? {
                    SessionMessage::TunnelData { channel_id: cid, payload, .. } if cid == channel_id => {
                        stream.write_all(&payload).await.map_err(|e| format!("TCP write error: {e}"))?;
                    }
                    SessionMessage::TunnelClose { channel_id: cid } if cid == channel_id => {
                        break;
                    }
                    SessionMessage::SessionClose => break,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

async fn recv_bulk_lane_opt(lane: Option<&BulkUdpLane>) -> Result<SessionMessage, String> {
    match lane {
        Some(l) => l.recv_message(Duration::from_secs(3600)).await,
        None => std::future::pending().await,
    }
}

async fn send_file_plane_message(
    session: &mut EncryptedUdpPeerSession,
    bulk_lane: Option<&BulkUdpLane>,
    msg: &SessionMessage,
) {
    if let Some(lane) = bulk_lane
        && lane.is_verified()
        && lane.peer_addr().is_some()
        && lane.send_message(msg).await.is_ok()
    {
        return;
    }
    let _ = session.send_message(msg).await;
}

/// Decides which connections a session may have forwarded.
#[derive(Clone)]
struct TunnelGate {
    runtime: Arc<HostRuntimeState>,
    access: SessionAccess,
    peer_device_id: String,
}

impl TunnelGate {
    fn features(&self) -> HostFeatures {
        self.runtime.policy.read().features.clone()
    }

    async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        let connecting = async {
            let addresses = self
                .access
                .resolve(|| self.features(), host, port)
                .await
                .inspect_err(|reason| {
                    tracing::warn!(target: "omnidesk_service::audit", peer = %self.peer_device_id, target_host = %host, port, %reason, "Refused a tunnel");
                })?;
            TcpStream::connect(addresses.as_slice())
                .await
                .map_err(|e| format!("TCP connect to {host}:{port} failed: {e}"))
        };
        let stream = tokio::time::timeout(Duration::from_secs(6), connecting)
            .await
            .map_err(|_| format!("TCP connect to {host}:{port} timed out"))??;
        tracing::info!(target: "omnidesk_service::audit", peer = %self.peer_device_id, target_host = %host, port, address = ?stream.peer_addr().ok(), "Opened a tunnel");
        Ok(stream)
    }

    /// Returns once the settings no longer allow a connection to `address`.
    async fn revoked(
        &self,
        mut changes: watch::Receiver<()>,
        host: &str,
        address: Option<SocketAddr>,
    ) {
        loop {
            let allowed = address.is_some_and(|address| {
                self.access
                    .may_reach(&self.features(), host, address)
                    .is_ok()
            });
            if !allowed || changes.changed().await.is_err() {
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_host_mux_tunnel(
    channel_id: u32,
    target_host: String,
    target_port: u16,
    initial_credits: u32,
    mux: Arc<PortForwardMux>,
    tunnel_writers: &mut HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>,
    out_tx: mpsc::Sender<SessionMessage>,
    emit_open_ack: bool,
    gate: TunnelGate,
) {
    let open_frame = MuxFrame::Open {
        channel_id,
        target_host: target_host.clone(),
        target_port,
        initial_credits,
    };
    let accepted = matches!(
        mux.accept_remote_open(&open_frame),
        Ok(MuxFrame::OpenAck { accepted: true, .. })
    );
    let (wr_tx, mut wr_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    if accepted {
        tunnel_writers.insert(channel_id, wr_tx);
    }

    tokio::spawn(async move {
        // Taken before the check, so no change is missed in between.
        let changes = gate.runtime.policy_changed.subscribe();
        let connected = if accepted {
            let connected = gate.connect(&target_host, target_port).await;
            if connected.is_err() {
                mux.close_channel(channel_id);
            }
            connected
        } else {
            Err("PortForwardMux channel limit reached".to_owned())
        };
        if emit_open_ack {
            let _ = out_tx
                .send(SessionMessage::TunnelOpenAck {
                    channel_id,
                    accepted: connected.is_ok(),
                    error: connected.as_ref().err().cloned(),
                })
                .await;
        }
        let Ok(tcp) = connected else {
            let _ = out_tx
                .send(SessionMessage::TunnelClose { channel_id })
                .await;
            return;
        };
        let _ = tcp.set_nodelay(true);
        let address = tcp.peer_addr().ok();

        let (mut rd, mut wr) = tcp.into_split();
        let mux_wr = Arc::clone(&mux);
        let out_wr = out_tx.clone();
        let writer_task = tokio::spawn(async move {
            while let Some(chunk) = wr_rx.recv().await {
                let len = u32::try_from(chunk.len()).unwrap_or(0);
                if wr.write_all(&chunk).await.is_err() {
                    break;
                }
                if let Ok(Some(MuxFrame::WindowUpdate { delta_credits, .. })) =
                    mux_wr.on_rx_drained(channel_id, len)
                {
                    let _ = out_wr
                        .send(SessionMessage::TunnelAck {
                            channel_id,
                            ack_seq: delta_credits,
                        })
                        .await;
                }
            }
            let _ = wr.shutdown().await;
        });

        let to_controller = async {
            let mut buf = vec![0u8; 8192];
            let mut seq: u32 = 0;
            while let Ok(n @ 1..) = rd.read(&mut buf).await {
                seq = seq.wrapping_add(1);
                let data = SessionMessage::TunnelData {
                    channel_id,
                    seq,
                    payload: buf[..n].to_vec(),
                };
                if out_tx.send(data).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            () = to_controller => {}
            () = gate.revoked(changes, &target_host, address) => {
                tracing::info!(target: "omnidesk_service::audit", peer = %gate.peer_device_id, target_host = %target_host, port = target_port, "Closed a tunnel that is no longer allowed");
            }
        }

        writer_task.abort();
        mux.close_channel(channel_id);
        let _ = out_tx
            .send(SessionMessage::TunnelClose { channel_id })
            .await;
    });
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HostRuntimePolicy {
    allow_incoming_control: bool,
    allow_same_account_direct: bool,
    #[serde(default)]
    same_account_only: bool,
    allow_remote_input: bool,
    allow_clipboard_sync: bool,
    #[serde(flatten)]
    pub(crate) features: HostFeatures,
    #[serde(default)]
    auto_lock_on_disconnect: bool,
    #[serde(default)]
    require_2fa: bool,
    #[serde(default)]
    require_manual_consent: bool,
    #[serde(default = "default_true")]
    peer_relay_assist: bool,
    #[serde(default = "default_max_peer_relay_mbps")]
    max_peer_relay_mbps: u32,
    #[serde(default = "default_access_code_mode")]
    pub(crate) access_code_mode: String,
    #[serde(default = "default_temp_code_rotation")]
    temp_code_rotation: String,
    #[serde(default = "default_true")]
    enable_ipv6: bool,
    #[serde(default = "default_true")]
    enable_upnp: bool,
}

fn default_true() -> bool {
    true
}

fn default_max_peer_relay_mbps() -> u32 {
    4
}

fn default_access_code_mode() -> String {
    "temp_only".to_owned()
}

fn default_temp_code_rotation() -> String {
    "after_session".to_owned()
}

impl HostRuntimePolicy {
    fn load_or_default(data_dir: &std::path::Path, cfg: &HostDaemonConfig) -> Self {
        let path = data_dir.join("host_policy.json");
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(mut parsed) = serde_json::from_str::<Self>(&raw)
        {
            if cfg.auto_lock_on_disconnect {
                parsed.auto_lock_on_disconnect = true;
            }
            return parsed;
        }
        Self {
            allow_incoming_control: cfg.allow_control,
            allow_same_account_direct: cfg.allow_same_account_direct,
            same_account_only: false,
            allow_remote_input: true,
            allow_clipboard_sync: true,
            features: HostFeatures::default(),
            auto_lock_on_disconnect: cfg.auto_lock_on_disconnect,
            require_2fa: false,
            require_manual_consent: false,
            peer_relay_assist: false,
            max_peer_relay_mbps: 4,
            access_code_mode: default_access_code_mode(),
            temp_code_rotation: default_temp_code_rotation(),
            enable_ipv6: true,
            enable_upnp: true,
        }
    }

    /// Takes over the fields an `UpdatePolicy` request sets.
    fn apply(&mut self, req: &DaemonIpcRequest) {
        let DaemonIpcRequest::UpdatePolicy {
            allow_incoming_control,
            allow_same_account_direct,
            allow_remote_input,
            allow_clipboard_sync,
            allow_file_transfer,
            allow_file_read,
            allow_file_write,
            terminal_access,
            local_tunnel_access,
            lan_tunnel_access,
            lan_tunnel_targets,
            auto_lock_on_disconnect,
            require_2fa,
            peer_relay_assist,
            max_peer_relay_mbps,
            require_manual_consent,
            access_code_mode,
            temp_code_rotation,
            enable_ipv6,
            enable_upnp,
        } = req
        else {
            return;
        };
        fn set<T: Clone>(field: &mut T, value: &Option<T>) {
            if let Some(value) = value {
                *field = value.clone();
            }
        }
        set(&mut self.allow_incoming_control, allow_incoming_control);
        set(
            &mut self.allow_same_account_direct,
            allow_same_account_direct,
        );
        set(&mut self.allow_remote_input, allow_remote_input);
        set(&mut self.allow_clipboard_sync, allow_clipboard_sync);
        let features = &mut self.features;
        if allow_file_read.is_none() && allow_file_write.is_none() {
            set(&mut features.allow_file_read, allow_file_transfer);
            set(&mut features.allow_file_write, allow_file_transfer);
        }
        set(&mut features.allow_file_read, allow_file_read);
        set(&mut features.allow_file_write, allow_file_write);
        set(&mut features.terminal_access, terminal_access);
        set(&mut features.local_tunnel_access, local_tunnel_access);
        set(&mut features.lan_tunnel_access, lan_tunnel_access);
        set(&mut features.lan_tunnel_targets, lan_tunnel_targets);
        set(&mut self.auto_lock_on_disconnect, auto_lock_on_disconnect);
        set(&mut self.require_2fa, require_2fa);
        set(&mut self.require_manual_consent, require_manual_consent);
        set(&mut self.peer_relay_assist, peer_relay_assist);
        set(
            &mut self.max_peer_relay_mbps,
            &max_peer_relay_mbps.map(|v| v.clamp(1, 1000)),
        );
        if let Some(mode @ ("temp_only" | "temp_and_fixed" | "fixed_only")) =
            access_code_mode.as_deref()
        {
            self.access_code_mode = mode.to_owned();
        }
        if let Some(rotation @ ("after_session" | "hourly" | "daily" | "manual")) =
            temp_code_rotation.as_deref()
        {
            self.temp_code_rotation = rotation.to_owned();
        }
        set(&mut self.enable_ipv6, enable_ipv6);
        set(&mut self.enable_upnp, enable_upnp);
    }

    pub(crate) fn save(&self, data_dir: &std::path::Path) {
        let _ = std::fs::create_dir_all(data_dir);
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(data_dir.join("host_policy.json"), json);
        }
    }
}

fn decode_base32_rfc4648(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u8;
    for ch in input.trim().chars() {
        if ch == '=' || ch.is_whitespace() || ch == '-' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Chat messages kept for the host's connection card.
const MAX_HOST_CHAT_MESSAGES: usize = 200;
/// Longest chat message accepted, in characters.
const MAX_HOST_CHAT_CHARS: usize = 4000;

pub(crate) struct HostRuntimeState {
    device_id: String,
    data_dir: PathBuf,
    ipc_token: String,
    started_at: Instant,
    signal_server: RwLock<String>,
    observed_public_addr: Arc<RwLock<Option<String>>>,
    access_code: RwLock<String>,
    code_rotated_at: RwLock<Instant>,
    permanent_password: RwLock<Option<FixedPassword>>,
    totp_secret: RwLock<Option<Vec<u8>>>,
    policy: RwLock<HostRuntimePolicy>,
    /// Signals every change of `policy`, so open tunnels end when they are no longer allowed.
    policy_changed: watch::Sender<()>,
    controllers: RwLock<Vec<DaemonControllerInfo>>,
    transfers: RwLock<Vec<DaemonTransferInfo>>,
    /// Chat with connected controllers, oldest first, at most `MAX_HOST_CHAT_MESSAGES`.
    chats: RwLock<Vec<DaemonChatMessage>>,
    /// Outbound message queue of each live session, so IPC requests (host chat replies) can
    /// send to the controller.
    session_outbox: RwLock<HashMap<String, mpsc::Sender<SessionMessage>>>,
    pending_consent: RwLock<Option<DaemonPendingConsent>>,
    consent_responder:
        RwLock<Option<(String, tokio::sync::oneshot::Sender<Option<SessionConsent>>)>>,
    pty_manager: PersistentPtyManager,
    /// Ends all sessions on every change; `HOST_RESTARTING` says why.
    disconnect_tx: watch::Sender<u64>,
    agent: Option<AgentHooks>,
    /// Wakes the Console heartbeat immediately when a session starts or ends,
    /// so presence does not stay `in_session` for a full 30s tick.
    presence_bump: Arc<tokio::sync::Notify>,
    /// LAN discovery (beacons + peer list), shared with the GUI over IPC.
    lan: Option<LanDiscovery>,
}

/// `disconnect_tx` value when the host process is about to be replaced.
const HOST_RESTARTING: u64 = u64::MAX;

impl HostRuntimeState {
    /// Whether a request changes who may access this computer.
    fn changes_protected_settings(&self, req: &DaemonIpcRequest) -> bool {
        match req {
            DaemonIpcRequest::UpdatePolicy { .. } => {
                let current = self.policy.read().clone();
                let mut next = current.clone();
                next.apply(req);
                next != current
            }
            DaemonIpcRequest::SetPermanentPassword { .. }
            | DaemonIpcRequest::ConfigureTotp { .. }
            | DaemonIpcRequest::GrantAdmin { .. }
            | DaemonIpcRequest::SetHostAccount { .. }
            | DaemonIpcRequest::ImportHostState { .. } => true,
            DaemonIpcRequest::GetStatus
            | DaemonIpcRequest::RotateAccessCode
            | DaemonIpcRequest::RespondConsent { .. }
            | DaemonIpcRequest::DisconnectSession { .. }
            | DaemonIpcRequest::DisconnectAll
            | DaemonIpcRequest::SendChat { .. }
            | DaemonIpcRequest::ListLanPeers { .. }
            | DaemonIpcRequest::GetCaptureAccess
            | DaemonIpcRequest::RequestCaptureAccess => false,
        }
    }

    fn set_host_account(&self, account: &HostAccount) -> Result<DaemonIpcResponse, String> {
        let hooks = self.agent.as_ref().ok_or("not a service host")?.clone();
        crate::host_state::store_account(&self.data_dir, account)?;
        let (sk, vk, device_id) = load_or_generate_device_identity(&self.data_dir)?;
        tracing::info!(
            bound = account.group_hash_hex.is_some(),
            "Service host account changed"
        );
        *hooks.account.write() = account.clone();
        tokio::spawn(async move {
            // The app registers the device with the proof below; the host signs in after that.
            tokio::time::sleep(Duration::from_secs(2)).await;
            hooks.reload.send_modify(|g| *g = g.wrapping_add(1));
        });
        Ok(DaemonIpcResponse::HostAccountSet {
            device_id,
            identity_pubkey_hex: hex::encode(vk.as_bytes()),
            device_proof: omnidesk_crypto::sign_device_token(&sk, now_unix()),
        })
    }

    fn import_host_state(&self, state: &HostStateBundle) -> Result<DaemonIpcResponse, String> {
        if self.agent.is_none() {
            return Err("not a service host".to_owned());
        }
        crate::host_state::store(&self.data_dir, state)?;
        tracing::info!("Took over identity and settings from the desktop app");
        self.set_host_account(&state.account)
    }

    fn fail_transfer(&self, transfer_id: &str) {
        if let Some(t) = self
            .transfers
            .write()
            .iter_mut()
            .find(|t| t.transfer_id == transfer_id)
        {
            "failed".clone_into(&mut t.status);
        }
    }

    fn permit(&self, access: SessionAccess, feature: Feature) -> Result<(), String> {
        if access.may(&self.policy.read().features, feature) {
            Ok(())
        } else {
            Err(feature.denied())
        }
    }

    /// Whether there is something the person at this computer has to see.
    pub(crate) fn needs_attention(&self) -> bool {
        !self.controllers.read().is_empty() || self.pending_consent.read().is_some()
    }

    fn snapshot(&self) -> DaemonStatusSnapshot {
        let policy = self.policy.read().clone();
        DaemonStatusSnapshot {
            device_id: self.device_id.clone(),
            access_code: self.access_code.read().clone(),
            allow_incoming_control: policy.allow_incoming_control,
            allow_same_account_direct: policy.allow_same_account_direct,
            allow_remote_input: policy.allow_remote_input,
            allow_clipboard_sync: policy.allow_clipboard_sync,
            features: policy.features.clone(),
            signal_server: self.signal_server.read().clone(),
            observed_public_addr: self.observed_public_addr.read().clone(),
            controllers: self.controllers.read().clone(),
            transfers: self.transfers.read().clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            pending_consent: self.pending_consent.read().clone(),
            has_permanent_password: self.permanent_password.read().is_some(),
            require_2fa: policy.require_2fa && self.totp_secret.read().is_some(),
            chats: self.chats.read().clone(),
            service: self.agent.as_ref().map(|hooks| {
                let account = hooks.account.read();
                DaemonServiceInfo {
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    set_up: self.data_dir.join(HOST_ACCOUNT_FILE).exists(),
                    console_url: account.console_url.clone(),
                    account: account.account.clone(),
                    policy: DaemonServicePolicy {
                        auto_lock_on_disconnect: policy.auto_lock_on_disconnect,
                        require_2fa: policy.require_2fa,
                        access_code_mode: policy.access_code_mode.clone(),
                        temp_code_rotation: policy.temp_code_rotation.clone(),
                        peer_relay_assist: policy.peer_relay_assist,
                        max_peer_relay_mbps: policy.max_peer_relay_mbps,
                        enable_ipv6: policy.enable_ipv6,
                        enable_upnp: policy.enable_upnp,
                    },
                }
            }),
        }
    }

    fn record_chat(&self, msg: DaemonChatMessage) {
        let mut chats = self.chats.write();
        chats.push(msg);
        let excess = chats.len().saturating_sub(MAX_HOST_CHAT_MESSAGES);
        chats.drain(..excess);
    }

    fn rotate_access_code_now(&self, reason: &str) -> String {
        let next = generate_one_time_code();
        *self.access_code.write() = next.clone();
        *self.code_rotated_at.write() = Instant::now();
        let code_path = self.data_dir.join("access_code");
        let _ = std::fs::create_dir_all(&self.data_dir);
        let _ = std::fs::write(&code_path, format!("{next}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&code_path, std::fs::Permissions::from_mode(0o600));
        }
        tracing::info!(device_id = %self.device_id, reason = %reason, "Rotated host temporary access code");
        next
    }

    /// Carries out a local request. `admin` tells whether the caller may change protected
    /// settings.
    pub(crate) fn handle_ipc(&self, req: DaemonIpcRequest, admin: bool) -> DaemonIpcResponse {
        if !admin && self.changes_protected_settings(&req) {
            return DaemonIpcResponse::Error {
                message: IPC_ELEVATION_REQUIRED.to_owned(),
            };
        }
        match req {
            DaemonIpcRequest::GetStatus => DaemonIpcResponse::Status {
                snapshot: self.snapshot(),
            },
            DaemonIpcRequest::RotateAccessCode => {
                let next = self.rotate_access_code_now("ipc_manual");
                DaemonIpcResponse::AccessCode { code: next }
            }
            DaemonIpcRequest::UpdatePolicy { .. } => {
                let kick_all = {
                    let mut policy = self.policy.write();
                    let before = policy.clone();
                    policy.apply(&req);
                    if *policy != before {
                        policy.save(&self.data_dir);
                        self.policy_changed.send_replace(());
                        tracing::info!(device_id = %self.device_id, "Updated host security policy via local IPC");
                    }
                    before.allow_incoming_control && !policy.allow_incoming_control
                };
                if kick_all {
                    let next_gen = self.disconnect_tx.borrow().wrapping_add(1);
                    let _ = self.disconnect_tx.send(next_gen);
                }
                DaemonIpcResponse::PolicyUpdated {
                    snapshot: self.snapshot(),
                }
            }
            DaemonIpcRequest::SetHostAccount { account } => self
                .set_host_account(&account)
                .unwrap_or_else(|message| DaemonIpcResponse::Error { message }),
            DaemonIpcRequest::ImportHostState { state } => self
                .import_host_state(&state)
                .unwrap_or_else(|message| DaemonIpcResponse::Error { message }),
            // Answered by the pipe server, which knows the calling process.
            DaemonIpcRequest::GrantAdmin { .. } => DaemonIpcResponse::Error {
                message: "not a service host".to_owned(),
            },
            DaemonIpcRequest::RespondConsent {
                request_id,
                accepted,
                allow_input,
                allow_clipboard,
                allow_file_transfer,
                allow_terminal,
                allow_tunnel,
            } => {
                *self.pending_consent.write() = None;
                if let Some((pending_id, tx)) = self.consent_responder.write().take()
                    && pending_id == request_id
                {
                    let _ = tx.send(accepted.then_some(SessionConsent {
                        input: allow_input,
                        clipboard: allow_clipboard,
                        files: allow_file_transfer,
                        terminal: allow_terminal,
                        tunnel: allow_tunnel,
                    }));
                }
                DaemonIpcResponse::PolicyUpdated {
                    snapshot: self.snapshot(),
                }
            }
            DaemonIpcRequest::SetPermanentPassword { password } => {
                let stored = password
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| FixedPassword::new(&s))
                    .transpose()
                    .and_then(|fixed| {
                        FixedPassword::save(&self.data_dir, fixed.as_ref())?;
                        Ok(fixed)
                    });
                match stored {
                    Ok(fixed) => {
                        *self.permanent_password.write() = fixed;
                        DaemonIpcResponse::PolicyUpdated {
                            snapshot: self.snapshot(),
                        }
                    }
                    Err(message) => {
                        tracing::error!(error = %message, "Could not store the fixed password");
                        DaemonIpcResponse::Error { message }
                    }
                }
            }
            DaemonIpcRequest::ConfigureTotp {
                secret_b32,
                enabled,
            } => {
                let path = self.data_dir.join("totp_secret.b32");
                if let Some(b32) = secret_b32.filter(|s| !s.trim().is_empty()) {
                    if let Some(raw) = decode_base32_rfc4648(&b32) {
                        if let Err(e) = write_secret(&path, b32.trim().as_bytes()) {
                            tracing::error!(error = %e, "Could not store the TOTP secret");
                            return DaemonIpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                        *self.totp_secret.write() = Some(raw);
                    }
                } else if !enabled {
                    let _ = std::fs::remove_file(&path);
                    *self.totp_secret.write() = None;
                }
                {
                    let mut p = self.policy.write();
                    p.require_2fa = enabled;
                    p.save(&self.data_dir);
                }
                DaemonIpcResponse::PolicyUpdated {
                    snapshot: self.snapshot(),
                }
            }
            DaemonIpcRequest::DisconnectSession { session_id } => {
                let matched = self
                    .controllers
                    .read()
                    .iter()
                    .any(|c| c.session_id == session_id);
                if matched {
                    let next_gen = self.disconnect_tx.borrow().wrapping_add(1);
                    let _ = self.disconnect_tx.send(next_gen);
                    DaemonIpcResponse::Disconnected { count: 1 }
                } else {
                    DaemonIpcResponse::Disconnected { count: 0 }
                }
            }
            DaemonIpcRequest::DisconnectAll => {
                let count = self.controllers.read().len();
                let next_gen = self.disconnect_tx.borrow().wrapping_add(1);
                let _ = self.disconnect_tx.send(next_gen);
                DaemonIpcResponse::Disconnected { count }
            }
            DaemonIpcRequest::GetCaptureAccess => DaemonIpcResponse::CaptureAccess {
                access: crate::capture_access::current(),
            },
            DaemonIpcRequest::RequestCaptureAccess => DaemonIpcResponse::CaptureAccess {
                access: crate::capture_access::request(),
            },
            DaemonIpcRequest::ListLanPeers { probe } => {
                let Some(lan) = &self.lan else {
                    return DaemonIpcResponse::LanPeers {
                        peers: Vec::new(),
                        discovery: None,
                    };
                };
                if probe {
                    lan.probe_now();
                }
                let st = lan.status();
                DaemonIpcResponse::LanPeers {
                    peers: lan
                        .peers()
                        .into_iter()
                        .map(|p| DaemonLanPeer {
                            device_id: p.device_id,
                            hostname: p.hostname,
                            platform: p.platform,
                            addr: p.addr.to_string(),
                            mac_address: p.mac_address,
                            last_seen_ms: p.last_seen_ms,
                        })
                        .collect(),
                    discovery: Some(DaemonLanStatus {
                        discovery_port: st.discovery_port,
                        discovery_port_ok: st.discovery_port_ok,
                        ipv6: st.ipv6,
                        direct_port: st.direct_port,
                        direct_port_ok: st.direct_port_ok,
                        error: st.error,
                    }),
                }
            }
            DaemonIpcRequest::SendChat { session_id, text } => {
                let text = text.trim();
                if text.is_empty() {
                    return DaemonIpcResponse::Error {
                        message: "empty message".to_owned(),
                    };
                }
                let text: String = text.chars().take(MAX_HOST_CHAT_CHARS).collect();
                let Some(outbox) = self.session_outbox.read().get(&session_id).cloned() else {
                    return DaemonIpcResponse::Error {
                        message: "session not found".to_owned(),
                    };
                };
                let sent_at_ms = now_epoch_ms();
                let msg = SessionMessage::ChatMessage {
                    sender: self.device_id.clone(),
                    text: text.clone(),
                    sent_at_ms: i64::try_from(sent_at_ms).unwrap_or(i64::MAX),
                };
                if outbox.try_send(msg).is_err() {
                    return DaemonIpcResponse::Error {
                        message: "session is busy, try again".to_owned(),
                    };
                }
                self.record_chat(DaemonChatMessage {
                    session_id,
                    sender: self.device_id.clone(),
                    incoming: false,
                    text,
                    sent_at_ms,
                });
                DaemonIpcResponse::ChatSent
            }
        }
    }
}

async fn handle_ipc_stream<S>(stream: S, runtime: Arc<HostRuntimeState>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if let Ok(n) = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await
        && n.unwrap_or(0) > 0
    {
        let resp = match serde_json::from_str::<DaemonIpcEnvelope>(line.trim()) {
            Ok(env) => {
                if verify_ipc_token(&env.auth_token, &runtime.ipc_token) {
                    if matches!(env.request, DaemonIpcRequest::GetStatus) {
                        crate::indicator::app_asked();
                    }
                    runtime.handle_ipc(env.request, true)
                } else {
                    DaemonIpcResponse::Error {
                        message: "unauthorized local IPC token".to_owned(),
                    }
                }
            }
            Err(e) => DaemonIpcResponse::Error {
                message: format!("invalid IPC request envelope: {e}"),
            },
        };
        if let Ok(out) = serde_json::to_string(&resp) {
            let mut stream = reader.into_inner();
            let _ = stream.write_all(format!("{out}\n").as_bytes()).await;
        }
    }
}

fn spawn_daemon_ipc_server(runtime: Arc<HostRuntimeState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use tokio::net::UnixListener;

            let path = unix_ipc_socket_path();
            let bind = || -> std::io::Result<UnixListener> {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let _ = std::fs::remove_file(&path);
                let listener = UnixListener::bind(&path)?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                Ok(listener)
            };
            let listener = match bind() {
                Ok(listener) => listener,
                Err(e) => {
                    tracing::warn!(error = %e, "Failed to bind local daemon Unix IPC socket");
                    return;
                }
            };
            tracing::info!(socket = %path.display(), "Shared daemon local IPC listening");
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    let rt = Arc::clone(&runtime);
                    tokio::spawn(async move {
                        handle_ipc_stream(stream, rt).await;
                    });
                }
            }
        }

        #[cfg(not(unix))]
        {
            let addr = std::env::var("OMNIDESK_IPC_ADDR")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_WINDOWS_IPC_ADDR.to_owned());
            match TcpListener::bind(&addr).await {
                Ok(listener) => {
                    tracing::info!(addr = %addr, "Shared daemon local IPC listening");
                    loop {
                        if let Ok((stream, _)) = listener.accept().await {
                            let rt = Arc::clone(&runtime);
                            tokio::spawn(async move {
                                handle_ipc_stream(stream, rt).await;
                            });
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(addr = %addr, error = %e, "Failed to bind local daemon TCP IPC");
                }
            }
        }
    })
}

struct AbortTasksOnDrop(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortTasksOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// An authenticated-to-be session plus, for signalled sessions, the node that brought it in and
/// the host's server-observed address. LAN-direct sessions carry neither.
type IncomingSession = (
    EncryptedUdpPeerSession,
    Option<omnidesk_net::DiscoveredSignalNode>,
    Option<std::net::SocketAddr>,
);

fn signalled(
    res: Result<
        (
            EncryptedUdpPeerSession,
            omnidesk_net::DiscoveredSignalNode,
            std::net::SocketAddr,
        ),
        String,
    >,
) -> Result<IncomingSession, String> {
    res.map(|(session, node, addr)| (session, Some(node), Some(addr)))
}

/// Tells a second controller that this host is busy, then closes its session.
fn reject_busy_session(mut extra: EncryptedUdpPeerSession) {
    tokio::spawn(async move {
        for _ in 0..2 {
            let _ = extra
                .send_message(&SessionMessage::AuthResult {
                    accepted: false,
                    reason: Some(
                        "CONTROL_DISABLED:对方正在被其他设备远程控制，请稍后再试".to_owned(),
                    ),
                    displays: vec![],
                    negotiated_codec: CodecFormat::TileLz4,
                    new_trusted_device_token: None,
                })
                .await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let _ = extra.send_message(&SessionMessage::SessionClose).await;
    });
}

/// What woke the host's accept loop. Short-lived, so the large `Session` variant stays unboxed.
#[allow(clippy::large_enum_variant)]
enum HostEvent {
    Session(Result<IncomingSession, String>),
    Resolved(Box<ResolvedConsoleContext>),
    ResolverPanicked(String),
    NetmapChanged,
    Reload,
    Idle,
}

/// Awaits a task held in an `Option`, clearing it once done; pending forever when there is none.
async fn join_opt<T>(
    slot: &mut Option<tokio::task::JoinHandle<T>>,
) -> Result<T, tokio::task::JoinError> {
    match slot.as_mut() {
        Some(handle) => {
            let out = handle.await;
            *slot = None;
            out
        }
        None => std::future::pending().await,
    }
}

/// Resolves the Console netmap and signal nodes, retrying every 5 s until it succeeds.
fn spawn_console_resolver(
    cfg: HostDaemonConfig,
    host_label: String,
) -> tokio::task::JoinHandle<ResolvedConsoleContext> {
    tokio::spawn(async move {
        loop {
            match resolve_console_node(&cfg, &host_label).await {
                Ok(ctx) => return ctx,
                Err(err) => {
                    tracing::warn!(
                        console = %cfg.console_url,
                        error = %err,
                        "Failed to resolve Console SignedNetMap for host; LAN connections still work; retrying in 5s"
                    );
                    eprintln!("OMNIDESK_HOST_REGISTER_FAILED stage=netmap error={err}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    })
}

/// Account group hash known without the Console (config, or the one saved by `--pair`), so
/// same-account LAN connections work offline too.
fn offline_group_hash(cfg: &HostDaemonConfig) -> Option<[u8; 32]> {
    cfg.group_hash.or_else(|| {
        let hex_str = std::fs::read_to_string(cfg.data_dir.join("account_group_hash.txt")).ok()?;
        let raw = hex::decode(hex_str.trim()).ok()?;
        <[u8; 32]>::try_from(raw.as_slice()).ok()
    })
}

/// Starts the LAN-direct listener and LAN discovery. Returns the discovery handle, the channel
/// that delivers LAN sessions, and the tasks to abort on shutdown.
async fn start_lan_services(
    sk: &ed25519_dalek::SigningKey,
    device_id: &str,
) -> (
    Option<LanDiscovery>,
    mpsc::Receiver<EncryptedUdpPeerSession>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let (lan_tx, lan_rx) = mpsc::channel(4);
    let mut tasks = Vec::new();
    // After an in-app restart (account change) the previous listener may need a moment to let
    // go of the port; retry briefly before settling for a fallback port.
    let mut bound = LanDirectListener::bind_port(LAN_DIRECT_PORT);
    for _ in 0..5 {
        if bound.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        bound = LanDirectListener::bind_port(LAN_DIRECT_PORT);
    }
    let (direct_port, direct_ok) = match bound.or_else(|_| LanDirectListener::bind()) {
        Ok(listener) => {
            let port = listener.port();
            let ok = listener.is_default_port();
            tasks.push(tokio::spawn(listener.run(
                sk.clone(),
                device_id.to_owned(),
                lan_tx,
            )));
            (port, ok)
        }
        Err(err) => {
            tracing::warn!(error = %err, "LAN direct listener unavailable; LAN peers will connect through the server");
            (LAN_DIRECT_PORT, false)
        }
    };
    let (discovery, task) =
        LanDiscovery::spawn(LanIdentity::local(device_id), direct_port, direct_ok);
    tasks.push(task);
    (Some(discovery), lan_rx, tasks)
}

/// Keeps this host registered on the signal nodes while a session is already running.
/// RustDesk leaves the rendezvous registration up for the life of the service; a new
/// connect then replaces the previous session instead of finding the peer evicted.
#[allow(clippy::too_many_arguments)]
fn spawn_signal_listen(
    nodes: Vec<omnidesk_net::DiscoveredSignalNode>,
    sk: ed25519_dalek::SigningKey,
    device_id: String,
    group_hash: Option<[u8; 32]>,
    enable_peer_relay: bool,
    net_options: omnidesk_net::P2pNetworkOptions,
    nat_kind_shared: Arc<RwLock<String>>,
    observed_public_addr: Arc<RwLock<Option<String>>>,
) -> tokio::task::JoinHandle<Result<IncomingSession, String>> {
    tokio::spawn(async move {
        signalled(
            omnidesk_net::accept_incoming_p2p_session_multi_node_with_options(
                &nodes,
                &sk,
                &device_id,
                group_hash,
                enable_peer_relay,
                net_options,
                nat_kind_shared,
                observed_public_addr,
            )
            .await,
        )
    })
}

/// Refines the picture after it stops changing. Frames sent during motion get few bits each, so
/// the last one is coarse, and nothing would improve it until the next change: text stays blurred
/// and 4:4:4 colour detail never arrives. While due, the same picture is encoded again.
#[derive(Default)]
struct Settle {
    /// When the picture last changed; `None` while there is nothing to refine.
    changed_at: Option<Instant>,
    /// Timestamp of the picture being refined. Refinement frames repeat it, which tells the viewer
    /// that nothing moved.
    pts_us: u64,
    refined_at: Option<Instant>,
    refined_bytes: u64,
    /// Refinement frames in a row that carried next to nothing.
    empty_run: u8,
}

impl Settle {
    /// How long the picture must hold still first.
    const DELAY: Duration = Duration::from_millis(140);
    /// How long after a change the picture is refined at most. At 1 Mbps a page of text takes
    /// almost this long to become sharp.
    const MAX_TIME: Duration = Duration::from_secs(5);
    /// A frame smaller than this changed nothing visible.
    const EMPTY_BYTES: usize = 1024;
    /// Empty frames in a row that mean the picture is as good as it gets. An encoder refines in
    /// bursts: at low bitrates the software encoders send up to 11 empty frames while they save up
    /// bits.
    const EMPTY_RUN: u8 = 12;
    /// The same for GPU encoders, which paused for up to 47 frames (NVIDIA, 1080p, 2 Mbps). Their
    /// frames cost little to encode.
    const GPU_EMPTY_RUN: u8 = 50;

    fn reset(&mut self) {
        *self = Self::default();
    }

    /// A frame with new content, captured at `pts_us`, was sent.
    fn on_change(&mut self, now: Instant, pts_us: u64) {
        *self = Self {
            changed_at: Some(now),
            pts_us,
            ..Self::default()
        };
    }

    fn active(&self) -> bool {
        self.changed_at.is_some()
    }

    /// Whether to encode the unchanged picture again now. Refinement as a whole stays within
    /// `target_kbps`, also when an encoder cannot make its frames small enough: a relay drops what
    /// exceeds its grant.
    fn due(&self, now: Instant, target_kbps: u32) -> bool {
        let Some(changed_at) = self.changed_at else {
            return false;
        };
        let still = now.saturating_duration_since(changed_at);
        still >= Self::DELAY
            && self
                .refined_at
                .is_none_or(|t| now.saturating_duration_since(t) >= omnidesk_media::SETTLE_INTERVAL)
            && u128::from(self.refined_bytes) * 8 <= u128::from(target_kbps) * still.as_millis()
    }

    /// A refinement frame of `bytes` was sent, by a GPU encoder if `gpu`.
    fn on_refined(&mut self, now: Instant, bytes: usize, gpu: bool) {
        self.refined_at = Some(now);
        self.refined_bytes += bytes as u64;
        self.empty_run = if bytes < Self::EMPTY_BYTES {
            self.empty_run + 1
        } else {
            0
        };
        let expired = self
            .changed_at
            .is_some_and(|t| now.saturating_duration_since(t) >= Self::MAX_TIME);
        let empty_run = if gpu {
            Self::GPU_EMPTY_RUN
        } else {
            Self::EMPTY_RUN
        };
        if expired || self.empty_run >= empty_run {
            self.reset();
        }
    }
}

enum HostVideoCmd {
    RequestFrame {
        keyframe: bool,
    },
    SetBitrate {
        target_bitrate_kbps: u32,
    },
    #[allow(dead_code)]
    SetFramerate {
        fps: u32,
    },
    SetCodec {
        codec: CodecFormat,
        chroma: ChromaSubsampling,
        target_bitrate_kbps: u32,
    },
    SetResolution {
        width: u32,
        height: u32,
        reply: tokio::sync::oneshot::Sender<Result<(u32, u32), String>>,
    },
    SelectDisplay {
        display_id: u32,
        reply: tokio::sync::oneshot::Sender<Option<DisplayInfoWire>>,
    },
    SelectWindowsSession {
        session_id: u32,
        reply: tokio::sync::oneshot::Sender<Option<(u32, u32)>>,
    },
    Shutdown {
        reply: tokio::sync::oneshot::Sender<()>,
    },
}

/// Spawns a dedicated OS thread owning `FrameSource` + `UnifiedVideoEncoder` + `TileDeltaEncoder`
/// so blocking DXGI/GDI screen capture, SIMD color conversion, and video encoding never stall
/// mouse/keyboard input dispatch or inflate `FrameTimingProbe` RTT on the Tokio session task.
#[allow(clippy::too_many_arguments)]
fn spawn_host_video_worker(
    mut source: Box<dyn FrameSource>,
    init_w: u32,
    init_h: u32,
    initial_bitrate_kbps: u32,
    is_real_capture: bool,
    shared_dims: Arc<RwLock<(u32, u32)>>,
    av_clock: omnidesk_media::AvSyncClock,
    out_tx: mpsc::UnboundedSender<SessionMessage>,
) -> std::sync::mpsc::Sender<HostVideoCmd> {
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<HostVideoCmd>();
    let _ = std::thread::Builder::new()
        .name("omnidesk-host-video".to_owned())
        .spawn(move || {
            let mut active_display_id: u32 = 0;
            let mut enc_w = init_w;
            let mut enc_h = init_h;
            let hw_report = omnidesk_media::probe_hardware_acceleration_cached();
            let mut active_codec = omnidesk_media::report_to_preferred_codec(&hw_report);
            let hw_encoders = omnidesk_media::hardware_encoders(&hw_report);
            let mut active_chroma = ChromaSubsampling::Yuv420;
            let mut encoder = TileDeltaEncoder::new(enc_w, enc_h);
            let mut video_encoder = UnifiedVideoEncoder::new(active_codec, initial_bitrate_kbps);
            tracing::info!(
                codec = ?active_codec,
                backend = %hw_report.backend,
                "Initialized host video worker with hardware codec probe"
            );
            let mut frame_seq: u64 = 0;
            let mut force_next_keyframe = true;
            let mut cursor_cache = CursorShapeCache::default();
            let mut last_cursor_state: Option<(u64, i32, i32, bool)> = None;
            let mut resolution_modified = false;
            let mut capture_down = !is_real_capture;
            let mut sessions_announced = false;
            let mut last_capture_notice = Instant::now() - Duration::from_secs(30);
            // "No signal" picture streamed while capture is down, kept across requests.
            let mut fallback_src: Option<SyntheticFrameSource> = None;
            // `frame_seq` just after the last placeholder frame: while it still matches, the viewer's
            // decoder holds the placeholder and the next one can be a small delta frame.
            let mut placeholder_next_seq: Option<u64> = None;
            let mut settle = Settle::default();

            while let Ok(cmd) = cmd_rx.recv() {
                match cmd {
                    HostVideoCmd::Shutdown { reply } => {
                        if resolution_modified {
                            let _ = source.set_target_resolution(0, 0);
                            resolution_modified = false;
                        }
                        let _ = reply.send(());
                        break;
                    }
                    HostVideoCmd::SetBitrate {
                        target_bitrate_kbps,
                    } => {
                        if active_codec != CodecFormat::TileLz4 && target_bitrate_kbps > 0 {
                            video_encoder.reconfigure(active_codec, target_bitrate_kbps);
                        }
                    }
                    HostVideoCmd::SetFramerate { fps } => {
                        video_encoder.set_framerate(fps);
                    }
                    HostVideoCmd::SetCodec {
                        codec,
                        chroma,
                        target_bitrate_kbps,
                    } => {
                        // H.264 is the only video codec whose software encoder keeps up with a
                        // live desktop. Answer a request for any other codec this GPU does not
                        // encode with its best one, or H.264; the viewer adopts the codec of the
                        // next keyframe.
                        let codec = if matches!(codec, CodecFormat::TileLz4 | CodecFormat::H264)
                            || hw_encoders.contains(&codec)
                        {
                            codec
                        } else {
                            let substitute =
                                hw_encoders.first().copied().unwrap_or(CodecFormat::H264);
                            tracing::info!(
                                requested = ?codec,
                                using = ?substitute,
                                "No hardware encoder for the requested codec"
                            );
                            substitute
                        };
                        settle.reset();
                        video_encoder.set_settling_boost(false);
                        active_codec = codec;
                        active_chroma = chroma;
                        if codec == CodecFormat::TileLz4 {
                            encoder.reset();
                        } else {
                            video_encoder.reconfigure_with_chroma(
                                codec,
                                chroma,
                                target_bitrate_kbps,
                            );
                        }
                        force_next_keyframe = true;
                    }
                    HostVideoCmd::SetResolution {
                        width,
                        height,
                        reply,
                    } => {
                        settle.reset();
                        video_encoder.set_settling_boost(false);
                        let res = source.set_target_resolution(width, height);
                        if let Ok((new_w, new_h)) = res {
                            resolution_modified = width > 0 && height > 0;
                            enc_w = new_w;
                            enc_h = new_h;
                            *shared_dims.write() = (new_w, new_h);
                            encoder = TileDeltaEncoder::new(new_w, new_h);
                            force_next_keyframe = true;
                        }
                        let _ = reply.send(res);
                    }
                    HostVideoCmd::SelectDisplay { display_id, reply } => {
                        settle.reset();
                        video_encoder.set_settling_boost(false);
                        let all_displays = source.displays();
                        let picked = all_displays.into_iter().find(|d| d.id == display_id);
                        if let Some(ref d) = picked {
                            active_display_id = display_id;
                            enc_w = d.width;
                            enc_h = d.height;
                            *shared_dims.write() = (enc_w, enc_h);
                            encoder = TileDeltaEncoder::new(enc_w, enc_h);
                            force_next_keyframe = true;
                        }
                        let _ = reply.send(picked);
                    }
                    HostVideoCmd::SelectWindowsSession { session_id, reply } => {
                        settle.reset();
                        video_encoder.set_settling_boost(false);
                        if let Some(detail) = omnidesk_media::session_switch_refusal(session_id) {
                            let (sessions, _) = omnidesk_media::windows_session_report();
                            let _ = out_tx.send(SessionMessage::WindowsSessions { sessions });
                            let _ = out_tx.send(SessionMessage::WindowsSessionStatus {
                                session_id,
                                ok: false,
                                detail,
                                displays: source.displays(),
                            });
                            let _ = reply.send(None);
                        } else {
                            #[cfg(target_os = "windows")]
                            {
                                match omnidesk_media::WindowsFrameSource::open() {
                                    Ok(mut fresh) => {
                                        let _ = fresh.capture_rgba(0);
                                        let displays = fresh.displays();
                                        let mut new_dims = None;
                                        if let Some(d) = displays.first() {
                                            enc_w = d.width;
                                            enc_h = d.height;
                                            *shared_dims.write() = (enc_w, enc_h);
                                            encoder = TileDeltaEncoder::new(enc_w, enc_h);
                                            force_next_keyframe = true;
                                            new_dims = Some((enc_w, enc_h));
                                        }
                                        source = Box::new(fresh);
                                        capture_down = false;
                                        let (sessions, detail) =
                                            omnidesk_media::windows_session_report();
                                        let _ = out_tx
                                            .send(SessionMessage::WindowsSessions { sessions });
                                        let _ = out_tx.send(SessionMessage::WindowsSessionStatus {
                                            session_id,
                                            ok: true,
                                            detail,
                                            displays,
                                        });
                                        let _ = reply.send(new_dims);
                                    }
                                    Err(err) => {
                                        capture_down = true;
                                        let (_, report) = omnidesk_media::windows_session_report();
                                        let _ = out_tx.send(SessionMessage::WindowsSessionStatus {
                                            session_id,
                                            ok: false,
                                            detail: format!(
                                                "{report} 重新打开采集失败：{err}"
                                            ),
                                            displays: source.displays(),
                                        });
                                        let _ = reply.send(None);
                                    }
                                }
                            }
                            #[cfg(not(target_os = "windows"))]
                            {
                                let _ = session_id;
                                let _ = reply.send(None);
                            }
                        }
                    }
                    HostVideoCmd::RequestFrame { keyframe } => {
                        if !sessions_announced {
                            sessions_announced = true;
                            let _ = out_tx.send(SessionMessage::HostVideoCaps {
                                hardware_encoders: hw_encoders.clone(),
                            });
                            let (sessions, detail) = omnidesk_media::windows_session_report();
                            let _ = out_tx.send(SessionMessage::WindowsSessions { sessions });
                            if capture_down && !detail.is_empty() {
                                let _ = out_tx.send(SessionMessage::WindowsSessionStatus {
                                    session_id: omnidesk_media::current_windows_session_id(),
                                    ok: false,
                                    detail,
                                    displays: source.displays(),
                                });
                            }
                        }

                        let all_displays = source.displays();
                        let (cur_w, cur_h) = all_displays
                            .iter()
                            .find(|d| d.id == active_display_id)
                            .or_else(|| all_displays.first())
                            .map_or((enc_w, enc_h), |d| (d.width, d.height));
                        if cur_w != enc_w || cur_h != enc_h {
                            enc_w = cur_w;
                            enc_h = cur_h;
                            *shared_dims.write() = (cur_w, cur_h);
                            encoder = TileDeltaEncoder::new(cur_w, cur_h);
                            force_next_keyframe = true;
                        }
                        let is_kf = keyframe || frame_seq == 0 || force_next_keyframe;

                        if let Some(cur) = source.capture_cursor(active_display_id) {
                            if !cur.visible {
                                if last_cursor_state.is_none_or(|(_, _, _, vis)| vis) {
                                    let _ = out_tx.send(SessionMessage::CursorMove {
                                        cursor_id: 0,
                                        x: cur.x,
                                        y: cur.y,
                                    });
                                    last_cursor_state = Some((0, cur.x, cur.y, false));
                                }
                            } else if let Some(shape) = cur.shape {
                                let (cid, is_new) = cursor_cache.observe_shape(&shape.rgba);
                                if is_new || is_kf {
                                    let _ = out_tx.send(SessionMessage::CursorShape {
                                        cursor_id: cid,
                                        hot_x: shape.hot_x,
                                        hot_y: shape.hot_y,
                                        width: shape.width,
                                        height: shape.height,
                                        rgba: shape.rgba,
                                    });
                                }
                                if last_cursor_state != Some((cid, cur.x, cur.y, true)) {
                                    let _ = out_tx.send(SessionMessage::CursorMove {
                                        cursor_id: cid,
                                        x: cur.x,
                                        y: cur.y,
                                    });
                                    last_cursor_state = Some((cid, cur.x, cur.y, true));
                                }
                            }
                        }

                        if active_codec == CodecFormat::TileLz4 {
                            match source.capture_dirty_tiles(
                                active_display_id,
                                &mut encoder,
                                is_kf,
                                active_chroma,
                            ) {
                                Ok((w, h, tiles)) => {
                                    if is_kf {
                                        force_next_keyframe = false;
                                    }
                                    let has_payload = is_kf || !tiles.is_empty();
                                    let wire_seq = if has_payload {
                                        let s = frame_seq;
                                        frame_seq += 1;
                                        s
                                    } else {
                                        frame_seq.saturating_sub(1)
                                    };
                                    let msg = SessionMessage::VideoFrame {
                                        seq: wire_seq,
                                        pts_us: av_clock.now_pts_us(),
                                        display_id: active_display_id,
                                        width: w,
                                        height: h,
                                        codec: CodecFormat::TileLz4,
                                        chroma: active_chroma,
                                        keyframe: is_kf,
                                        tiles,
                                        bitstream: Vec::new(),
                                    };
                                    if out_tx.send(msg).is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "Frame capture/encode failed");
                                }
                            }
                        } else {
                            match source.capture_and_encode_video_with_options(
                                active_display_id,
                                &mut video_encoder,
                                active_chroma,
                                is_kf,
                                false,
                            ) {
                                Ok((w, h, None)) => {
                                    let mut settled_pkt = None;
                                    let target_kbps = video_encoder.target_bitrate_kbps();
                                    if settle.due(Instant::now(), target_kbps) {
                                        let pts_us = settle.pts_us;
                                        video_encoder.set_settling_boost(true);
                                        match source.capture_and_encode_video_with_options(
                                            active_display_id,
                                            &mut video_encoder,
                                            active_chroma,
                                            false,
                                            true,
                                        ) {
                                            Ok((_, _, Some(pkt))) => {
                                                settle.on_refined(
                                                    Instant::now(),
                                                    pkt.bitstream.len(),
                                                    video_encoder.is_hardware_active(),
                                                );
                                                settled_pkt = Some((pkt, pts_us));
                                            }
                                            _ => settle.reset(),
                                        }
                                        if !settle.active() {
                                            video_encoder.set_settling_boost(false);
                                        }
                                    }
                                    if let Some((pkt, pts_us)) = settled_pkt {
                                        let msg = SessionMessage::VideoFrame {
                                            seq: frame_seq,
                                            pts_us,
                                            display_id: active_display_id,
                                            width: pkt.width,
                                            height: pkt.height,
                                            codec: pkt.codec,
                                            chroma: active_chroma,
                                            keyframe: pkt.keyframe,
                                            tiles: Vec::new(),
                                            bitstream: pkt.bitstream,
                                        };
                                        frame_seq += 1;
                                        if out_tx.send(msg).is_err() {
                                            break;
                                        }
                                    } else {
                                        // Static desktop: emit a 60-byte idle VideoFrame with 0 CPU
                                        // color-space conversion, 0 GPU/CPU encode, and 0 IPC pixels.
                                        // Do NOT advance `frame_seq` so a dropped UDP static keepalive
                                        // never creates a false P-frame reference gap!
                                        let msg = SessionMessage::VideoFrame {
                                            seq: frame_seq.saturating_sub(1),
                                            pts_us: av_clock.now_pts_us(),
                                            display_id: active_display_id,
                                            width: w,
                                            height: h,
                                            codec: active_codec,
                                            chroma: active_chroma,
                                            keyframe: false,
                                            tiles: Vec::new(),
                                            bitstream: Vec::new(),
                                        };
                                        if out_tx.send(msg).is_err() {
                                            break;
                                        }
                                    }
                                }
                                Ok((_w, _h, Some(pkt))) => {
                                    let pts_us = av_clock.now_pts_us();
                                    settle.on_change(Instant::now(), pts_us);
                                    video_encoder.set_settling_boost(false);
                                    if pkt.keyframe {
                                        force_next_keyframe = false;
                                    }
                                    let msg = SessionMessage::VideoFrame {
                                        seq: frame_seq,
                                        pts_us,
                                        display_id: active_display_id,
                                        width: pkt.width,
                                        height: pkt.height,
                                        codec: pkt.codec,
                                        chroma: active_chroma,
                                        keyframe: pkt.keyframe,
                                        tiles: Vec::new(),
                                        bitstream: pkt.bitstream,
                                    };
                                    frame_seq += 1;
                                    if out_tx.send(msg).is_err() {
                                        break;
                                    }
                                }
                                Err(omnidesk_media::CaptureEncodeError::Encode {
                                    error: e, ..
                                }) if active_codec != CodecFormat::H264 => {
                                    tracing::warn!(
                                        from_codec = ?active_codec,
                                        error = %e,
                                        "Requested video codec unavailable on host; switching session to H.264"
                                    );
                                    active_codec = CodecFormat::H264;
                                    video_encoder.reconfigure_with_chroma(
                                        CodecFormat::H264,
                                        active_chroma,
                                        video_encoder.target_bitrate_kbps(),
                                    );
                                    if let Ok((_rw, _rh, Some(pkt))) = source
                                        .capture_and_encode_video(
                                            active_display_id,
                                            &mut video_encoder,
                                            active_chroma,
                                            true,
                                        )
                                    {
                                        if pkt.keyframe {
                                            force_next_keyframe = false;
                                        }
                                        let msg = SessionMessage::VideoFrame {
                                            seq: frame_seq,
                                            pts_us: av_clock.now_pts_us(),
                                            display_id: active_display_id,
                                            width: pkt.width,
                                            height: pkt.height,
                                            codec: pkt.codec,
                                            chroma: active_chroma,
                                            keyframe: pkt.keyframe,
                                            tiles: Vec::new(),
                                            bitstream: pkt.bitstream,
                                        };
                                        frame_seq += 1;
                                        let _ = out_tx.send(msg);
                                    }
                                }
                                Err(omnidesk_media::CaptureEncodeError::Encode {
                                    width: w,
                                    height: h,
                                    error: e,
                                }) => {
                                    tracing::warn!(codec = ?active_codec, error = %e, "Video bitstream encode failed, switching session to delta TileLz4");
                                    active_codec = CodecFormat::TileLz4;
                                    if let Ok((_, _, tiles)) = source.capture_dirty_tiles(
                                        active_display_id,
                                        &mut encoder,
                                        true,
                                        active_chroma,
                                    ) {
                                        force_next_keyframe = false;
                                        let msg = SessionMessage::VideoFrame {
                                            seq: frame_seq,
                                            pts_us: av_clock.now_pts_us(),
                                            display_id: active_display_id,
                                            width: w,
                                            height: h,
                                            codec: CodecFormat::TileLz4,
                                            chroma: active_chroma,
                                            keyframe: true,
                                            tiles,
                                            bitstream: Vec::new(),
                                        };
                                        frame_seq += 1;
                                        let _ = out_tx.send(msg);
                                    }
                                }
                                Err(omnidesk_media::CaptureEncodeError::Capture(e)) => {
                                    tracing::warn!(error = %e, "RGBA frame capture failed");
                                    #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
                                    let mut recovered = false;
                                    #[cfg(target_os = "windows")]
                                    {
                                        let replace_source = !e.starts_with("dxgi-warmup");
                                        if replace_source
                                            && let Ok(fresh_win) =
                                                omnidesk_media::WindowsFrameSource::open()
                                        {
                                            source = Box::new(fresh_win);
                                        }
                                    }
                                    #[cfg(target_os = "windows")]
                                    if let Ok((rw, rh, rrgba)) =
                                        source.capture_rgba(active_display_id)
                                        && let Ok(pkt) = video_encoder.encode_rgba_with_chroma(
                                            &rrgba,
                                            rw,
                                            rh,
                                            active_chroma,
                                            true,
                                        )
                                    {
                                        if pkt.keyframe {
                                            force_next_keyframe = false;
                                        }
                                        let msg = SessionMessage::VideoFrame {
                                            seq: frame_seq,
                                            pts_us: av_clock.now_pts_us(),
                                            display_id: active_display_id,
                                            width: pkt.width,
                                            height: pkt.height,
                                            codec: pkt.codec,
                                            chroma: active_chroma,
                                            keyframe: pkt.keyframe,
                                            tiles: Vec::new(),
                                            bitstream: pkt.bitstream,
                                        };
                                        frame_seq += 1;
                                        let _ = out_tx.send(msg);
                                        recovered = true;
                                        if capture_down {
                                            capture_down = false;
                                            let (sessions, detail) =
                                                omnidesk_media::windows_session_report();
                                            let _ = out_tx
                                                .send(SessionMessage::WindowsSessions { sessions });
                                            let _ = out_tx.send(
                                                SessionMessage::WindowsSessionStatus {
                                                    session_id:
                                                        omnidesk_media::current_windows_session_id(),
                                                    ok: true,
                                                    detail,
                                                    displays: source.displays(),
                                                },
                                            );
                                        }
                                    }
                                    if !recovered {
                                        capture_down = true;
                                        if last_capture_notice.elapsed() >= Duration::from_secs(3) {
                                            last_capture_notice = Instant::now();
                                            let (sessions, detail) =
                                                omnidesk_media::windows_session_report();
                                            let _ = out_tx
                                                .send(SessionMessage::WindowsSessions { sessions });
                                            if !detail.is_empty() {
                                                let _ = out_tx.send(
                                                    SessionMessage::WindowsSessionStatus {
                                                        session_id:
                                                            omnidesk_media::current_windows_session_id(),
                                                        ok: false,
                                                        detail,
                                                        displays: source.displays(),
                                                    },
                                                );
                                            }
                                        }
                                        // Stand in with the "no signal" picture at the display's own
                                        // size, so the viewer's window keeps its shape. It is encoded
                                        // as a keyframe once, then only when its dots pulse; between
                                        // pulses an idle keepalive answers the request.
                                        let placeholder = fallback_src
                                            .get_or_insert_with(|| SyntheticFrameSource::new(enc_w, enc_h));
                                        let _ = placeholder.set_target_resolution(enc_w, enc_h);
                                        let keyframe = is_kf || placeholder_next_seq != Some(frame_seq);
                                        match placeholder.capture_rgba_if_changed(0, keyframe) {
                                            Ok((fw, fh, Some(frgba))) => {
                                                if let Ok(pkt) = video_encoder.encode_rgba_with_chroma(
                                                    &frgba,
                                                    fw,
                                                    fh,
                                                    active_chroma,
                                                    keyframe,
                                                ) {
                                                    if pkt.keyframe {
                                                        force_next_keyframe = false;
                                                    }
                                                    let msg = SessionMessage::VideoFrame {
                                                        seq: frame_seq,
                                                        pts_us: av_clock.now_pts_us(),
                                                        display_id: active_display_id,
                                                        width: pkt.width,
                                                        height: pkt.height,
                                                        codec: pkt.codec,
                                                        chroma: active_chroma,
                                                        keyframe: pkt.keyframe,
                                                        tiles: Vec::new(),
                                                        bitstream: pkt.bitstream,
                                                    };
                                                    frame_seq += 1;
                                                    placeholder_next_seq = Some(frame_seq);
                                                    let _ = out_tx.send(msg);
                                                }
                                            }
                                            Ok((fw, fh, None)) => {
                                                // Same keepalive as a static desktop: no pixels, and
                                                // `frame_seq` does not advance.
                                                let _ = out_tx.send(SessionMessage::VideoFrame {
                                                    seq: frame_seq.saturating_sub(1),
                                                    pts_us: av_clock.now_pts_us(),
                                                    display_id: active_display_id,
                                                    width: fw,
                                                    height: fh,
                                                    codec: active_codec,
                                                    chroma: active_chroma,
                                                    keyframe: false,
                                                    tiles: Vec::new(),
                                                    bitstream: Vec::new(),
                                                });
                                            }
                                            Err(_) => {}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if resolution_modified {
                let _ = source.set_target_resolution(0, 0);
            }
        });
    cmd_tx
}

pub async fn run_host_daemon(cfg: &HostDaemonConfig) -> Result<(), String> {
    let (_tx, rx) = watch::channel(0u64);
    run_host_daemon_with_reload(cfg, rx).await
}

pub async fn run_host_daemon_with_reload(
    cfg: &HostDaemonConfig,
    mut reload_rx: watch::Receiver<u64>,
) -> Result<(), String> {
    let (sk, _vk, device_id) = load_or_generate_device_identity(&cfg.data_dir)?;
    #[cfg(target_os = "linux")]
    omnidesk_media::portal_capture::set_token_file(cfg.data_dir.join("portal_restore_token"));
    let (access_password, password_source) = match cfg
        .access_password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => (explicit.to_owned(), "configured".to_owned()),
        None => {
            let generated = load_or_generate_access_code(&cfg.data_dir)?;
            let code_file = cfg.data_dir.join("access_code").display().to_string();
            (generated, format!("file:{code_file}"))
        }
    };
    // The pipe of the Windows agent identifies its callers itself.
    let ipc_token = if cfg!(windows) && cfg.agent.is_some() {
        String::new()
    } else {
        load_or_generate_ipc_token()?
    };
    // LAN first: discovery and LAN-direct connections work before (and without) the server.
    let (lan_discovery, mut lan_rx, lan_tasks) = start_lan_services(&sk, &device_id).await;
    let initial_policy = HostRuntimePolicy::load_or_default(&cfg.data_dir, cfg);
    let (disconnect_tx, mut disconnect_rx) = watch::channel(0u64);
    let persisted_perm_pw = FixedPassword::load(&cfg.data_dir).unwrap_or_else(|e| {
        tracing::error!(error = %e, "Stored fixed password cannot be read; it has to be set again");
        None
    });
    let persisted_totp = read_secret(&cfg.data_dir.join("totp_secret.b32"))
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "Stored TOTP secret cannot be read; it has to be set again");
            None
        })
        .and_then(|raw| decode_base32_rfc4648(&String::from_utf8_lossy(&raw)));
    let runtime = Arc::new(HostRuntimeState {
        device_id: device_id.clone(),
        data_dir: cfg.data_dir.clone(),
        ipc_token,
        started_at: Instant::now(),
        signal_server: RwLock::new("resolving".to_owned()),
        observed_public_addr: Arc::new(RwLock::new(None)),
        access_code: RwLock::new(access_password),
        code_rotated_at: RwLock::new(Instant::now()),
        permanent_password: RwLock::new(persisted_perm_pw),
        totp_secret: RwLock::new(persisted_totp),
        policy: RwLock::new(initial_policy),
        policy_changed: watch::Sender::new(()),
        controllers: RwLock::new(Vec::new()),
        transfers: RwLock::new(Vec::new()),
        chats: RwLock::new(Vec::new()),
        session_outbox: RwLock::new(HashMap::new()),
        pending_consent: RwLock::new(None),
        consent_responder: RwLock::new(None),
        pty_manager: PersistentPtyManager::new(),
        disconnect_tx,
        agent: cfg.agent.clone(),
        presence_bump: Arc::new(tokio::sync::Notify::new()),
        lan: lan_discovery,
    });
    // Start local daemon IPC immediately so GUI controls work even before network comes online.
    let mut bg_tasks = AbortTasksOnDrop(lan_tasks);
    if let Some(hooks) = &cfg.agent {
        #[cfg(windows)]
        bg_tasks.0.push(tokio::spawn(crate::win_service::serve_pipe(
            hooks.pipe.clone(),
            Arc::clone(&runtime),
        )));
        #[cfg(unix)]
        {
            bg_tasks
                .0
                .push(spawn_daemon_ipc_server(Arc::clone(&runtime)));
            let runtime = Arc::clone(&runtime);
            bg_tasks.0.push(tokio::spawn(async move {
                crate::indicator::watch(&runtime, crate::unix_service::start_app).await;
            }));
        }
        let mut shutdown = hooks.shutdown.clone();
        let runtime = Arc::clone(&runtime);
        bg_tasks.0.push(tokio::spawn(async move {
            if shutdown.wait_for(|stop| *stop).await.is_ok() {
                let _ = runtime.disconnect_tx.send(HOST_RESTARTING);
            }
        }));
    } else {
        bg_tasks
            .0
            .push(spawn_daemon_ipc_server(Arc::clone(&runtime)));
    }
    {
        let rt_rot = Arc::clone(&runtime);
        bg_tasks.0.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let rot = rt_rot.policy.read().temp_code_rotation.clone();
                let mode = rt_rot.policy.read().access_code_mode.clone();
                if mode == "fixed_only" {
                    continue;
                }
                let elapsed = rt_rot.code_rotated_at.read().elapsed();
                let should_rotate = match rot.as_str() {
                    "hourly" => elapsed >= Duration::from_secs(3600),
                    "daily" => elapsed >= Duration::from_secs(86_400),
                    _ => false,
                };
                if should_rotate {
                    let _ = rt_rot.rotate_access_code_now(&format!("scheduled_{rot}"));
                }
            }
        }));
    }

    let host_label = format!("omnidesk-host-{device_id}");
    // The Console/signal server is resolved in the background: LAN-direct sessions are served
    // from the start, even when the server is unreachable (offline LAN, server down).
    let mut resolve_task: Option<tokio::task::JoinHandle<ResolvedConsoleContext>> =
        Some(spawn_console_resolver(cfg.clone(), host_label));
    let mut healthy_host_nodes: Vec<omnidesk_net::DiscoveredSignalNode> = Vec::new();
    let mut group_hash = offline_group_hash(cfg);
    let mut root_vk: Option<ed25519_dalek::VerifyingKey> = None;
    let live_netmap: Arc<RwLock<Option<omnidesk_proto::SignedNetMap>>> =
        Arc::new(RwLock::new(None));
    let netmap_notify = Arc::new(tokio::sync::Notify::new());
    let mut host_scheduler = NodeScheduler::default();
    let nat_kind_shared = Arc::new(RwLock::new("unknown".to_owned()));
    let mut shared_console_token = cfg.shared_access_token.clone().or_else(|| {
        cfg.access_token
            .as_ref()
            .map(|t| Arc::new(RwLock::new(t.clone())))
    });
    let mut console_credential: Option<Arc<ConsoleCredential>> = None;
    let privacy = PrivacyManager::with_system_adapter();
    let recv_dir = {
        let data_dir = cfg.data_dir.clone();
        move || receive_dir(&data_dir)
    };

    let mut failed_auth: HashMap<String, (u32, Instant)> = HashMap::new();
    let mut carried_listen: Option<tokio::task::JoinHandle<Result<IncomingSession, String>>> = None;
    let mut queued_session: Option<Result<IncomingSession, String>> = None;

    loop {
        let (enable_peer_relay, net_options) = {
            let p = runtime.policy.read();
            (
                p.peer_relay_assist,
                omnidesk_net::P2pNetworkOptions {
                    enable_ipv6: p.enable_ipv6,
                    enable_upnp: p.enable_upnp,
                    vip_relay_ticket: None,
                },
            )
        };
        let event = if let Some(ready) = queued_session.take() {
            HostEvent::Session(ready)
        } else {
            let mut carried = carried_listen.take();
            let have_carried = carried.is_some();
            let can_signal = !have_carried && !healthy_host_nodes.is_empty();
            let event = tokio::select! {
                changed = reload_rx.changed() => {
                    if changed.is_ok() { HostEvent::Reload } else { HostEvent::Idle }
                }
                _ = netmap_notify.notified() => HostEvent::NetmapChanged,
                done = join_opt(&mut resolve_task) => match done {
                    Ok(ctx) => HostEvent::Resolved(Box::new(ctx)),
                    Err(err) => HostEvent::ResolverPanicked(err.to_string()),
                },
                Some(lan) = lan_rx.recv() => HostEvent::Session(Ok((lan, None, None))),
                joined = join_opt(&mut carried) => HostEvent::Session(
                    joined.unwrap_or_else(|err| Err(format!("host listener task panicked: {err}"))),
                ),
                res = omnidesk_net::accept_incoming_p2p_session_multi_node_with_options(
                    &healthy_host_nodes,
                    &sk,
                    &device_id,
                    group_hash,
                    enable_peer_relay,
                    net_options.clone(),
                    Arc::clone(&nat_kind_shared),
                    Arc::clone(&runtime.observed_public_addr),
                ), if can_signal => HostEvent::Session(signalled(res)),
            };
            match (&event, carried) {
                (HostEvent::Reload | HostEvent::NetmapChanged, Some(handle)) => handle.abort(),
                (_, still_running) => carried_listen = still_running,
            }
            event
        };
        let accept_res = match event {
            HostEvent::Idle => continue,
            HostEvent::Reload => {
                tracing::info!(device_id = %device_id, "Embedded host reloading due to account session change");
                return Ok(());
            }
            HostEvent::ResolverPanicked(err) => {
                tracing::warn!(error = %err, "Console resolver task failed; restarting it");
                resolve_task = Some(spawn_console_resolver(
                    cfg.clone(),
                    format!("omnidesk-host-{device_id}"),
                ));
                continue;
            }
            HostEvent::NetmapChanged => {
                let next_map = live_netmap.write().take();
                if let Some(updated_nm) = next_map
                    && let Ok((primary, backup, probes)) = ConsoleNetClient::probe_and_select_nodes(
                        &updated_nm,
                        root_vk.as_ref(),
                        None,
                        &mut host_scheduler,
                    )
                    .await
                {
                    healthy_host_nodes = ConsoleNetClient::healthy_host_nodes(
                        &updated_nm,
                        &primary,
                        backup.as_ref(),
                        &probes,
                        4,
                    );
                    *runtime.signal_server.write() = primary.addr.to_string();
                    tracing::info!(
                        revision = updated_nm.payload.revision,
                        nodes = ?healthy_host_nodes.iter().map(|n| &n.node_id).collect::<Vec<_>>(),
                        "Hot-reloaded host signal nodes from L1 SignedNetMap push"
                    );
                }
                continue;
            }
            HostEvent::Resolved(resolved) => {
                let resolved = *resolved;
                let node = resolved.node;
                healthy_host_nodes = resolved.healthy_host_nodes;
                if resolved.group_hash.is_some() {
                    group_hash = resolved.group_hash;
                }
                root_vk = resolved.root_vk;
                *runtime.signal_server.write() = node.addr.to_string();
                if cfg.shared_access_token.is_none()
                    && let Some(auth) = resolved.auth_session.as_ref()
                {
                    shared_console_token = Some(Arc::new(RwLock::new(auth.access_token.clone())));
                }
                if shared_console_token.is_some() || group_hash.is_some() {
                    let credential =
                        ConsoleCredential::new(sk.clone(), shared_console_token.clone());
                    console_credential = Some(Arc::clone(&credential));
                    let refresh_tok = resolved
                        .auth_session
                        .as_ref()
                        .and_then(|a| a.refresh_token.clone());
                    bg_tasks.0.push(spawn_console_ws_agent(
                        cfg.console_url.clone(),
                        Arc::clone(&credential),
                        device_id.clone(),
                        cfg.data_dir.clone(),
                        root_vk,
                        Arc::clone(&live_netmap),
                        Arc::clone(&netmap_notify),
                    ));
                    bg_tasks.0.push(spawn_console_device_agent(
                        cfg.console_url.clone(),
                        credential,
                        refresh_tok,
                        Arc::clone(&runtime),
                        hex::encode(_vk.as_bytes()),
                        node.node_id.clone(),
                        Arc::clone(&nat_kind_shared),
                    ));
                }
                tracing::info!(
                    device_id = %device_id,
                    console = %cfg.console_url,
                    primary_signal_node = %node.node_id,
                    multi_homed_nodes = ?healthy_host_nodes.iter().map(|n| &n.node_id).collect::<Vec<_>>(),
                    auth_mode = %password_source,
                    "Resolved signal topology from Console SignedNetMap (multi-node host registration & authenticated IPC active)"
                );
                continue;
            }
            HostEvent::Session(res) => res,
        };
        match accept_res {
            Ok((mut session, active_node, obs_addr)) => {
                if let Some(node) = &active_node {
                    *runtime.signal_server.write() = node.addr.to_string();
                }
                // LAN-direct sessions have no server-observed address; the local address facing
                // the controller is what the controller can reach.
                let obs_addr = obs_addr
                    .or_else(|| match session.path {
                        P2pTransportPath::DirectUdp(peer) => {
                            local_ip_facing_peer(peer).map(|ip| SocketAddr::new(ip, 0))
                        }
                        P2pTransportPath::BlindRelay { .. } => None,
                    })
                    .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                // Enforce per-peer failed authentication cooldown (5 failures -> 60s block)
                if let Some((fails, last_at)) = failed_auth.get(&session.peer_device_id) {
                    if *fails >= 5 && last_at.elapsed() < Duration::from_secs(60) {
                        tracing::warn!(
                            peer = %session.peer_device_id,
                            "Rejecting peer due to repeated failed auth attempts"
                        );
                        let _ = session
                            .send_message(&SessionMessage::AuthResult {
                                accepted: false,
                                reason: Some("密码错误次数过多，请 60 秒后再试".to_owned()),
                                displays: vec![],
                                negotiated_codec: CodecFormat::TileLz4,
                                new_trusted_device_token: None,
                            })
                            .await;
                        continue;
                    } else if last_at.elapsed() >= Duration::from_secs(300) {
                        failed_auth.remove(&session.peer_device_id);
                    }
                }

                // `input_sink` is only reassigned by the Windows session-switch path.
                #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
                let (source, mut input_sink, cap_w, cap_h, is_real_capture) =
                    open_host_capture_and_input();
                let mut displays = source.displays();
                if displays.is_empty() {
                    displays.push(DisplayInfoWire {
                        id: 0,
                        name: if is_real_capture {
                            "Primary Desktop".to_owned()
                        } else {
                            "Virtual Display".to_owned()
                        },
                        x: 0,
                        y: 0,
                        width: cap_w,
                        height: cap_h,
                        scale: 1.0,
                        primary: true,
                    });
                }

                let live_policy = runtime.policy.read().clone();
                let live_code = runtime.access_code.read().clone();
                let live_code_str = live_code.as_str();
                let live_perm = runtime.permanent_password.read().clone();
                let live_totp = runtime.totp_secret.read().clone();
                let expected_slice: &[&str] = if live_policy.access_code_mode == "fixed_only" {
                    &[]
                } else {
                    std::slice::from_ref(&live_code_str)
                };
                let effective_perm = if live_policy.access_code_mode == "temp_only" {
                    None
                } else {
                    live_perm.as_ref()
                };
                let auth_policy = HostAuthPolicy {
                    allow_incoming_control: live_policy.allow_incoming_control,
                    allow_same_account_direct: live_policy.allow_same_account_direct,
                    same_account_only: live_policy.same_account_only,
                    host_group_hash: group_hash,
                    expected_codes: expected_slice,
                    permanent_password: effective_perm,
                    require_2fa: live_policy.require_2fa,
                    totp_secret: live_totp.as_deref(),
                };

                let auth_method =
                    match authenticate_host_session(&mut session, &auth_policy, displays).await {
                        Ok(method) => method,
                        Err(err) => {
                            if live_policy.allow_incoming_control {
                                let entry = failed_auth
                                    .entry(session.peer_device_id.clone())
                                    .or_insert((0, Instant::now()));
                                entry.0 = entry.0.saturating_add(1);
                                entry.1 = Instant::now();
                            }
                            tracing::warn!(
                                session_id = %session.session_id,
                                peer = %session.peer_device_id,
                                allow_control = live_policy.allow_incoming_control,
                                allow_same_account_direct = live_policy.allow_same_account_direct,
                                error = %err,
                                "Rejected remote session"
                            );
                            continue;
                        }
                    };
                failed_auth.remove(&session.peer_device_id);

                let mut access = SessionAccess {
                    same_account: auth_method == "same_account",
                    consent: None,
                };
                // Manual incoming consent gate (`.mini` popup on desktop, 30s auto-reject timeout)
                if live_policy.require_manual_consent && !access.same_account {
                    let req_id = session.session_id.to_string();
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    *runtime.pending_consent.write() = Some(DaemonPendingConsent {
                        request_id: req_id.clone(),
                        peer_device_id: session.peer_device_id.clone(),
                        auth_method: auth_method.to_owned(),
                        requested_at_ms: now_epoch_ms(),
                    });
                    *runtime.consent_responder.write() = Some((req_id, tx));
                    let decision = tokio::time::timeout(Duration::from_secs(30), rx)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .flatten();
                    *runtime.pending_consent.write() = None;
                    *runtime.consent_responder.write() = None;
                    match decision {
                        Some(consent) => access.consent = Some(consent),
                        None => {
                            session
                                .send_final_and_close(
                                    &SessionMessage::SessionClose,
                                    "AUTH_REJECTED:对方拒绝或未在 30 秒内确认本次远控请求",
                                )
                                .await;
                            tracing::info!(
                                peer = %session.peer_device_id,
                                "Incoming session rejected or timed out waiting for manual consent"
                            );
                            continue;
                        }
                    }
                }

                let mut enc_w = cap_w;
                let mut enc_h = cap_h;
                // Relayed / public-Internet sessions start at 1.5 Mbps: a 4 Mbps 1080p keyframe is
                // 200-400 UDP chunks and losing any one of them used to drop the whole frame.
                // The controller raises the target via FrameTimingProbe when the link allows.
                let (initial_bitrate_kbps, _) =
                    omnidesk_media::VideoQosController::recommended_path_limits(
                        enc_w,
                        enc_h,
                        session.is_lan_path(),
                        matches!(session.path, P2pTransportPath::BlindRelay { .. }),
                    );
                let initial_bitrate_kbps = relay_screen_kbps(&session.path)
                    .map_or(initial_bitrate_kbps, |cap| {
                        initial_bitrate_kbps.min(cap.max(300))
                    });
                let shared_capture_dims = Arc::new(RwLock::new((enc_w, enc_h)));
                let av_clock = omnidesk_media::AvSyncClock::new();
                let (video_out_tx, mut video_out_rx) = mpsc::unbounded_channel::<SessionMessage>();
                let video_cmd_tx = spawn_host_video_worker(
                    source,
                    enc_w,
                    enc_h,
                    initial_bitrate_kbps,
                    is_real_capture,
                    Arc::clone(&shared_capture_dims),
                    av_clock.clone(),
                    video_out_tx,
                );
                let audio_capture = match SystemAudioCapture::start(96) {
                    Ok(cap) => {
                        tracing::info!(session_id = %session.session_id, "Opus 48kHz stereo system audio capture started");
                        Some(cap)
                    }
                    Err(e) => {
                        tracing::debug!(session_id = %session.session_id, error = %e, "System audio capture unavailable (headless or no audio device)");
                        None
                    }
                };
                let mut sas_ctrl_down = false;
                let mut sas_alt_down = false;
                {
                    // Files pasted into this host's sessions are staged here; drop day-old
                    // batches.
                    let recv_dir = recv_dir.clone();
                    tokio::task::spawn_blocking(move || {
                        omnidesk_fs::prune_paste_staging(
                            &recv_dir(),
                            Duration::from_secs(24 * 3600),
                        )
                    });
                }
                let mut last_host_clipboard: Option<String> = get_system_clipboard_text().ok();
                let mut last_clipboard_poll = Instant::now();

                if let Some(credential) = &console_credential
                    && let Ok(c) = ConsoleNetClient::new(&cfg.console_url)
                {
                    let tok = credential.bearer();
                    let peer_id = session.peer_device_id.clone();
                    let transport_str = match (&session.path, session.is_quic()) {
                        (P2pTransportPath::DirectUdp(_), true) => "quic_direct_udp",
                        (P2pTransportPath::DirectUdp(_), false) => "direct_udp",
                        (P2pTransportPath::BlindRelay { .. }, true) => "quic_blind_relay",
                        (P2pTransportPath::BlindRelay { .. }, false) => "blind_relay",
                    };
                    let _ = c
                        .report_session_event(
                            &tok,
                            &device_id,
                            "session.started",
                            Some(transport_str),
                            &format!("Controller {peer_id} authenticated ({auth_method})"),
                        )
                        .await;
                }

                let session_id_str = session.session_id.to_string();
                let path_desc = if session.is_quic() {
                    format!("QUIC {:?}", session.path)
                } else {
                    format!("{:?}", session.path)
                };
                runtime.controllers.write().push(DaemonControllerInfo {
                    session_id: session_id_str.clone(),
                    peer_device_id: session.peer_device_id.clone(),
                    transport_path: path_desc,
                    auth_method: auth_method.to_owned(),
                    width: enc_w,
                    height: enc_h,
                    rtt_ms: session
                        .quic_rtt_ms()
                        .unwrap_or(session.handshake_rtt_ms as f64),
                    connected_at_ms: now_epoch_ms(),
                    privacy_active: false,
                    link: Some(session.link_summary()),
                });
                runtime.presence_bump.notify_one();
                // Clear any pending disconnect trigger before entering active session loop.
                let _ = disconnect_rx.borrow_and_update();
                let mut active_receivers: HashMap<String, ResumableReceiver> = HashMap::new();
                let mut active_download_senders: HashMap<String, StreamingFileSender> =
                    HashMap::new();
                // Downloads streamed over the Bulk-UDP lane run as tasks so the session loop keeps
                // serving video and input; a controller cancel (`success: false`) aborts them.
                let mut download_tasks: HashMap<String, tokio::task::JoinHandle<()>> =
                    HashMap::new();
                let privacy_session_tag = (session.session_id.as_u128() as u64).max(1);
                let mux = Arc::new(PortForwardMux::new());
                let tunnel_gate = TunnelGate {
                    runtime: Arc::clone(&runtime),
                    access,
                    peer_device_id: session.peer_device_id.clone(),
                };
                let mut tunnel_writers: HashMap<u32, mpsc::UnboundedSender<Vec<u8>>> =
                    HashMap::new();
                let (session_out_tx, mut session_out_rx) = mpsc::channel::<SessionMessage>(256);
                runtime
                    .session_outbox
                    .write()
                    .insert(session_id_str.clone(), session_out_tx.clone());

                let bulk_link = Arc::new(BulkLink::new(
                    session.quic_peer(),
                    &session.path,
                    initial_bitrate_kbps,
                    Arc::default(),
                ));
                let quic_bulk_accept_task = session.quic_peer().map(|quic_peer| {
                    spawn_quic_bulk_file_acceptor(
                        quic_peer,
                        Arc::clone(&runtime),
                        access,
                        recv_dir.clone(),
                        session_id_str.clone(),
                        session.peer_device_id.clone(),
                        Arc::clone(&bulk_link),
                    )
                });
                let bulk_lane = if session.is_quic() {
                    None
                } else if let Some((bulk_token, bulk_cipher)) = session.take_bulk_cipher() {
                    let hint = match session.path {
                        P2pTransportPath::DirectUdp(addr) => addr,
                        P2pTransportPath::BlindRelay { relay_addr, .. } => relay_addr,
                    };
                    BulkUdpLane::bind_for_peer(hint, bulk_token, bulk_cipher, None)
                        .await
                        .ok()
                        .map(Arc::new)
                } else {
                    None
                };

                tracing::info!(
                    session_id = %session.session_id,
                    peer = %session.peer_device_id,
                    auth_method = %auth_method,
                    path = ?session.path,
                    quic = session.is_quic(),
                    live_capture = is_real_capture,
                    capture = format!("{enc_w}x{enc_h}"),
                    bulk_udp_ready = bulk_lane.is_some(),
                    quic_bulk_streams_ready = quic_bulk_accept_task.is_some(),
                    "Authenticated and established E2EE P2P remote session"
                );

                let mut watchdog_tick = tokio::time::interval(Duration::from_secs(1));
                watchdog_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // Liveness: the select! below recreates the recv future every watchdog tick, so a
                // per-call recv timeout never elapses. Track the last inbound message explicitly.
                let mut last_peer_rx = Instant::now();
                let listen_nodes = healthy_host_nodes.clone();
                let listen_sk = sk.clone();
                let listen_id = device_id.clone();
                let listen_nat = Arc::clone(&nat_kind_shared);
                let listen_pub = Arc::clone(&runtime.observed_public_addr);
                let spawn_listen = || {
                    spawn_signal_listen(
                        listen_nodes.clone(),
                        listen_sk.clone(),
                        listen_id.clone(),
                        group_hash,
                        enable_peer_relay,
                        net_options.clone(),
                        Arc::clone(&listen_nat),
                        Arc::clone(&listen_pub),
                    )
                };
                // Without signal nodes (Console unreachable) only LAN sessions can arrive.
                let mut next_listen = (!listen_nodes.is_empty()).then(spawn_listen);
                let mut replaced: Option<Result<IncomingSession, String>> = None;

                loop {
                    // A relayed session can upgrade to direct at any time, also mid-download.
                    bulk_link.set_path(&session.path);
                    let msg_res = tokio::select! {
                        _ = disconnect_rx.changed() => {
                            let restarting = *disconnect_rx.borrow() == HOST_RESTARTING;
                            tracing::info!(session_id = %session.session_id, restarting, "Session terminated by this host");
                            // Tell the controller this side ended it: `SessionClose`, then (QUIC)
                            // close the connection with that reason at once instead of after the
                            // teardown below, so the controller never waits on a silent session.
                            if let (true, Some(quic)) = (restarting, session.quic_peer()) {
                                // No `SessionClose`: that means the user ended the session.
                                quic.close_with_reason(
                                    1,
                                    omnidesk_net::CLOSE_REASON_HOST_RESTARTING.as_bytes(),
                                );
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            } else if session.is_quic() {
                                session
                                    .send_final_and_close(
                                        &SessionMessage::SessionClose,
                                        omnidesk_net::CLOSE_REASON_HOST_DISCONNECTED,
                                    )
                                    .await;
                            } else {
                                // Several copies: a single UDP datagram may be lost.
                                for _ in 0..3 {
                                    let _ =
                                        session.send_message(&SessionMessage::SessionClose).await;
                                    tokio::time::sleep(Duration::from_millis(30)).await;
                                }
                            }
                            break;
                        }
                        _ = watchdog_tick.tick() => {
                            if let Some(reason) = session.closed_reason() {
                                tracing::info!(
                                    session_id = %session.session_id,
                                    reason = %reason,
                                    "Controller connection closed; ending session"
                                );
                                break;
                            }
                            if last_peer_rx.elapsed() >= HOST_SESSION_IDLE_TIMEOUT {
                                tracing::info!(
                                    session_id = %session.session_id,
                                    idle_secs = last_peer_rx.elapsed().as_secs(),
                                    "Controller stopped responding; ending session"
                                );
                                let _ = session.send_message(&SessionMessage::SessionClose).await;
                                break;
                            }
                            if let Some(c) = runtime
                                .controllers
                                .write()
                                .iter_mut()
                                .find(|c| c.session_id == session_id_str)
                            {
                                let live_path = if session.is_quic() {
                                    format!("QUIC {:?}", session.path)
                                } else {
                                    format!("{:?}", session.path)
                                };
                                if c.transport_path != live_path {
                                    c.transport_path = live_path;
                                    // A relayed session can upgrade to direct mid-session.
                                    c.link = Some(session.link_summary());
                                }
                                if let Some(rtt) = session.quic_rtt_ms() {
                                    c.rtt_ms = rtt;
                                }
                            }
                            if privacy.poll_watchdog(now_epoch_ms()) {
                                if let Some(c) = runtime
                                    .controllers
                                    .write()
                                    .iter_mut()
                                    .find(|c| c.session_id == session_id_str)
                                {
                                    c.privacy_active = false;
                                }
                                let _ = session
                                    .send_message(&SessionMessage::PrivacyModeStatus {
                                        enabled: false,
                                        backend: privacy.backend_name().to_owned(),
                                        detail: Some(
                                            "Privacy shield dismissed by local Ctrl+Alt+P or watchdog"
                                                .to_owned(),
                                        ),
                                    })
                                    .await;
                            }
                            continue;
                        }
                        Some(v_msg) = video_out_rx.recv() => {
                            if let Err(e) = session.send_message(&v_msg).await {
                                tracing::warn!(error = %e, "Failed sending encoded video/cursor message");
                                break;
                            }
                            continue;
                        }
                        Some(out_msg) = session_out_rx.recv() => {
                            if let Err(e) = session.send_message(&out_msg).await {
                                tracing::warn!(error = %e, "Failed sending multiplexed tunnel message");
                                break;
                            }
                            continue;
                        }
                        Ok(bulk_msg) = recv_bulk_lane_opt(bulk_lane.as_deref()) => Ok(bulk_msg),
                        res = session.recv_message(Duration::from_secs(60)) => res,
                        Some(next) = lan_rx.recv() => {
                            if next.peer_device_id != session.peer_device_id {
                                tracing::info!(
                                    session_id = %session.session_id,
                                    active_peer = %session.peer_device_id,
                                    new_peer = %next.peer_device_id,
                                    "Rejecting a second LAN controller while a session is active"
                                );
                                reject_busy_session(next);
                                continue;
                            }
                            tracing::info!(
                                session_id = %session.session_id,
                                "Same controller reconnected over the LAN; replacing the active session"
                            );
                            let _ = session.send_message(&SessionMessage::SessionClose).await;
                            replaced = Some(Ok((next, None, None)));
                            break;
                        }
                        joined = std::future::poll_fn(|cx| match next_listen.as_mut() {
                            Some(handle) => std::pin::Pin::new(handle).poll(cx),
                            None => std::task::Poll::Pending,
                        }), if next_listen.is_some() => {
                            let _done = next_listen.take();
                            match joined {
                                Ok(Ok(next)) if next.0.peer_device_id != session.peer_device_id => {
                                    // Only the controller that owns this session may take it over
                                    // (e.g. reconnecting after a network change). Anyone else gets
                                    // a clear "busy" answer instead of kicking the active user.
                                    tracing::info!(
                                        session_id = %session.session_id,
                                        active_peer = %session.peer_device_id,
                                        new_peer = %next.0.peer_device_id,
                                        "Rejecting a second controller while a session is active"
                                    );
                                    reject_busy_session(next.0);
                                    next_listen = Some(spawn_listen());
                                    continue;
                                }
                                Ok(Ok(next)) => {
                                    tracing::info!(
                                        session_id = %session.session_id,
                                        new_peer = %next.0.peer_device_id,
                                        "Same controller reconnected; replacing the active session"
                                    );
                                    let _ = session.send_message(&SessionMessage::SessionClose).await;
                                    replaced = Some(Ok(next));
                                    break;
                                }
                                Ok(Err(err)) => {
                                    tracing::warn!(error = %err, "Background signal registration failed; restarting it");
                                    next_listen = Some(spawn_listen());
                                    continue;
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "Background signal registration task panicked; restarting it");
                                    next_listen = Some(spawn_listen());
                                    continue;
                                }
                            }
                        }
                    };
                    if msg_res.is_ok() {
                        last_peer_rx = Instant::now();
                    }
                    match msg_res {
                        Ok(SessionMessage::SetDisplayResolution { width, height, .. }) => {
                            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                            if video_cmd_tx
                                .send(HostVideoCmd::SetResolution {
                                    width,
                                    height,
                                    reply: reply_tx,
                                })
                                .is_ok()
                            {
                                match reply_rx.await {
                                    Ok(Ok((new_w, new_h))) => {
                                        enc_w = new_w;
                                        enc_h = new_h;
                                        input_sink.set_capture_dimensions(new_w, new_h);
                                        if let Some(c) = runtime
                                            .controllers
                                            .write()
                                            .iter_mut()
                                            .find(|c| c.session_id == session_id_str)
                                        {
                                            c.width = new_w;
                                            c.height = new_h;
                                        }
                                        tracing::info!(
                                            session_id = %session.session_id,
                                            width = new_w,
                                            height = new_h,
                                            "Adjusted remote capture resolution"
                                        );
                                    }
                                    Ok(Err(e)) => {
                                        tracing::warn!(error = %e, "Failed to adjust remote resolution");
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                        Ok(SessionMessage::SelectDisplay { display_id }) => {
                            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                            if video_cmd_tx
                                .send(HostVideoCmd::SelectDisplay {
                                    display_id,
                                    reply: reply_tx,
                                })
                                .is_ok()
                                && let Ok(Some(d)) = reply_rx.await
                            {
                                enc_w = d.width;
                                enc_h = d.height;
                                input_sink.set_capture_dimensions(enc_w, enc_h);
                                input_sink.set_monitor_origin(d.x, d.y);
                                tracing::info!(
                                    session_id = %session.session_id,
                                    display_id,
                                    origin_x = d.x,
                                    origin_y = d.y,
                                    width = enc_w,
                                    height = enc_h,
                                    "Switched active host display"
                                );
                            }
                        }
                        Ok(SessionMessage::SetVideoCodec {
                            codec,
                            chroma,
                            target_bitrate_kbps,
                        }) => {
                            bulk_link.set_video_kbps(target_bitrate_kbps);
                            let _ = video_cmd_tx.send(HostVideoCmd::SetCodec {
                                codec,
                                chroma,
                                target_bitrate_kbps,
                            });
                            tracing::info!(
                                session_id = %session.session_id,
                                ?codec,
                                ?chroma,
                                target_bitrate_kbps,
                                "Switched active remote video codec"
                            );
                        }
                        Ok(SessionMessage::AudioControl { enabled, .. }) => {
                            if let Some(cap) = &audio_capture {
                                cap.set_enabled(enabled);
                            }
                        }
                        Ok(SessionMessage::RequestFrame { keyframe }) => {
                            // Sync any asynchronous OS monitor resize detected by the video worker
                            let (dw, dh) = *shared_capture_dims.read();
                            if dw != enc_w || dh != enc_h {
                                enc_w = dw;
                                enc_h = dh;
                                input_sink.set_capture_dimensions(dw, dh);
                            }
                            // Bidirectional clipboard sync (~1s interval)
                            if access.may_use_clipboard(runtime.policy.read().allow_clipboard_sync)
                                && last_clipboard_poll.elapsed() >= Duration::from_millis(1000)
                            {
                                last_clipboard_poll = Instant::now();
                                if let Ok(cur_cb) = get_system_clipboard_text()
                                    && !cur_cb.is_empty()
                                    && cur_cb.len() <= 64 * 1024
                                    && last_host_clipboard.as_deref() != Some(cur_cb.as_str())
                                {
                                    last_host_clipboard = Some(cur_cb.clone());
                                    let _ = session
                                        .send_message(&SessionMessage::ClipboardText {
                                            text: cur_cb,
                                        })
                                        .await;
                                }
                            }
                            if let Some(cap) = &audio_capture {
                                for pkt in cap.drain_packets(8) {
                                    let audio_msg = SessionMessage::AudioFrame {
                                        seq: pkt.seq,
                                        pts_us: av_clock.now_pts_us(),
                                        sample_rate: pkt.sample_rate,
                                        channels: pkt.channels,
                                        opus_packet: pkt.opus_packet,
                                    };
                                    if let Err(e) = session.send_message(&audio_msg).await {
                                        tracing::debug!(error = %e, "Failed to send AudioFrame");
                                        break;
                                    }
                                }
                            }
                            let _ = video_cmd_tx.send(HostVideoCmd::RequestFrame { keyframe });
                        }
                        Ok(
                            ev @ (SessionMessage::PointerMove { .. }
                            | SessionMessage::PointerButton { .. }
                            | SessionMessage::PointerWheel { .. }
                            | SessionMessage::KeyEvent { .. }),
                        ) => {
                            if access.may_control(runtime.policy.read().allow_remote_input) {
                                if let SessionMessage::KeyEvent {
                                    scancode, pressed, ..
                                } = &ev
                                {
                                    match *scancode {
                                        0x1D | 0xE01D => sas_ctrl_down = *pressed,
                                        0x38 | 0xE038 => sas_alt_down = *pressed,
                                        0x53 | 0xE053
                                            if *pressed && sas_ctrl_down && sas_alt_down =>
                                        {
                                            if let Err(e) = input_sink.send_sas() {
                                                tracing::warn!(error = %e, "SendSAS Ctrl+Alt+Del failed");
                                            }
                                            continue;
                                        }
                                        _ => {}
                                    }
                                }
                                if let Err(e) = input_sink.dispatch(&ev) {
                                    tracing::warn!(error = %e, "Input dispatch failed");
                                }
                            }
                        }
                        Ok(SessionMessage::TunnelOpen {
                            channel_id,
                            remote_port,
                        }) => {
                            spawn_host_mux_tunnel(
                                channel_id,
                                "127.0.0.1".to_owned(),
                                remote_port,
                                INITIAL_CHANNEL_CREDITS,
                                Arc::clone(&mux),
                                &mut tunnel_writers,
                                session_out_tx.clone(),
                                false,
                                tunnel_gate.clone(),
                            );
                        }
                        Ok(SessionMessage::TunnelOpenHost {
                            channel_id,
                            target_host,
                            target_port,
                            initial_credits,
                        }) => {
                            spawn_host_mux_tunnel(
                                channel_id,
                                target_host,
                                target_port,
                                initial_credits.max(65_536),
                                Arc::clone(&mux),
                                &mut tunnel_writers,
                                session_out_tx.clone(),
                                true,
                                tunnel_gate.clone(),
                            );
                        }
                        Ok(SessionMessage::TunnelData {
                            channel_id,
                            payload,
                            ..
                        }) => {
                            if let Some(tx) = tunnel_writers.get(&channel_id)
                                && tx.send(payload).is_err()
                            {
                                tunnel_writers.remove(&channel_id);
                            }
                        }
                        Ok(SessionMessage::TunnelAck {
                            channel_id,
                            ack_seq,
                        }) => {
                            let _ = mux.apply_window_update(channel_id, ack_seq.max(65_536));
                        }
                        Ok(SessionMessage::TunnelClose { channel_id }) => {
                            mux.close_channel(channel_id);
                            tunnel_writers.remove(&channel_id);
                        }
                        Ok(SessionMessage::PtyOpen {
                            terminal_id,
                            cols,
                            rows,
                            shell,
                        }) => {
                            if let Err(reason) = runtime.permit(access, Feature::Terminal) {
                                tracing::warn!(target: "omnidesk_service::audit", peer = %session.peer_device_id, "Refused a terminal");
                                let _ = session
                                    .send_message(&SessionMessage::PtyOpened {
                                        terminal_id,
                                        shell: String::new(),
                                        error: Some(reason),
                                    })
                                    .await;
                                continue;
                            }
                            let custom = shell
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(|prog| (prog, &[][..]));
                            match runtime.pty_manager.open_or_attach_shell(
                                Some(&terminal_id),
                                cols,
                                rows,
                                custom,
                            ) {
                                Ok((actual_id, shell_name, reattached)) => {
                                    tracing::info!(target: "omnidesk_service::audit", peer = %session.peer_device_id, auth_method = %auth_method, shell = %shell_name, reattached, "Opened a terminal");
                                    let _ = session
                                        .send_message(&SessionMessage::PtyOpened {
                                            terminal_id: actual_id.clone(),
                                            shell: shell_name,
                                            error: None,
                                        })
                                        .await;
                                    if let Ok((initial_bytes, next_cursor)) =
                                        runtime.pty_manager.read_output(&actual_id, 0)
                                        && !initial_bytes.is_empty()
                                    {
                                        let active = runtime.pty_manager.is_active(&actual_id);
                                        let _ = session
                                            .send_message(&SessionMessage::PtyOutput {
                                                terminal_id: actual_id,
                                                data: initial_bytes,
                                                next_cursor,
                                                active,
                                            })
                                            .await;
                                    }
                                }
                                Err(err) => {
                                    let _ = session
                                        .send_message(&SessionMessage::PtyOpened {
                                            terminal_id,
                                            shell: String::new(),
                                            error: Some(err.to_string()),
                                        })
                                        .await;
                                }
                            }
                        }
                        Ok(SessionMessage::PtyInput { terminal_id, data }) => {
                            if runtime.permit(access, Feature::Terminal).is_ok() {
                                let _ = runtime.pty_manager.write_input(&terminal_id, &data);
                            }
                        }
                        Ok(SessionMessage::PtyRead {
                            terminal_id,
                            cursor,
                        }) => match runtime.permit(access, Feature::Terminal).and_then(|()| {
                            runtime
                                .pty_manager
                                .read_output(&terminal_id, cursor)
                                .map_err(|e| e.to_string())
                        }) {
                            Ok((data, next_cursor)) => {
                                let active = runtime.pty_manager.is_active(&terminal_id);
                                let _ = session
                                    .send_message(&SessionMessage::PtyOutput {
                                        terminal_id,
                                        data,
                                        next_cursor,
                                        active,
                                    })
                                    .await;
                            }
                            Err(_) => {
                                let _ = session
                                    .send_message(&SessionMessage::PtyOutput {
                                        terminal_id,
                                        data: Vec::new(),
                                        next_cursor: cursor,
                                        active: false,
                                    })
                                    .await;
                            }
                        },
                        Ok(SessionMessage::PtyResize {
                            terminal_id,
                            cols,
                            rows,
                        }) => {
                            if runtime.permit(access, Feature::Terminal).is_ok() {
                                let _ = runtime.pty_manager.resize_with_redraw(
                                    &terminal_id,
                                    cols,
                                    rows,
                                );
                            }
                        }
                        Ok(SessionMessage::PtyClose { terminal_id }) => {
                            runtime.pty_manager.close_session(&terminal_id);
                        }
                        Ok(SessionMessage::BulkPlaneBind {
                            bulk_token,
                            client_bulk_addr,
                        }) => {
                            if bulk_token == session.bulk_channel_token
                                && let Some(lane) = &bulk_lane
                                && let Ok(local_bulk) = lane.local_addr()
                            {
                                let direct_peer = match session.path {
                                    P2pTransportPath::DirectUdp(peer) => Some(peer),
                                    P2pTransportPath::BlindRelay { .. } => None,
                                };
                                let is_initial_bind = client_bulk_addr.is_some();
                                if let Some(caddr) = client_bulk_addr {
                                    let resolved = resolve_peer_bulk_addr(direct_peer, caddr);
                                    if !resolved.ip().is_unspecified() {
                                        lane.set_peer_addr(resolved);
                                    }
                                }
                                let advertised_ip = match session.path {
                                    P2pTransportPath::DirectUdp(peer) => {
                                        if peer.ip().is_loopback() {
                                            peer.ip()
                                        } else {
                                            local_ip_facing_peer(peer).unwrap_or(obs_addr.ip())
                                        }
                                    }
                                    P2pTransportPath::BlindRelay { .. } => obs_addr.ip(),
                                };
                                let host_bulk_addr =
                                    SocketAddr::new(advertised_ip, local_bulk.port());
                                let ready_msg = SessionMessage::BulkPlaneReady {
                                    bulk_token,
                                    host_bulk_addr,
                                };
                                // Punch host outbound stateful Windows Firewall / NAT pinhole on `lane`
                                // AND echo reachability confirmation when probed over `lane`.
                                if lane.peer_addr().is_some() {
                                    let _ = lane.send_message(&ready_msg).await;
                                }
                                if is_initial_bind {
                                    let _ = session.send_message(&ready_msg).await;
                                }
                            }
                        }
                        Ok(SessionMessage::DirectoryListRequest { request_id, path }) => {
                            let target = path
                                .filter(|p| !p.trim().is_empty())
                                .unwrap_or_else(default_remote_browse_path);
                            let listing =
                                runtime.permit(access, Feature::FileRead).and_then(|()| {
                                    list_directory_or_drives(&target).map_err(|e| e.to_string())
                                });
                            let resp = match listing {
                                Ok((current_path, entries)) => {
                                    SessionMessage::DirectoryListResponse {
                                        request_id,
                                        current_path,
                                        entries: entries
                                            .into_iter()
                                            .take(MAX_REMOTE_DIR_ENTRIES)
                                            .map(|e| RemoteDirEntryWire {
                                                name: e.name,
                                                path: e.path,
                                                is_dir: e.is_dir,
                                                size_bytes: e.size_bytes,
                                                modified_ms: e.modified_ms,
                                            })
                                            .collect(),
                                        error: None,
                                    }
                                }
                                Err(err) => SessionMessage::DirectoryListResponse {
                                    request_id,
                                    current_path: target,
                                    entries: vec![],
                                    error: Some(err),
                                },
                            };
                            if let Err(e) = session.send_message(&resp).await {
                                tracing::warn!(error = %e, "Failed to send DirectoryListResponse");
                                break;
                            }
                        }
                        Ok(SessionMessage::ChatMessage {
                            sender,
                            text,
                            sent_at_ms,
                        }) => {
                            // Shown on the host's connection card, where its user can reply.
                            let text: String = text.chars().take(MAX_HOST_CHAT_CHARS).collect();
                            runtime.record_chat(DaemonChatMessage {
                                session_id: session_id_str.clone(),
                                sender,
                                incoming: true,
                                text,
                                sent_at_ms: u64::try_from(sent_at_ms)
                                    .ok()
                                    .filter(|&t| t > 0)
                                    .unwrap_or_else(now_epoch_ms),
                            });
                        }
                        Ok(SessionMessage::FrameTimingProbe {
                            probe_id,
                            sent_at_us,
                            target_bitrate_kbps,
                        }) => {
                            bulk_link.set_video_kbps(target_bitrate_kbps);
                            if target_bitrate_kbps > 0 {
                                let _ = video_cmd_tx.send(HostVideoCmd::SetBitrate {
                                    target_bitrate_kbps,
                                });
                            }
                            let ack = SessionMessage::FrameTimingAck {
                                probe_id,
                                sent_at_us,
                                host_to_client_oneway_us: 1000,
                            };
                            let _ = session.send_message(&ack).await;
                        }
                        Ok(SessionMessage::ClipboardText { text }) => {
                            if access.may_use_clipboard(runtime.policy.read().allow_clipboard_sync)
                            {
                                last_host_clipboard = Some(text.clone());
                                if let Err(err) = set_system_clipboard_text(&text) {
                                    #[cfg(target_os = "linux")]
                                    {
                                        use std::io::Write;
                                        use std::process::{Command, Stdio};
                                        if let Ok(mut child) = Command::new("xclip")
                                            .args(["-selection", "clipboard"])
                                            .stdin(Stdio::piped())
                                            .spawn()
                                        {
                                            if let Some(mut stdin) = child.stdin.take() {
                                                let _ = stdin.write_all(text.as_bytes());
                                            }
                                            let _ = child.wait();
                                        }
                                    }
                                    tracing::debug!(
                                        error = %err,
                                        bytes = text.len(),
                                        "Clipboard sync fallback invoked"
                                    );
                                } else {
                                    tracing::debug!(
                                        bytes = text.len(),
                                        "Synced remote clipboard to OS clipboard"
                                    );
                                }
                            }
                        }
                        Ok(SessionMessage::ClipboardFiles {
                            relative_paths,
                            paste,
                        }) => {
                            let policy = runtime.policy.read().clone();
                            if !access.may(&policy.features, Feature::FileWrite) {
                                continue;
                            }
                            // Only files in this host's paste staging folder: the controller
                            // uploaded them there just before.
                            let staging = paste_staging_dir(&recv_dir());
                            let files: Vec<PathBuf> = relative_paths
                                .iter()
                                .filter_map(|rel| sanitize_relative_path(rel).ok())
                                .map(|rel| staging.join(rel))
                                .filter(|p| p.exists())
                                .collect();
                            if files.is_empty() {
                                continue;
                            }
                            if let Err(err) = set_system_clipboard_files(&files) {
                                tracing::warn!(error = %err, "Setting clipboard files failed");
                                continue;
                            }
                            tracing::info!(
                                count = files.len(),
                                paste,
                                "Remote files placed on clipboard"
                            );
                            if paste && access.may_control(policy.allow_remote_input) {
                                for (scancode, pressed) in paste_shortcut_keys() {
                                    let ev = SessionMessage::KeyEvent {
                                        scancode,
                                        keysym: None,
                                        text: None,
                                        pressed,
                                    };
                                    if let Err(e) = input_sink.dispatch(&ev) {
                                        tracing::warn!(error = %e, "Paste shortcut dispatch failed");
                                        break;
                                    }
                                }
                            }
                        }
                        Ok(SessionMessage::PrivacyModeToggle { enable }) => {
                            // Anti-silent control compliance guard (doc/07 §3.2.1):
                            // temporary one-time verification code sessions cannot black out host screen.
                            if enable && auth_method == "access_code" {
                                let _ = session
                                    .send_message(&SessionMessage::PrivacyModeStatus {
                                        enabled: false,
                                        backend: privacy.backend_name().to_owned(),
                                        detail: Some(
                                            "Anti-silent control policy: privacy curtain requires same-account trust or unattended permanent password"
                                                .to_owned(),
                                        ),
                                    })
                                    .await;
                                continue;
                            }
                            let now_ms = now_epoch_ms();
                            let res = if enable {
                                privacy.activate(privacy_session_tag, now_ms)
                            } else {
                                privacy.deactivate(privacy_session_tag)
                            };
                            let (actual_enabled, detail) = match res {
                                Ok(_) => {
                                    if let Some(c) = runtime
                                        .controllers
                                        .write()
                                        .iter_mut()
                                        .find(|c| c.session_id == session_id_str)
                                    {
                                        c.privacy_active = enable;
                                    }
                                    (enable, None)
                                }
                                Err(err) => (false, Some(err.to_string())),
                            };
                            let _ = session
                                .send_message(&SessionMessage::PrivacyModeStatus {
                                    enabled: actual_enabled,
                                    backend: privacy.backend_name().to_owned(),
                                    detail,
                                })
                                .await;
                        }
                        Ok(SessionMessage::FileTransferOffer {
                            transfer_id,
                            relative_path,
                            total_bytes,
                            chunk_size,
                            total_chunks,
                            mtime_unix,
                            file_blake3_hex,
                            compressed,
                        }) => {
                            if let Err(reason) = runtime.permit(access, Feature::FileWrite) {
                                send_file_plane_message(
                                    &mut session,
                                    bulk_lane.as_deref(),
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(reason),
                                    },
                                )
                                .await;
                                continue;
                            }
                            let manifest = FileTransferManifest {
                                transfer_id: transfer_id.clone(),
                                relative_path: relative_path.clone(),
                                total_bytes,
                                chunk_size,
                                total_chunks,
                                mtime_unix,
                                file_blake3_hex,
                                compressed,
                            };
                            let recv_dir = recv_dir();
                            match ResumableReceiver::open(&recv_dir, manifest) {
                                Ok(rx) => {
                                    active_receivers.insert(transfer_id.clone(), rx);
                                    let mut transfers = runtime.transfers.write();
                                    transfers.insert(
                                        0,
                                        DaemonTransferInfo {
                                            transfer_id,
                                            session_id: session_id_str.clone(),
                                            peer_device_id: session.peer_device_id.clone(),
                                            direction: "upload".to_owned(),
                                            file_name: incoming_file_name(&relative_path),
                                            source_path: "remote".to_owned(),
                                            target_path: resolve_incoming_path(
                                                &recv_dir,
                                                &relative_path,
                                            )
                                            .unwrap_or_else(|_| recv_dir.clone())
                                            .display()
                                            .to_string(),
                                            bytes_total: total_bytes,
                                            bytes_transferred: 0,
                                            status: "in_progress".to_owned(),
                                            started_at_ms: now_epoch_ms(),
                                        },
                                    );
                                    transfers.truncate(64);
                                }
                                Err(err) => {
                                    send_file_plane_message(
                                        &mut session,
                                        bulk_lane.as_deref(),
                                        &SessionMessage::FileTransferComplete {
                                            transfer_id,
                                            success: false,
                                            message: Some(err.to_string()),
                                        },
                                    )
                                    .await;
                                }
                            }
                        }
                        Ok(SessionMessage::FileTransferChunk {
                            transfer_id,
                            chunk_index,
                            uncompressed_len,
                            chunk_blake3,
                            compressed,
                            payload,
                        }) => {
                            if active_receivers.contains_key(&transfer_id)
                                && let Err(reason) = runtime.permit(access, Feature::FileWrite)
                            {
                                active_receivers.remove(&transfer_id);
                                runtime.fail_transfer(&transfer_id);
                                send_file_plane_message(
                                    &mut session,
                                    bulk_lane.as_deref(),
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(reason),
                                    },
                                )
                                .await;
                                continue;
                            }
                            if let Some(rx) = active_receivers.get_mut(&transfer_id) {
                                let wire = TransferChunkWire {
                                    chunk_index,
                                    uncompressed_len,
                                    chunk_blake3,
                                    compressed,
                                    payload,
                                };
                                match rx.write_chunk(&wire) {
                                    Ok(()) => {
                                        if let Some(t) = runtime
                                            .transfers
                                            .write()
                                            .iter_mut()
                                            .find(|t| t.transfer_id == transfer_id)
                                        {
                                            t.bytes_transferred = t
                                                .bytes_transferred
                                                .saturating_add(u64::from(uncompressed_len))
                                                .min(t.bytes_total);
                                        }
                                    }
                                    Err(err) => {
                                        tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed writing incoming file chunk");
                                    }
                                }
                            }
                        }
                        Ok(SessionMessage::FileTransferComplete {
                            transfer_id,
                            success,
                            message,
                        }) => {
                            if !success
                                && let Some(ref msg_str) = message
                                && let Some(csv) = msg_str.strip_prefix("MISSING_CHUNKS:")
                            {
                                if let Some(sender) = active_download_senders.get(&transfer_id)
                                    && runtime.permit(access, Feature::FileRead).is_ok()
                                {
                                    let mut pacer = BulkPacer::new(&bulk_link);
                                    for part in csv.split(',') {
                                        if let Ok(idx) = part.trim().parse::<u32>()
                                            && let Ok(ch) = sender.read_chunk(idx)
                                        {
                                            let len = ch.payload.len();
                                            send_file_plane_message(
                                                &mut session,
                                                bulk_lane.as_deref(),
                                                &SessionMessage::FileTransferChunk {
                                                    transfer_id: transfer_id.clone(),
                                                    chunk_index: ch.chunk_index,
                                                    uncompressed_len: ch.uncompressed_len,
                                                    chunk_blake3: ch.chunk_blake3,
                                                    compressed: ch.compressed,
                                                    payload: ch.payload,
                                                },
                                            )
                                            .await;
                                            pacer.pace(len).await;
                                        }
                                    }
                                    send_file_plane_message(
                                        &mut session,
                                        bulk_lane.as_deref(),
                                        &SessionMessage::FileTransferComplete {
                                            transfer_id,
                                            success: true,
                                            message: Some("Retransmitted missing chunks".into()),
                                        },
                                    )
                                    .await;
                                }
                                continue;
                            }
                            if !success && let Some(rx) = active_receivers.remove(&transfer_id) {
                                // The controller cancelled its upload: keep the `.omnipart` for a
                                // later resume instead of verifying an incomplete file.
                                drop(rx);
                                if let Some(t) = runtime
                                    .transfers
                                    .write()
                                    .iter_mut()
                                    .find(|t| t.transfer_id == transfer_id)
                                {
                                    t.status = "cancelled".to_owned();
                                }
                                continue;
                            }
                            if !success && let Some(task) = download_tasks.remove(&transfer_id) {
                                // The controller cancelled a download that is still streaming.
                                task.abort();
                                active_download_senders.remove(&transfer_id);
                                continue;
                            }
                            if success
                                && let Some(sender) = active_download_senders.remove(&transfer_id)
                            {
                                drop(sender);
                                download_tasks.remove(&transfer_id);
                            }
                            let missing = active_receivers
                                .get(&transfer_id)
                                .map(|r| r.missing_chunks())
                                .unwrap_or_default();
                            if success && !missing.is_empty() {
                                let csv = missing
                                    .iter()
                                    .take(256)
                                    .map(u32::to_string)
                                    .collect::<Vec<_>>()
                                    .join(",");
                                send_file_plane_message(
                                    &mut session,
                                    bulk_lane.as_deref(),
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(format!("MISSING_CHUNKS:{csv}")),
                                    },
                                )
                                .await;
                                continue;
                            }
                            if let Some(rx) = active_receivers.remove(&transfer_id) {
                                let (ok, msg) = match rx.finalize() {
                                    Ok(final_path) => {
                                        (true, Some(final_path.display().to_string()))
                                    }
                                    Err(err) => (false, Some(err.to_string())),
                                };
                                if let Some(t) = runtime
                                    .transfers
                                    .write()
                                    .iter_mut()
                                    .find(|t| t.transfer_id == transfer_id)
                                {
                                    t.status = if ok { "completed" } else { "failed" }.to_owned();
                                    if ok {
                                        t.bytes_transferred = t.bytes_total;
                                        if let Some(path) = &msg {
                                            t.target_path.clone_from(path);
                                        }
                                    }
                                }
                                send_file_plane_message(
                                    &mut session,
                                    bulk_lane.as_deref(),
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: ok,
                                        message: msg,
                                    },
                                )
                                .await;
                            }
                        }
                        Ok(SessionMessage::FileDownloadRequest {
                            request_id,
                            remote_path,
                        }) => {
                            let transfer_id = format!("dl-{request_id}");
                            if let Err(reason) = runtime.permit(access, Feature::FileRead) {
                                send_file_plane_message(
                                    &mut session,
                                    bulk_lane.as_deref(),
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(reason),
                                    },
                                )
                                .await;
                                continue;
                            }
                            let path = PathBuf::from(&remote_path);
                            let file_name = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("download.bin")
                                .to_owned();
                            download_tasks.retain(|_, task| !task.is_finished());
                            active_download_senders
                                .retain(|tid, _| download_tasks.contains_key(tid));
                            let lane = bulk_lane
                                .as_ref()
                                .filter(|l| l.is_verified() && l.peer_addr().is_some())
                                .cloned();
                            if let Some(lane) = lane {
                                // Hashing and streaming both run off the session loop.
                                let tid = transfer_id.clone();
                                let link = Arc::clone(&bulk_link);
                                let rt = Arc::clone(&runtime);
                                let task = tokio::spawn(async move {
                                    match open_download_with_lane_heartbeat(
                                        &lane, &tid, path, file_name,
                                    )
                                    .await
                                    {
                                        Ok(sender) => {
                                            stream_host_download(
                                                DownloadSink::Lane(lane),
                                                &sender,
                                                &link,
                                                || rt.permit(access, Feature::FileRead),
                                            )
                                            .await;
                                        }
                                        Err(err) => {
                                            let _ = lane
                                                .send_message(
                                                    &SessionMessage::FileTransferComplete {
                                                        transfer_id: tid,
                                                        success: false,
                                                        message: Some(err),
                                                    },
                                                )
                                                .await;
                                        }
                                    }
                                });
                                download_tasks.insert(transfer_id, task);
                                continue;
                            }
                            // No Bulk-UDP lane: the reliable session channel is owned by this
                            // loop, so the download is hashed and sent inline.
                            match StreamingFileSender::open(
                                &transfer_id,
                                &path,
                                &file_name,
                                24 * 1024,
                            ) {
                                Ok(sender) => {
                                    active_download_senders
                                        .insert(transfer_id.clone(), sender.clone());
                                    stream_host_download(
                                        DownloadSink::Session(&mut session),
                                        &sender,
                                        &bulk_link,
                                        || runtime.permit(access, Feature::FileRead),
                                    )
                                    .await;
                                }
                                Err(err) => {
                                    send_file_plane_message(
                                        &mut session,
                                        bulk_lane.as_deref(),
                                        &SessionMessage::FileTransferComplete {
                                            transfer_id,
                                            success: false,
                                            message: Some(err.to_string()),
                                        },
                                    )
                                    .await;
                                }
                            }
                        }
                        Ok(SessionMessage::SelectWindowsSession { session_id }) => {
                            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                            if video_cmd_tx
                                .send(HostVideoCmd::SelectWindowsSession {
                                    session_id,
                                    reply: reply_tx,
                                })
                                .is_ok()
                                && let Ok(Some((new_w, new_h))) = reply_rx.await
                            {
                                enc_w = new_w;
                                enc_h = new_h;
                                #[cfg(target_os = "windows")]
                                {
                                    input_sink = Box::new(omnidesk_input::WindowsInputSink::open(
                                        enc_w, enc_h,
                                    ));
                                }
                            }
                        }
                        Ok(SessionMessage::SessionClose) => {
                            tracing::info!(session_id = %session.session_id, "Peer closed E2EE session cleanly");
                            break;
                        }
                        Ok(_) => {
                            let _ = privacy.poll_watchdog(now_epoch_ms());
                        }
                        Err(e) => {
                            tracing::info!(session_id = %session.session_id, reason = %e, "Session ended");
                            break;
                        }
                    }
                    let _ = privacy.heartbeat(privacy_session_tag, now_epoch_ms());
                }
                for (_, task) in download_tasks.drain() {
                    task.abort();
                }
                if let Some(task) = quic_bulk_accept_task {
                    task.abort();
                }
                {
                    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel();
                    if video_cmd_tx
                        .send(HostVideoCmd::Shutdown { reply: sd_tx })
                        .is_ok()
                    {
                        let _ = tokio::time::timeout(Duration::from_secs(2), sd_rx).await;
                    }
                }
                let _ = privacy.deactivate(privacy_session_tag);
                // A replacement is not a disconnect: locking or rotating the code here would
                // kick the controller that just took over the session.
                if replaced.is_none() {
                    if runtime.policy.read().auto_lock_on_disconnect
                        && let Err(e) = omnidesk_privacy::lock_local_workstation()
                    {
                        tracing::warn!(error = %e, "Auto-lock on disconnect failed");
                    }
                    let pol = runtime.policy.read().clone();
                    if pol.access_code_mode != "fixed_only"
                        && pol.temp_code_rotation == "after_session"
                    {
                        let _ = runtime.rotate_access_code_now("after_session");
                    }
                }
                runtime
                    .controllers
                    .write()
                    .retain(|c| c.session_id != session_id_str);
                runtime.session_outbox.write().remove(&session_id_str);
                runtime
                    .chats
                    .write()
                    .retain(|m| m.session_id != session_id_str);
                runtime.presence_bump.notify_one();
                if let Some(ready) = replaced.take() {
                    queued_session = Some(ready);
                } else if let Some(handle) = next_listen.take() {
                    carried_listen = Some(handle);
                }
                if let Some(credential) = &console_credential
                    && let Ok(c) = ConsoleNetClient::new(&cfg.console_url)
                {
                    let tok = credential.bearer();
                    let peer_id = session.peer_device_id.clone();
                    let transport_str = match (&session.path, session.is_quic()) {
                        (P2pTransportPath::DirectUdp(_), true) => "quic_direct_udp",
                        (P2pTransportPath::DirectUdp(_), false) => "direct_udp",
                        (P2pTransportPath::BlindRelay { .. }, true) => "quic_blind_relay",
                        (P2pTransportPath::BlindRelay { .. }, false) => "blind_relay",
                    };
                    let _ = c
                        .report_session_event(
                            &tok,
                            &device_id,
                            "session.ended",
                            Some(transport_str),
                            &format!("Controller {peer_id} disconnected from host {device_id}"),
                        )
                        .await;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Incoming session attempt failed; re-registering");
            }
        }
    }
}

/// Entries returned per remote directory listing (the old cap of 64 hid most of a large folder).
const MAX_REMOTE_DIR_ENTRIES: usize = 1000;

/// Opens (hashes) a download off the async workers, sending a preparing heartbeat over the lane
/// every 2 s so the controller does not time out while a large file is hashed.
async fn open_download_with_lane_heartbeat(
    lane: &BulkUdpLane,
    transfer_id: &str,
    path: PathBuf,
    file_name: String,
) -> Result<StreamingFileSender, String> {
    let tid = transfer_id.to_owned();
    let mut job = tokio::task::spawn_blocking(move || {
        StreamingFileSender::open(&tid, &path, &file_name, 24 * 1024)
    });
    let heartbeat = preparing_heartbeat(transfer_id);
    loop {
        tokio::select! {
            res = &mut job => {
                return match res {
                    Ok(Ok(sender)) => Ok(sender),
                    Ok(Err(err)) => Err(err.to_string()),
                    Err(err) => Err(err.to_string()),
                };
            }
            () = tokio::time::sleep(FILE_PREPARING_HEARTBEAT) => {
                let _ = lane.send_message(&heartbeat).await;
            }
        }
    }
}

fn preparing_heartbeat(transfer_id: &str) -> SessionMessage {
    SessionMessage::FileTransferComplete {
        transfer_id: transfer_id.to_owned(),
        success: true,
        message: Some(FILE_PREPARING_MARKER.to_owned()),
    }
}

/// Where a host download is written: the shared Bulk-UDP lane (from a task) or, without one, the
/// session channel owned by the session loop.
enum DownloadSink<'a> {
    Lane(Arc<BulkUdpLane>),
    Session(&'a mut EncryptedUdpPeerSession),
}

impl DownloadSink<'_> {
    async fn send(&mut self, msg: &SessionMessage) -> bool {
        match self {
            Self::Lane(lane) => lane.send_message(msg).await.is_ok(),
            Self::Session(session) => session.send_message(msg).await.is_ok(),
        }
    }
}

/// Streams an opened download (offer, paced chunks, completion) to the controller.
async fn stream_host_download(
    mut sink: DownloadSink<'_>,
    sender: &StreamingFileSender,
    link: &Arc<BulkLink>,
    permit: impl Fn() -> Result<(), String>,
) {
    let manifest = sender.manifest().clone();
    let offer = SessionMessage::FileTransferOffer {
        transfer_id: manifest.transfer_id.clone(),
        relative_path: manifest.relative_path.clone(),
        total_bytes: manifest.total_bytes,
        chunk_size: manifest.chunk_size,
        total_chunks: manifest.total_chunks,
        mtime_unix: manifest.mtime_unix,
        file_blake3_hex: manifest.file_blake3_hex.clone(),
        compressed: manifest.compressed,
    };
    if !sink.send(&offer).await {
        return;
    }
    let mut pacer = BulkPacer::new(link);
    for idx in 0..manifest.total_chunks {
        if let Err(reason) = permit() {
            sink.send(&SessionMessage::FileTransferComplete {
                transfer_id: manifest.transfer_id,
                success: false,
                message: Some(reason),
            })
            .await;
            return;
        }
        let Ok(ch) = sender.read_chunk(idx) else {
            break;
        };
        let len = ch.payload.len();
        let chunk = SessionMessage::FileTransferChunk {
            transfer_id: manifest.transfer_id.clone(),
            chunk_index: ch.chunk_index,
            uncompressed_len: ch.uncompressed_len,
            chunk_blake3: ch.chunk_blake3,
            compressed: ch.compressed,
            payload: ch.payload,
        };
        if !sink.send(&chunk).await {
            return;
        }
        pacer.pace(len).await;
    }
    sink.send(&SessionMessage::FileTransferComplete {
        transfer_id: manifest.transfer_id,
        success: true,
        message: Some(format!("Sent {} bytes", manifest.total_bytes)),
    })
    .await;
}

/// Set-1 scancodes for the paste shortcut: Ctrl+V, or Cmd+V on macOS.
fn paste_shortcut_keys() -> [(u32, bool); 4] {
    #[cfg(target_os = "macos")]
    const MODIFIER: u32 = 0xE05B;
    #[cfg(not(target_os = "macos"))]
    const MODIFIER: u32 = 0x1D;
    const V: u32 = 0x2F;
    [(MODIFIER, true), (V, true), (V, false), (MODIFIER, false)]
}

/// Accepts dedicated QUIC Bulk-Plane bidirectional streams (`b"FILE"`) for concurrent, lock-free
/// file uploads and downloads that run completely in parallel with RT-Plane video, audio, and
/// input datagrams.
fn spawn_quic_bulk_file_acceptor(
    quic_peer: QuicPeerSession,
    runtime: Arc<HostRuntimeState>,
    access: SessionAccess,
    recv_dir: impl Fn() -> PathBuf + Clone + Send + 'static,
    session_id_str: String,
    peer_device_id: String,
    bulk_link: Arc<BulkLink>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((mut send, mut recv)) = quic_peer.accept_bulk_stream().await {
            let rt = Arc::clone(&runtime);
            let recv_dir = recv_dir.clone();
            let sid = session_id_str.clone();
            let peer = peer_device_id.clone();
            let link = Arc::clone(&bulk_link);
            tokio::spawn(async move {
                let mut tag = [0u8; 4];
                if recv.read_exact(&mut tag).await.is_err() {
                    return;
                }
                let resume = &tag == omnidesk_net::quic_transport::QUIC_STREAM_TAG_RESUME;
                if resume {
                    if send.write_all(&tag).await.is_err() {
                        return;
                    }
                } else if &tag != QUIC_STREAM_TAG_FILE {
                    return;
                }
                let mut active_rx: Option<(String, ResumableReceiver)> = None;
                let mut _receiving = None;
                while let Ok(Some(msg)) = read_quic_stream_msg(&mut recv).await {
                    match msg {
                        SessionMessage::FileTransferOffer {
                            transfer_id,
                            relative_path,
                            total_bytes,
                            chunk_size,
                            total_chunks,
                            mtime_unix,
                            file_blake3_hex,
                            compressed,
                        } => {
                            if let Err(reason) = rt.permit(access, Feature::FileWrite) {
                                let _ = write_quic_stream_msg(
                                    &mut send,
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(reason),
                                    },
                                )
                                .await;
                                let _ = send.finish();
                                return;
                            }
                            let manifest = FileTransferManifest {
                                transfer_id: transfer_id.clone(),
                                relative_path: relative_path.clone(),
                                total_bytes,
                                chunk_size,
                                total_chunks,
                                mtime_unix,
                                file_blake3_hex,
                                compressed,
                            };
                            let dir = recv_dir();
                            match ResumableReceiver::open(&dir, manifest) {
                                Ok(rx) => {
                                    let resumed = if resume {
                                        let reply = SessionMessage::FileResume {
                                            transfer_id: transfer_id.clone(),
                                            next_chunk: rx.resume_index(),
                                        };
                                        if write_quic_stream_msg(&mut send, &reply).await.is_err() {
                                            return;
                                        }
                                        rx.resumed_bytes()
                                    } else {
                                        0
                                    };
                                    active_rx = Some((transfer_id.clone(), rx));
                                    _receiving = Some(link.receiving());
                                    let mut transfers = rt.transfers.write();
                                    transfers.insert(
                                        0,
                                        DaemonTransferInfo {
                                            transfer_id,
                                            session_id: sid.clone(),
                                            peer_device_id: peer.clone(),
                                            direction: "upload".to_owned(),
                                            file_name: incoming_file_name(&relative_path),
                                            source_path: "remote".to_owned(),
                                            target_path: resolve_incoming_path(
                                                &dir,
                                                &relative_path,
                                            )
                                            .unwrap_or_else(|_| dir.clone())
                                            .display()
                                            .to_string(),
                                            bytes_total: total_bytes,
                                            bytes_transferred: resumed,
                                            status: "in_progress".to_owned(),
                                            started_at_ms: now_epoch_ms(),
                                        },
                                    );
                                    transfers.truncate(64);
                                }
                                Err(err) => {
                                    let _ = write_quic_stream_msg(
                                        &mut send,
                                        &SessionMessage::FileTransferComplete {
                                            transfer_id,
                                            success: false,
                                            message: Some(err.to_string()),
                                        },
                                    )
                                    .await;
                                    let _ = send.finish();
                                    return;
                                }
                            }
                        }
                        SessionMessage::FileTransferChunk {
                            transfer_id,
                            chunk_index,
                            uncompressed_len,
                            chunk_blake3,
                            compressed,
                            payload,
                        } => {
                            if active_rx.is_some()
                                && let Err(reason) = rt.permit(access, Feature::FileWrite)
                            {
                                rt.fail_transfer(&transfer_id);
                                let msg = SessionMessage::FileTransferComplete {
                                    transfer_id,
                                    success: false,
                                    message: Some(reason),
                                };
                                let _ = write_quic_stream_msg(&mut send, &msg).await;
                                let _ = send.finish();
                                return;
                            }
                            if let Some((ref active_id, ref mut rx)) = active_rx
                                && active_id == &transfer_id
                            {
                                let wire = TransferChunkWire {
                                    chunk_index,
                                    uncompressed_len,
                                    chunk_blake3,
                                    compressed,
                                    payload,
                                };
                                match rx.write_chunk(&wire) {
                                    Ok(()) => {
                                        if let Some(t) = rt
                                            .transfers
                                            .write()
                                            .iter_mut()
                                            .find(|t| t.transfer_id == transfer_id)
                                        {
                                            t.bytes_transferred = t
                                                .bytes_transferred
                                                .saturating_add(u64::from(uncompressed_len))
                                                .min(t.bytes_total);
                                        }
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            transfer_id = %transfer_id,
                                            error = %err,
                                            "Failed writing QUIC bulk stream file chunk"
                                        );
                                        rt.fail_transfer(&transfer_id);
                                        let reply = SessionMessage::FileTransferComplete {
                                            transfer_id,
                                            success: false,
                                            message: Some(err.to_string()),
                                        };
                                        let _ = write_quic_stream_msg(&mut send, &reply).await;
                                        let _ = send.finish();
                                        return;
                                    }
                                }
                            }
                        }
                        SessionMessage::FileTransferComplete {
                            transfer_id,
                            success,
                            ..
                        } => {
                            if let Some((active_id, rx)) = active_rx.take()
                                && active_id == transfer_id
                            {
                                let (ok, msg) = if success {
                                    match tokio::task::spawn_blocking(move || rx.finalize()).await {
                                        Ok(Ok(final_path)) => {
                                            (true, Some(final_path.display().to_string()))
                                        }
                                        Ok(Err(err)) => (false, Some(err.to_string())),
                                        Err(err) => (false, Some(err.to_string())),
                                    }
                                } else {
                                    (false, Some("Upload cancelled by sender".to_owned()))
                                };
                                if let Some(t) = rt
                                    .transfers
                                    .write()
                                    .iter_mut()
                                    .find(|t| t.transfer_id == transfer_id)
                                {
                                    t.status = if ok { "completed" } else { "failed" }.to_owned();
                                    if ok {
                                        t.bytes_transferred = t.bytes_total;
                                        if let Some(path) = &msg {
                                            t.target_path.clone_from(path);
                                        }
                                    }
                                }
                                let _ = write_quic_stream_msg(
                                    &mut send,
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: ok,
                                        message: msg,
                                    },
                                )
                                .await;
                                let _ = send.finish();
                            }
                            break;
                        }
                        SessionMessage::FileDownloadRequest {
                            request_id,
                            remote_path,
                        } => {
                            // Served on this stream's own task: 256 KiB chunks under QUIC flow and
                            // congestion control, without touching the session loop.
                            let transfer_id = format!("dl-{request_id}");
                            let fail = |message: String| SessionMessage::FileTransferComplete {
                                transfer_id: transfer_id.clone(),
                                success: false,
                                message: Some(message),
                            };
                            if let Err(reason) = rt.permit(access, Feature::FileRead) {
                                let msg = fail(reason);
                                let _ = write_quic_stream_msg(&mut send, &msg).await;
                                let _ = send.finish();
                                break;
                            }
                            let path = PathBuf::from(&remote_path);
                            let file_name = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("download.bin")
                                .to_owned();
                            let tid = transfer_id.clone();
                            let mut job = tokio::task::spawn_blocking(move || {
                                StreamingFileSender::open(
                                    &tid,
                                    &path,
                                    &file_name,
                                    QUIC_STREAM_CHUNK_SIZE,
                                )
                            });
                            // The first heartbeat also tells the controller this host serves
                            // downloads on QUIC streams (older hosts ignore the request).
                            let heartbeat = preparing_heartbeat(&transfer_id);
                            let _ = write_quic_stream_msg(&mut send, &heartbeat).await;
                            let opened = loop {
                                tokio::select! {
                                    res = &mut job => break res,
                                    () = tokio::time::sleep(FILE_PREPARING_HEARTBEAT) => {
                                        if write_quic_stream_msg(&mut send, &heartbeat).await.is_err() {
                                            // The controller left: let the blocking hash finish; the offer write fails next.
                                            break job.await;
                                        }
                                    }
                                }
                            };
                            let sender = match opened {
                                Ok(Ok(sender)) => sender,
                                Ok(Err(err)) => {
                                    let _ =
                                        write_quic_stream_msg(&mut send, &fail(err.to_string()))
                                            .await;
                                    let _ = send.finish();
                                    break;
                                }
                                Err(err) => {
                                    let _ =
                                        write_quic_stream_msg(&mut send, &fail(err.to_string()))
                                            .await;
                                    let _ = send.finish();
                                    break;
                                }
                            };
                            let manifest = sender.manifest().clone();
                            {
                                let mut transfers = rt.transfers.write();
                                transfers.insert(
                                    0,
                                    DaemonTransferInfo {
                                        transfer_id: transfer_id.clone(),
                                        session_id: sid.clone(),
                                        peer_device_id: peer.clone(),
                                        direction: "download".to_owned(),
                                        file_name: manifest.relative_path.clone(),
                                        source_path: remote_path.clone(),
                                        target_path: "remote".to_owned(),
                                        bytes_total: manifest.total_bytes,
                                        bytes_transferred: 0,
                                        status: "in_progress".to_owned(),
                                        started_at_ms: now_epoch_ms(),
                                    },
                                );
                                transfers.truncate(64);
                            }
                            let offer = SessionMessage::FileTransferOffer {
                                transfer_id: transfer_id.clone(),
                                relative_path: manifest.relative_path.clone(),
                                total_bytes: manifest.total_bytes,
                                chunk_size: manifest.chunk_size,
                                total_chunks: manifest.total_chunks,
                                mtime_unix: manifest.mtime_unix,
                                file_blake3_hex: manifest.file_blake3_hex.clone(),
                                compressed: manifest.compressed,
                            };
                            let mut ok = write_quic_stream_msg(&mut send, &offer).await.is_ok();
                            let mut pacer = BulkPacer::new(&link);
                            let mut idx = 0;
                            if ok && resume {
                                match tokio::time::timeout(
                                    Duration::from_secs(20),
                                    read_quic_stream_msg(&mut recv),
                                )
                                .await
                                {
                                    Ok(Ok(Some(SessionMessage::FileResume {
                                        transfer_id: id,
                                        next_chunk,
                                    }))) if id == transfer_id
                                        && next_chunk <= manifest.total_chunks =>
                                    {
                                        idx = next_chunk;
                                        if let Some(t) = rt
                                            .transfers
                                            .write()
                                            .iter_mut()
                                            .find(|t| t.transfer_id == transfer_id)
                                        {
                                            t.bytes_transferred = (u64::from(idx)
                                                * u64::from(manifest.chunk_size))
                                            .min(t.bytes_total);
                                        }
                                    }
                                    _ => ok = false,
                                }
                            }
                            while ok && idx < manifest.total_chunks {
                                if let Err(reason) = rt.permit(access, Feature::FileRead) {
                                    let _ = write_quic_stream_msg(&mut send, &fail(reason)).await;
                                    let _ = send.finish();
                                    ok = false;
                                    break;
                                }
                                let Ok(ch) = sender.read_chunk(idx) else {
                                    ok = false;
                                    break;
                                };
                                idx += 1;
                                let sent = u64::from(ch.uncompressed_len);
                                let msg = SessionMessage::FileTransferChunk {
                                    transfer_id: transfer_id.clone(),
                                    chunk_index: ch.chunk_index,
                                    uncompressed_len: ch.uncompressed_len,
                                    chunk_blake3: ch.chunk_blake3,
                                    compressed: ch.compressed,
                                    payload: ch.payload,
                                };
                                ok = pacer.write_msg(&mut send, &msg).await.is_ok();
                                if let Some(t) = rt
                                    .transfers
                                    .write()
                                    .iter_mut()
                                    .find(|t| t.transfer_id == transfer_id)
                                {
                                    t.bytes_transferred =
                                        t.bytes_transferred.saturating_add(sent).min(t.bytes_total);
                                }
                            }
                            if ok {
                                ok = write_quic_stream_msg(
                                    &mut send,
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id: transfer_id.clone(),
                                        success: true,
                                        message: Some(format!(
                                            "Sent {} bytes",
                                            manifest.total_bytes
                                        )),
                                    },
                                )
                                .await
                                .is_ok();
                                let _ = send.finish();
                            }
                            if let Some(t) = rt
                                .transfers
                                .write()
                                .iter_mut()
                                .find(|t| t.transfer_id == transfer_id)
                            {
                                t.status = if ok { "completed" } else { "cancelled" }.to_owned();
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                if let Some((id, _)) = active_rx {
                    rt.fail_transfer(&id);
                }
            });
        }
    })
}

#[cfg(test)]
mod settle_tests {
    use super::Settle;
    use std::time::{Duration, Instant};

    /// Refinement frames a software encoder sends within `ms` of a change at `start`, polling
    /// every 10 ms. `bytes` gives the size of each.
    fn refine(
        settle: &mut Settle,
        start: Instant,
        ms: u64,
        kbps: u32,
        bytes: impl Fn(u32) -> usize,
    ) -> u32 {
        refine_on(false, settle, start, ms, kbps, bytes)
    }

    fn refine_on(
        gpu: bool,
        settle: &mut Settle,
        start: Instant,
        ms: u64,
        kbps: u32,
        bytes: impl Fn(u32) -> usize,
    ) -> u32 {
        let mut sent = 0;
        for i in 0..ms / 10 {
            let now = start + Duration::from_millis(i * 10);
            if settle.due(now, kbps) {
                settle.on_refined(now, bytes(sent), gpu);
                sent += 1;
            }
        }
        sent
    }

    #[test]
    fn refines_a_still_picture_for_five_seconds() {
        let start = Instant::now();
        let mut settle = Settle::default();
        assert_eq!(refine(&mut settle, start, 500, 4_000, |_| 9_000), 0);

        settle.on_change(start, 7);
        assert_eq!(settle.pts_us, 7);
        assert!(!settle.due(start + Duration::from_millis(100), 4_000));
        // One every 50 ms from 140 ms to 5040 ms, then nothing until the next change.
        assert_eq!(refine(&mut settle, start, 9_000, 4_000, |_| 9_000), 99);
        assert!(!settle.active());
    }

    #[test]
    fn stops_once_frames_carry_nothing_and_restarts_on_change() {
        let start = Instant::now();
        let mut settle = Settle::default();
        settle.on_change(start, 0);
        assert_eq!(refine(&mut settle, start, 5_000, 4_000, |_| 40), 12);
        assert!(!settle.active());

        let later = start + Duration::from_secs(5);
        settle.on_change(later, 0);
        assert!(settle.active());
        assert!(!settle.due(later + Duration::from_millis(50), 4_000));
    }

    #[test]
    fn goes_on_while_the_encoder_saves_up_bits() {
        let start = Instant::now();
        let mut settle = Settle::default();
        settle.on_change(start, 0);
        let bursts = |i| if i % 12 == 11 { 30_000 } else { 40 };
        assert!(refine(&mut settle, start, 5_000, 1_000, bursts) > 90);
    }

    #[test]
    fn waits_longer_for_gpu_encoders() {
        let start = Instant::now();
        let mut settle = Settle::default();
        settle.on_change(start, 0);
        assert_eq!(
            refine_on(true, &mut settle, start, 9_000, 4_000, |_| 40),
            50
        );
        assert!(!settle.active());

        // A pause of 47 frames, as NVIDIA AV1 made at 2 Mbps, does not end refinement.
        settle.on_change(start, 0);
        let pause = |i| if i == 48 { 30_000 } else { 40 };
        assert_eq!(refine_on(true, &mut settle, start, 9_000, 4_000, pause), 99);
    }

    #[test]
    fn stays_within_the_target_bitrate() {
        let start = Instant::now();
        let mut settle = Settle::default();
        settle.on_change(start, 0);
        // 24 kB every 50 ms would be 3.8 Mbps.
        let sent = refine(&mut settle, start, 9_000, 1_000, |_| 24_000);
        assert!((25..=28).contains(&sent), "{sent} frames");
        assert!(!settle.active());
    }
}

#[cfg(test)]
mod file_transfer_tests {
    use super::*;
    use omnidesk_core::controller::{QuicUpload, UploadStep, send_file_over_quic};
    use omnidesk_net::{QuicDualPlaneEndpoint, bind_tuned_udp_socket};

    const VISITOR: SessionAccess = SessionAccess {
        same_account: false,
        consent: None,
    };

    fn test_runtime(data_dir: &std::path::Path) -> Arc<HostRuntimeState> {
        let policy: HostRuntimePolicy = serde_json::from_value(serde_json::json!({
            "allowIncomingControl": true,
            "allowSameAccountDirect": true,
            "allowRemoteInput": true,
            "allowClipboardSync": true,
            "allowFileTransfer": true,
        }))
        .expect("policy");
        let (disconnect_tx, _) = watch::channel(0);
        Arc::new(HostRuntimeState {
            device_id: "host-test".into(),
            data_dir: data_dir.to_path_buf(),
            ipc_token: String::new(),
            started_at: Instant::now(),
            signal_server: RwLock::new(String::new()),
            observed_public_addr: Arc::new(RwLock::new(None)),
            access_code: RwLock::new(String::new()),
            code_rotated_at: RwLock::new(Instant::now()),
            permanent_password: RwLock::new(None),
            totp_secret: RwLock::new(None),
            policy: RwLock::new(policy),
            policy_changed: watch::Sender::new(()),
            controllers: RwLock::new(Vec::new()),
            transfers: RwLock::new(Vec::new()),
            chats: RwLock::new(Vec::new()),
            session_outbox: RwLock::new(HashMap::new()),
            pending_consent: RwLock::new(None),
            consent_responder: RwLock::new(None),
            pty_manager: PersistentPtyManager::new(),
            disconnect_tx,
            agent: None,
            presence_bump: Arc::new(tokio::sync::Notify::new()),
            lan: None,
        })
    }

    /// Stands in for a relay: adds `delay` each way and, like the real one, drops everything both
    /// directions send above `granted_kbps` within a second.
    async fn spawn_relay(host: SocketAddr, delay: Duration, granted_kbps: u32) -> SocketAddr {
        let front = Arc::new(bind_tuned_udp_socket("127.0.0.1:0").unwrap());
        let back = Arc::new(bind_tuned_udp_socket("127.0.0.1:0").unwrap());
        back.connect(host).await.unwrap();
        let addr = front.local_addr().unwrap();
        let started = Instant::now();
        let window = Arc::new(parking_lot::Mutex::new((0u64, 0u64)));
        let controller = Arc::new(RwLock::new(None::<SocketAddr>));
        for to_host in [true, false] {
            let (front, back) = (Arc::clone(&front), Arc::clone(&back));
            let (window, controller) = (Arc::clone(&window), Arc::clone(&controller));
            let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
            let (out_front, out_back) = (Arc::clone(&front), Arc::clone(&back));
            let out_controller = Arc::clone(&controller);
            tokio::spawn(async move {
                while let Some((due, packet)) = rx.recv().await {
                    tokio::time::sleep_until(due.into()).await;
                    if to_host {
                        let _ = out_back.send(&packet).await;
                    } else {
                        let to = *out_controller.read();
                        let _ = out_front.send_to(&packet, to.unwrap()).await;
                    }
                }
            });
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let n = if to_host {
                        let Ok((n, from)) = front.recv_from(&mut buf).await else {
                            continue;
                        };
                        *controller.write() = Some(from);
                        n
                    } else {
                        let Ok(n) = back.recv(&mut buf).await else {
                            continue;
                        };
                        n
                    };
                    let second = started.elapsed().as_secs();
                    {
                        let mut window = window.lock();
                        if window.0 != second {
                            *window = (second, 0);
                        }
                        if window.1 + n as u64 > u64::from(granted_kbps) * 125 {
                            continue;
                        }
                        window.1 += n as u64;
                    }
                    let _ = tx.send((Instant::now() + delay, buf[..n].to_vec()));
                }
            });
        }
        addr
    }

    /// A connected controller session plus the host's bulk-stream acceptor. `relay` is the
    /// `(delay, granted_kbps)` of a relay between them.
    async fn connect(
        runtime: &Arc<HostRuntimeState>,
        recv_dir: &std::path::Path,
        relay: Option<(Duration, u32)>,
    ) -> (QuicPeerSession, tokio::task::JoinHandle<()>) {
        // The same socket buffers as real sessions.
        let socket = || {
            bind_tuned_udp_socket("127.0.0.1:0")
                .and_then(|s| s.into_std().map_err(|e| e.to_string()))
                .unwrap()
        };
        let host = QuicDualPlaneEndpoint::bind_host_with_socket(socket()).unwrap();
        let mut host_addr = host.local_addr().unwrap();
        let mut path = P2pTransportPath::DirectUdp(host_addr);
        if let Some((delay, granted_kbps)) = relay {
            host_addr = spawn_relay(host_addr, delay, granted_kbps).await;
            path = P2pTransportPath::BlindRelay {
                relay_addr: host_addr,
                session_tag: [7; 16],
                granted_kbps: Some(granted_kbps),
            };
        }
        let client =
            QuicDualPlaneEndpoint::bind_client_with_socket(socket(), Some(host.cert_fingerprint()))
                .unwrap();
        let (host_conn, client_conn) = tokio::join!(host.accept(), client.connect(host_addr));
        let host_conn = host_conn.unwrap();
        let link = Arc::new(BulkLink::new(
            Some(host_conn.clone()),
            &path,
            6_000,
            Arc::default(),
        ));
        let acceptor = spawn_quic_bulk_file_acceptor(
            host_conn,
            Arc::clone(runtime),
            VISITOR,
            {
                let dir = recv_dir.to_path_buf();
                move || dir.clone()
            },
            "session-test".into(),
            "controller-test".into(),
            link,
        );
        (client_conn.unwrap(), acceptor)
    }

    fn update(runtime: &HostRuntimeState, settings: serde_json::Value) {
        let mut req = serde_json::json!({ "op": "update_policy" });
        for (key, value) in settings.as_object().unwrap() {
            req[key] = value.clone();
        }
        let req = serde_json::from_value(req).unwrap();
        let resp = runtime.handle_ipc(req, true);
        assert!(matches!(resp, DaemonIpcResponse::PolicyUpdated { .. }));
    }

    /// Sends a file request and returns why the host did not go through with it. `on_chunk` runs
    /// for each part of the file received until then.
    async fn refusal(
        peer: &QuicPeerSession,
        request: &SessionMessage,
        on_chunk: impl Fn(),
    ) -> String {
        let (mut send, mut recv) = peer.open_bulk_stream().await.unwrap();
        send.write_all(QUIC_STREAM_TAG_FILE).await.unwrap();
        write_quic_stream_msg(&mut send, request).await.unwrap();
        loop {
            let msg =
                tokio::time::timeout(Duration::from_secs(10), read_quic_stream_msg(&mut recv))
                    .await
                    .expect("no answer");
            match msg.unwrap().unwrap() {
                SessionMessage::FileTransferChunk { .. } => on_chunk(),
                SessionMessage::FileTransferComplete {
                    success: false,
                    message,
                    ..
                } => return message.unwrap(),
                SessionMessage::FileTransferComplete { message, .. } => {
                    assert_eq!(message.as_deref(), Some(FILE_PREPARING_MARKER));
                }
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn downloads_and_uploads_are_refused_separately() {
        let dir = tempfile::tempdir().unwrap();
        let (src, _) = sample_file(dir.path(), "report.bin", 1000);
        let runtime = test_runtime(dir.path());
        let inbox = dir.path().join("inbox");
        let (peer, acceptor) = connect(&runtime, &inbox, None).await;
        let download = SessionMessage::FileDownloadRequest {
            request_id: 1,
            remote_path: src.display().to_string(),
        };
        let m = StreamingFileSender::open("up-1", &src, "report.bin", 24 * 1024)
            .unwrap()
            .manifest()
            .clone();
        let upload = SessionMessage::FileTransferOffer {
            transfer_id: m.transfer_id,
            relative_path: m.relative_path,
            total_bytes: m.total_bytes,
            chunk_size: m.chunk_size,
            total_chunks: m.total_chunks,
            mtime_unix: m.mtime_unix,
            file_blake3_hex: m.file_blake3_hex,
            compressed: m.compressed,
        };
        for (read, write, request, code) in [
            (false, true, &download, "HOST_DENIED:file_read: "),
            (true, false, &upload, "HOST_DENIED:file_write: "),
        ] {
            update(
                &runtime,
                serde_json::json!({ "allow_file_read": read, "allow_file_write": write }),
            );
            let reason = refusal(&peer, request, || panic!("data was sent")).await;
            assert!(reason.starts_with(code), "{reason}");
        }
        assert!(!inbox.join("report.bin").exists());
        assert!(runtime.transfers.read().is_empty());
        acceptor.abort();
    }

    #[tokio::test]
    async fn a_running_download_ends_when_reading_is_turned_off() {
        let dir = tempfile::tempdir().unwrap();
        let (src, _) = sample_file(dir.path(), "large.zip", 32 * 1024 * 1024);
        let runtime = test_runtime(dir.path());
        let relay = Some((Duration::from_millis(10), 24_000));
        let (peer, acceptor) = connect(&runtime, dir.path(), relay).await;
        let request = SessionMessage::FileDownloadRequest {
            request_id: 1,
            remote_path: src.display().to_string(),
        };
        let reason = refusal(&peer, &request, || {
            update(&runtime, serde_json::json!({ "allow_file_read": false }));
        })
        .await;
        assert!(reason.starts_with("HOST_DENIED:file_read: "), "{reason}");
        acceptor.abort();
    }

    struct TunnelTest {
        mux: Arc<PortForwardMux>,
        writers: HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>,
        out: mpsc::Sender<SessionMessage>,
        replies: mpsc::Receiver<SessionMessage>,
        gate: TunnelGate,
    }

    impl TunnelTest {
        fn new(runtime: &Arc<HostRuntimeState>) -> Self {
            let (out, replies) = mpsc::channel(16);
            Self {
                mux: Arc::new(PortForwardMux::new()),
                writers: HashMap::new(),
                out,
                replies,
                gate: TunnelGate {
                    runtime: Arc::clone(runtime),
                    access: VISITOR,
                    peer_device_id: "controller-test".to_owned(),
                },
            }
        }

        async fn open(&mut self, channel_id: u32, host: &str, port: u16) -> Result<(), String> {
            spawn_host_mux_tunnel(
                channel_id,
                host.to_owned(),
                port,
                INITIAL_CHANNEL_CREDITS,
                Arc::clone(&self.mux),
                &mut self.writers,
                self.out.clone(),
                true,
                self.gate.clone(),
            );
            loop {
                match self.reply().await {
                    SessionMessage::TunnelOpenAck {
                        accepted, error, ..
                    } => {
                        assert_eq!(accepted, error.is_none());
                        return error.map_or(Ok(()), Err);
                    }
                    SessionMessage::TunnelClose { .. } => {}
                    other => panic!("unexpected {other:?}"),
                }
            }
        }

        async fn reply(&mut self) -> SessionMessage {
            tokio::time::timeout(Duration::from_secs(8), self.replies.recv())
                .await
                .expect("no answer")
                .unwrap()
        }
    }

    #[tokio::test]
    async fn tunnels_open_only_where_allowed_and_end_when_that_changes() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = test_runtime(dir.path());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut tunnels = TunnelTest::new(&runtime);

        // Controlling the desktop is allowed, and says nothing about the network.
        let refused = tunnels.open(1, "127.0.0.1", port).await.unwrap_err();
        assert!(
            refused.starts_with("HOST_DENIED:local_tunnel: "),
            "{refused}"
        );
        let refused = tunnels.open(2, "192.0.2.1", 22).await.unwrap_err();
        assert!(refused.starts_with("HOST_DENIED:lan_tunnel: "), "{refused}");
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .expect_err("a refused tunnel must not reach the port");

        update(
            &runtime,
            serde_json::json!({ "local_tunnel_access": "everyone" }),
        );
        tunnels.open(3, "localhost", port).await.unwrap();
        let (mut service, _) = listener.accept().await.unwrap();
        tunnels.writers[&3].send(b"ping".to_vec()).unwrap();
        let mut buf = [0u8; 4];
        service.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        service.write_all(b"pong").await.unwrap();
        loop {
            match tunnels.reply().await {
                SessionMessage::TunnelData { payload, .. } => {
                    assert_eq!(payload, b"pong");
                    break;
                }
                SessionMessage::TunnelAck { .. } | SessionMessage::TunnelClose { .. } => {}
                other => panic!("unexpected {other:?}"),
            }
        }

        // An unrelated change leaves the tunnel alone; taking the permission back ends it.
        update(
            &runtime,
            serde_json::json!({ "allow_clipboard_sync": false }),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!tunnels.writers[&3].is_closed());
        update(
            &runtime,
            serde_json::json!({ "local_tunnel_access": "same_account" }),
        );
        while !matches!(
            tunnels.reply().await,
            SessionMessage::TunnelClose { channel_id: 3 }
        ) {}
        assert_eq!(service.read(&mut buf).await.unwrap_or(0), 0);
    }

    #[test]
    fn an_app_from_before_the_split_still_switches_files_off() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = test_runtime(dir.path());
        update(
            &runtime,
            serde_json::json!({ "allow_file_transfer": false }),
        );
        let features = runtime.policy.read().features.clone();
        assert!(!features.allow_file_read && !features.allow_file_write);
        // A newer app sends both; the separate values count.
        update(
            &runtime,
            serde_json::json!({ "allow_file_transfer": false, "allow_file_read": true }),
        );
        let saved = std::fs::read_to_string(dir.path().join("host_policy.json")).unwrap();
        let saved: HostRuntimePolicy = serde_json::from_str(&saved).unwrap();
        assert!(saved.features.allow_file_read && !saved.features.allow_file_write);
    }

    fn sample_file(dir: &std::path::Path, name: &str, len: u32) -> (PathBuf, Vec<u8>) {
        let data: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect();
        let path = dir.join(name);
        std::fs::write(&path, &data).unwrap();
        (path, data)
    }

    /// Downloads over a relay used to stay at 64 KB/s: a rate computed from constants left nothing
    /// once the assumed screen bitrate was taken off.
    #[tokio::test]
    async fn a_relayed_download_runs_at_a_useful_rate() {
        const LEN: u32 = 6 * 1024 * 1024;
        let host_dir = tempfile::tempdir().unwrap();
        // Sent uncompressed, so that the rate is what crosses the relay.
        let (src, _) = sample_file(host_dir.path(), "relayed.zip", LEN);
        let runtime = test_runtime(host_dir.path());
        let relay = Some((Duration::from_millis(40), 24_000));
        let (peer, acceptor) = connect(&runtime, host_dir.path(), relay).await;

        let (mut send, mut recv) = peer.open_bulk_stream().await.unwrap();
        send.write_all(QUIC_STREAM_TAG_FILE).await.unwrap();
        let started = Instant::now();
        write_quic_stream_msg(
            &mut send,
            &SessionMessage::FileDownloadRequest {
                request_id: 9,
                remote_path: src.display().to_string(),
            },
        )
        .await
        .unwrap();
        let mut received = 0;
        while received < u64::from(LEN) {
            let msg =
                tokio::time::timeout(Duration::from_secs(20), read_quic_stream_msg(&mut recv))
                    .await
                    .expect("the download stalled");
            if let SessionMessage::FileTransferChunk {
                uncompressed_len, ..
            } = msg.unwrap().unwrap()
            {
                received += u64::from(uncompressed_len);
            }
        }
        let kbps = received as f64 * 8.0 / 1000.0 / started.elapsed().as_secs_f64();
        println!("relayed download: {kbps:.0} kbps");
        assert!(kbps > 4_000.0, "{kbps:.0} kbps");
        acceptor.abort();
    }

    /// Uploads used to send 32 Mbps into any relay, whatever it had granted, and the relay dropped
    /// the screen stream along with the excess.
    #[tokio::test]
    async fn a_relayed_upload_is_fast_without_flooding_the_relay() {
        relayed_upload(24_000, 6_000, 6 * 1024 * 1024, 4_000.0).await;
    }

    /// Another account's device relays 1 to 4 Mbps. With one limit for all relays, half of
    /// everything sent was dropped there.
    #[tokio::test]
    async fn an_upload_stays_within_a_small_relay_grant() {
        relayed_upload(4_096, 2_000, 512 * 1024, 400.0).await;
    }

    async fn relayed_upload(granted_kbps: u32, video_kbps: u32, len: u32, at_least_kbps: f64) {
        let dir = tempfile::tempdir().unwrap();
        let (src, data) = sample_file(dir.path(), "relayed.zip", len);
        let inbox = dir.path().join("inbox");
        let runtime = test_runtime(dir.path());
        let relay = Some((Duration::from_millis(40), granted_kbps));
        let (peer, acceptor) = connect(&runtime, &inbox, relay).await;
        let path = P2pTransportPath::BlindRelay {
            relay_addr: peer.remote_address(),
            session_tag: [7; 16],
            granted_kbps: Some(granted_kbps),
        };
        let link = Arc::new(BulkLink::new(
            Some(peer.clone()),
            &path,
            video_kbps,
            Arc::default(),
        ));
        let file = StreamingFileSender::open("up-relayed", &src, "relayed.zip", 24 * 1024).unwrap();

        let (_, lost_before) = peer.packet_counts();
        let (mut sent, mut verifying) = (0, false);
        let started = Instant::now();
        let outcome = send_file_over_quic(
            &peer,
            &link,
            &file,
            "relayed.zip",
            &AtomicBool::new(false),
            |step| match step {
                UploadStep::Resumed(_) => panic!("unexpected checkpoint"),
                UploadStep::Sent(bytes) => sent += bytes,
                UploadStep::Verifying => verifying = true,
            },
        )
        .await
        .unwrap();
        let kbps = f64::from(len) * 8.0 / 1000.0 / started.elapsed().as_secs_f64();
        let (packets, lost) = peer.packet_counts();
        println!(
            "upload over {granted_kbps} kbps relay: {kbps:.0} kbps, {} of {packets} packets lost",
            lost - lost_before
        );
        assert!(matches!(
            outcome,
            QuicUpload::Answered { success: true, .. }
        ));
        assert!(verifying);
        assert_eq!(sent, u64::from(len));
        assert_eq!(std::fs::read(inbox.join("relayed.zip")).unwrap(), data);
        assert_eq!(link.pace().kbps, 0);
        assert!(kbps > at_least_kbps, "{kbps:.0} kbps");
        assert!((lost - lost_before) * 20 < packets, "{lost} packets lost");
        acceptor.abort();
    }

    #[tokio::test]
    async fn quic_resume_upload_sends_only_remaining_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let inbox = dir.path().join("inbox");
        let src = dir.path().join("large.bin");
        // Sparse source with a short, nonzero tail. The optional large run crosses 4 GiB.
        let blocks = if std::env::var_os("OMNIDESK_TEST_10G").is_some() {
            40960
        } else {
            40
        };
        let len = blocks * QUIC_STREAM_CHUNK_SIZE as u64 + 17;
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::File::create(&src).unwrap();
            f.seek(SeekFrom::Start(len - 17)).unwrap();
            f.write_all(b"end of large file").unwrap();
        }
        let file =
            StreamingFileSender::open("new", &src, "large.bin", QUIC_STREAM_CHUNK_SIZE).unwrap();
        let prefix = (blocks / 2 + 1) as u32;
        {
            let mut old = file.manifest().clone();
            old.transfer_id = "interrupted".into();
            let mut partial = ResumableReceiver::open(&inbox, old).unwrap();
            for idx in 0..prefix {
                partial.write_chunk(&file.read_chunk(idx).unwrap()).unwrap();
            }
        }
        let runtime = test_runtime(dir.path());
        let (peer, acceptor) = connect(&runtime, &inbox, None).await;
        let path = P2pTransportPath::DirectUdp(peer.remote_address());
        let link = Arc::new(BulkLink::new(
            Some(peer.clone()),
            &path,
            6000,
            Arc::default(),
        ));
        let (mut skipped, mut sent) = (0, 0);
        let result = send_file_over_quic(
            &peer,
            &link,
            &file,
            "large.bin",
            &AtomicBool::new(false),
            |step| match step {
                UploadStep::Resumed(n) => skipped = n,
                UploadStep::Sent(n) => sent += n,
                UploadStep::Verifying => {}
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(result, QuicUpload::Answered { success: true, .. }),
            "{result:?}"
        );
        assert_eq!(skipped, u64::from(prefix) * QUIC_STREAM_CHUNK_SIZE as u64);
        assert_eq!(sent + skipped, len);
        let saved = inbox.join("large.bin");
        assert_eq!(std::fs::metadata(&saved).unwrap().len(), len);
        assert_eq!(
            omnidesk_fs::transfer::blake3_file_hex(&saved).unwrap(),
            file.manifest().file_blake3_hex
        );
        eprintln!("verified {len} bytes: skipped {skipped}, sent {sent}");
        acceptor.abort();
    }

    /// A download requested on a QUIC bulk stream is served by the acceptor task (not the session
    /// loop) in 256 KiB chunks, after an early heartbeat, and verifies end to end.
    #[tokio::test]
    async fn quic_stream_download_is_served_off_the_session_loop() {
        download_with_checkpoint(false).await;
        download_with_checkpoint(true).await;
    }

    async fn download_with_checkpoint(resume: bool) {
        let host_dir = tempfile::tempdir().unwrap();
        let ctl_dir = tempfile::tempdir().unwrap();
        let (src, data) = sample_file(host_dir.path(), "report.bin", 3 * 1024 * 1024 + 777);
        let runtime = test_runtime(host_dir.path());
        let (peer, acceptor) = connect(&runtime, host_dir.path(), None).await;

        let (mut send, mut recv) = if resume {
            let file = StreamingFileSender::open("old", &src, "report.bin", QUIC_STREAM_CHUNK_SIZE)
                .unwrap();
            let mut partial =
                ResumableReceiver::open(ctl_dir.path(), file.manifest().clone()).unwrap();
            for i in 0..5 {
                partial.write_chunk(&file.read_chunk(i).unwrap()).unwrap();
            }
            drop(partial);
            let (send, recv, enabled) = peer.open_file_stream().await.unwrap();
            assert!(enabled);
            (send, recv)
        } else {
            let (mut send, recv) = peer.open_bulk_stream().await.unwrap();
            send.write_all(QUIC_STREAM_TAG_FILE).await.unwrap();
            (send, recv)
        };
        write_quic_stream_msg(
            &mut send,
            &SessionMessage::FileDownloadRequest {
                request_id: 7,
                remote_path: src.display().to_string(),
            },
        )
        .await
        .unwrap();

        let first = read_quic_stream_msg(&mut recv).await.unwrap().unwrap();
        assert!(matches!(
            &first,
            SessionMessage::FileTransferComplete { success: true, message: Some(m), .. }
                if m == FILE_PREPARING_MARKER
        ));
        let mut rx: Option<ResumableReceiver> = None;
        let mut chunks = 0;
        let saved = loop {
            match read_quic_stream_msg(&mut recv).await.unwrap().unwrap() {
                SessionMessage::FileTransferOffer {
                    transfer_id,
                    relative_path,
                    total_bytes,
                    chunk_size,
                    total_chunks,
                    mtime_unix,
                    file_blake3_hex,
                    compressed,
                } => {
                    assert_eq!(transfer_id, "dl-7");
                    assert_eq!(chunk_size as usize, QUIC_STREAM_CHUNK_SIZE);
                    rx = Some(
                        ResumableReceiver::open(
                            ctl_dir.path(),
                            FileTransferManifest {
                                transfer_id,
                                relative_path,
                                total_bytes,
                                chunk_size,
                                total_chunks,
                                mtime_unix,
                                file_blake3_hex,
                                compressed,
                            },
                        )
                        .unwrap(),
                    );
                    if resume {
                        let next_chunk = rx.as_ref().unwrap().resume_index();
                        assert_eq!(next_chunk, 5);
                        write_quic_stream_msg(
                            &mut send,
                            &SessionMessage::FileResume {
                                transfer_id: "dl-7".into(),
                                next_chunk,
                            },
                        )
                        .await
                        .unwrap();
                    }
                }
                SessionMessage::FileTransferChunk {
                    chunk_index,
                    uncompressed_len,
                    chunk_blake3,
                    compressed,
                    payload,
                    ..
                } => {
                    assert_eq!(chunk_index, chunks + if resume { 5 } else { 0 });
                    chunks += 1;
                    rx.as_mut()
                        .unwrap()
                        .write_chunk(&TransferChunkWire {
                            chunk_index,
                            uncompressed_len,
                            chunk_blake3,
                            compressed,
                            payload,
                        })
                        .unwrap();
                }
                SessionMessage::FileTransferComplete {
                    success, message, ..
                } => {
                    if message.as_deref() == Some(FILE_PREPARING_MARKER) {
                        continue;
                    }
                    assert!(success, "{message:?}");
                    break rx.take().unwrap().finalize().unwrap();
                }
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(chunks, if resume { 8 } else { 13 });
        assert_eq!(std::fs::read(saved).unwrap(), data);
        let transfers = runtime.transfers.read();
        assert_eq!(transfers[0].direction, "download");
        assert_eq!(transfers[0].status, "completed");
        assert_eq!(transfers[0].bytes_transferred, data.len() as u64);
        drop(transfers);
        acceptor.abort();
    }

    /// An upload re-chunked to 256 KiB for the QUIC stream lands intact on the host.
    #[tokio::test]
    async fn quic_stream_upload_with_large_chunks_lands_intact() {
        let host_dir = tempfile::tempdir().unwrap();
        let ctl_dir = tempfile::tempdir().unwrap();
        let (src, data) = sample_file(ctl_dir.path(), "notes.log", 1_500_000);
        let runtime = test_runtime(host_dir.path());
        let recv_dir = host_dir.path().join("inbox");
        let (peer, acceptor) = connect(&runtime, &recv_dir, None).await;

        let sender = StreamingFileSender::open("up-1", &src, "notes.log", 24 * 1024)
            .unwrap()
            .with_chunk_size(QUIC_STREAM_CHUNK_SIZE);
        let m = sender.manifest().clone();
        let (mut send, mut recv) = peer.open_bulk_stream().await.unwrap();
        send.write_all(QUIC_STREAM_TAG_FILE).await.unwrap();
        write_quic_stream_msg(
            &mut send,
            &SessionMessage::FileTransferOffer {
                transfer_id: m.transfer_id.clone(),
                relative_path: m.relative_path.clone(),
                total_bytes: m.total_bytes,
                chunk_size: m.chunk_size,
                total_chunks: m.total_chunks,
                mtime_unix: m.mtime_unix,
                file_blake3_hex: m.file_blake3_hex.clone(),
                compressed: m.compressed,
            },
        )
        .await
        .unwrap();
        for idx in 0..m.total_chunks {
            let ch = sender.read_chunk(idx).unwrap();
            write_quic_stream_msg(
                &mut send,
                &SessionMessage::FileTransferChunk {
                    transfer_id: m.transfer_id.clone(),
                    chunk_index: ch.chunk_index,
                    uncompressed_len: ch.uncompressed_len,
                    chunk_blake3: ch.chunk_blake3,
                    compressed: ch.compressed,
                    payload: ch.payload,
                },
            )
            .await
            .unwrap();
        }
        write_quic_stream_msg(
            &mut send,
            &SessionMessage::FileTransferComplete {
                transfer_id: m.transfer_id.clone(),
                success: true,
                message: None,
            },
        )
        .await
        .unwrap();
        let reply = read_quic_stream_msg(&mut recv).await.unwrap().unwrap();
        assert!(matches!(
            reply,
            SessionMessage::FileTransferComplete { success: true, .. }
        ));
        assert_eq!(std::fs::read(recv_dir.join("notes.log")).unwrap(), data);
        acceptor.abort();
    }

    /// Without administrator rights a caller can use the host, but not change who gets in.
    #[test]
    fn protected_settings_need_administrator_rights() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = test_runtime(dir.path());
        let policy = |allow_control| {
            serde_json::from_value::<DaemonIpcRequest>(serde_json::json!({
                "op": "update_policy",
                "allow_incoming_control": allow_control,
                "allow_same_account_direct": true,
            }))
            .unwrap()
        };
        let refused = |resp: DaemonIpcResponse| matches!(resp, DaemonIpcResponse::Error { message } if message == IPC_ELEVATION_REQUIRED);
        // The app sends all settings on every save; only a real change needs the rights.
        assert!(!refused(runtime.handle_ipc(policy(true), false)));
        assert!(refused(runtime.handle_ipc(policy(false), false)));
        assert!(runtime.policy.read().allow_incoming_control);
        assert!(!refused(runtime.handle_ipc(policy(false), true)));
        assert!(!runtime.policy.read().allow_incoming_control);

        let account = HostAccount::default();
        assert!(refused(runtime.handle_ipc(
            DaemonIpcRequest::SetHostAccount { account },
            false
        )));
        assert!(!refused(
            runtime.handle_ipc(DaemonIpcRequest::RotateAccessCode, false)
        ));
    }

    /// Moving into the service keeps the device ID, passwords and account.
    #[tokio::test]
    async fn a_service_host_takes_over_the_app_state() {
        let dir = tempfile::tempdir().unwrap();
        let (reload, mut reloaded) = watch::channel(0);
        let mut runtime = test_runtime(dir.path());
        Arc::get_mut(&mut runtime).unwrap().agent = Some(AgentHooks {
            #[cfg(windows)]
            pipe: String::new(),
            account: Arc::default(),
            reload,
            shutdown: watch::channel(false).1,
        });
        let (key, _) = omnidesk_crypto::generate_identity_keypair();
        let account = HostAccount {
            console_url: "https://console.example".to_owned(),
            account: Some("someone".to_owned()),
            group_hash_hex: Some("ab".repeat(32)),
        };
        let state = Box::new(HostStateBundle {
            identity_seed_hex: hex::encode(key.to_bytes()),
            access_code: Some("135790".to_owned()),
            fixed_password: None,
            totp_secret_b32: None,
            policy_json: None,
            account: account.clone(),
        });
        let resp = runtime.handle_ipc(DaemonIpcRequest::ImportHostState { state }, true);
        let (loaded, _, id) = load_or_generate_device_identity(dir.path()).unwrap();
        let DaemonIpcResponse::HostAccountSet {
            device_id,
            device_proof,
            ..
        } = resp
        else {
            panic!("unexpected answer {resp:?}");
        };
        assert_eq!(device_id, id);
        assert!(!device_proof.is_empty());
        let service = runtime.snapshot().service.unwrap();
        assert!(service.set_up);
        assert_eq!(service.account.as_deref(), Some("someone"));
        tokio::time::timeout(Duration::from_secs(5), reloaded.changed())
            .await
            .expect("the host restarts with the new state")
            .unwrap();
        assert_eq!(loaded.to_bytes(), key.to_bytes());
        let code = load_or_generate_access_code(dir.path()).unwrap();
        assert_eq!(code, "135790");
        let raw = read_secret(&dir.path().join(HOST_ACCOUNT_FILE))
            .unwrap()
            .unwrap();
        assert!(serde_json::from_slice::<HostAccount>(&raw).unwrap() == account);
    }

    /// The host's user replies through IPC: the message goes to that session's outbound queue,
    /// is kept for the connection card, and an unknown session is refused.
    #[test]
    fn host_chat_reply_reaches_the_session_and_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = test_runtime(dir.path());
        let (tx, mut rx) = mpsc::channel::<SessionMessage>(4);
        runtime.session_outbox.write().insert("s1".into(), tx);

        let resp = runtime.handle_ipc(
            DaemonIpcRequest::SendChat {
                session_id: "s1".into(),
                text: "  hello there  ".into(),
            },
            true,
        );
        assert!(matches!(resp, DaemonIpcResponse::ChatSent));
        match rx.try_recv() {
            Ok(SessionMessage::ChatMessage { sender, text, .. }) => {
                assert_eq!(sender, "host-test");
                assert_eq!(text, "hello there");
            }
            other => panic!("expected a chat message, got {other:?}"),
        }
        let chats = runtime.snapshot().chats;
        assert_eq!(chats.len(), 1);
        assert!(!chats[0].incoming);
        assert_eq!(chats[0].session_id, "s1");

        let missing = runtime.handle_ipc(
            DaemonIpcRequest::SendChat {
                session_id: "gone".into(),
                text: "hi".into(),
            },
            true,
        );
        assert!(matches!(missing, DaemonIpcResponse::Error { .. }));
        let empty = runtime.handle_ipc(
            DaemonIpcRequest::SendChat {
                session_id: "s1".into(),
                text: "   ".into(),
            },
            true,
        );
        assert!(matches!(empty, DaemonIpcResponse::Error { .. }));
        assert_eq!(runtime.snapshot().chats.len(), 1);
    }
}

#[cfg(test)]
mod lan_smoke {
    use super::*;

    /// End to end on the real host runtime with the Console unreachable: the LAN listener and
    /// discovery come up, a controller connects over the LAN and authenticates with the access
    /// code, and the GUI-facing IPC lists the discovery state. Ignored by default because it
    /// binds the fixed LAN and IPC ports.
    #[tokio::test]
    #[ignore = "binds UDP 36587/36588 and the local IPC port"]
    async fn offline_host_accepts_lan_controller() {
        let (mut p2p, daemon, _dir) = connected_controller().await;
        assert!(p2p.is_lan_path());

        let resp = send_daemon_ipc(DaemonIpcRequest::ListLanPeers { probe: true }).await;
        match resp {
            DaemonIpcResponse::LanPeers {
                discovery: Some(st),
                ..
            } => {
                assert_eq!(st.direct_port, LAN_DIRECT_PORT);
                assert!(st.direct_port_ok);
                assert!(st.discovery_port_ok, "{st:?}");
            }
            other => panic!("unexpected IPC answer {other:?}"),
        }
        let _ = p2p.send_message(&SessionMessage::SessionClose).await;
        daemon.abort();
    }

    /// A visitor with the access code in a session with a freshly installed host.
    async fn connected_controller() -> (
        EncryptedUdpPeerSession,
        tokio::task::JoinHandle<Result<(), String>>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HostDaemonConfig {
            console_url: "http://127.0.0.1:9".to_owned(),
            username: None,
            password: None,
            access_token: None,
            shared_access_token: None,
            group_hash: None,
            access_password: Some("246810".to_owned()),
            allow_control: true,
            allow_same_account_direct: true,
            auto_lock_on_disconnect: false,
            data_dir: dir.path().to_path_buf(),
            agent: None,
        };
        let (_, _, host_id) = load_or_generate_device_identity(&cfg.data_dir).unwrap();
        let (_tx, rx) = watch::channel(0u64);
        let daemon = tokio::spawn(async move { run_host_daemon_with_reload(&cfg, rx).await });
        tokio::time::sleep(Duration::from_millis(800)).await;
        // An OmniDesk in use on this computer must not get the requests of these tests. Set
        // `OMNIDESK_IPC_ADDR` and `OMNIDESK_IPC_TOKEN_FILE` to run them beside it.
        match send_daemon_ipc(DaemonIpcRequest::GetStatus).await {
            DaemonIpcResponse::Status { snapshot } => assert_eq!(snapshot.device_id, host_id),
            other => panic!("unexpected IPC answer {other:?}"),
        }
        let port = match send_daemon_ipc(DaemonIpcRequest::ListLanPeers { probe: false }).await {
            DaemonIpcResponse::LanPeers {
                discovery: Some(status),
                ..
            } => status.direct_port,
            other => panic!("unexpected IPC answer {other:?}"),
        };

        let (client_sk, _) = omnidesk_crypto::generate_identity_keypair();
        let mut p2p = omnidesk_net::connect_lan_direct(
            SocketAddr::from(([127, 0, 0, 1], port)),
            &client_sk,
            &host_id,
            Duration::from_secs(2),
        )
        .await
        .expect("LAN connect to an offline host");
        let displays = omnidesk_net::authenticate_client_session(&mut p2p, Some("246810"), None)
            .await
            .expect("access code accepted over the LAN");
        assert!(!displays.is_empty());
        (p2p, daemon, dir)
    }

    /// Sends `request` and returns the error in the answer `error_of` recognizes.
    async fn ask(
        session: &mut EncryptedUdpPeerSession,
        request: SessionMessage,
        error_of: impl Fn(&SessionMessage) -> Option<Option<String>>,
    ) -> Option<String> {
        session.send_message(&request).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(msg) = session.recv_message(Duration::from_secs(5)).await
                && let Some(error) = error_of(&msg)
            {
                return error;
            }
        }
        panic!("no answer to {request:?}");
    }

    /// The session loop asks for each permission: a fresh host gives a visitor files, but
    /// neither a terminal nor the network, until the settings say so.
    #[tokio::test]
    #[ignore = "announces a host on the LAN, binds the local IPC port, opens a shell"]
    async fn a_visitor_gets_only_the_features_turned_on() {
        let (mut p2p, daemon, dir) = connected_controller().await;
        let open_terminal = || SessionMessage::PtyOpen {
            terminal_id: "term-test".to_owned(),
            cols: 80,
            rows: 24,
            shell: None,
        };
        let terminal = |msg: &SessionMessage| match msg {
            SessionMessage::PtyOpened { error, .. } => Some(error.clone()),
            _ => None,
        };
        let list = || SessionMessage::DirectoryListRequest {
            request_id: 1,
            path: Some(dir.path().display().to_string()),
        };
        let listing = |msg: &SessionMessage| match msg {
            SessionMessage::DirectoryListResponse { error, .. } => Some(error.clone()),
            _ => None,
        };
        let tunnel = SessionMessage::TunnelOpenHost {
            channel_id: 1,
            target_host: "127.0.0.1".to_owned(),
            target_port: 9,
            initial_credits: 65_536,
        };
        let opened = |msg: &SessionMessage| match msg {
            SessionMessage::TunnelOpenAck { error, .. } => Some(error.clone()),
            _ => None,
        };
        let denied = |error: Option<String>, feature: &str| {
            let error = error.expect("refused");
            assert!(
                error.starts_with(&format!("HOST_DENIED:{feature}: ")),
                "{error}"
            );
        };

        denied(ask(&mut p2p, open_terminal(), terminal).await, "terminal");
        denied(ask(&mut p2p, tunnel, opened).await, "local_tunnel");
        assert_eq!(ask(&mut p2p, list(), listing).await, None);

        let policy = serde_json::from_value(serde_json::json!({
            "op": "update_policy",
            "allow_file_read": false,
            "terminal_access": "everyone",
        }))
        .unwrap();
        send_daemon_ipc(policy).await;
        denied(ask(&mut p2p, list(), listing).await, "file_read");
        assert_eq!(ask(&mut p2p, open_terminal(), terminal).await, None);

        // Taking it back also cuts off the open terminal.
        let read = || SessionMessage::PtyRead {
            terminal_id: "term-test".to_owned(),
            cursor: 0,
        };
        let policy = serde_json::from_value(serde_json::json!({
            "op": "update_policy",
            "terminal_access": "same_account",
        }))
        .unwrap();
        send_daemon_ipc(policy).await;
        let ended = ask(&mut p2p, read(), |msg| match msg {
            SessionMessage::PtyOutput { active: false, .. } => Some(None),
            _ => None,
        });
        assert_eq!(ended.await, None);
        denied(ask(&mut p2p, open_terminal(), terminal).await, "terminal");

        let close = SessionMessage::PtyClose {
            terminal_id: "term-test".to_owned(),
        };
        let _ = p2p.send_message(&close).await;
        let _ = p2p.send_message(&SessionMessage::SessionClose).await;
        daemon.abort();
    }

    async fn send_daemon_ipc(req: DaemonIpcRequest) -> DaemonIpcResponse {
        omnidesk_net::send_daemon_ipc_request(&req)
            .await
            .expect("daemon IPC")
    }
}
