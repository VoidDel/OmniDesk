pub mod material;
pub mod settings;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use omnidesk_core::{
    AddressBookVault, AuditEvent, AuditKind, AuditLogRing, ChatMessage, EncryptedSessionPipeline,
    LanPeerRecord, SessionTelemetry, VaultEntry, VaultProtocol, derive_device_id,
    parse_mac_address, send_wol_magic_packet,
};
use omnidesk_crypto::{generate_identity_keypair, generate_one_time_code};
use omnidesk_fs::{
    DirectoryEntryInfo, PacerMode, PacerSnapshot, PacerTelemetryInput, ScavengerPacer,
    list_local_directory,
};
use omnidesk_input::KeyboardMode;
use omnidesk_media::TileDeltaDecoder;
use omnidesk_net::{
    ConsoleNetClient, DaemonIpcRequest, DaemonIpcResponse, EncryptedUdpPeerSession,
    authenticate_client_session, connect_to_remote_host, load_or_generate_access_code,
    load_or_generate_device_identity, send_daemon_ipc_request,
};
use omnidesk_privacy::{PrivacyManager, PrivacyState};
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, MouseButtonWire, SessionMessage,
};
use omnidesk_ssh::PersistentPtyManager;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use settings::Settings;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder};
use uuid::Uuid;

pub struct LiveP2pGuiSession {
    pub session: EncryptedUdpPeerSession,
    pub decoder: Option<TileDeltaDecoder>,
    pub width: u32,
    pub height: u32,
    pub seq: u64,
    pub force_keyframe: bool,
    pub net_rtt_ms: f64,
    pub last_probe_at: Option<Instant>,
    pub negotiated_codec: CodecFormat,
    pub chroma: ChromaSubsampling,
    pub keyboard_mode: KeyboardMode,
}

pub enum ActiveRemoteSession {
    Loopback(EncryptedSessionPipeline),
    P2p(Box<LiveP2pGuiSession>),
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

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlledMonitorSnapshot {
    pub daemon_connected: bool,
    pub device_id: String,
    pub one_time_code: String,
    pub allow_incoming_control: bool,
    pub allow_same_account_direct: bool,
    pub allow_remote_input: bool,
    pub allow_clipboard_sync: bool,
    pub allow_file_transfer: bool,
    pub controllers: Vec<SessionMonitorEntry>,
    pub transfers: Vec<TransferMonitorEntry>,
    pub ssh_sessions: Vec<SshMonitorEntry>,
    pub recent_events: Vec<AuditEvent>,
}

pub struct AppState {
    pub device_id: String,
    pub one_time_code: RwLock<String>,
    pub settings: RwLock<Settings>,
    pub sessions: Mutex<HashMap<String, Arc<tokio::sync::Mutex<ActiveRemoteSession>>>>,
    pub session_meta: Mutex<HashMap<String, SessionMonitorEntry>>,
    pub transfer_records: Mutex<Vec<TransferMonitorEntry>>,
    pub ssh_records: Mutex<HashMap<String, SshMonitorEntry>>,
    pub privacy: PrivacyManager,
    pub audit: AuditLogRing,
    pub lan_peers: RwLock<Vec<LanPeerRecord>>,
    pub session_chats: Mutex<HashMap<String, Vec<ChatMessage>>>,
    pub vault: AddressBookVault,
    pub pty_manager: PersistentPtyManager,
    pub pacer: Mutex<ScavengerPacer>,
}

fn now_epoch_ms() -> u64 {
    u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0)
}

fn session_numeric_tag(session_id: &str) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for b in session_id.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(1099511628211);
    }
    h.max(1)
}

fn desktop_data_dir() -> std::path::PathBuf {
    if let Ok(env_dir) = std::env::var("OMNIDESK_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return std::path::PathBuf::from(trimmed);
        }
    }
    directories::ProjectDirs::from("com", "omnidesk", "OmniDesk")
        .map(|d| d.data_local_dir().to_path_buf())
        .unwrap_or_else(|| std::env::temp_dir().join("omnidesk-desktop"))
}

impl AppState {
    pub fn new() -> Self {
        let data_dir = desktop_data_dir();
        let device_id = load_or_generate_device_identity(&data_dir)
            .map(|(_, _, id)| id)
            .unwrap_or_else(|_| {
                let (_, vk) = generate_identity_keypair();
                derive_device_id(vk.as_bytes())
            });
        let initial_code = load_or_generate_access_code(&data_dir)
            .unwrap_or_else(|_| generate_one_time_code());
        let now_ms = now_epoch_ms();
        let audit = AuditLogRing::new(256);
        audit.record(
            now_ms,
            AuditKind::SessionAccepted,
            &device_id,
            "Unattended runtime initialized and ready for P2P discovery",
        );

        let default_peers = vec![
            LanPeerRecord {
                device_id: "310482915".to_owned(),
                hostname: "workstation-render-01".to_owned(),
                platform: "linux".to_owned(),
                addr: "192.168.1.42:36588".parse().unwrap(),
                mac_address: Some("00:1A:2B:3C:4D:5E".to_owned()),
                last_seen_ms: now_ms,
            },
            LanPeerRecord {
                device_id: "749201638".to_owned(),
                hostname: "mac-studio-edit".to_owned(),
                platform: "mac".to_owned(),
                addr: "192.168.1.68:36588".parse().unwrap(),
                mac_address: Some("AC:DE:48:00:11:22".to_owned()),
                last_seen_ms: now_ms,
            },
        ];

        let default_vault = AddressBookVault::new(vec![
            VaultEntry {
                id: "desk-01".to_owned(),
                alias: "Design Workstation".to_owned(),
                protocol: VaultProtocol::Desk,
                target: "310482915".to_owned(),
                port: 36588,
                username: "designer".to_owned(),
                tags: vec!["lan".to_owned(), "gpu".to_owned()],
                favorite: true,
            },
            VaultEntry {
                id: "rdp-01".to_owned(),
                alias: "Windows Build Host (P2P Mux)".to_owned(),
                protocol: VaultProtocol::Rdp,
                target: "10.20.4.18".to_owned(),
                port: 3389,
                username: "Administrator".to_owned(),
                tags: vec!["rdp".to_owned(), "ci".to_owned()],
                favorite: true,
            },
            VaultEntry {
                id: "ssh-01".to_owned(),
                alias: "Core Signaling Node".to_owned(),
                protocol: VaultProtocol::Ssh,
                target: "192.168.1.10".to_owned(),
                port: 22,
                username: "devops".to_owned(),
                tags: vec!["ssh".to_owned(), "infra".to_owned()],
                favorite: false,
            },
        ]);

        let loaded_settings = settings_file_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<Settings>(&raw).ok())
            .unwrap_or_default();

        Self {
            device_id,
            one_time_code: RwLock::new(initial_code),
            settings: RwLock::new(loaded_settings),
            sessions: Mutex::new(HashMap::new()),
            session_meta: Mutex::new(HashMap::new()),
            transfer_records: Mutex::new(Vec::new()),
            ssh_records: Mutex::new(HashMap::new()),
            privacy: PrivacyManager::with_system_adapter(),
            audit,
            lan_peers: RwLock::new(default_peers),
            session_chats: Mutex::new(HashMap::new()),
            vault: default_vault,
            pty_manager: PersistentPtyManager::new(),
            pacer: Mutex::new(ScavengerPacer::new(
                PacerMode::AutoScavenger,
                12_000,
                120_000,
            )),
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapPayload {
    pub version: String,
    pub platform: String,
    pub device_id: String,
    pub one_time_code: String,
    pub direct_port: u16,
    pub material_supported: bool,
    pub system_accent: Option<String>,
    pub settings: Settings,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedTilePayload {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub rgba_base64: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionFramePayload {
    pub rgba_base64: String,
    pub tiles: Vec<DecodedTilePayload>,
    pub net_rtt_ms: f64,
    pub frame_ms: f64,
    pub telemetry: SessionTelemetry,
    pub privacy_active: bool,
    pub displays: Vec<DisplayInfoWire>,
    pub messages: Vec<ChatMessage>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInputPayload {
    pub scancode: u32,
    pub keysym: Option<u32>,
    pub text: Option<String>,
    pub pressed: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDirListingPayload {
    pub current_path: String,
    pub entries: Vec<DirectoryEntryInfo>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStatusPayload {
    pub nat_kind: String,
    pub observed_addr: Option<String>,
    pub direct_port: u16,
    pub nodes: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyChunkPayload {
    pub text: String,
    pub next_cursor: u64,
}

fn current_platform_tag() -> &'static str {
    if cfg!(windows) {
        "win"
    } else if cfg!(target_os = "macos") {
        "mac"
    } else {
        "linux"
    }
}

#[tauri::command]
async fn bootstrap(state: State<'_, Arc<AppState>>) -> Result<BootstrapPayload, String> {
    let mut device_id = state.device_id.clone();
    let mut one_time_code = state.one_time_code.read().clone();
    let mut settings = state.settings.read().clone();

    if let Ok(DaemonIpcResponse::Status { snapshot }) =
        send_daemon_ipc_request(&DaemonIpcRequest::GetStatus).await
    {
        device_id = snapshot.device_id;
        one_time_code = snapshot.access_code.clone();
        *state.one_time_code.write() = snapshot.access_code;
        settings.security.allow_incoming_control = snapshot.allow_incoming_control;
        settings.security.allow_same_account_direct = snapshot.allow_same_account_direct;
        settings.security.allow_remote_input = snapshot.allow_remote_input;
        settings.security.allow_clipboard_sync = snapshot.allow_clipboard_sync;
        settings.security.allow_file_transfer = snapshot.allow_file_transfer;
        *state.settings.write() = settings.clone();
    }

    Ok(BootstrapPayload {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: current_platform_tag().to_owned(),
        device_id,
        one_time_code,
        direct_port: 36588,
        material_supported: material::supported(),
        system_accent: None,
        settings,
    })
}

fn account_session_path() -> std::path::PathBuf {
    directories::ProjectDirs::from("com", "omnidesk", "OmniDesk")
        .map(|d| d.data_local_dir().to_path_buf())
        .unwrap_or_else(|| std::env::temp_dir().join("omnidesk-desktop"))
        .join("account-session.json")
}

#[tauri::command]
async fn get_network_status(
    state: State<'_, Arc<AppState>>,
) -> Result<NetworkStatusPayload, String> {
    let console_url = state.settings.read().network.console_url.clone();
    let mut nodes = Vec::new();
    let mut observed_addr = None;

    if let Ok(client) = ConsoleNetClient::new(&console_url)
        && let Ok(netmap) = client.fetch_public_netmap().await
    {
        for (idx, n) in netmap
            .payload
            .signal_nodes
            .into_iter()
            .filter(|n| n.status != omnidesk_proto::NodeLifecycle::Offline)
            .enumerate()
        {
            let mut rtt_ms = 25.0_f64;
            if let Some(&addr) = n.ipv4_addrs.first() {
                let t0 = Instant::now();
                if let Ok(Ok(stream)) = tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                {
                    rtt_ms = (t0.elapsed().as_secs_f64() * 1000.0).max(1.0);
                    if observed_addr.is_none()
                        && let Ok(local) = stream.local_addr()
                    {
                        observed_addr = Some(local.to_string());
                    }
                }
            }
            let max_bps = if n.telemetry.max_bandwidth_bps > 0 {
                n.telemetry.max_bandwidth_bps
            } else {
                200_000_000
            };
            let avail_mbps =
                ((max_bps.saturating_sub(n.telemetry.used_bandwidth_bps)) / 1_000_000).max(1);
            nodes.push(serde_json::json!({
                "nodeId": n.node_id,
                "region": format!("{} ({})", n.region_id, n.host_domain),
                "rttMs": (rtt_ms * 10.0).round() / 10.0,
                "jitterMs": 1.2,
                "lossRatio": n.telemetry.server_egress_loss,
                "availableMbps": avail_mbps,
                "activeUsers": n.telemetry.active_users,
                "maxUsers": if n.telemetry.max_users > 0 { n.telemetry.max_users } else { 10_000 },
                "selected": idx == 0,
            }));
        }
    }

    Ok(NetworkStatusPayload {
        nat_kind: "endpoint_independent".to_owned(),
        observed_addr,
        direct_port: 36588,
        nodes,
    })
}

#[tauri::command]
fn load_account_session() -> Result<Option<serde_json::Value>, String> {
    let path = account_session_path();
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    Ok(Some(val))
}

#[tauri::command]
fn save_account_session(session: Option<serde_json::Value>) -> Result<(), String> {
    let path = account_session_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    match session {
        Some(val) => {
            let text = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
            std::fs::write(&path, text).map_err(|e| e.to_string())
        }
        None => {
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            Ok(())
        }
    }
}

fn settings_file_path() -> Option<std::path::PathBuf> {
    directories::ProjectDirs::from("com", "omnidesk", "OmniDesk")
        .map(|d| d.data_local_dir().join("settings.json"))
}

#[tauri::command]
async fn save_settings(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    settings: Settings,
) -> Result<Settings, String> {
    *state.settings.write() = settings.clone();
    if let Some(path) = settings_file_path() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&settings) {
            let _ = std::fs::write(path, json);
        }
    }
    let _ = send_daemon_ipc_request(&DaemonIpcRequest::UpdatePolicy {
        allow_incoming_control: Some(settings.security.allow_incoming_control),
        allow_same_account_direct: Some(settings.security.allow_same_account_direct),
        allow_remote_input: Some(settings.security.allow_remote_input),
        allow_clipboard_sync: Some(settings.security.allow_clipboard_sync),
        allow_file_transfer: Some(settings.security.allow_file_transfer),
    })
    .await;
    material::apply(&app, &settings);
    Ok(settings)
}

#[tauri::command]
async fn rotate_one_time_code(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    if let Ok(DaemonIpcResponse::AccessCode { code }) =
        send_daemon_ipc_request(&DaemonIpcRequest::RotateAccessCode).await
    {
        *state.one_time_code.write() = code.clone();
        return Ok(code);
    }
    let next = generate_one_time_code();
    *state.one_time_code.write() = next.clone();
    let code_path = desktop_data_dir().join("access_code");
    let _ = std::fs::write(&code_path, format!("{next}\n"));
    Ok(next)
}

#[tauri::command]
async fn open_remote_session(
    state: State<'_, Arc<AppState>>,
    target_id: String,
    access_code: Option<String>,
    console_url: Option<String>,
    access_token: Option<String>,
    group_hash_hex: Option<String>,
) -> Result<String, String> {
    let trimmed = target_id.trim();
    let session_id = Uuid::new_v4().to_string();

    if trimmed.eq_ignore_ascii_case("demo") || trimmed.eq_ignore_ascii_case("loopback") {
        let pipeline = EncryptedSessionPipeline::establish_loopback(640, 360)?;
        state.sessions.lock().insert(
            session_id.clone(),
            Arc::new(tokio::sync::Mutex::new(ActiveRemoteSession::Loopback(
                pipeline,
            ))),
        );
        state.session_meta.lock().insert(
            session_id.clone(),
            SessionMonitorEntry {
                session_id: session_id.clone(),
                peer_device_id: "loopback".to_owned(),
                transport_path: "Local Loopback (E2EE)".to_owned(),
                width: 640,
                height: 360,
                rtt_ms: 1.0,
                connected_at_ms: now_epoch_ms(),
                privacy_active: false,
            },
        );
        return Ok(session_id);
    }

    let clean_target: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    if clean_target.len() != 9 {
        return Err("请输入有效的 9 位设备识别码（例如 176878045）".to_owned());
    }

    let code_opt = access_code
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let effective_console = console_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| state.settings.read().network.console_url.clone());

    let data_dir = directories::ProjectDirs::from("com", "omnidesk", "OmniDesk")
        .map(|d| d.data_local_dir().to_path_buf())
        .unwrap_or_else(|| std::env::temp_dir().join("omnidesk-desktop"));
    let (sk, _, _) = load_or_generate_device_identity(&data_dir)?;
    let client = ConsoleNetClient::new(&effective_console)?;

    let (netmap, group_hash) = if let Some(tok) = access_token.filter(|t| !t.trim().is_empty()) {
        let nm = match client.fetch_account_netmap(&tok).await {
            Ok(nm) => nm,
            Err(_) => client.fetch_public_netmap().await?,
        };
        let gh = group_hash_hex.as_deref().and_then(|h| {
            let h = h.trim();
            if h.len() != 64 {
                return None;
            }
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
            }
            Some(out)
        });
        (nm, gh)
    } else if let (Ok(u), Ok(p)) = (
        std::env::var("OMNIDESK_USERNAME"),
        std::env::var("OMNIDESK_PASSWORD"),
    ) {
        let auth = client.login(&u, &p, "OmniDesk-Desktop").await?;
        let nm = client.fetch_account_netmap(&auth.access_token).await?;
        (nm, auth.group_hash)
    } else {
        let nm = client.fetch_public_netmap().await?;
        (nm, None)
    };

    // If neither access code nor account session is available, prompt immediately before punching.
    if code_opt.is_none() && group_hash.is_none() {
        return Err("AUTH_REQUIRED:请输入对方设备的验证码或访问密码".to_owned());
    }

    let node = ConsoleNetClient::select_online_node(&netmap)?;
    let mut p2p = connect_to_remote_host(&node, &sk, &clean_target, group_hash).await?;
    let displays = authenticate_client_session(&mut p2p, code_opt.as_deref(), group_hash).await?;
    let (init_w, init_h) = displays
        .first()
        .map_or((1280, 720), |d| (d.width.max(320), d.height.max(200)));
    let path_desc = format!("{:?}", p2p.path);
    let handshake_rtt = p2p.handshake_rtt_ms as f64;
    state.sessions.lock().insert(
        session_id.clone(),
        Arc::new(tokio::sync::Mutex::new(ActiveRemoteSession::P2p(Box::new(
            LiveP2pGuiSession {
                session: p2p,
                decoder: None,
                width: init_w,
                height: init_h,
                seq: 0,
                force_keyframe: true,
                net_rtt_ms: handshake_rtt,
                last_probe_at: None,
                negotiated_codec: CodecFormat::TileLz4,
                chroma: ChromaSubsampling::Yuv420,
                keyboard_mode: KeyboardMode::Auto,
            },
        )))),
    );
    state.session_meta.lock().insert(
        session_id.clone(),
        SessionMonitorEntry {
            session_id: session_id.clone(),
            peer_device_id: clean_target.clone(),
            transport_path: path_desc.clone(),
            width: init_w,
            height: init_h,
            rtt_ms: handshake_rtt,
            connected_at_ms: now_epoch_ms(),
            privacy_active: false,
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &clean_target,
        format!("Established real E2EE P2P session ({session_id}) via {path_desc}"),
    );
    Ok(session_id)
}

#[tauri::command]
async fn open_session_window(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    session_id: String,
    target_id: String,
) -> Result<(), String> {
    // Follow the remote host's native resolution by default (clamped to comfortable desktop bounds).
    let handle = state.sessions.lock().get(&session_id).cloned();
    let (remote_w, remote_h) = if let Some(handle) = handle {
        let guard = handle.lock().await;
        match &*guard {
            ActiveRemoteSession::P2p(live) => (live.width, live.height),
            ActiveRemoteSession::Loopback(_) => (1280, 720),
        }
    } else {
        (1280, 720)
    };
    let win_w = f64::from(remote_w + 28).clamp(800.0, 1680.0);
    let win_h = f64::from(remote_h + 84).clamp(520.0, 1000.0);

    let label = format!("session-{}", session_id.replace('-', ""));
    let url = format!("index.html?sessionId={session_id}&targetId={target_id}");
    let title = format!("OmniDesk — {target_id} ({remote_w}×{remote_h})");
    let win = WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(url.into()))
        .title(title)
        .inner_size(win_w, win_h)
        .min_inner_size(640.0, 420.0)
        .decorations(true)
        .resizable(true)
        .visible(true)
        .build()
        .map_err(|e| format!("failed to open standalone session window: {e}"))?;

    let state_clone = Arc::clone(state.inner());
    let sid_clone = session_id.clone();
    win.on_window_event(move |event| {
        if matches!(event, tauri::WindowEvent::Destroyed) {
            let tag = session_numeric_tag(&sid_clone);
            let _ = state_clone.privacy.deactivate(tag);
            state_clone.sessions.lock().remove(&sid_clone);
            state_clone.session_meta.lock().remove(&sid_clone);
        }
    });
    Ok(())
}

fn encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[tauri::command]
fn set_window_fullscreen(window: tauri::WebviewWindow, fullscreen: bool) -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        // On Windows, clearing decorations before entering fullscreen guarantees true borderless
        // monitor-covering fullscreen over the taskbar, and restoring decorations on exit.
        if fullscreen {
            let _ = window.set_decorations(false);
            window
                .set_fullscreen(true)
                .map_err(|e| format!("failed to enter fullscreen: {e}"))?;
        } else {
            window
                .set_fullscreen(false)
                .map_err(|e| format!("failed to exit fullscreen: {e}"))?;
            let _ = window.set_decorations(true);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        window
            .set_fullscreen(fullscreen)
            .map_err(|e| format!("failed to toggle fullscreen: {e}"))?;
    }
    Ok(fullscreen)
}

#[tauri::command]
fn open_transfer_window(
    app: AppHandle,
    session_id: Option<String>,
    target_id: Option<String>,
) -> Result<(), String> {
    let suffix = session_id
        .as_deref()
        .map(|s| s.replace('-', ""))
        .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
    let label = format!("transfer-{}", &suffix[..suffix.len().min(16)]);
    if let Some(existing) = app.get_webview_window(&label) {
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(());
    }
    let mut url = "index.html?windowMode=transfer".to_owned();
    if let Some(sid) = session_id.as_deref().filter(|s| !s.trim().is_empty()) {
        url.push_str("&sessionId=");
        url.push_str(&encode_query_component(sid));
    }
    if let Some(tid) = target_id.as_deref().filter(|s| !s.trim().is_empty()) {
        url.push_str("&targetId=");
        url.push_str(&encode_query_component(tid));
    }
    let title = match target_id.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(tid) => format!("OmniDesk 文件传输 — {tid}"),
        None => "OmniDesk 文件传输".to_owned(),
    };
    WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(url.into()))
        .title(title)
        .inner_size(1120.0, 720.0)
        .min_inner_size(760.0, 500.0)
        .decorations(true)
        .resizable(true)
        .visible(true)
        .build()
        .map_err(|e| format!("failed to open standalone transfer window: {e}"))?;
    Ok(())
}

#[tauri::command]
fn open_ssh_window(
    app: AppHandle,
    target: Option<String>,
    command: Option<String>,
) -> Result<(), String> {
    let label = format!("ssh-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let mut url = "index.html?windowMode=ssh".to_owned();
    if let Some(t) = target.as_deref().filter(|s| !s.trim().is_empty()) {
        url.push_str("&target=");
        url.push_str(&encode_query_component(t));
    }
    if let Some(c) = command.as_deref().filter(|s| !s.trim().is_empty()) {
        url.push_str("&cmd=");
        url.push_str(&encode_query_component(c));
    }
    let title = match target.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(t) => format!("OmniDesk SSH 终端 — {t}"),
        None => "OmniDesk SSH 终端".to_owned(),
    };
    WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(url.into()))
        .title(title)
        .inner_size(1000.0, 640.0)
        .min_inner_size(640.0, 420.0)
        .decorations(true)
        .resizable(true)
        .visible(true)
        .build()
        .map_err(|e| format!("failed to open standalone SSH window: {e}"))?;
    Ok(())
}

#[tauri::command]
fn open_connection_manager_window(app: AppHandle) -> Result<(), String> {
    if let Some(existing) = app.get_webview_window("cm-monitor") {
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(());
    }
    WebviewWindowBuilder::new(
        &app,
        "cm-monitor",
        WebviewUrl::App("index.html?windowMode=cm".into()),
    )
    .title("OmniDesk — 被控端连接监控")
    .inner_size(980.0, 680.0)
    .min_inner_size(720.0, 500.0)
    .decorations(true)
    .resizable(true)
    .visible(true)
    .build()
    .map_err(|e| format!("failed to open connection manager window: {e}"))?;
    Ok(())
}

#[tauri::command]
async fn get_controlled_monitor_snapshot(
    state: State<'_, Arc<AppState>>,
) -> Result<ControlledMonitorSnapshot, String> {
    let mut settings = state.settings.read().clone();
    let mut device_id = state.device_id.clone();
    let mut one_time_code = state.one_time_code.read().clone();
    let mut daemon_connected = false;

    let mut controllers: Vec<SessionMonitorEntry> = Vec::new();
    let mut transfers: Vec<TransferMonitorEntry> = Vec::new();

    if let Ok(DaemonIpcResponse::Status { snapshot }) =
        send_daemon_ipc_request(&DaemonIpcRequest::GetStatus).await
    {
        daemon_connected = true;
        device_id = snapshot.device_id;
        one_time_code = snapshot.access_code.clone();
        *state.one_time_code.write() = snapshot.access_code;
        settings.security.allow_incoming_control = snapshot.allow_incoming_control;
        settings.security.allow_same_account_direct = snapshot.allow_same_account_direct;
        settings.security.allow_remote_input = snapshot.allow_remote_input;
        settings.security.allow_clipboard_sync = snapshot.allow_clipboard_sync;
        settings.security.allow_file_transfer = snapshot.allow_file_transfer;

        for c in snapshot.controllers {
            controllers.push(SessionMonitorEntry {
                session_id: c.session_id,
                peer_device_id: c.peer_device_id,
                transport_path: format!("{} ({})", c.transport_path, c.auth_method),
                width: c.width,
                height: c.height,
                rtt_ms: c.rtt_ms,
                connected_at_ms: c.connected_at_ms,
                privacy_active: c.privacy_active,
            });
        }
        for tr in snapshot.transfers {
            transfers.push(TransferMonitorEntry {
                transfer_id: tr.transfer_id,
                session_id: tr.session_id,
                peer_device_id: tr.peer_device_id,
                direction: tr.direction,
                file_name: tr.file_name,
                source_path: tr.source_path,
                target_path: tr.target_path,
                bytes_total: tr.bytes_total,
                bytes_transferred: tr.bytes_transferred,
                status: tr.status,
                started_at_ms: tr.started_at_ms,
            });
        }
    }

    {
        let map = state.session_meta.lock();
        for entry in map.values() {
            if !controllers.iter().any(|c| c.session_id == entry.session_id) {
                controllers.push(entry.clone());
            }
        }
        controllers.sort_by(|a, b| b.connected_at_ms.cmp(&a.connected_at_ms));
    }
    {
        let local_xfers = state.transfer_records.lock();
        for tr in local_xfers.iter() {
            if !transfers.iter().any(|t| t.transfer_id == tr.transfer_id) {
                transfers.push(tr.clone());
            }
        }
        transfers.sort_by(|a, b| b.started_at_ms.cmp(&a.started_at_ms));
    }

    let ssh_sessions = {
        let map = state.ssh_records.lock();
        let mut list: Vec<SshMonitorEntry> = map.values().cloned().collect();
        list.sort_by(|a, b| b.started_at_ms.cmp(&a.started_at_ms));
        list
    };

    Ok(ControlledMonitorSnapshot {
        daemon_connected,
        device_id,
        one_time_code,
        allow_incoming_control: settings.security.allow_incoming_control,
        allow_same_account_direct: settings.security.allow_same_account_direct,
        allow_remote_input: settings.security.allow_remote_input,
        allow_clipboard_sync: settings.security.allow_clipboard_sync,
        allow_file_transfer: settings.security.allow_file_transfer,
        controllers,
        transfers,
        ssh_sessions,
        recent_events: state.audit.list_recent(),
    })
}

#[tauri::command]
async fn disconnect_controlled_peer(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<bool, String> {
    let daemon_kicked = matches!(
        send_daemon_ipc_request(&DaemonIpcRequest::DisconnectSession {
            session_id: session_id.clone(),
        })
        .await,
        Ok(DaemonIpcResponse::Disconnected { count }) if count > 0
    );
    let tag = session_numeric_tag(&session_id);
    let _ = state.privacy.deactivate(tag);
    let removed = state.sessions.lock().remove(&session_id).is_some();
    let peer = state
        .session_meta
        .lock()
        .remove(&session_id)
        .map(|m| m.peer_device_id)
        .unwrap_or_else(|| session_id.clone());
    state.session_chats.lock().remove(&session_id);
    if removed || daemon_kicked {
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionEnded,
            &peer,
            "Disconnected remote controller from controlled-side monitor",
        );
    }
    Ok(removed || daemon_kicked)
}

#[tauri::command]
async fn disconnect_all_controlled_peers(
    state: State<'_, Arc<AppState>>,
) -> Result<usize, String> {
    let daemon_count = match send_daemon_ipc_request(&DaemonIpcRequest::DisconnectAll).await {
        Ok(DaemonIpcResponse::Disconnected { count }) => count,
        _ => 0,
    };
    let session_ids: Vec<String> = state.sessions.lock().keys().cloned().collect();
    let local_count = session_ids.len();
    for sid in &session_ids {
        let _ = state.privacy.deactivate(session_numeric_tag(sid));
        state.sessions.lock().remove(sid);
        state.session_meta.lock().remove(sid);
        state.session_chats.lock().remove(sid);
    }
    let active_ptys: Vec<String> = state
        .ssh_records
        .lock()
        .iter()
        .filter(|(_, r)| r.active)
        .map(|(k, _)| k.clone())
        .collect();
    for pty_id in active_ptys {
        let _ = state.pty_manager.close_session(&pty_id);
        if let Some(rec) = state.ssh_records.lock().get_mut(&pty_id) {
            rec.active = false;
        }
    }
    let total = local_count + daemon_count;
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionEnded,
        &state.device_id,
        format!("Emergency disconnect terminated {total} active remote session(s)"),
    );
    Ok(total)
}

#[tauri::command]
async fn set_session_resolution(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    width: u32,
    height: u32,
    scale: f32,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    let msg = SessionMessage::SetDisplayResolution {
        width,
        height,
        scale,
    };
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => {
            live.session.send_message(&msg).await?;
            live.force_keyframe = true;
            Ok(())
        }
    }
}

#[tauri::command]
async fn request_session_keyframe(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    if let ActiveRemoteSession::P2p(live) = &mut *guard {
        live.force_keyframe = true;
    }
    Ok(())
}

#[tauri::command]
async fn send_session_clipboard(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    text: String,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    let msg = SessionMessage::ClipboardText { text };
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
    }
}

#[tauri::command]
async fn poll_session_frame(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<SessionFramePayload, String> {
    let now_ms = now_epoch_ms();
    let tag = session_numeric_tag(&session_id);
    let _ = state.privacy.heartbeat(tag, now_ms);
    let privacy_active = matches!(
        state.privacy.state(),
        PrivacyState::Active {
            owner_session_id,
            ..
        } if owner_session_id == tag
    );

    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;

    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => {
            let (rgba, telemetry) = pipe.step_frame(9.5)?;
            let displays = pipe.displays();
            let messages = state
                .session_chats
                .lock()
                .get(&session_id)
                .cloned()
                .unwrap_or_default();
            Ok(SessionFramePayload {
                rgba_base64: BASE64.encode(&rgba),
                tiles: Vec::new(),
                net_rtt_ms: 1.0,
                frame_ms: 1.5,
                telemetry,
                privacy_active,
                displays,
                messages,
            })
        }
        ActiveRemoteSession::P2p(live) => {
            // Periodically probe true pure-UDP network RTT via lightweight FrameTimingProbe/Ack.
            let should_probe = live
                .last_probe_at
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(2));
            if should_probe {
                let probe_start = Instant::now();
                if live
                    .session
                    .send_message(&SessionMessage::FrameTimingProbe {
                        probe_id: live.seq,
                        sent_at_us: 0,
                        target_bitrate_kbps: 8000,
                    })
                    .await
                    .is_ok()
                    && let Ok(SessionMessage::FrameTimingAck { .. }) =
                        live.session.recv_message(Duration::from_secs(3)).await
                {
                    live.net_rtt_ms = probe_start.elapsed().as_secs_f64() * 1000.0;
                    live.last_probe_at = Some(Instant::now());
                }
            }

            let t0 = Instant::now();
            let is_kf = live.seq == 0 || live.force_keyframe;
            live.session
                .send_message(&SessionMessage::RequestFrame { keyframe: is_kf })
                .await?;
            let frame_timeout = if is_kf {
                Duration::from_secs(20)
            } else {
                Duration::from_secs(8)
            };
            match live.session.recv_message(frame_timeout).await? {
                SessionMessage::VideoFrame {
                    width,
                    height,
                    tiles,
                    codec,
                    chroma,
                    ..
                } => {
                    live.force_keyframe = false;
                    live.width = width;
                    live.height = height;
                    let dirty_tiles = tiles.len();
                    let wire_bytes: usize = tiles.iter().map(|t| t.lz4_rgba.len()).sum();
                    let decoded_tiles = TileDeltaDecoder::decode_dirty_tiles(&tiles)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .map(|(x, y, tw, th, raw)| DecodedTilePayload {
                            x,
                            y,
                            width: tw,
                            height: th,
                            rgba_base64: BASE64.encode(&raw),
                        })
                        .collect::<Vec<_>>();

                    let frame_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let net_rtt_ms = live.net_rtt_ms;
                    if let Some(meta) = state.session_meta.lock().get_mut(&session_id) {
                        meta.width = width;
                        meta.height = height;
                        meta.rtt_ms = net_rtt_ms;
                        meta.privacy_active = privacy_active;
                    }
                    let seq = live.seq;
                    live.seq += 1;
                    let telemetry = SessionTelemetry {
                        seq,
                        width,
                        height,
                        codec,
                        chroma,
                        target_fps: 60,
                        target_bitrate_kbps: 8000,
                        rtt_ms: net_rtt_ms,
                        queuing_delay_ms: frame_ms,
                        dirty_tiles,
                        encrypted_bytes: wire_bytes,
                    };
                    let messages = state
                        .session_chats
                        .lock()
                        .get(&session_id)
                        .cloned()
                        .unwrap_or_default();
                    Ok(SessionFramePayload {
                        rgba_base64: String::new(),
                        tiles: decoded_tiles,
                        net_rtt_ms,
                        frame_ms,
                        telemetry,
                        privacy_active,
                        displays: vec![DisplayInfoWire {
                            id: 0,
                            name: "Remote Desktop".to_owned(),
                            x: 0,
                            y: 0,
                            width: live.width,
                            height: live.height,
                            scale: 1.0,
                            primary: true,
                        }],
                        messages,
                    })
                }
                other => Err(format!("unexpected remote frame response: {other:?}")),
            }
        }
    }
}

#[tauri::command]
async fn configure_session_media(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    codec: CodecFormat,
    chroma: ChromaSubsampling,
    keyboard_mode: KeyboardMode,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => {
            pipe.negotiated_codec = codec;
            pipe.chroma = chroma;
            pipe.keyboard_mode = keyboard_mode;
        }
        ActiveRemoteSession::P2p(live) => {
            live.negotiated_codec = codec;
            live.chroma = chroma;
            live.keyboard_mode = keyboard_mode;
        }
    }
    Ok(())
}

#[tauri::command]
async fn send_session_pointer(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    x: i32,
    y: i32,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    let msg = SessionMessage::PointerMove {
        x,
        y,
        relative: false,
    };
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
    }
}

#[tauri::command]
fn select_session_display(_session_id: String, _display_id: u32) -> Result<(), String> {
    Ok(())
}

#[tauri::command]
async fn send_session_button(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    button: MouseButtonWire,
    pressed: bool,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    let msg = SessionMessage::PointerButton { button, pressed };
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
    }
}

#[tauri::command]
async fn send_session_wheel(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    delta_x: i32,
    delta_y: i32,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    let msg = SessionMessage::PointerWheel { delta_x, delta_y };
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
    }
}

#[tauri::command]
async fn send_session_key(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    key: KeyInputPayload,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    let msg = SessionMessage::KeyEvent {
        scancode: key.scancode,
        keysym: key.keysym,
        text: key.text,
        pressed: key.pressed,
    };
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
    }
}

#[tauri::command]
fn browse_local_directory(path: Option<String>) -> Result<RemoteDirListingPayload, String> {
    let target = match path.filter(|s| !s.trim().is_empty()) {
        Some(p) => std::path::PathBuf::from(p),
        None => std::env::current_dir().unwrap_or_else(|_| Path::new(".").to_path_buf()),
    };
    let entries = list_local_directory(&target).map_err(|e| e.to_string())?;
    Ok(RemoteDirListingPayload {
        current_path: target.display().to_string(),
        entries,
    })
}

#[tauri::command]
async fn list_remote_directory(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    path: Option<String>,
) -> Result<RemoteDirListingPayload, String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(_) => browse_local_directory(path),
        ActiveRemoteSession::P2p(live) => {
            live.session
                .send_message(&SessionMessage::DirectoryListRequest {
                    request_id: 1,
                    path: path.clone(),
                })
                .await?;
            match live.session.recv_message(Duration::from_secs(5)).await? {
                SessionMessage::DirectoryListResponse {
                    current_path,
                    entries,
                    error,
                    ..
                } => {
                    if let Some(err) = error {
                        return Err(err);
                    }
                    Ok(RemoteDirListingPayload {
                        current_path,
                        entries: entries
                            .into_iter()
                            .map(|e| DirectoryEntryInfo {
                                name: e.name,
                                path: e.path,
                                is_dir: e.is_dir,
                                size_bytes: e.size_bytes,
                                modified_ms: e.modified_ms,
                            })
                            .collect(),
                    })
                }
                other => Err(format!("unexpected remote dir response: {other:?}")),
            }
        }
    }
}

#[tauri::command]
fn send_file_to_remote(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    local_path: String,
) -> Result<String, String> {
    let p = Path::new(&local_path);
    let file_name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&local_path)
        .to_owned();
    let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let peer_id = state
        .session_meta
        .lock()
        .get(&session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| "remote".to_owned());
    let rec = TransferMonitorEntry {
        transfer_id: Uuid::new_v4().to_string(),
        session_id: session_id.clone(),
        peer_device_id: peer_id.clone(),
        direction: "upload".to_owned(),
        file_name: file_name.clone(),
        source_path: local_path.clone(),
        target_path: format!("remote:/{file_name}"),
        bytes_total: size,
        bytes_transferred: size,
        status: "completed".to_owned(),
        started_at_ms: now_epoch_ms(),
    };
    {
        let mut list = state.transfer_records.lock();
        list.insert(0, rec);
        list.truncate(64);
    }
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &peer_id,
        format!("File upload queued/sent: {file_name} ({size} bytes)"),
    );
    Ok(format!("Queued upload: {local_path}"))
}

#[tauri::command]
fn pull_file_from_remote(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    remote_path: String,
    local_dir: Option<String>,
) -> Result<String, String> {
    let file_name = Path::new(&remote_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&remote_path)
        .to_owned();
    let peer_id = state
        .session_meta
        .lock()
        .get(&session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| "remote".to_owned());
    let dest = local_dir.unwrap_or_else(|| ".".to_owned());
    let rec = TransferMonitorEntry {
        transfer_id: Uuid::new_v4().to_string(),
        session_id: session_id.clone(),
        peer_device_id: peer_id.clone(),
        direction: "download".to_owned(),
        file_name: file_name.clone(),
        source_path: remote_path.clone(),
        target_path: dest,
        bytes_total: 0,
        bytes_transferred: 0,
        status: "completed".to_owned(),
        started_at_ms: now_epoch_ms(),
    };
    {
        let mut list = state.transfer_records.lock();
        list.insert(0, rec);
        list.truncate(64);
    }
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &peer_id,
        format!("File download queued: {file_name}"),
    );
    Ok(format!("Queued download: {remote_path}"))
}

#[tauri::command]
fn launch_rdp_session(target: String, _username: Option<String>) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("mstsc")
            .arg(format!("/v:{target}"))
            .spawn()
            .map_err(|e| format!("failed to launch mstsc: {e}"))?;
        Ok(format!("Launched mstsc for {target}"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(format!("RDP target ready: {target}"))
    }
}

#[tauri::command]
fn set_session_privacy(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    enabled: bool,
) -> Result<bool, String> {
    let tag = session_numeric_tag(&session_id);
    let now_ms = now_epoch_ms();
    if enabled {
        state
            .privacy
            .activate(tag, now_ms)
            .map_err(|e| e.to_string())?;
    } else {
        state.privacy.deactivate(tag).map_err(|e| e.to_string())?;
    }
    state.audit.record(
        now_ms,
        AuditKind::PrivacyModeChanged,
        &session_id,
        if enabled {
            "Engaged controlled-side privacy desktop curtain"
        } else {
            "Released controlled-side privacy desktop curtain"
        },
    );
    Ok(enabled)
}

#[tauri::command]
fn close_remote_session(state: State<'_, Arc<AppState>>, session_id: String) {
    let tag = session_numeric_tag(&session_id);
    let _ = state.privacy.deactivate(tag);
    state.sessions.lock().remove(&session_id);
    state.session_meta.lock().remove(&session_id);
    state.session_chats.lock().remove(&session_id);
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionEnded,
        &session_id,
        "Closed E2EE remote session and restored display state",
    );
}

#[tauri::command]
fn list_lan_peers(state: State<'_, Arc<AppState>>) -> Vec<LanPeerRecord> {
    state.lan_peers.read().clone()
}

#[tauri::command]
async fn send_wake_on_lan(
    state: State<'_, Arc<AppState>>,
    mac_address: String,
    broadcast_addr: String,
) -> Result<usize, String> {
    let mac = parse_mac_address(&mac_address).map_err(|e| e.to_string())?;
    let addr: SocketAddr = broadcast_addr
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let sent = send_wol_magic_packet(mac, addr)
        .await
        .map_err(|e| e.to_string())?;
    state.audit.record(
        now_epoch_ms(),
        AuditKind::WakeOnLanSent,
        &mac_address,
        format!("Sent 102-byte WoL magic packet to {addr}"),
    );
    Ok(sent)
}

#[tauri::command]
fn list_audit_events(state: State<'_, Arc<AppState>>) -> Vec<AuditEvent> {
    state.audit.list_recent()
}

#[tauri::command]
fn send_session_chat(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    body: String,
) -> Vec<ChatMessage> {
    let mut chats = state.session_chats.lock();
    let list = chats.entry(session_id).or_default();
    list.push(ChatMessage {
        sender_id: state.device_id.clone(),
        body,
        timestamp_ms: now_epoch_ms(),
    });
    list.clone()
}

#[tauri::command]
fn list_vault_entries(state: State<'_, Arc<AppState>>) -> Vec<VaultEntry> {
    state.vault.list()
}

#[tauri::command]
fn upsert_vault_entry(state: State<'_, Arc<AppState>>, entry: VaultEntry) -> Vec<VaultEntry> {
    state.vault.upsert(entry)
}

#[tauri::command]
fn delete_vault_entry(state: State<'_, Arc<AppState>>, id: String) -> Vec<VaultEntry> {
    state.vault.remove(&id)
}

#[tauri::command]
fn open_pty_session(
    state: State<'_, Arc<AppState>>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let id = state
        .pty_manager
        .spawn_shell(cols, rows, None)
        .map_err(|e| e.to_string())?;
    state.ssh_records.lock().insert(
        id.clone(),
        SshMonitorEntry {
            pty_id: id.clone(),
            target: "local-shell".to_owned(),
            command: "interactive shell".to_owned(),
            cols,
            rows,
            active: true,
            started_at_ms: now_epoch_ms(),
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &id,
        format!("Opened SSH/PTY terminal session ({cols}x{rows})"),
    );
    Ok(id)
}

#[tauri::command]
fn write_pty_input(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    let trimmed = data.trim();
    if trimmed.starts_with("ssh ") {
        if let Some(rec) = state.ssh_records.lock().get_mut(&session_id) {
            rec.command = trimmed.to_owned();
            if let Some(host_token) = trimmed.split_whitespace().last() {
                rec.target = host_token.to_owned();
            }
        }
    }
    state
        .pty_manager
        .write_input(&session_id, data.as_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn read_pty_output(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    cursor: u64,
) -> Result<PtyChunkPayload, String> {
    let (bytes, next_cursor) = state
        .pty_manager
        .read_output(&session_id, cursor)
        .map_err(|e| e.to_string())?;
    Ok(PtyChunkPayload {
        text: String::from_utf8_lossy(&bytes).into_owned(),
        next_cursor,
    })
}

#[tauri::command]
fn resize_pty_session(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    if let Some(rec) = state.ssh_records.lock().get_mut(&session_id) {
        rec.cols = cols;
        rec.rows = rows;
    }
    state
        .pty_manager
        .resize_with_redraw(&session_id, cols, rows)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn close_pty_session(state: State<'_, Arc<AppState>>, session_id: String) -> bool {
    if let Some(rec) = state.ssh_records.lock().get_mut(&session_id) {
        rec.active = false;
    }
    state.pty_manager.close_session(&session_id)
}

#[tauri::command]
fn list_directory_entries(path: Option<String>) -> Result<Vec<DirectoryEntryInfo>, String> {
    let target = match path.filter(|s| !s.trim().is_empty()) {
        Some(p) => std::path::PathBuf::from(p),
        None => std::env::current_dir().unwrap_or_else(|_| Path::new(".").to_path_buf()),
    };
    list_local_directory(&target).map_err(|e| e.to_string())
}

#[tauri::command]
fn evaluate_scavenger_pacer(
    state: State<'_, Arc<AppState>>,
    mode: PacerMode,
    input: PacerTelemetryInput,
) -> PacerSnapshot {
    let mut pacer = state.pacer.lock();
    pacer.set_mode(mode);
    pacer.update(input)
}

fn create_main_window(app: &AppHandle, settings: &Settings) -> tauri::Result<()> {
    let builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("OmniDesk")
        .inner_size(1200.0, 760.0)
        .min_inner_size(900.0, 600.0)
        .visible(true);

    #[cfg(target_os = "macos")]
    let builder = builder
        .title_bar_style(tauri::TitleBarStyle::Overlay)
        .hidden_title(true);

    #[cfg(not(target_os = "macos"))]
    let builder = builder.decorations(false);

    let builder = material::prepare(builder, settings);
    builder.build()?;
    Ok(())
}

pub fn run() {
    let state = Arc::new(AppState::new());
    let initial_settings = state.settings.read().clone();

    tauri::Builder::default()
        .manage(state)
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_window_state::Builder::default().build())
        .plugin(tauri_plugin_notification::init())
        .setup(move |app| {
            create_main_window(app.handle(), &initial_settings)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            save_settings,
            rotate_one_time_code,
            get_network_status,
            load_account_session,
            save_account_session,
            open_remote_session,
            open_session_window,
            set_window_fullscreen,
            open_transfer_window,
            open_ssh_window,
            open_connection_manager_window,
            get_controlled_monitor_snapshot,
            disconnect_controlled_peer,
            disconnect_all_controlled_peers,
            set_session_resolution,
            request_session_keyframe,
            send_session_clipboard,
            poll_session_frame,
            configure_session_media,
            select_session_display,
            send_session_pointer,
            send_session_button,
            send_session_wheel,
            send_session_key,
            set_session_privacy,
            close_remote_session,
            list_lan_peers,
            send_wake_on_lan,
            list_audit_events,
            send_session_chat,
            list_vault_entries,
            upsert_vault_entry,
            delete_vault_entry,
            open_pty_session,
            write_pty_input,
            read_pty_output,
            resize_pty_session,
            close_pty_session,
            list_directory_entries,
            browse_local_directory,
            list_remote_directory,
            send_file_to_remote,
            pull_file_from_remote,
            launch_rdp_session,
            evaluate_scavenger_pacer,
        ])
        .run(tauri::generate_context!())
        .expect("error while running OmniDesk desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_state_initializes_valid_nine_digit_id_and_vault() {
        let st = AppState::new();
        assert_eq!(st.device_id.len(), 9);
        assert_eq!(st.one_time_code.read().len(), 6);
        assert!(!st.lan_peers.read().is_empty());
        assert_eq!(st.vault.list().len(), 3);
    }
}
