pub mod material;
pub mod settings;
pub mod wgpu_renderer;

use chrono::Utc;
use omnidesk_core::{
    AddressBookVault, AuditEvent, AuditKind, AuditLogRing, ChatMessage, EncryptedSessionPipeline,
    LanBeacon, LanDiscoveryNode, LanPeerRecord, SessionTelemetry, VaultEntry, VaultProtocol,
    derive_device_id, parse_mac_address, send_wol_magic_packet,
};
use omnidesk_crypto::{
    generate_identity_keypair, generate_one_time_code, open_vault_blob, seal_vault_blob,
};
use omnidesk_fs::{
    DirectoryEntryInfo, FileTransferManifest, PacerMode, PacerSnapshot, PacerTelemetryInput,
    ResumableReceiver, ScavengerPacer, TransferChunkWire, build_chunks_for_bytes,
    list_local_directory,
};
use omnidesk_input::{KeyboardMode, build_key_message};
use omnidesk_media::{
    DecodedVideoOutput, OpusAudioDecoder, SystemAudioPlayer, TileDeltaDecoder, UnifiedVideoDecoder,
    VideoQosController,
};
use omnidesk_net::{
    ConsoleNetClient, DaemonIpcRequest, DaemonIpcResponse, EncryptedUdpPeerSession, NodeScheduler,
    authenticate_client_session, connect_to_remote_host_with_mode, load_or_generate_access_code,
    load_or_generate_device_identity, probe_nat_profile, send_daemon_ipc_request,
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tauri::{
    AppHandle, Manager, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use uuid::Uuid;
use wgpu_renderer::{ViewportRect, WgpuAttachInfo, WgpuWindowPresenter};

pub struct LiveP2pGuiSession {
    pub session: EncryptedUdpPeerSession,
    pub decoder: Option<TileDeltaDecoder>,
    pub video_decoder: UnifiedVideoDecoder,
    pub audio_decoder: Option<OpusAudioDecoder>,
    pub audio_player: Option<SystemAudioPlayer>,
    pub audio_muted: bool,
    pub qos: VideoQosController,
    pub displays: Vec<DisplayInfoWire>,
    pub active_display_id: u32,
    pub width: u32,
    pub height: u32,
    pub seq: u64,
    pub force_keyframe: bool,
    pub net_rtt_ms: f64,
    pub last_probe_at: Option<Instant>,
    pub last_frame_at: Instant,
    pub negotiated_codec: CodecFormat,
    pub chroma: ChromaSubsampling,
    pub keyboard_mode: KeyboardMode,
}

pub enum ActiveRemoteSession {
    Loopback(Box<EncryptedSessionPipeline>),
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

pub struct WgpuSessionController {
    pub presenter: Mutex<WgpuWindowPresenter>,
    pub stop: AtomicBool,
}

pub struct AppState {
    pub device_id: String,
    pub one_time_code: RwLock<String>,
    pub settings: RwLock<Settings>,
    pub sessions: Mutex<HashMap<String, Arc<tokio::sync::Mutex<ActiveRemoteSession>>>>,
    pub wgpu_sessions: Mutex<HashMap<String, Arc<WgpuSessionController>>>,
    pub hud_snapshots: Mutex<HashMap<String, SessionHudSnapshot>>,
    pub session_meta: Mutex<HashMap<String, SessionMonitorEntry>>,
    pub transfer_records: Mutex<Vec<TransferMonitorEntry>>,
    pub ssh_records: Mutex<HashMap<String, SshMonitorEntry>>,
    pub privacy: PrivacyManager,
    pub audit: AuditLogRing,
    pub lan_peers: RwLock<Vec<LanPeerRecord>>,
    pub session_chats: Mutex<HashMap<String, Vec<ChatMessage>>>,
    pub vault: AddressBookVault,
    pub vault_key_phrase: String,
    pub scheduler: Mutex<NodeScheduler>,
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

fn local_storage_passphrase(data_dir: &Path) -> String {
    if let Ok((sk, _, _)) = load_or_generate_device_identity(data_dir) {
        let mut s = String::with_capacity(64);
        for b in sk.to_bytes() {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        format!("omnidesk-local-vault-v1:{s}")
    } else {
        "omnidesk-local-vault-v1:ephemeral".to_owned()
    }
}

fn encrypted_vault_path() -> std::path::PathBuf {
    desktop_data_dir().join("vault.enc")
}

fn persist_encrypted_vault(vault: &AddressBookVault, key_phrase: &str) {
    let path = encrypted_vault_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(blob) = vault.seal_encrypted(key_phrase) {
        let _ = std::fs::write(&path, blob);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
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
        let vault_key_phrase = local_storage_passphrase(&data_dir);
        let initial_code =
            load_or_generate_access_code(&data_dir).unwrap_or_else(|_| generate_one_time_code());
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

        let vault_path = encrypted_vault_path();
        let loaded_vault = std::fs::read(&vault_path)
            .ok()
            .and_then(|bytes| AddressBookVault::unlock_encrypted(&vault_key_phrase, &bytes).ok())
            .unwrap_or_else(|| {
                AddressBookVault::new(vec![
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
                ])
            });

        let loaded_settings = settings_file_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<Settings>(&raw).ok())
            .unwrap_or_default();

        Self {
            device_id,
            one_time_code: RwLock::new(initial_code),
            settings: RwLock::new(loaded_settings),
            sessions: Mutex::new(HashMap::new()),
            wgpu_sessions: Mutex::new(HashMap::new()),
            hud_snapshots: Mutex::new(HashMap::new()),
            session_meta: Mutex::new(HashMap::new()),
            transfer_records: Mutex::new(Vec::new()),
            ssh_records: Mutex::new(HashMap::new()),
            privacy: PrivacyManager::with_system_adapter(),
            audit,
            lan_peers: RwLock::new(default_peers),
            session_chats: Mutex::new(HashMap::new()),
            vault: loaded_vault,
            vault_key_phrase,
            scheduler: Mutex::new(NodeScheduler::default()),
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
    desktop_data_dir().join("account-session.enc")
}

fn legacy_account_session_path() -> std::path::PathBuf {
    desktop_data_dir().join("account-session.json")
}

#[tauri::command]
async fn get_network_status(
    state: State<'_, Arc<AppState>>,
) -> Result<NetworkStatusPayload, String> {
    let console_url = state.settings.read().network.console_url.clone();
    let mut nodes = Vec::new();
    let mut observed_addr = None;
    let mut nat_kind = "unknown".to_owned();
    let cache_path = desktop_data_dir().join("netmap.cache.bin");

    if let Ok(client) = ConsoleNetClient::new(&console_url)
        && let Ok(netmap) = client.fetch_public_netmap().await
    {
        let mut sched = NodeScheduler::default();
        let selected_and_probes =
            ConsoleNetClient::probe_and_select_nodes(&netmap, None, Some(&cache_path), &mut sched)
                .await
                .ok();
        let selected_id = selected_and_probes
            .as_ref()
            .map(|(home, _, _)| home.node_id.clone());

        if let Some((home, _, _)) = &selected_and_probes
            && let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await
        {
            let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
            let (profile, _) =
                probe_nat_profile(&sock, home.addr, home.stun_alt_addr(), local_port).await;
            nat_kind = format!("{:?}", profile.mapping).to_lowercase();
            observed_addr = profile
                .public_v4
                .or(profile.public_v6)
                .map(|a| a.to_string());
        }

        let probes = selected_and_probes.map(|(_, _, p)| p).unwrap_or_default();
        for (idx, n) in netmap
            .payload
            .signal_nodes
            .into_iter()
            .filter(|n| n.status != omnidesk_proto::NodeLifecycle::Offline)
            .enumerate()
        {
            let sample = probes.get(&n.node_id).copied().unwrap_or_default();
            let max_bps = if n.telemetry.max_bandwidth_bps > 0 {
                n.telemetry.max_bandwidth_bps
            } else {
                200_000_000
            };
            let avail_mbps =
                ((max_bps.saturating_sub(n.telemetry.used_bandwidth_bps)) / 1_000_000).max(1);
            let is_selected = selected_id
                .as_deref()
                .map_or(idx == 0, |id| id == n.node_id);
            nodes.push(serde_json::json!({
                "nodeId": n.node_id,
                "region": format!("{} ({})", n.region_id, n.host_domain),
                "rttMs": (sample.rtt_ewma_ms * 10.0).round() / 10.0,
                "jitterMs": (sample.jitter_ewma_ms * 10.0).round() / 10.0,
                "lossRatio": sample.loss_ratio.max(f64::from(n.telemetry.server_egress_loss)),
                "availableMbps": avail_mbps,
                "activeUsers": n.telemetry.active_users,
                "maxUsers": if n.telemetry.max_users > 0 { n.telemetry.max_users } else { 10_000 },
                "selected": is_selected,
            }));
        }
    }

    Ok(NetworkStatusPayload {
        nat_kind,
        observed_addr,
        direct_port: 36588,
        nodes,
    })
}

#[tauri::command]
fn load_account_session(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<serde_json::Value>, String> {
    let enc_path = account_session_path();
    if enc_path.exists() {
        let blob = std::fs::read(&enc_path).map_err(|e| e.to_string())?;
        let plain = open_vault_blob(&state.vault_key_phrase, &blob)
            .map_err(|e| format!("failed to decrypt account session: {e}"))?;
        let val: serde_json::Value = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
        return Ok(Some(val));
    }
    let legacy = legacy_account_session_path();
    if legacy.exists() {
        let raw = std::fs::read_to_string(&legacy).map_err(|e| e.to_string())?;
        let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        // Migrate legacy plaintext file to encrypted storage automatically
        if let Ok(bytes) = serde_json::to_vec(&val)
            && let Ok(blob) = seal_vault_blob(&state.vault_key_phrase, &bytes)
            && std::fs::write(&enc_path, blob).is_ok()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&enc_path, std::fs::Permissions::from_mode(0o600));
            }
            let _ = std::fs::remove_file(&legacy);
        }
        return Ok(Some(val));
    }
    Ok(None)
}

#[tauri::command]
fn save_account_session(
    state: State<'_, Arc<AppState>>,
    session: Option<serde_json::Value>,
) -> Result<(), String> {
    let path = account_session_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let _ = std::fs::remove_file(legacy_account_session_path());
    match session {
        Some(val) => {
            let plain = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
            let blob = seal_vault_blob(&state.vault_key_phrase, &plain)
                .map_err(|e| format!("failed to encrypt account session: {e}"))?;
            std::fs::write(&path, blob).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            Ok(())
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
                Box::new(pipeline),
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

    let cache_path = data_dir.join("netmap.cache.bin");
    let mut temp_sched = NodeScheduler::default();
    let (node, _, _) =
        ConsoleNetClient::probe_and_select_nodes(&netmap, None, Some(&cache_path), &mut temp_sched)
            .await?;
    let preferred_mode = state.settings.read().network.connection_mode;
    let mut p2p =
        connect_to_remote_host_with_mode(&node, &sk, &clean_target, group_hash, preferred_mode)
            .await?;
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
                video_decoder: UnifiedVideoDecoder::new(),
                audio_decoder: OpusAudioDecoder::new().ok(),
                audio_player: SystemAudioPlayer::start().ok(),
                audio_muted: false,
                qos: VideoQosController::new(init_w, init_h, 60),
                displays,
                active_display_id: 0,
                width: init_w,
                height: init_h,
                seq: 0,
                force_keyframe: true,
                net_rtt_ms: handshake_rtt,
                last_probe_at: None,
                last_frame_at: Instant::now(),
                negotiated_codec: CodecFormat::H264,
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
    let builder = WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(url.into()))
        .title(title)
        .inner_size(win_w, win_h)
        .min_inner_size(640.0, 420.0)
        .decorations(true)
        .resizable(true)
        .transparent(true)
        .background_color(tauri::window::Color(0, 0, 0, 0))
        .visible(true);
    let win = builder
        .build()
        .map_err(|e| format!("failed to open standalone session window: {e}"))?;

    let state_clone = Arc::clone(state.inner());
    let sid_clone = session_id.clone();
    win.on_window_event(move |event| {
        if matches!(event, tauri::WindowEvent::Destroyed) {
            if let Some(ctrl) = state_clone.wgpu_sessions.lock().remove(&sid_clone) {
                ctrl.stop.store(true, Ordering::Relaxed);
            }
            state_clone.hud_snapshots.lock().remove(&sid_clone);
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
        controllers.sort_by_key(|a| std::cmp::Reverse(a.connected_at_ms));
    }
    {
        let local_xfers = state.transfer_records.lock();
        for tr in local_xfers.iter() {
            if !transfers.iter().any(|t| t.transfer_id == tr.transfer_id) {
                transfers.push(tr.clone());
            }
        }
        transfers.sort_by_key(|a| std::cmp::Reverse(a.started_at_ms));
    }

    let ssh_sessions = {
        let map = state.ssh_records.lock();
        let mut list: Vec<SshMonitorEntry> = map.values().cloned().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.started_at_ms));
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
async fn disconnect_all_controlled_peers(state: State<'_, Arc<AppState>>) -> Result<usize, String> {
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

enum NativeFramePixels {
    Decoded(DecodedVideoOutput),
    FullRgba(Vec<u8>),
    DirtyTiles(Vec<(u16, u16, u16, u16, Vec<u8>)>),
}

struct NativeFrameResult {
    pixels: NativeFramePixels,
    net_rtt_ms: f64,
    frame_ms: f64,
    telemetry: SessionTelemetry,
    privacy_active: bool,
    displays: Vec<DisplayInfoWire>,
    messages: Vec<ChatMessage>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BinaryFrameHeader {
    net_rtt_ms: f64,
    frame_ms: f64,
    telemetry: SessionTelemetry,
    privacy_active: bool,
    displays: Vec<DisplayInfoWire>,
    messages: Vec<ChatMessage>,
}

async fn poll_session_frame_native(
    state: &Arc<AppState>,
    session_id: &str,
) -> Result<NativeFrameResult, String> {
    let now_ms = now_epoch_ms();
    let tag = session_numeric_tag(session_id);
    let _ = state.privacy.heartbeat(tag, now_ms);
    let privacy_active = state
        .session_meta
        .lock()
        .get(session_id)
        .map(|m| m.privacy_active)
        .unwrap_or(false)
        || matches!(
            state.privacy.state(),
            PrivacyState::Active {
                owner_session_id,
                ..
            } if owner_session_id == tag
        );

    let handle = state
        .sessions
        .lock()
        .get(session_id)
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
                .get(session_id)
                .cloned()
                .unwrap_or_default();
            Ok(NativeFrameResult {
                pixels: NativeFramePixels::FullRgba(rgba),
                net_rtt_ms: 1.0,
                frame_ms: 1.2,
                telemetry,
                privacy_active,
                displays,
                messages,
            })
        }
        ActiveRemoteSession::P2p(live) => {
            let should_probe = live
                .last_probe_at
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
            if should_probe {
                let probe_start = Instant::now();
                if live
                    .session
                    .send_message(&SessionMessage::FrameTimingProbe {
                        probe_id: live.seq,
                        sent_at_us: 0,
                        target_bitrate_kbps: live.qos.base_bitrate_kbps(),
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
            // Drain any interleaved Opus AudioFrames while waiting for the next VideoFrame.
            let mut next_video = None;
            for _ in 0..32 {
                match live.session.recv_message(frame_timeout).await? {
                    SessionMessage::AudioFrame { opus_packet, .. } => {
                        if !live.audio_muted
                            && let (Some(dec), Some(player)) =
                                (live.audio_decoder.as_mut(), live.audio_player.as_ref())
                            && let Ok(pcm) = dec.decode_f32(&opus_packet)
                        {
                            player.push_pcm_f32(&pcm);
                        }
                    }
                    SessionMessage::FrameTimingAck { .. } => {}
                    msg @ SessionMessage::VideoFrame { .. } => {
                        next_video = Some(msg);
                        break;
                    }
                    other => {
                        return Err(format!("unexpected remote frame response: {other:?}"));
                    }
                }
            }
            match next_video {
                Some(SessionMessage::VideoFrame {
                    width,
                    height,
                    tiles,
                    bitstream,
                    codec,
                    chroma,
                    keyframe,
                    ..
                }) => {
                    live.force_keyframe = false;
                    live.negotiated_codec = codec;
                    if live.width != width || live.height != height {
                        live.width = width;
                        live.height = height;
                        live.qos.set_dimensions(width, height);
                    }

                    let (pixels, dirty_tiles, wire_bytes) =
                        if !bitstream.is_empty() && codec != CodecFormat::TileLz4 {
                            // Zero-CPU-conversion planar I420 for H.264/VP9, RGBA for HEVC/AV1!
                            let decoded = live
                                .video_decoder
                                .decode_native(codec, width, height, keyframe, &bitstream)?;
                            (NativeFramePixels::Decoded(decoded), 1usize, bitstream.len())
                        } else {
                            let dt = tiles.len();
                            let wb: usize = tiles.iter().map(|t| t.lz4_rgba.len()).sum();
                            let dec_tiles = TileDeltaDecoder::decode_dirty_tiles(&tiles)
                                .map_err(|e| e.to_string())?;
                            (NativeFramePixels::DirtyTiles(dec_tiles), dt, wb)
                        };

                    let frame_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let elapsed_ms = live.last_frame_at.elapsed().as_millis() as u64;
                    live.last_frame_at = Instant::now();
                    let qos_snap = live.qos.on_delay_sample(
                        live.net_rtt_ms.max(frame_ms),
                        dirty_tiles > 0,
                        elapsed_ms.max(1),
                    );
                    if qos_snap.needs_quality_refresh {
                        live.force_keyframe = true;
                    }

                    let net_rtt_ms = live.net_rtt_ms;
                    if let Some(meta) = state.session_meta.lock().get_mut(session_id) {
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
                        target_fps: qos_snap.target_fps,
                        target_bitrate_kbps: qos_snap.target_bitrate_kbps,
                        rtt_ms: net_rtt_ms,
                        queuing_delay_ms: qos_snap.queuing_delay_ms,
                        dirty_tiles,
                        encrypted_bytes: wire_bytes,
                    };
                    let messages = state
                        .session_chats
                        .lock()
                        .get(session_id)
                        .cloned()
                        .unwrap_or_default();
                    let displays = if live.displays.is_empty() {
                        vec![DisplayInfoWire {
                            id: live.active_display_id,
                            name: "Remote Desktop".to_owned(),
                            x: 0,
                            y: 0,
                            width: live.width,
                            height: live.height,
                            scale: 1.0,
                            primary: true,
                        }]
                    } else {
                        live.displays.clone()
                    };
                    Ok(NativeFrameResult {
                        pixels,
                        net_rtt_ms,
                        frame_ms,
                        telemetry,
                        privacy_active,
                        displays,
                        messages,
                    })
                }
                _ => Err("timed out waiting for VideoFrame after audio frames".to_owned()),
            }
        }
    }
}

fn spawn_wgpu_render_pump(
    state: Arc<AppState>,
    session_id: String,
    controller: Arc<WgpuSessionController>,
    backend_label: String,
) {
    tauri::async_runtime::spawn(async move {
        while !controller.stop.load(Ordering::Relaxed) {
            if !state.sessions.lock().contains_key(&session_id) {
                break;
            }
            match poll_session_frame_native(&state, &session_id).await {
                Ok(frame) => {
                    if controller.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let target_fps = frame.telemetry.target_fps.max(15);
                    let w = frame.telemetry.width;
                    let h = frame.telemetry.height;
                    let drew = {
                        let mut presenter = controller.presenter.lock();
                        match &frame.pixels {
                            NativeFramePixels::Decoded(dec) => {
                                presenter.core.upload_decoded_video(dec);
                                presenter.present();
                                true
                            }
                            NativeFramePixels::FullRgba(rgba) => {
                                presenter.core.upload_full_rgba(w, h, rgba);
                                presenter.present();
                                true
                            }
                            NativeFramePixels::DirtyTiles(tiles) => {
                                if !tiles.is_empty() || !presenter.core.has_frame() {
                                    presenter.core.upload_dirty_tiles(w, h, tiles);
                                    presenter.present();
                                    !tiles.is_empty()
                                } else {
                                    false
                                }
                            }
                        }
                    };

                    state.hud_snapshots.lock().insert(
                        session_id.clone(),
                        SessionHudSnapshot {
                            renderer_backend: backend_label.clone(),
                            net_rtt_ms: frame.net_rtt_ms,
                            frame_ms: frame.frame_ms,
                            telemetry: Some(frame.telemetry),
                            privacy_active: frame.privacy_active,
                            displays: frame.displays,
                            messages: frame.messages,
                        },
                    );

                    let delay_ms = if drew {
                        (1000 / u64::from(target_fps)).clamp(8, 33)
                    } else {
                        28
                    };
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
            }
        }
        state.wgpu_sessions.lock().remove(&session_id);
    });
}

#[tauri::command]
async fn attach_session_wgpu(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, Arc<AppState>>,
    session_id: String,
    viewport: ViewportRect,
) -> Result<WgpuAttachInfo, String> {
    if !state.sessions.lock().contains_key(&session_id) {
        return Err("session not found".to_owned());
    }
    if let Some(prev) = state.wgpu_sessions.lock().remove(&session_id) {
        prev.stop.store(true, Ordering::Relaxed);
    }

    // Request a fresh keyframe so the newly bound wgpu swapchain fills immediately.
    let session_arc = state.sessions.lock().get(&session_id).cloned();
    if let Some(handle) = session_arc {
        let mut guard = handle.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard {
            live.force_keyframe = true;
        }
    }

    let presenter = WgpuWindowPresenter::attach(&app, window, viewport).await?;
    let info = presenter.attach_info();
    let backend_label = info.backend.clone();
    let controller = Arc::new(WgpuSessionController {
        presenter: Mutex::new(presenter),
        stop: AtomicBool::new(false),
    });
    state
        .wgpu_sessions
        .lock()
        .insert(session_id.clone(), Arc::clone(&controller));

    spawn_wgpu_render_pump(
        Arc::clone(state.inner()),
        session_id,
        controller,
        backend_label,
    );
    Ok(info)
}

#[tauri::command]
fn set_session_viewport(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    viewport: ViewportRect,
) -> Result<(), String> {
    if let Some(ctrl) = state.wgpu_sessions.lock().get(&session_id).cloned() {
        let mut presenter = ctrl.presenter.lock();
        presenter.set_viewport(viewport);
        presenter.present();
    }
    Ok(())
}

#[tauri::command]
fn detach_session_wgpu(state: State<'_, Arc<AppState>>, session_id: String) -> Result<(), String> {
    if let Some(ctrl) = state.wgpu_sessions.lock().remove(&session_id) {
        ctrl.stop.store(true, Ordering::Relaxed);
    }
    Ok(())
}

#[tauri::command]
fn get_session_hud_snapshot(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<SessionHudSnapshot, String> {
    if let Some(snap) = state.hud_snapshots.lock().get(&session_id).cloned() {
        return Ok(snap);
    }
    let meta = state.session_meta.lock().get(&session_id).cloned();
    let messages = state
        .session_chats
        .lock()
        .get(&session_id)
        .cloned()
        .unwrap_or_default();
    Ok(SessionHudSnapshot {
        renderer_backend: "wgpu".to_owned(),
        net_rtt_ms: meta.as_ref().map_or(0.0, |m| m.rtt_ms),
        frame_ms: 0.0,
        telemetry: None,
        privacy_active: meta.as_ref().is_some_and(|m| m.privacy_active),
        displays: Vec::new(),
        messages,
    })
}

#[tauri::command]
fn capture_session_screenshot_png(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<tauri::ipc::Response, String> {
    let ctrl = state
        .wgpu_sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "wgpu renderer is not active for this session".to_owned())?;
    let png = ctrl.presenter.lock().core.readback_png()?;
    Ok(tauri::ipc::Response::new(png))
}

/// Binary IPC fallback frame transport (WebGL2 fallback when native `wgpu` adapter is unavailable).
/// Zero Base64 encoding: `[header_len: u32 LE | header_json | tile_count: u32 LE | (x, y, w, h, len, rgba_bytes)...]`.
#[tauri::command]
async fn poll_session_frame_binary(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<tauri::ipc::Response, String> {
    let raw = poll_session_frame_native(&state, &session_id).await?;
    let w = raw.telemetry.width;
    let h = raw.telemetry.height;
    state.hud_snapshots.lock().insert(
        session_id,
        SessionHudSnapshot {
            renderer_backend: "WebGL2".to_owned(),
            net_rtt_ms: raw.net_rtt_ms,
            frame_ms: raw.frame_ms,
            telemetry: Some(raw.telemetry.clone()),
            privacy_active: raw.privacy_active,
            displays: raw.displays.clone(),
            messages: raw.messages.clone(),
        },
    );
    let header = BinaryFrameHeader {
        net_rtt_ms: raw.net_rtt_ms,
        frame_ms: raw.frame_ms,
        telemetry: raw.telemetry,
        privacy_active: raw.privacy_active,
        displays: raw.displays,
        messages: raw.messages,
    };
    let header_bytes = serde_json::to_vec(&header).map_err(|e| e.to_string())?;
    let mut tiles: Vec<(u32, u32, u32, u32, Vec<u8>)> = Vec::new();
    match raw.pixels {
        NativeFramePixels::Decoded(dec) => {
            let rgba_frame = dec.into_rgba();
            tiles.push((0, 0, rgba_frame.width, rgba_frame.height, rgba_frame.rgba));
        }
        NativeFramePixels::FullRgba(full) => {
            tiles.push((0, 0, w, h, full));
        }
        NativeFramePixels::DirtyTiles(dirty) => {
            for (x, y, tw, th, b) in dirty {
                tiles.push((u32::from(x), u32::from(y), u32::from(tw), u32::from(th), b));
            }
        }
    }

    let pixel_bytes: usize = tiles.iter().map(|(_, _, _, _, b)| 20 + b.len()).sum();
    let mut out = Vec::with_capacity(8 + header_bytes.len() + pixel_bytes);
    out.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&(tiles.len() as u32).to_le_bytes());
    for (x, y, tw, th, buf) in tiles {
        out.extend_from_slice(&x.to_le_bytes());
        out.extend_from_slice(&y.to_le_bytes());
        out.extend_from_slice(&tw.to_le_bytes());
        out.extend_from_slice(&th.to_le_bytes());
        out.extend_from_slice(&(buf.len() as u32).to_le_bytes());
        out.extend_from_slice(&buf);
    }
    Ok(tauri::ipc::Response::new(out))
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
            live.video_decoder.reset();
            live.force_keyframe = true;
            let msg = SessionMessage::SetVideoCodec {
                codec,
                chroma,
                target_bitrate_kbps: live.qos.base_bitrate_kbps(),
            };
            live.session.send_message(&msg).await?;
        }
    }
    Ok(())
}

#[tauri::command]
async fn set_session_audio_muted(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    muted: bool,
) -> Result<bool, String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    if let ActiveRemoteSession::P2p(live) = &mut *guard {
        live.audio_muted = muted;
        if let Some(player) = &live.audio_player {
            player.set_muted(muted);
        }
        let _ = live
            .session
            .send_message(&SessionMessage::AudioControl {
                enabled: !muted,
                bitrate_kbps: 96,
            })
            .await;
    }
    Ok(muted)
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
async fn select_session_display(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    display_id: u32,
) -> Result<(), String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    if let ActiveRemoteSession::P2p(live) = &mut *guard {
        live.active_display_id = display_id;
        live.force_keyframe = true;
        live.session
            .send_message(&SessionMessage::SelectDisplay { display_id })
            .await?;
    }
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
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => {
            let msg = build_key_message(
                pipe.keyboard_mode,
                key.scancode,
                key.keysym,
                key.text,
                key.pressed,
            );
            pipe.send_input(&msg).map(|_| ())
        }
        ActiveRemoteSession::P2p(live) => {
            let msg = build_key_message(
                live.keyboard_mode,
                key.scancode,
                key.keysym,
                key.text,
                key.pressed,
            );
            live.session.send_message(&msg).await.map(|_| ())
        }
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
async fn send_file_to_remote(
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
    let bytes = std::fs::read(p).map_err(|e| format!("failed to read local file: {e}"))?;
    let size = bytes.len() as u64;
    let mtime_unix = std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64);

    let transfer_id = Uuid::new_v4().to_string();
    let peer_id = state
        .session_meta
        .lock()
        .get(&session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| "remote".to_owned());

    let (manifest, chunks) =
        build_chunks_for_bytes(&transfer_id, &file_name, &bytes, mtime_unix, 24 * 1024)
            .map_err(|e| format!("failed to chunk file: {e}"))?;

    let session_arc = state.sessions.lock().get(&session_id).cloned();
    let mut final_status = "completed".to_owned();
    let mut result_msg = format!("Uploaded {file_name} ({size} bytes)");

    if let Some(arc) = session_arc {
        let mut guard = arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard {
            live.session
                .send_message(&SessionMessage::FileTransferOffer {
                    transfer_id: manifest.transfer_id.clone(),
                    relative_path: manifest.relative_path.clone(),
                    total_bytes: manifest.total_bytes,
                    chunk_size: manifest.chunk_size,
                    total_chunks: manifest.total_chunks,
                    mtime_unix: manifest.mtime_unix,
                    file_blake3_hex: manifest.file_blake3_hex.clone(),
                    compressed: manifest.compressed,
                })
                .await?;

            for ch in &chunks {
                // Consult ScavengerPacer before sending each bulk chunk
                {
                    let mut pacer = state.pacer.lock();
                    let q_delay = (live.net_rtt_ms * 0.25).min(20.0);
                    let _ = pacer.update(PacerTelemetryInput {
                        estimated_link_kbps: 20_000,
                        video_target_kbps: 2_500,
                        rt_queuing_delay_ms: q_delay,
                        bulk_queuing_delay_ms: q_delay,
                        screen_in_motion: false,
                    });
                }
                live.session
                    .send_message(&SessionMessage::FileTransferChunk {
                        transfer_id: manifest.transfer_id.clone(),
                        chunk_index: ch.chunk_index,
                        uncompressed_len: ch.uncompressed_len,
                        chunk_blake3: ch.chunk_blake3,
                        compressed: ch.compressed,
                        payload: ch.payload.clone(),
                    })
                    .await?;
            }

            live.session
                .send_message(&SessionMessage::FileTransferComplete {
                    transfer_id: manifest.transfer_id.clone(),
                    success: true,
                    message: None,
                })
                .await?;

            let deadline = Instant::now() + Duration::from_secs(10);
            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                match live.session.recv_message(rem).await {
                    Ok(SessionMessage::FileTransferComplete {
                        transfer_id: tid,
                        success,
                        message,
                    }) if tid == manifest.transfer_id => {
                        if !success {
                            final_status = "failed".to_owned();
                            result_msg = message
                                .unwrap_or_else(|| "Remote host rejected file transfer".to_owned());
                        } else if let Some(m) = message {
                            result_msg = format!("Saved remotely at {m}");
                        }
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        }
    }

    let rec = TransferMonitorEntry {
        transfer_id,
        session_id: session_id.clone(),
        peer_device_id: peer_id.clone(),
        direction: "upload".to_owned(),
        file_name: file_name.clone(),
        source_path: local_path,
        target_path: format!("remote:/{file_name}"),
        bytes_total: size,
        bytes_transferred: if final_status == "completed" { size } else { 0 },
        status: final_status.clone(),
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
        format!("File upload {final_status}: {file_name} ({size} bytes)"),
    );
    if final_status == "failed" {
        Err(result_msg)
    } else {
        Ok(result_msg)
    }
}

#[tauri::command]
async fn pull_file_from_remote(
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
    let dest = local_dir
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| desktop_data_dir().join("downloads").display().to_string());

    let session_arc = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "No active session for file download".to_owned())?;

    let req_id = now_epoch_ms();
    let mut bytes_total = 0u64;
    let mut bytes_transferred = 0u64;
    let mut final_status = "failed".to_owned();
    let mut saved_path_str = dest.clone();

    {
        let mut guard = session_arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard {
            live.session
                .send_message(&SessionMessage::FileDownloadRequest {
                    request_id: req_id,
                    remote_path: remote_path.clone(),
                })
                .await?;

            let mut receiver: Option<ResumableReceiver> = None;
            let mut active_tid = format!("dl-{req_id}");
            let deadline = Instant::now() + Duration::from_secs(30);
            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                match live.session.recv_message(rem).await {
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
                        active_tid = transfer_id.clone();
                        bytes_total = total_bytes;
                        let manifest = FileTransferManifest {
                            transfer_id,
                            relative_path,
                            total_bytes,
                            chunk_size,
                            total_chunks,
                            mtime_unix,
                            file_blake3_hex,
                            compressed,
                        };
                        receiver = Some(
                            ResumableReceiver::open(Path::new(&dest), manifest)
                                .map_err(|e| format!("failed to open local receiver: {e}"))?,
                        );
                    }
                    Ok(SessionMessage::FileTransferChunk {
                        transfer_id,
                        chunk_index,
                        uncompressed_len,
                        chunk_blake3,
                        compressed,
                        payload,
                    }) if transfer_id == active_tid => {
                        if let Some(rx) = receiver.as_mut() {
                            rx.write_chunk(&TransferChunkWire {
                                chunk_index,
                                uncompressed_len,
                                chunk_blake3,
                                compressed,
                                payload,
                            })
                            .map_err(|e| format!("chunk verify/write failed: {e}"))?;
                            bytes_transferred = bytes_transferred
                                .saturating_add(u64::from(uncompressed_len))
                                .min(bytes_total);
                        }
                    }
                    Ok(SessionMessage::FileTransferComplete {
                        transfer_id,
                        success,
                        message,
                    }) if transfer_id == active_tid => {
                        if !success {
                            return Err(
                                message.unwrap_or_else(|| "Remote host download failed".to_owned())
                            );
                        }
                        if let Some(rx) = receiver.take() {
                            let final_path = rx
                                .finalize()
                                .map_err(|e| format!("BLAKE3 verification failed: {e}"))?;
                            saved_path_str = final_path.display().to_string();
                            bytes_transferred = bytes_total;
                            final_status = "completed".to_owned();
                        }
                        break;
                    }
                    Ok(_) => continue,
                    Err(e) => return Err(format!("download timed out: {e}")),
                }
            }
        } else {
            return Err("Loopback demo session does not host remote files".to_owned());
        }
    }

    let rec = TransferMonitorEntry {
        transfer_id: format!("dl-{req_id}"),
        session_id: session_id.clone(),
        peer_device_id: peer_id.clone(),
        direction: "download".to_owned(),
        file_name: file_name.clone(),
        source_path: remote_path,
        target_path: saved_path_str.clone(),
        bytes_total,
        bytes_transferred,
        status: final_status.clone(),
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
        format!("File download {final_status}: {file_name} -> {saved_path_str}"),
    );
    Ok(format!("Downloaded to {saved_path_str}"))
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
async fn set_session_privacy(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    enabled: bool,
) -> Result<bool, String> {
    let tag = session_numeric_tag(&session_id);
    let now_ms = now_epoch_ms();
    let session_arc = state.sessions.lock().get(&session_id).cloned();
    if let Some(arc) = session_arc {
        let mut guard = arc.lock().await;
        match &mut *guard {
            ActiveRemoteSession::P2p(live) => {
                live.session
                    .send_message(&SessionMessage::PrivacyModeToggle { enable: enabled })
                    .await?;
            }
            ActiveRemoteSession::Loopback(_) => {
                if enabled {
                    state
                        .privacy
                        .activate(tag, now_ms)
                        .map_err(|e| e.to_string())?;
                } else {
                    state.privacy.deactivate(tag).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    if let Some(meta) = state.session_meta.lock().get_mut(&session_id) {
        meta.privacy_active = enabled;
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
    if let Some(ctrl) = state.wgpu_sessions.lock().remove(&session_id) {
        ctrl.stop.store(true, Ordering::Relaxed);
    }
    state.hud_snapshots.lock().remove(&session_id);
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
async fn send_session_chat(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    body: String,
) -> Result<Vec<ChatMessage>, String> {
    let ts = now_epoch_ms();
    let mut remote_reply: Option<ChatMessage> = None;
    let session_arc = state.sessions.lock().get(&session_id).cloned();
    if let Some(arc) = session_arc {
        let mut guard = arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard
            && live
                .session
                .send_message(&SessionMessage::ChatMessage {
                    sender: state.device_id.clone(),
                    text: body.clone(),
                    sent_at_ms: i64::try_from(ts).unwrap_or(0),
                })
                .await
                .is_ok()
            && let Ok(SessionMessage::ChatMessage {
                sender,
                text,
                sent_at_ms,
            }) = live.session.recv_message(Duration::from_millis(400)).await
        {
            remote_reply = Some(ChatMessage {
                sender_id: sender,
                body: text,
                timestamp_ms: u64::try_from(sent_at_ms).unwrap_or(ts).max(now_epoch_ms()),
            });
        }
    }
    let mut chats = state.session_chats.lock();
    let list = chats.entry(session_id).or_default();
    list.push(ChatMessage {
        sender_id: state.device_id.clone(),
        body,
        timestamp_ms: ts,
    });
    if let Some(reply) = remote_reply {
        list.push(reply);
    }
    Ok(list.clone())
}

#[tauri::command]
fn list_vault_entries(state: State<'_, Arc<AppState>>) -> Vec<VaultEntry> {
    state.vault.list()
}

#[tauri::command]
fn upsert_vault_entry(state: State<'_, Arc<AppState>>, entry: VaultEntry) -> Vec<VaultEntry> {
    let list = state.vault.upsert(entry);
    persist_encrypted_vault(&state.vault, &state.vault_key_phrase);
    list
}

#[tauri::command]
fn delete_vault_entry(state: State<'_, Arc<AppState>>, id: String) -> Vec<VaultEntry> {
    let list = state.vault.remove(&id);
    persist_encrypted_vault(&state.vault, &state.vault_key_phrase);
    list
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

fn spawn_lan_discovery_worker(state: Arc<AppState>) {
    tauri::async_runtime::spawn(async move {
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| format!("omnidesk-{}", state.device_id));
        let platform = if cfg!(target_os = "windows") {
            "windows"
        } else if cfg!(target_os = "macos") {
            "mac"
        } else {
            "linux"
        };
        let beacon = LanBeacon {
            device_id: state.device_id.clone(),
            hostname,
            platform: platform.to_owned(),
            direct_port: 36588,
            mac_address: None,
            timestamp_ms: now_epoch_ms(),
        };
        let node = match LanDiscoveryNode::bind("0.0.0.0:36587".parse().unwrap(), beacon.clone())
            .await
        {
            Ok(n) => n,
            Err(_) => match LanDiscoveryNode::bind("0.0.0.0:0".parse().unwrap(), beacon).await {
                Ok(n) => n,
                Err(_) => return,
            },
        };
        let broadcast_addr: SocketAddr = "255.255.255.255:36587".parse().unwrap();
        let mut announce_tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = announce_tick.tick() => {
                    let now_ms = now_epoch_ms();
                    let _ = node.announce_to(broadcast_addr, now_ms).await;
                    let _ = node.prune_stale(45_000, now_ms);
                    let live = node.list_peers();
                    if !live.is_empty() {
                        *state.lan_peers.write() = live;
                    }
                }
                res = node.recv_once(now_epoch_ms()) => {
                    if let Ok(Some(_)) = res {
                        let live = node.list_peers();
                        if !live.is_empty() {
                            *state.lan_peers.write() = live;
                        }
                    }
                }
            }
        }
    });
}

fn setup_tray_icon(app: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "tray_show", "Show OmniDesk", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "Quit OmniDesk", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("omnidesk-tray")
        .menu(&menu)
        .tooltip("OmniDesk")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "tray_show" => {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
            "tray_quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
                && let Some(win) = tray.app_handle().get_webview_window("main")
            {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

pub fn run() {
    let state = Arc::new(AppState::new());
    let initial_settings = state.settings.read().clone();
    let setup_state = Arc::clone(&state);
    let close_state = Arc::clone(&state);

    tauri::Builder::default()
        .manage(state)
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_window_state::Builder::default().build())
        .plugin(tauri_plugin_notification::init())
        .on_window_event(move |window, event| {
            if window.label() == "main"
                && let WindowEvent::CloseRequested { api, .. } = event
                && close_state.settings.read().close_to_tray
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(move |app| {
            create_main_window(app.handle(), &initial_settings)?;
            let _ = setup_tray_icon(app.handle());
            spawn_lan_discovery_worker(setup_state);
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
            attach_session_wgpu,
            set_session_viewport,
            detach_session_wgpu,
            get_session_hud_snapshot,
            capture_session_screenshot_png,
            poll_session_frame_binary,
            configure_session_media,
            set_session_audio_muted,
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
