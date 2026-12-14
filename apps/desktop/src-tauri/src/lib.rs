mod host_service;
pub mod material;
mod session_commands;
pub mod settings;
pub mod wgpu_renderer;

use omnidesk_core::controller::{
    ActiveRemoteSession, Controller, Frontend, NativeFramePixels, NetworkDefaults, SavedAccount,
    SessionMonitorEntry, SshMonitorEntry, TransferMonitorEntry, cleanup_session_resources,
    now_epoch_ms, poll_session_frame_native,
};
use omnidesk_core::{AddressBookVault, AuditEvent, AuditKind, VaultEntry, derive_device_id};
use omnidesk_crypto::{
    generate_identity_keypair, generate_one_time_code, open_vault_blob, seal_vault_blob,
};
use omnidesk_net::{
    ConsoleNetClient, DaemonIpcRequest, DaemonIpcResponse, load_or_generate_access_code,
    load_or_generate_device_identity, send_daemon_ipc_request,
};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use settings::Settings;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tauri::{
    AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
    WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tauri_plugin_window_state::StateFlags;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;
use wgpu_renderer::{ViewportRect, WgpuAttachInfo, WgpuWindowPresenter};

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
    #[serde(flatten)]
    pub features: omnidesk_net::HostFeatures,
    pub controllers: Vec<SessionMonitorEntry>,
    pub transfers: Vec<TransferMonitorEntry>,
    pub ssh_sessions: Vec<SshMonitorEntry>,
    pub recent_events: Vec<AuditEvent>,
    pub pending_consent: Option<omnidesk_net::DaemonPendingConsent>,
    pub has_permanent_password: bool,
    pub require_2fa: bool,
    /// Chat with controllers connected to this computer, oldest first.
    pub chats: Vec<omnidesk_net::DaemonChatMessage>,
}

pub struct WgpuSessionController {
    pub presenter: Mutex<WgpuWindowPresenter>,
    pub stop: AtomicBool,
}

pub struct AppState {
    /// Sessions opened from this computer; `state.sessions` and the like reach it directly.
    pub controller: Arc<Controller>,
    pub identity_pubkey_hex: String,
    pub hostname: String,
    pub one_time_code: RwLock<String>,
    pub settings: Arc<RwLock<Settings>>,
    pub wgpu_sessions: WgpuSessions,
    pub vault: AddressBookVault,
    pub vault_key_phrase: String,
    pub host_reload_tx: tokio::sync::watch::Sender<u64>,
    pub active_account_identity: RwLock<Option<(String, String)>>,
    pub live_console_token: Arc<RwLock<String>>,
    /// Session windows opened before their session, by connecting id.
    connecting_windows: ConnectingWindows,
}

impl std::ops::Deref for AppState {
    type Target = Controller;

    fn deref(&self) -> &Controller {
        &self.controller
    }
}

type WgpuSessions = Arc<Mutex<HashMap<String, Arc<WgpuSessionController>>>>;

/// Connects the controller engine to this app: its settings, account, windows and renderers.
struct DesktopFrontend {
    settings: Arc<RwLock<Settings>>,
    vault_key_phrase: String,
    wgpu_sessions: WgpuSessions,
}

impl Frontend for DesktopFrontend {
    fn network(&self) -> NetworkDefaults {
        let settings = self.settings.read();
        let net = &settings.network;
        NetworkDefaults {
            console_url: net.console_url.clone(),
            connection_mode: net.connection_mode,
            enable_ipv6: net.enable_ipv6,
            enable_upnp: net.enable_upnp,
        }
    }

    fn account(&self) -> SavedAccount {
        read_account_session(&self.settings, &self.vault_key_phrase).0
    }

    fn session_closed(&self, session_id: &str, reason: &str) {
        if let Some(app) = APP_HANDLE.get() {
            let _ = app.emit(
                "session-closed",
                SessionClosedEvent {
                    session_id: session_id.to_owned(),
                    reason: reason.to_owned(),
                    retryable: omnidesk_core::controller::reconnectable_session_end(reason),
                },
            );
        }
    }

    fn transfer_progress(&self, transfer: &TransferMonitorEntry) {
        if let Some(app) = APP_HANDLE.get() {
            let _ = app.emit("transfer-progress", transfer);
        }
    }

    fn drives_frames(&self, session_id: &str) -> bool {
        self.wgpu_sessions.lock().contains_key(session_id)
    }

    fn session_removed(&self, session_id: &str) {
        if let Some(ctrl) = self.wgpu_sessions.lock().remove(session_id) {
            ctrl.stop.store(true, Ordering::Relaxed);
        }
    }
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

fn logs_dir() -> std::path::PathBuf {
    desktop_data_dir().join("logs")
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
        let (identity_pubkey_hex, device_id) = load_or_generate_device_identity(&data_dir)
            .map(|(_, vk, id)| {
                let mut hex_pk = String::with_capacity(64);
                for b in vk.as_bytes() {
                    use std::fmt::Write as _;
                    let _ = write!(hex_pk, "{b:02x}");
                }
                (hex_pk, id)
            })
            .unwrap_or_else(|_| {
                let (_, vk) = generate_identity_keypair();
                let mut hex_pk = String::with_capacity(64);
                for b in vk.as_bytes() {
                    use std::fmt::Write as _;
                    let _ = write!(hex_pk, "{b:02x}");
                }
                (hex_pk, derive_device_id(vk.as_bytes()))
            });
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("omnidesk-{device_id}"));
        let vault_key_phrase = local_storage_passphrase(&data_dir);
        let initial_code =
            load_or_generate_access_code(&data_dir).unwrap_or_else(|_| generate_one_time_code());

        let vault_path = encrypted_vault_path();
        let loaded_vault = std::fs::read(&vault_path)
            .ok()
            .and_then(|bytes| AddressBookVault::unlock_encrypted(&vault_key_phrase, &bytes).ok())
            .unwrap_or_else(|| AddressBookVault::new(Vec::new()));

        let loaded_settings = settings_file_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<Settings>(&raw).ok())
            .unwrap_or_default();

        let settings = Arc::new(RwLock::new(loaded_settings));
        let wgpu_sessions = WgpuSessions::default();
        let frontend = DesktopFrontend {
            settings: Arc::clone(&settings),
            vault_key_phrase: vault_key_phrase.clone(),
            wgpu_sessions: Arc::clone(&wgpu_sessions),
        };
        let controller = Controller::new(
            device_id,
            data_dir,
            tauri::async_runtime::handle().inner().clone(),
            Box::new(frontend),
        );

        Self {
            controller: Arc::new(controller),
            identity_pubkey_hex,
            hostname,
            one_time_code: RwLock::new(initial_code),
            settings,
            wgpu_sessions,
            vault: loaded_vault,
            vault_key_phrase,
            host_reload_tx: tokio::sync::watch::channel(0u64).0,
            active_account_identity: RwLock::new(None),
            live_console_token: Arc::new(RwLock::new(String::new())),
            connecting_windows: ConnectingWindows::default(),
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
    pub identity_pubkey_hex: String,
    pub hostname: String,
    pub one_time_code: String,
    pub direct_port: u16,
    pub material_supported: bool,
    pub system_accent: Option<String>,
    pub settings: Settings,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStatusPayload {
    pub nat_kind: String,
    pub observed_addr: Option<String>,
    pub direct_port: u16,
    pub nodes: Vec<serde_json::Value>,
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
        settings.security.features = snapshot.features;
        if let Some(service) = snapshot.service {
            let policy = service.policy;
            settings.security.auto_lock_on_disconnect = policy.auto_lock_on_disconnect;
            settings.security.require_2fa = policy.require_2fa;
            settings.security.access_code_mode = policy.access_code_mode;
            settings.security.temp_code_rotation = policy.temp_code_rotation;
            settings.network.peer_relay_assist = policy.peer_relay_assist;
            settings.network.max_peer_relay_mbps = policy.max_peer_relay_mbps;
            settings.network.enable_ipv6 = policy.enable_ipv6;
            settings.network.enable_upnp = policy.enable_upnp;
        }
        *state.settings.write() = settings.clone();
    }

    Ok(BootstrapPayload {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: current_platform_tag().to_owned(),
        device_id,
        identity_pubkey_hex: state.identity_pubkey_hex.clone(),
        hostname: state.hostname.clone(),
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

/// The account saved by the last sign-in, and its user id.
fn read_account_session(
    settings: &RwLock<Settings>,
    vault_key_phrase: &str,
) -> (SavedAccount, Option<String>) {
    let mut console_url = settings.read().network.console_url.clone();
    let mut access_token: Option<String> = None;
    let mut group_hash: Option<[u8; 32]> = None;
    let mut user_id: Option<String> = None;

    if let Ok(blob) = std::fs::read(account_session_path())
        && let Ok(plain) = open_vault_blob(vault_key_phrase, &blob)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&plain)
    {
        if let Some(u) = val
            .get("consoleUrl")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            console_url = u.trim().to_owned();
        }
        if let Some(t) = val
            .get("accountToken")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            access_token = Some(t.trim().to_owned());
        }
        if let Some(uid) = val
            .get("accountUser")
            .and_then(|u| u.get("id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            user_id = Some(uid.trim().to_owned());
        }
        if let Some(gh_hex) = val
            .get("accountUser")
            .and_then(|u| u.get("groupHashHex"))
            .and_then(|v| v.as_str())
        {
            let h = gh_hex.trim();
            if h.len() == 64 {
                let mut arr = [0u8; 32];
                let mut ok = true;
                for i in 0..32 {
                    if let Ok(b) = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16) {
                        arr[i] = b;
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    group_hash = Some(arr);
                }
            }
        }
    }
    let account = SavedAccount {
        console_url,
        access_token,
        group_hash,
    };
    (account, user_id)
}

fn read_persisted_account_session(
    state: &AppState,
) -> (String, Option<String>, Option<[u8; 32]>, Option<String>) {
    let (account, user_id) = read_account_session(&state.settings, &state.vault_key_phrase);
    (
        account.console_url,
        account.access_token,
        account.group_hash,
        user_id,
    )
}

#[tauri::command]
async fn get_network_status(
    state: State<'_, Arc<AppState>>,
) -> Result<NetworkStatusPayload, String> {
    let (console_url, access_token_opt, _, _) = read_persisted_account_session(&state);
    let mut nodes = Vec::new();
    let mut observed_addr = None;
    let mut nat_kind = "unknown".to_owned();
    let data_dir = desktop_data_dir();
    let cache_path = data_dir.join("netmap.cache.bin");

    if let Ok(client) = ConsoleNetClient::new(&console_url) {
        let root_vk = client.fetch_or_pin_root_vk(&data_dir).await;
        // Signed-in users fetch their account NetMap (private servers + eligible global nodes);
        // unauthenticated users strictly use global default Standard nodes only.
        let netmap_opt = if let Some(tok) = access_token_opt.as_deref() {
            match client.fetch_account_netmap(tok).await {
                Ok(nm) => Some(nm),
                Err(_) => match client.fetch_public_netmap().await {
                    Ok(nm) => Some(nm),
                    Err(_) => ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref()),
                },
            }
        } else {
            match client.fetch_public_netmap().await {
                Ok(nm) => Some(nm),
                Err(_) => ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref()),
            }
        };
        if let Some(netmap) = netmap_opt {
            let mut sched = state.scheduler.lock().clone();
            let selected_and_probes = ConsoleNetClient::probe_and_select_nodes(
                &netmap,
                root_vk.as_ref(),
                Some(&cache_path),
                &mut sched,
            )
            .await
            .ok();
            *state.scheduler.lock() = sched;
            let selected_id = selected_and_probes
                .as_ref()
                .map(|(home, _, _)| home.node_id.clone());

            let net_opts = {
                let net = &state.settings.read().network;
                omnidesk_net::P2pNetworkOptions {
                    enable_ipv6: net.enable_ipv6,
                    enable_upnp: net.enable_upnp,
                    vip_relay_ticket: None,
                }
            };
            if let Some((home, backup, _)) = &selected_and_probes
                && let Ok(sock) = omnidesk_net::bind_dual_stack_udp_socket(net_opts.enable_ipv6, 0)
            {
                let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
                let (profile, _) = omnidesk_net::probe_nat_profile_with_options(
                    &sock,
                    home.addr,
                    home.stun_alt_addr(),
                    backup.as_ref().map(|b| b.addr),
                    local_port,
                    net_opts,
                    None,
                )
                .await;
                nat_kind = format!("{:?}", profile.mapping).to_lowercase();
                observed_addr = profile
                    .public_v4
                    .or(profile.public_v6)
                    .or(profile.upnp_mapped_v4)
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
    }

    Ok(NetworkStatusPayload {
        nat_kind,
        observed_addr,
        direct_port: 36588,
        nodes,
    })
}

/// Whether this process's host has completed `RegisterPeer`. The status-bar
/// "ready" label used to ignore this and stay green as soon as the window opened.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostListenStatusPayload {
    pub registered: bool,
    pub signal_server: String,
    pub observed_addr: Option<String>,
}

#[tauri::command]
async fn host_listen_status() -> HostListenStatusPayload {
    match send_daemon_ipc_request(&DaemonIpcRequest::GetStatus).await {
        Ok(DaemonIpcResponse::Status { snapshot }) => {
            let registered =
                snapshot.observed_public_addr.is_some() && snapshot.signal_server != "resolving";
            HostListenStatusPayload {
                registered,
                signal_server: snapshot.signal_server,
                observed_addr: snapshot.observed_public_addr,
            }
        }
        _ => HostListenStatusPayload {
            registered: false,
            signal_server: String::new(),
            observed_addr: None,
        },
    }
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
            let new_console = val
                .get("consoleUrl")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| state.settings.read().network.console_url.clone());
            let new_uid = val
                .get("accountUser")
                .and_then(|u| u.get("id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let new_tok = val
                .get("accountToken")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default()
                .to_owned();
            let new_identity = new_uid.map(|uid| (new_console, uid));

            let plain = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
            let blob = seal_vault_blob(&state.vault_key_phrase, &plain)
                .map_err(|e| format!("failed to encrypt account session: {e}"))?;
            std::fs::write(&path, blob).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }

            // Always update the in-memory live token immediately so background WS/heartbeat
            // picks up silent refreshes without restarting the embedded host runtime.
            *state.live_console_token.write() = new_tok;
            let identity_changed = {
                let mut guard = state.active_account_identity.write();
                let changed = *guard != new_identity;
                *guard = new_identity;
                changed
            };
            if identity_changed {
                state.host_reload_tx.send_modify(|g| *g = g.wrapping_add(1));
            }
            Ok(())
        }
        None => {
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            // Clear cached account NetMap and pair group hash on sign-out so unauthenticated
            // mode strictly returns to global default Standard nodes with no same-account bypass.
            let data_dir = desktop_data_dir();
            let _ = std::fs::remove_file(data_dir.join("netmap.cache.bin"));
            let _ = std::fs::remove_file(data_dir.join("account_group_hash.txt"));
            state.live_console_token.write().clear();
            let identity_changed = {
                let mut guard = state.active_account_identity.write();
                let changed = guard.is_some();
                *guard = None;
                changed
            };
            if identity_changed {
                state.host_reload_tx.send_modify(|g| *g = g.wrapping_add(1));
            }
            Ok(())
        }
    }
}

/// The account the system service should work for: the one signed in here.
fn signed_in_host_account(state: &AppState) -> omnidesk_net::HostAccount {
    let (console_url, _, group_hash, _) = read_persisted_account_session(state);
    let name = std::fs::read(account_session_path())
        .ok()
        .and_then(|blob| open_vault_blob(&state.vault_key_phrase, &blob).ok())
        .and_then(|plain| serde_json::from_slice::<serde_json::Value>(&plain).ok())
        .and_then(|session| {
            let user = session.get("accountUser")?;
            ["displayName", "username"]
                .iter()
                .filter_map(|key| user.get(key)?.as_str())
                .find(|name| !name.trim().is_empty())
                .map(ToOwned::to_owned)
        });
    omnidesk_net::HostAccount {
        console_url,
        account: name.filter(|_| group_hash.is_some()),
        group_hash_hex: group_hash
            .map(|hash| hash.iter().map(|b| format!("{b:02x}")).collect::<String>()),
    }
}

fn settings_file_path() -> Option<std::path::PathBuf> {
    Some(desktop_data_dir().join("settings.json"))
}

#[tauri::command]
async fn save_settings(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    settings: Settings,
) -> Result<Settings, String> {
    let before = state.settings.read().clone();
    host_service::push_settings(&before, &settings).await?;
    *state.settings.write() = settings.clone();
    if let Some(path) = settings_file_path() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&settings) {
            let _ = std::fs::write(path, json);
        }
    }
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

/// Set once at start-up so background tasks can notify windows.
static APP_HANDLE: std::sync::OnceLock<AppHandle> = std::sync::OnceLock::new();

/// Payload of the `session-closed` event.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionClosedEvent {
    retryable: bool,
    session_id: String,
    reason: String,
}

/// Ends a window's content at its title bar instead of running underneath it.
///
/// Tauri's default title bar style sets `FullSizeContentView`. The native video layer then also
/// covers the strip behind the title bar while WebKit lays the page out below it, so the picture
/// sat a title bar's height too high and was stretched (fullscreen, with no title bar, was fine).
#[cfg(target_os = "macos")]
fn end_content_at_title_bar(win: &WebviewWindow) {
    let window = win.clone();
    let queued = win.run_on_main_thread(move || {
        let Ok(ptr) = window.ns_window() else {
            return;
        };
        // SAFETY: `ns_window` returns this live window's `NSWindow`, which `window` keeps alive,
        // and this closure runs on the main thread as AppKit requires.
        let Some(ns_window) = (unsafe { ptr.cast::<objc2_app_kit::NSWindow>().as_ref() }) else {
            return;
        };
        // Changing the style can drop keyboard focus from the web view: put it back.
        let focused = ns_window.firstResponder();
        ns_window.setStyleMask(
            ns_window.styleMask() & !objc2_app_kit::NSWindowStyleMask::FullSizeContentView,
        );
        ns_window.makeFirstResponder(focused.as_deref());
    });
    if let Err(e) = queued {
        tracing::warn!(error = %e, "Could not adjust the session window's title bar");
    }
}

/// The remote screen size of a session, for sizing its window.
async fn session_remote_size(state: &AppState, session_id: &str) -> (u32, u32) {
    let handle = state.sessions.lock().get(session_id).cloned();
    let Some(handle) = handle else {
        return (1280, 720);
    };
    let guard = handle.lock().await;
    match &*guard {
        ActiveRemoteSession::P2p(live) => (live.width, live.height),
        ActiveRemoteSession::Rdp(rdp) => (rdp.width, rdp.height),
        ActiveRemoteSession::Loopback(_) => (1280, 720),
    }
}

/// Moves and sizes a session window to fit `remote` on the monitor it is on (on the
/// controller's monitor when `monitor` is `None`), in physical pixels so a monitor with another
/// DPI than the primary still gets an exact fit.
fn fit_session_window(win: &WebviewWindow, monitor: Option<tauri::Monitor>, remote: (u32, u32)) {
    let Some(m) = monitor else { return };
    let wa = m.work_area();
    let g = session_window_geometry(
        m.scale_factor(),
        (wa.position.x, wa.position.y, wa.size.width, wa.size.height),
        remote,
    );
    // Position first: crossing onto a monitor with another DPI rescales the window, and the
    // exact size set afterwards must win.
    let _ = win.set_position(tauri::PhysicalPosition::new(g.x, g.y));
    let _ = win.set_size(tauri::PhysicalSize::new(g.width, g.height));
}

/// Creates a session window, hidden until its page has drawn, sized for `remote` (a 1920x1080
/// guess when it is not known yet).
fn build_session_window(
    app: &AppHandle,
    label: &str,
    url: String,
    title: &str,
    remote: (u32, u32),
) -> Result<WebviewWindow, String> {
    let win = WebviewWindowBuilder::new(app, label, WebviewUrl::App(url.into()))
        .title(title)
        .inner_size(1280.0, 764.0)
        .min_inner_size(SESSION_MIN_W, SESSION_MIN_H)
        .decorations(true)
        .resizable(true)
        .transparent(true)
        .background_color(tauri::window::Color(0, 0, 0, 0))
        .visible(false)
        .build()
        .map_err(|e| format!("failed to open standalone session window: {e}"))?;

    // Before sizing: the size set below is then the page's own, title bar excluded.
    #[cfg(target_os = "macos")]
    end_content_at_title_bar(&win);

    // The monitor the user is working on, not the primary one.
    fit_session_window(&win, controller_monitor(app), remote);
    reveal_fallback(&win);

    #[cfg(target_os = "windows")]
    if let Ok(hwnd) = win.hwnd() {
        win_dpi_icons::apply_to_hwnd(hwnd);
    }
    Ok(win)
}

#[tauri::command]
async fn open_session_window(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    session_id: String,
    target_id: String,
) -> Result<(), String> {
    // Follow the remote host's native resolution by default (clamped to comfortable desktop bounds).
    let (remote_w, remote_h) = session_remote_size(&state, &session_id).await;
    let label = format!("session-{}", session_id.replace('-', ""));
    let url = format!(
        "index.html?sessionId={session_id}&targetId={}",
        encode_query_component(&target_id)
    );
    let title = format!("OmniDesk — {target_id} ({remote_w}×{remote_h})");
    let win = build_session_window(&app, &label, url, &title, (remote_w, remote_h))?;

    let state_clone = Arc::clone(state.inner());
    let sid_clone = session_id.clone();
    win.on_window_event(move |event| {
        if matches!(event, tauri::WindowEvent::Destroyed) {
            cleanup_session_resources(&state_clone.controller, &sid_clone);
        }
    });
    Ok(())
}

/// Where the connection of a window opened before its session stands.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum ConnectingState {
    Connecting,
    Connected { session_id: String },
    Failed { message: String },
}

/// A session window opened as soon as Connect is clicked, showing the connection under way.
struct ConnectingWindow {
    reconnect_from: Option<String>,
    label: String,
    target_id: String,
    state: ConnectingState,
}

type ConnectingWindows = Arc<Mutex<HashMap<String, ConnectingWindow>>>;

/// Event `connecting-window` tells the window that its connection changed.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectingWindowEvent {
    connecting_id: String,
    state: ConnectingState,
}

/// Opens a session window at once, before the session: it shows the connection under way
/// while the caller connects, then [`attach_session_window`] hands it the session. Before,
/// nothing appeared until the connection was up, which can take seconds. Returns its id.
#[tauri::command]
async fn open_connecting_window(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    target_id: String,
) -> Result<String, String> {
    let id = Uuid::new_v4().simple().to_string();
    // Under `session-*`, so it has the session windows' capability (capabilities/session.json):
    // without it, it could neither hear that it is connected nor close itself.
    let label = format!("session-connect-{id}");
    let url = format!(
        "index.html?connectingId={id}&targetId={}",
        encode_query_component(&target_id)
    );
    let title = format!("OmniDesk — {target_id}");
    let win = build_session_window(&app, &label, url, &title, (0, 0))?;
    state.connecting_windows.lock().insert(
        id.clone(),
        ConnectingWindow {
            reconnect_from: None,
            label,
            target_id,
            state: ConnectingState::Connecting,
        },
    );
    let windows = Arc::clone(&state.connecting_windows);
    let controller = Arc::clone(&state.controller);
    let id_clone = id.clone();
    win.on_window_event(move |event| {
        if matches!(event, tauri::WindowEvent::Destroyed)
            && let Some(closed) = windows.lock().remove(&id_clone)
            && let ConnectingState::Connected { session_id } = closed.state
        {
            cleanup_session_resources(&controller, &session_id);
            controller
                .frontend()
                .session_closed(&session_id, "WINDOW_CLOSED");
        }
    });
    Ok(id)
}

/// Claim a disconnected session once. A stale event must not replace a newer session.
#[tauri::command]
async fn begin_reconnect(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    connecting_id: String,
    session_id: String,
) -> Result<bool, String> {
    let Some(handle) = state.sessions.lock().get(&session_id).cloned() else {
        return Ok(false);
    };
    {
        let guard = handle.lock().await;
        let ActiveRemoteSession::P2p(live) = &*guard else {
            return Ok(false);
        };
        if !live.remote_closed
            || !live
                .end_reason
                .as_deref()
                .is_some_and(omnidesk_core::controller::reconnectable_session_end)
        {
            return Ok(false);
        }
    }
    let label = {
        let mut windows = state.connecting_windows.lock();
        let Some(w) = windows.get_mut(&connecting_id) else {
            return Ok(false);
        };
        if !matches!(&w.state, ConnectingState::Connected { session_id: id } if id == &session_id) {
            return Ok(false);
        }
        w.reconnect_from = Some(session_id.clone());
        w.state = ConnectingState::Connecting;
        w.label.clone()
    };
    cleanup_session_resources(&state.controller, &session_id);
    let _ = app.emit_to(
        &label,
        "connecting-window",
        ConnectingWindowEvent {
            connecting_id,
            state: ConnectingState::Connecting,
        },
    );
    Ok(true)
}

/// Hands a connecting window its session: it shows the session and fits the remote screen.
/// Fails with `WINDOW_CLOSED` when the user closed the window meanwhile; the caller then closes
/// the session nobody is looking at.
#[tauri::command]
async fn attach_session_window(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    connecting_id: String,
    session_id: String,
) -> Result<(), String> {
    const CLOSED: &str = "WINDOW_CLOSED";
    let (label, target_id, previous) = {
        let mut windows = state.connecting_windows.lock();
        let w = windows.get_mut(&connecting_id).ok_or(CLOSED)?;
        // Set first: from here on, closing the window closes the session.
        w.state = ConnectingState::Connected {
            session_id: session_id.clone(),
        };
        (
            w.label.clone(),
            w.target_id.clone(),
            w.reconnect_from.take(),
        )
    };
    let win = app.get_webview_window(&label).ok_or(CLOSED)?;
    let (remote_w, remote_h) = session_remote_size(&state, &session_id).await;
    if !win.is_maximized().unwrap_or(false) && !win.is_fullscreen().unwrap_or(false) {
        fit_session_window(
            &win,
            win.current_monitor().ok().flatten(),
            (remote_w, remote_h),
        );
    }
    let _ = win.set_title(&format!("OmniDesk — {target_id} ({remote_w}×{remote_h})"));
    // Transfer windows keep their queue across a reconnect. Never replay a job here.
    if let Some(old) = previous {
        let _ = app.emit("transfer-session-replaced", (&old, &session_id, &target_id));
    }
    let _ = app.emit_to(
        &label,
        "connecting-window",
        ConnectingWindowEvent {
            connecting_id,
            state: ConnectingState::Connected { session_id },
        },
    );
    Ok(())
}

/// Tells a connecting window its connection failed, with `message` to show; without one it
/// closes, as when the main window asks for a password instead.
#[tauri::command]
async fn fail_session_window(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    connecting_id: String,
    message: Option<String>,
) -> Result<(), String> {
    let label = {
        let mut windows = state.connecting_windows.lock();
        let Some(w) = windows.get_mut(&connecting_id) else {
            return Ok(());
        };
        if let Some(message) = &message {
            w.state = ConnectingState::Failed {
                message: message.clone(),
            };
        }
        w.label.clone()
    };
    let Some(win) = app.get_webview_window(&label) else {
        return Ok(());
    };
    match message {
        None => {
            let _ = win.destroy();
        }
        Some(message) => {
            let _ = app.emit_to(
                &label,
                "connecting-window",
                ConnectingWindowEvent {
                    connecting_id,
                    state: ConnectingState::Failed { message },
                },
            );
        }
    }
    Ok(())
}

/// Where a connecting window's connection stands, for its page to catch up on load: the
/// connection can finish before the page listens.
#[tauri::command]
fn connecting_window_state(
    state: State<'_, Arc<AppState>>,
    connecting_id: String,
) -> Option<ConnectingState> {
    state
        .connecting_windows
        .lock()
        .get(&connecting_id)
        .map(|w| w.state.clone())
}

/// Height of the session toolbar in logical pixels; keep in step with `--hud-h` in app.css.
const SESSION_HUD_H: f64 = 44.0;
const SESSION_MIN_W: f64 = 640.0;
const SESSION_MIN_H: f64 = 420.0;

/// The monitor the controlling user is looking at: the focused OmniDesk window's, else the main
/// window's, else the one under the cursor, else the primary.
fn controller_monitor(app: &AppHandle) -> Option<tauri::Monitor> {
    let windows = app.webview_windows();
    let visible = |w: &&WebviewWindow| w.is_visible().unwrap_or(false);
    let anchor = windows
        .values()
        .filter(visible)
        .find(|w| w.is_focused().unwrap_or(false))
        .or_else(|| windows.get("main").filter(visible));
    if let Some(m) = anchor.and_then(|w| w.current_monitor().ok().flatten()) {
        return Some(m);
    }
    if let Ok(p) = app.cursor_position()
        && let Ok(Some(m)) = app.monitor_from_point(p.x, p.y)
    {
        return Some(m);
    }
    app.primary_monitor().ok().flatten()
}

/// Outer position and inner size, in physical pixels, of a new session window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionWindowGeometry {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

/// Fits the remote screen plus the toolbar into the controller monitor's work area.
///
/// The session view shows remote pixels 1:1 on local device pixels by default, so a remote
/// screen that fits is shown at that size; a larger one is shrunk, keeping its aspect ratio,
/// so the window fills the work area without letterboxing. The window is centred.
fn session_window_geometry(
    scale: f64,
    work_area: (i32, i32, u32, u32),
    remote: (u32, u32),
) -> SessionWindowGeometry {
    let scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let (wx, wy, ww, wh) = work_area;
    let (ww, wh) = (f64::from(ww.max(1)), f64::from(wh.max(1)));
    // The OS title bar and borders are not part of the inner size.
    let frame_w = 16.0 * scale;
    let frame_h = 40.0 * scale;
    let margin = 16.0 * scale;
    let avail_w = (ww - frame_w - 2.0 * margin).max(1.0);
    let avail_h = (wh - frame_h - 2.0 * margin).max(1.0);
    let hud = SESSION_HUD_H * scale;
    let (rw, rh) = if remote.0 >= 320 && remote.1 >= 200 {
        (f64::from(remote.0), f64::from(remote.1))
    } else {
        (1920.0, 1080.0)
    };
    let fit = (avail_w / rw).min((avail_h - hud).max(1.0) / rh).min(1.0);
    let width = (rw * fit).max(SESSION_MIN_W * scale).min(ww).round();
    let height = (rh * fit + hud).max(SESSION_MIN_H * scale).min(wh).round();
    let x = wx + ((ww - width - frame_w).max(0.0) / 2.0).round() as i32;
    let y = wy + ((wh - height - frame_h).max(0.0) / 2.0).round() as i32;
    SessionWindowGeometry {
        x,
        y,
        width: width as u32,
        height: height as u32,
    }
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
async fn open_transfer_window(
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
    let win = WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(url.into()))
        .title(title)
        .inner_size(1120.0, 720.0)
        .min_inner_size(760.0, 500.0)
        .decorations(true)
        .resizable(true)
        .visible(false)
        .build()
        .map_err(|e| format!("failed to open standalone transfer window: {e}"))?;
    reveal_fallback(&win);
    Ok(())
}

#[tauri::command]
async fn open_ssh_window(
    app: AppHandle,
    target: Option<String>,
    command: Option<String>,
    session_id: Option<String>,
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
    if let Some(sid) = session_id.as_deref().filter(|s| !s.trim().is_empty()) {
        url.push_str("&sessionId=");
        url.push_str(&encode_query_component(sid));
    }
    let title = match target.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(t) => format!("OmniDesk SSH 终端 — {t}"),
        None => "OmniDesk SSH 终端".to_owned(),
    };
    let win = WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(url.into()))
        .title(title)
        .inner_size(1000.0, 640.0)
        .min_inner_size(640.0, 420.0)
        .decorations(true)
        .resizable(true)
        .visible(false)
        .build()
        .map_err(|e| format!("failed to open standalone SSH window: {e}"))?;
    reveal_fallback(&win);
    Ok(())
}

#[tauri::command]
async fn open_connection_manager_window(app: AppHandle) -> Result<(), String> {
    if let Some(existing) = app.get_webview_window("cm-monitor") {
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(());
    }
    let win = WebviewWindowBuilder::new(
        &app,
        "cm-monitor",
        WebviewUrl::App("index.html?windowMode=cm".into()),
    )
    .title("OmniDesk — 被控端连接监控")
    .inner_size(980.0, 680.0)
    .min_inner_size(720.0, 500.0)
    .decorations(true)
    .resizable(true)
    .visible(false)
    .build()
    .map_err(|e| format!("failed to open connection manager window: {e}"))?;
    reveal_fallback(&win);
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
    let mut pending_consent = None;
    let mut chats = Vec::new();
    let mut has_permanent_password = false;
    let mut require_2fa = settings.security.require_2fa;

    if let Ok(DaemonIpcResponse::Status { snapshot }) =
        send_daemon_ipc_request(&DaemonIpcRequest::GetStatus).await
    {
        daemon_connected = true;
        pending_consent = snapshot.pending_consent;
        chats = snapshot.chats;
        has_permanent_password = snapshot.has_permanent_password;
        require_2fa = snapshot.require_2fa;
        device_id = snapshot.device_id;
        one_time_code = snapshot.access_code.clone();
        *state.one_time_code.write() = snapshot.access_code;
        settings.security.allow_incoming_control = snapshot.allow_incoming_control;
        settings.security.allow_same_account_direct = snapshot.allow_same_account_direct;
        settings.security.allow_remote_input = snapshot.allow_remote_input;
        settings.security.allow_clipboard_sync = snapshot.allow_clipboard_sync;
        settings.security.features = snapshot.features;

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
                link: c.link,
                link_via: None,
                incoming: true,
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
                rate_bps: 0,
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
        features: settings.security.features,
        controllers,
        transfers,
        ssh_sessions,
        recent_events: state.audit.list_recent(),
        pending_consent,
        has_permanent_password,
        require_2fa,
        chats,
    })
}

/// Sends a chat message typed on this (controlled) computer to a connected controller.
#[tauri::command]
async fn send_controlled_chat(session_id: String, text: String) -> Result<(), String> {
    match send_daemon_ipc_request(&DaemonIpcRequest::SendChat { session_id, text }).await? {
        DaemonIpcResponse::ChatSent => Ok(()),
        DaemonIpcResponse::Error { message } => Err(message),
        _ => Err("unexpected daemon response".to_owned()),
    }
}

#[tauri::command]
async fn respond_incoming_consent(
    request_id: String,
    accepted: bool,
    allow_input: bool,
    allow_clipboard: bool,
    allow_file_transfer: bool,
    allow_terminal: bool,
    allow_tunnel: bool,
) -> Result<bool, String> {
    send_daemon_ipc_request(&DaemonIpcRequest::RespondConsent {
        request_id,
        accepted,
        allow_input,
        allow_clipboard,
        allow_file_transfer,
        allow_terminal,
        allow_tunnel,
    })
    .await
    .map(|_| true)
}

/// Those of `targets` that are no valid destination for port forwarding.
#[tauri::command]
fn invalid_lan_targets(targets: Vec<String>) -> Vec<String> {
    targets
        .into_iter()
        .filter(|target| target.parse::<omnidesk_net::LanTarget>().is_err())
        .collect()
}

#[tauri::command]
async fn set_host_permanent_password(password: Option<String>) -> Result<bool, String> {
    host_service::send_privileged(&DaemonIpcRequest::SetPermanentPassword { password })
        .await
        .map(|_| true)
}

#[tauri::command]
async fn configure_host_totp(secret_b32: Option<String>, enabled: bool) -> Result<bool, String> {
    host_service::send_privileged(&DaemonIpcRequest::ConfigureTotp {
        secret_b32,
        enabled,
    })
    .await
    .map(|_| true)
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
    let removed = state.sessions.lock().contains_key(&session_id);
    let peer = state
        .forget_session(&session_id)
        .map(|m| m.peer_device_id)
        .unwrap_or(session_id);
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
        state.forget_session(sid);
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

/// Files copied in the local file manager (Explorer, Finder), for pasting into a remote session.
#[tauri::command]
async fn read_local_clipboard_files() -> Result<Vec<String>, String> {
    tokio::task::spawn_blocking(|| {
        omnidesk_fs::get_system_clipboard_files()
            .into_iter()
            .map(|p| p.display().to_string())
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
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
            match poll_session_frame_native(&state.controller, &session_id).await {
                Ok(frame) => {
                    if controller.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let w = frame.telemetry.width;
                    let h = frame.telemetry.height;
                    let (pixels, hud) = frame.into_parts(backend_label.clone());
                    let drew = {
                        let mut presenter = controller.presenter.lock();
                        match &pixels {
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
                                if !tiles.is_empty() {
                                    presenter.core.upload_dirty_tiles(w, h, tiles);
                                    presenter.present();
                                    true
                                } else {
                                    false
                                }
                            }
                        }
                    };

                    state.hud_snapshots.lock().insert(session_id.clone(), hud);

                    // Do not double-sleep `budget_ms` on top of network credit pacing + DXGI swapchain:
                    // immediately replenish `RequestFrame` credits when motion frames arrive, and pause
                    // briefly (2 ms) only on 0-byte static desktop keepalives.
                    if drew {
                        tokio::task::yield_now().await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
                Err(err) => {
                    if let Some(reason) = err.strip_prefix("SESSION_CLOSED:") {
                        state.frontend().session_closed(&session_id, reason);
                        break;
                    }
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

    // Request a fresh keyframe so the newly bound renderer fills immediately.
    let session_arc = state.sessions.lock().get(&session_id).cloned();
    if let Some(handle) = session_arc {
        let mut guard = handle.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard {
            live.force_keyframe = true;
        }
    }

    #[cfg(target_os = "windows")]
    let presenter = match WgpuWindowPresenter::attach(&app, window, viewport).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(
                "Windows wgpu DirectComposition attach failed ({e}), falling back to WebGL2"
            );
            return Ok(WgpuAttachInfo {
                active: false,
                backend: "WebGL2 (ANGLE D3D)".to_owned(),
                adapter_name: format!("WebView2 GPU ({e})"),
            });
        }
    };
    #[cfg(not(target_os = "windows"))]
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

#[tauri::command(async)]
fn get_hardware_accel_report() -> omnidesk_media::HardwareAccelReport {
    omnidesk_media::probe_hardware_acceleration_cached()
}

/// `true` when traffic to the public Internet is routed through a local Fake-IP / TUN proxy
/// adapter (Mihomo / Clash / sing-box `198.18.0.0/15`). Such sessions fall back to the TCP relay
/// and cannot punch a direct path unless OmniDesk is given a DIRECT rule.
#[tauri::command]
fn detect_tun_proxy() -> bool {
    ["1.1.1.1:443", "223.5.5.5:443"]
        .iter()
        .filter_map(|a| a.parse::<std::net::SocketAddr>().ok())
        .any(omnidesk_net::is_routed_via_tun_proxy)
}

#[tauri::command]
fn list_audit_events(state: State<'_, Arc<AppState>>) -> Vec<AuditEvent> {
    state.audit.list_recent()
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
fn export_encrypted_vault_blob(
    state: State<'_, Arc<AppState>>,
    passphrase: String,
) -> Result<String, String> {
    if passphrase.len() < 6 {
        return Err("Vault encryption passphrase must be at least 6 characters".into());
    }
    let raw = state.vault.seal_encrypted(&passphrase)?;
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        &raw,
    ))
}

#[tauri::command]
fn import_encrypted_vault_blob(
    state: State<'_, Arc<AppState>>,
    ciphertext_b64: String,
    passphrase: String,
) -> Result<Vec<VaultEntry>, String> {
    let raw = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        ciphertext_b64.trim(),
    )
    .map_err(|e| format!("Invalid vault Base64 payload: {e}"))?;
    let imported = AddressBookVault::unlock_encrypted(&passphrase, &raw)?;
    for (idx, mut entry) in imported.list().into_iter().enumerate() {
        if entry.port == 0 {
            entry.port = match entry.protocol {
                omnidesk_core::VaultProtocol::Ssh => 22,
                omnidesk_core::VaultProtocol::Rdp => 3389,
                omnidesk_core::VaultProtocol::Desk => 36588,
            };
        }
        if entry.id.trim().is_empty() {
            let existing_id = state
                .vault
                .list()
                .into_iter()
                .find(|e| e.protocol == entry.protocol && e.target == entry.target)
                .map(|e| e.id);
            entry.id = existing_id.unwrap_or_else(|| {
                format!("{:?}-{}-{idx}", entry.protocol, entry.target).to_lowercase()
            });
        }
        state.vault.upsert(entry);
    }
    persist_encrypted_vault(&state.vault, &state.vault_key_phrase);
    Ok(state.vault.list())
}

/// Whether these arguments ask for a start without the main window. The Windows session agent
/// does that to show who is connected.
fn starts_in_background(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--background")
}

/// How long a window may stay hidden while its page loads before it is shown anyway.
const REVEAL_FALLBACK: Duration = Duration::from_secs(3);

/// Windows are built hidden and their page shows them once drawn ([`reveal_window`]). Shown at
/// once, a window is white, then the page background before the theme, and only then the
/// theme: in dark mode, a light flash of about half a second. This shows the window anyway if
/// its page never does.
fn reveal_fallback(win: &WebviewWindow) {
    let win = win.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(REVEAL_FALLBACK).await;
        if !win.is_visible().unwrap_or(true) {
            let _ = win.show();
            let _ = win.set_focus();
        }
    });
}

/// Shows the calling window once its page has drawn (see [`reveal_fallback`]). The main window
/// stays hidden when the app was started in the background.
#[tauri::command]
fn reveal_window(window: WebviewWindow) {
    if window.label() == "main" && starts_in_background(&std::env::args().collect::<Vec<_>>()) {
        return;
    }
    if !window.is_visible().unwrap_or(false) {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn create_main_window(app: &AppHandle, settings: &Settings) -> tauri::Result<()> {
    let builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("OmniDesk")
        .inner_size(1200.0, 760.0)
        .min_inner_size(900.0, 600.0)
        .visible(false);

    #[cfg(target_os = "macos")]
    let builder = builder
        .title_bar_style(tauri::TitleBarStyle::Overlay)
        .hidden_title(true);

    #[cfg(not(target_os = "macos"))]
    let builder = builder.decorations(false);

    let builder = material::prepare(builder, settings);
    let win = builder.build()?;
    if !starts_in_background(&std::env::args().collect::<Vec<_>>()) {
        reveal_fallback(&win);
    }
    Ok(())
}

/// Width of the controlled-side connection card; its height follows its content.
const CONTROLLED_CARD_W: f64 = 360.0;
const CONTROLLED_CARD_H: f64 = 150.0;
/// Gap between the card and the screen edges, in logical pixels.
const CONTROLLED_CARD_MARGIN: f64 = 16.0;

/// Opens the always-on-top connection card shown on this computer while it is being
/// controlled, docked to the top-right corner of the primary screen's work area.
fn open_controlled_card(app: &AppHandle) {
    let Ok(win) = WebviewWindowBuilder::new(
        app,
        "cm-banner",
        WebviewUrl::App("index.html?windowMode=banner".into()),
    )
    .title("OmniDesk 远控状态")
    .inner_size(CONTROLLED_CARD_W, CONTROLLED_CARD_H)
    .resizable(false)
    .always_on_top(true)
    .decorations(false)
    .transparent(true)
    .background_color(tauri::window::Color(0, 0, 0, 0))
    .shadow(false)
    .skip_taskbar(true)
    .visible(false)
    .build() else {
        return;
    };
    if let Ok(Some(monitor)) = win.primary_monitor() {
        let area = monitor.work_area();
        let scale = monitor.scale_factor();
        let w = (CONTROLLED_CARD_W * scale).round() as i32;
        let margin = (CONTROLLED_CARD_MARGIN * scale).round() as i32;
        let x = area.position.x + area.size.width as i32 - w - margin;
        let y = area.position.y + margin;
        let _ = win.set_position(tauri::PhysicalPosition::new(x, y));
    }
    let _ = win.show();
}

/// Opens the incoming-connection consent window, hidden until its page has drawn.
fn open_consent_window(app: &AppHandle) {
    let built = WebviewWindowBuilder::new(
        app,
        "cm-consent",
        WebviewUrl::App("index.html?windowMode=consent".into()),
    )
    .title("OmniDesk — 远程连接请求")
    .inner_size(420.0, 330.0)
    .resizable(false)
    .always_on_top(true)
    .decorations(true)
    .visible(false)
    .build();
    if let Ok(win) = built {
        reveal_fallback(&win);
    }
}

/// Watches the local `omnidesk-service` daemon via IPC and enforces anti-silent control
/// compliance (`doc/07 §3.2`): automatically displays an always-on-top `.mini` consent window
/// when manual approval is pending and an always-on-top floating status banner whenever a
/// remote controller is actively connected.
fn spawn_controlled_guard_watcher(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(1500));
        let mut seen_chats = 0usize;
        let mut seen_transfers: HashSet<String> = HashSet::new();
        loop {
            tick.tick().await;
            let Ok(DaemonIpcResponse::Status { snapshot }) =
                send_daemon_ipc_request(&DaemonIpcRequest::GetStatus).await
            else {
                continue;
            };

            if snapshot.pending_consent.is_some() {
                if app.get_webview_window("cm-consent").is_none() {
                    open_consent_window(&app);
                }
            } else if let Some(win) = app.get_webview_window("cm-consent") {
                let _ = win.close();
            }

            // Activity the user should see: incoming chat and running transfers. A card the
            // user hid comes back when either grows.
            let incoming_chats = snapshot.chats.iter().filter(|m| m.incoming).count();
            let running: HashSet<String> = snapshot
                .transfers
                .iter()
                .filter(|t| t.status == "in_progress")
                .map(|t| t.transfer_id.clone())
                .collect();
            let new_activity = incoming_chats > seen_chats
                || running.iter().any(|id| !seen_transfers.contains(id));
            seen_chats = incoming_chats;
            seen_transfers.extend(running);

            if !snapshot.controllers.is_empty() {
                match app.get_webview_window("cm-banner") {
                    None => open_controlled_card(&app),
                    Some(win) if new_activity => {
                        if !win.is_visible().unwrap_or(true) {
                            let _ = win.show();
                        }
                        let _ = win.emit("cc-attention", ());
                    }
                    Some(_) => {}
                }
            } else {
                if let Some(win) = app.get_webview_window("cm-banner") {
                    let _ = win.close();
                }
                seen_chats = 0;
                seen_transfers.clear();
            }
        }
    });
}

/// Sizes the controlled-side card window to its content (`width` x `height`, logical pixels),
/// keeping its right edge where it is: the card is docked top-right, and the minimized pill
/// shrinks toward that corner. One call so the size and position never race each other.
#[tauri::command]
fn fit_controlled_card(window: WebviewWindow, width: f64, height: f64) -> Result<(), String> {
    if !(width >= 1.0 && height >= 1.0) {
        return Err("invalid card size".to_owned());
    }
    let scale = window.scale_factor().map_err(|e| e.to_string())?;
    let pos = window.outer_position().map_err(|e| e.to_string())?;
    let outer = window.outer_size().map_err(|e| e.to_string())?;
    let right = pos.x + outer.width as i32;
    let w = (width * scale).ceil() as u32;
    let h = (height * scale).ceil() as u32;
    window
        .set_size(tauri::PhysicalSize::new(w, h))
        .map_err(|e| e.to_string())?;
    let now = window.outer_size().map_err(|e| e.to_string())?;
    if now.width != w || now.height != h {
        tracing::debug!(
            want_w = w,
            want_h = h,
            got_w = now.width,
            got_h = now.height,
            "card size clamped"
        );
    }
    window
        .set_position(tauri::PhysicalPosition::new(
            right - now.width as i32,
            pos.y,
        ))
        .map_err(|e| e.to_string())
}

/// Brings the controlled-side card back after the user hid it.
#[tauri::command]
fn show_controlled_card(app: AppHandle) {
    match app.get_webview_window("cm-banner") {
        Some(win) => {
            let _ = win.show();
            let _ = win.emit("cc-attention", ());
        }
        None => open_controlled_card(&app),
    }
}

/// Returns once no other host runs on this computer: neither the system service nor a daemon
/// started by hand.
async fn wait_for_other_host_to_end() {
    let mut reported = false;
    while host_service::service_active()
        || send_daemon_ipc_request(&DaemonIpcRequest::GetStatus)
            .await
            .is_ok()
    {
        if !reported {
            tracing::info!("Another OmniDesk host is running; the embedded host stays off");
            reported = true;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn wait_for_service_to_start() {
    while !host_service::service_active() {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn spawn_embedded_host_worker(state: Arc<AppState>) {
    tauri::async_runtime::spawn(async move {
        let data_dir = desktop_data_dir();
        let mut reload_rx = state.host_reload_tx.subscribe();

        wait_for_other_host_to_end().await;
        loop {
            let settings = state.settings.read().clone();
            let (console_url, access_token, group_hash, user_id) =
                read_persisted_account_session(&state);
            *state.active_account_identity.write() = user_id.map(|uid| (console_url.clone(), uid));
            *state.live_console_token.write() = access_token.clone().unwrap_or_default();
            let shared_access_token = access_token
                .as_ref()
                .map(|_| Arc::clone(&state.live_console_token));
            let cfg = omnidesk_service::host_runtime::HostDaemonConfig {
                console_url,
                username: None,
                password: None,
                access_token,
                shared_access_token,
                group_hash,
                access_password: None,
                allow_control: settings.security.allow_incoming_control,
                allow_same_account_direct: settings.security.allow_same_account_direct,
                auto_lock_on_disconnect: settings.security.auto_lock_on_disconnect,
                data_dir: data_dir.clone(),
                agent: None,
            };

            tracing::info!(
                device_id = %state.device_id,
                console = %cfg.console_url,
                signed_in = cfg.access_token.is_some(),
                "Starting embedded unattended P2P host runtime inside desktop app"
            );
            let _ = reload_rx.borrow_and_update();
            let host = omnidesk_service::host_runtime::run_host_daemon_with_reload(
                &cfg,
                reload_rx.clone(),
            );
            let ended = tokio::select! {
                ended = host => ended,
                () = wait_for_service_to_start() => {
                    tracing::info!("The system service takes over as this computer's host");
                    wait_for_other_host_to_end().await;
                    Ok(())
                }
            };
            match ended {
                Ok(()) => {
                    // Brief pause so aborted IPC listener drops cleanly before rebinding.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Embedded host runtime exited; restarting in 5s");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
}

fn percent_encode_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode_query(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Ok(s), true) = (
                std::str::from_utf8(&bytes[i + 1..i + 3]),
                bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit(),
            )
            && let Ok(val) = u8::from_str_radix(s, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_auth_callback_params(request_line: &str) -> Option<(String, String)> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    if !method.eq_ignore_ascii_case("GET") {
        return None;
    }
    let path_and_query = parts.next()?;
    let (path, query) = path_and_query.split_once('?')?;
    if path != "/callback" {
        return None;
    }
    let mut code = None;
    let mut state = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "code" => code = Some(percent_decode_query(v)),
                "state" => state = Some(percent_decode_query(v)),
                _ => {}
            }
        }
    }
    match (code, state) {
        (Some(c), Some(s)) if !c.is_empty() && !s.is_empty() => Some((c, s)),
        _ => None,
    }
}

#[tauri::command]
async fn open_logs_dir(app: AppHandle) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt as _;
    let dir = logs_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    app.opener()
        .open_path(dir.to_string_lossy(), None::<&str>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_external_url(app: AppHandle, url: String) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt as _;
    let clean = url.trim();
    if !(clean.starts_with("https://") || clean.starts_with("http://")) {
        return Err("Only http:// or https:// URLs are permitted".into());
    }
    app.opener()
        .open_url(clean, None::<&str>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn begin_browser_auth(
    app: AppHandle,
    console_url: String,
    state: String,
    device_name: String,
) -> Result<String, String> {
    use tauri::Emitter as _;
    use tauri_plugin_opener::OpenerExt as _;

    let base = console_url.trim().trim_end_matches('/').to_owned();
    if !(base.starts_with("https://") || base.starts_with("http://")) {
        return Err("Invalid console URL".into());
    }
    let expected_state = state.trim().to_owned();
    if !(8..=128).contains(&expected_state.len())
        || !expected_state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid browser auth state".into());
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed to bind local auth callback listener: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let encoded_device = percent_encode_query(device_name.trim());
    let auth_url = format!(
        "{base}/?desktop_auth=1&state={expected_state}&device={encoded_device}&callback_port={port}"
    );

    let app_clone = app.clone();
    let console_home = base.clone();
    tauri::async_runtime::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(600);
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            let accept_res = tokio::time::timeout(remaining, listener.accept()).await;
            let Ok(Ok((mut stream, _))) = accept_res else {
                break;
            };
            let mut buf = [0u8; 4096];
            let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await
            else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or_default();

            if first_line.starts_with("OPTIONS ") {
                let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Private-Network: true\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                continue;
            }

            if let Some((code, cb_state)) = extract_auth_callback_params(first_line)
                && cb_state == expected_state
            {
                let html = format!(
                    "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/><title>OmniDesk 登录成功</title><style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0f172a;color:#f8fafc}}.card{{max-width:420px;padding:32px;border-radius:16px;background:#1e293b;border:1px solid rgba(148,163,184,.2);text-align:center;box-shadow:0 20px 50px rgba(0,0,0,.4)}}.ok{{width:52px;height:52px;margin:0 auto 16px;border-radius:50%;background:rgba(34,197,94,.16);color:#4ade80;display:flex;align-items:center;justify-content:center;font-size:26px}}h1{{margin:0 0 8px;font-size:20px}}p{{margin:0 0 20px;color:#94a3b8;font-size:14px;line-height:1.6}}a{{display:inline-block;padding:10px 18px;border-radius:10px;background:#3b82f6;color:#fff;text-decoration:none;font-size:14px;font-weight:600}}</style></head><body><div class=\"card\"><div class=\"ok\">&#10003;</div><h1>OmniDesk 桌面端已自动登录</h1><p>登录状态已安全回传至 OmniDesk 客户端，您可以直接返回客户端并关闭此页面。</p><a href=\"{console_home}/\">前往 Web 控制台</a></div><script>setTimeout(function(){{window.close();}},1800);</script></body></html>"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;

                if let Some(win) = app_clone.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
                let deep = format!(
                    "omnidesk://auth?code={}&state={}",
                    percent_encode_query(&code),
                    percent_encode_query(&cb_state)
                );
                let _ = app_clone.emit("omnidesk-deep-link", deep);
                break;
            }

            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    app.opener()
        .open_url(&auth_url, None::<&str>)
        .map_err(|e| format!("Failed to open browser: {e}"))?;
    Ok(auth_url)
}

#[cfg(target_os = "windows")]
mod win_dpi_icons {
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::sync::OnceLock;
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateIconFromResourceEx, GetSystemMetrics, ICON_BIG, ICON_SMALL, LR_DEFAULTCOLOR,
        SM_CXICON, SM_CXSMICON, SendMessageW, WM_SETICON,
    };

    const EMBEDDED_WIN_ICO: &[u8] = include_bytes!("../icons/icon.ico");

    /// Selects the exact (or nearest larger) pre-supersampled PNG frame from `icon.ico`
    /// (`[256, 128, 96, 64, 48, 40, 32, 24, 20, 16]`) so Windows never stretches a 16x16 icon
    /// or crudely downscales 256x256 via GDI nearest-neighbor.
    fn select_ico_png_frame(target_px: u32) -> Option<(u32, &'static [u8])> {
        if EMBEDDED_WIN_ICO.len() < 6 {
            return None;
        }
        let count = u16::from_le_bytes([EMBEDDED_WIN_ICO[4], EMBEDDED_WIN_ICO[5]]) as usize;
        if EMBEDDED_WIN_ICO.len() < 6 + count * 16 {
            return None;
        }
        let mut best_ge: Option<(u32, &'static [u8])> = None;
        let mut largest: Option<(u32, &'static [u8])> = None;

        for i in 0..count {
            let off = 6 + i * 16;
            let w = match EMBEDDED_WIN_ICO[off] {
                0 => 256u32,
                b => u32::from(b),
            };
            let len = u32::from_le_bytes([
                EMBEDDED_WIN_ICO[off + 8],
                EMBEDDED_WIN_ICO[off + 9],
                EMBEDDED_WIN_ICO[off + 10],
                EMBEDDED_WIN_ICO[off + 11],
            ]) as usize;
            let data_off = u32::from_le_bytes([
                EMBEDDED_WIN_ICO[off + 12],
                EMBEDDED_WIN_ICO[off + 13],
                EMBEDDED_WIN_ICO[off + 14],
                EMBEDDED_WIN_ICO[off + 15],
            ]) as usize;
            let Some(slice) = EMBEDDED_WIN_ICO.get(data_off..data_off.saturating_add(len)) else {
                continue;
            };
            if largest.is_none_or(|(lw, _)| w > lw) {
                largest = Some((w, slice));
            }
            if w >= target_px && best_ge.is_none_or(|(bw, _)| w < bw) {
                best_ge = Some((w, slice));
            }
        }
        best_ge.or(largest)
    }

    fn cached_hicon_for_size(target_px: i32) -> Option<isize> {
        static CACHE: OnceLock<Mutex<HashMap<i32, isize>>> = OnceLock::new();
        let px = target_px.clamp(16, 256);
        let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(&h) = map.lock().get(&px) {
            return Some(h);
        }
        let (_, png_bytes) = select_ico_png_frame(px as u32)?;
        let hicon = unsafe {
            CreateIconFromResourceEx(png_bytes, true, 0x0003_0000, px, px, LR_DEFAULTCOLOR).ok()?
        };
        if hicon.is_invalid() {
            return None;
        }
        let raw = hicon.0 as isize;
        map.lock().insert(px, raw);
        Some(raw)
    }

    pub fn apply_to_hwnd(hwnd: HWND) {
        if hwnd.0.is_null() {
            return;
        }
        let dpi = unsafe {
            let d = GetDpiForWindow(hwnd);
            if d == 0 { 96 } else { d }
        };
        let cx_sm = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, dpi) }.clamp(16, 256);
        let cx_big = unsafe { GetSystemMetricsForDpi(SM_CXICON, dpi) }.clamp(32, 256);
        if let Some(h_sm) = cached_hicon_for_size(cx_sm) {
            unsafe {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_SMALL as usize)),
                    Some(LPARAM(h_sm)),
                );
            }
        }
        if let Some(h_big) = cached_hicon_for_size(cx_big) {
            unsafe {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_BIG as usize)),
                    Some(LPARAM(h_big)),
                );
            }
        }
    }

    pub fn load_dpi_tray_icon() -> Option<tauri::image::Image<'static>> {
        let cx_sm = unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 256) as u32;
        let (_, png_bytes) = select_ico_png_frame(cx_sm)?;
        let decoded =
            image::load_from_memory_with_format(png_bytes, image::ImageFormat::Png).ok()?;
        let rgba = if decoded.width() == cx_sm && decoded.height() == cx_sm {
            decoded.into_rgba8()
        } else {
            decoded
                .resize_exact(cx_sm, cx_sm, image::imageops::FilterType::Lanczos3)
                .into_rgba8()
        };
        let (w, h) = (rgba.width(), rgba.height());
        Some(tauri::image::Image::new_owned(rgba.into_raw(), w, h))
    }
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
    #[cfg(target_os = "windows")]
    if let Some(tray_icon) = win_dpi_icons::load_dpi_tray_icon() {
        builder = builder.icon(tray_icon);
    } else if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    // macOS menu bar icons are template images: a black shape that macOS tints for light and dark
    // menu bars and for the pressed state, where the full-colour app icon stood out.
    #[cfg(target_os = "macos")]
    {
        builder = builder
            .icon(tauri::image::Image::from_bytes(include_bytes!(
                "../icons/tray-template.png"
            ))?)
            .icon_as_template(true);
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

pub fn run() {
    omnidesk_service::logging::init(&logs_dir(), "omnidesk");
    omnidesk_net::enable_high_resolution_timer();
    // Probing the GPU runs trial encodes; have the answer ready before the first session.
    std::thread::spawn(omnidesk_media::probe_hardware_acceleration_cached);
    let state = Arc::new(AppState::new());
    let initial_settings = state.settings.read().clone();
    let setup_state = Arc::clone(&state);
    let close_state = Arc::clone(&state);

    tauri::Builder::default()
        .manage(state)
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            use tauri::Emitter as _;
            if starts_in_background(&args) {
                return;
            }
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
            for arg in args {
                if arg.starts_with("omnidesk://") {
                    let _ = app.emit("omnidesk-deep-link", arg);
                }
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
        .plugin(
            // Without visibility: a background start must not bring the main window back.
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(StateFlags::all() - StateFlags::VISIBLE)
                .build(),
        )
        .plugin(tauri_plugin_notification::init())
        .on_page_load(|webview, payload| {
            #[cfg(target_os = "windows")]
            if matches!(payload.event(), tauri::webview::PageLoadEvent::Started)
                && let Ok(hwnd) = webview.window().hwnd()
            {
                win_dpi_icons::apply_to_hwnd(hwnd);
            }
            #[cfg(not(target_os = "windows"))]
            let _ = (webview, payload);
        })
        .on_window_event(move |window, event| {
            #[cfg(target_os = "windows")]
            if matches!(event, WindowEvent::ScaleFactorChanged { .. })
                && let Ok(hwnd) = window.hwnd()
            {
                win_dpi_icons::apply_to_hwnd(hwnd);
            }
            if window.label() == "main"
                && let WindowEvent::CloseRequested { api, .. } = event
                && close_state.settings.read().close_to_tray
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(move |app| {
            let _ = APP_HANDLE.set(app.handle().clone());
            create_main_window(app.handle(), &initial_settings)?;
            #[cfg(target_os = "windows")]
            if let Some(main_win) = app.get_webview_window("main")
                && let Ok(hwnd) = main_win.hwnd()
            {
                win_dpi_icons::apply_to_hwnd(hwnd);
            }
            let _ = setup_tray_icon(app.handle());
            spawn_embedded_host_worker(setup_state);
            spawn_controlled_guard_watcher(app.handle().clone());
            {
                use tauri::Emitter as _;
                use tauri_plugin_deep_link::DeepLinkExt as _;
                let dl_handle = app.handle().clone();
                app.deep_link().on_open_url(move |event| {
                    for url in event.urls() {
                        let raw = url.as_str().to_owned();
                        if let Some(win) = dl_handle.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                        let _ = dl_handle.emit("omnidesk-deep-link", raw);
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            detect_tun_proxy,
            save_settings,
            invalid_lan_targets,
            host_service::host_service_status,
            host_service::enable_host_service,
            host_service::disable_host_service,
            host_service::bind_host_service,
            host_service::host_capture_access,
            host_service::request_host_capture_access,
            host_service::open_permission_settings,
            host_service::restart_host,
            rotate_one_time_code,
            get_network_status,
            host_listen_status,
            load_account_session,
            save_account_session,
            begin_browser_auth,
            open_external_url,
            open_logs_dir,
            session_commands::open_remote_session,
            open_session_window,
            open_connecting_window,
            begin_reconnect,
            attach_session_window,
            fail_session_window,
            connecting_window_state,
            set_window_fullscreen,
            open_transfer_window,
            open_ssh_window,
            open_connection_manager_window,
            get_controlled_monitor_snapshot,
            show_controlled_card,
            fit_controlled_card,
            reveal_window,
            read_local_clipboard_files,
            session_commands::send_session_clipboard_files,
            respond_incoming_consent,
            set_host_permanent_password,
            configure_host_totp,
            session_commands::send_session_whiteboard_stroke,
            session_commands::start_session_recording,
            session_commands::stop_session_recording,
            disconnect_controlled_peer,
            disconnect_all_controlled_peers,
            session_commands::set_session_resolution,
            session_commands::request_session_keyframe,
            session_commands::send_session_clipboard,
            session_commands::sync_session_clipboard,
            session_commands::select_windows_session,
            attach_session_wgpu,
            set_session_viewport,
            detach_session_wgpu,
            session_commands::get_session_hud_snapshot,
            session_commands::get_session_link,
            send_controlled_chat,
            capture_session_screenshot_png,
            session_commands::poll_session_frame_binary,
            session_commands::configure_session_media,
            get_hardware_accel_report,
            session_commands::get_session_codec_options,
            session_commands::set_session_quality,
            session_commands::set_session_audio_muted,
            session_commands::select_session_display,
            session_commands::send_session_pointer,
            session_commands::send_session_button,
            session_commands::send_session_wheel,
            session_commands::send_session_key,
            session_commands::set_session_privacy,
            session_commands::close_remote_session,
            session_commands::list_lan_peers,
            session_commands::send_wake_on_lan,
            list_audit_events,
            session_commands::send_session_chat,
            list_vault_entries,
            upsert_vault_entry,
            delete_vault_entry,
            export_encrypted_vault_blob,
            import_encrypted_vault_blob,
            session_commands::open_pty_session,
            session_commands::open_remote_pty_session,
            session_commands::open_ssh_session,
            session_commands::write_pty_input,
            session_commands::read_pty_output,
            session_commands::resize_pty_session,
            session_commands::close_pty_session,
            session_commands::list_directory_entries,
            session_commands::browse_local_directory,
            session_commands::list_remote_directory,
            session_commands::send_file_to_remote,
            session_commands::pull_file_from_remote,
            session_commands::cancel_file_transfer,
            session_commands::open_p2p_tcp_tunnel,
            session_commands::launch_rdp_session,
            session_commands::transfer_speed,
        ])
        .run(tauri::generate_context!())
        .expect("error while running OmniDesk desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_window_shrinks_large_remote_to_work_area_keeping_aspect() {
        // 4K host viewed from a 1080p laptop at 100 % with a 48 px taskbar.
        let g = session_window_geometry(1.0, (0, 0, 1920, 1032), (3840, 2160));
        assert!(g.width <= 1920 && g.height <= 1032, "{g:?}");
        let content_h = f64::from(g.height) - SESSION_HUD_H;
        let aspect = f64::from(g.width) / content_h;
        assert!((aspect - 16.0 / 9.0).abs() < 0.01, "{g:?}");
        assert!(g.x >= 0 && g.y >= 0);
    }

    #[test]
    fn session_window_keeps_small_remote_at_native_pixels() {
        let g = session_window_geometry(1.0, (0, 0, 2560, 1400), (1280, 720));
        assert_eq!((g.width, g.height), (1280, 720 + SESSION_HUD_H as u32));
    }

    #[test]
    fn session_window_follows_secondary_monitor_and_its_scale() {
        // Second monitor to the right of the primary, 150 % scaling.
        let g = session_window_geometry(1.5, (1920, 0, 2560, 1380), (1920, 1080));
        assert!(g.x >= 1920, "{g:?}");
        assert_eq!(g.width, 1920);
        assert_eq!(g.height, 1080 + (SESSION_HUD_H * 1.5) as u32);
    }

    #[test]
    fn session_window_respects_minimum_size() {
        let g = session_window_geometry(1.0, (0, 0, 1920, 1040), (320, 200));
        assert_eq!((g.width, g.height), (640, 420));
    }

    #[test]
    fn app_state_initializes_valid_nine_digit_id_and_vault() {
        let st = AppState::new();
        assert_eq!(st.device_id.len(), 9);
        assert_eq!(st.one_time_code.read().len(), 6);
        assert!(st.lan_peers.read().is_empty());
        assert!(st.vault.list().is_empty());
    }
}
