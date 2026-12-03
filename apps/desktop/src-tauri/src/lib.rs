pub mod material;
pub mod settings;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use directories::{ProjectDirs, UserDirs};
use ed25519_dalek::SigningKey;
use omnidesk_core::lan_discovery::DEFAULT_LAN_DISCOVERY_PORT;
use omnidesk_core::{
    AddressBookVault, AuditEvent, AuditKind, AuditLogRing, ChatMessage, ClientConnectConfig,
    DEFAULT_SESSION_PORT, HostAccessPolicy, HostRuntimeDeps, HostSessionServer, LanDiscoveryNode,
    LanPeerRecord, RemoteClientSession, SessionTelemetry, VaultEntry, derive_device_id,
    parse_mac_address, send_wol_magic_packet,
};
use omnidesk_crypto::{generate_one_time_code, open_vault_blob, seal_vault_blob};
use omnidesk_fs::{
    DirectoryEntryInfo, PacerMode, PacerSnapshot, PacerTelemetryInput, ScavengerPacer,
    list_local_directory,
};
use omnidesk_input::{KeyboardMode, build_key_message};
use omnidesk_net::{probe_stun_node, register_peer_authenticated, resolve_peer_candidates};
use omnidesk_privacy::PrivacyManager;
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, MouseButtonWire, NatMappingKind, NatProfile,
    SessionMessage,
};
use omnidesk_rdp::{RdpSessionProfile, RdpTransportMode, generate_rdp_launch_config};
use omnidesk_ssh::PersistentPtyManager;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use settings::Settings;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};
use tracing::{info, warn};
use uuid::Uuid;

struct ActiveClientSession {
    client: Arc<RemoteClientSession>,
    keyboard_mode: KeyboardMode,
    chroma: ChromaSubsampling,
    codec: CodecFormat,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignalNodeProbeItem {
    pub node_id: String,
    pub region: String,
    pub rtt_ms: u32,
    pub jitter_ms: f32,
    pub loss_ratio: f32,
    pub available_mbps: u32,
    pub active_users: u32,
    pub max_users: u32,
    pub selected: bool,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStatusPayload {
    pub nat_kind: String,
    pub observed_addr: Option<String>,
    pub direct_port: u16,
    pub nodes: Vec<SignalNodeProbeItem>,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub identity_sk: SigningKey,
    pub device_id: String,
    vault_passphrase: String,
    pub one_time_code: Arc<RwLock<String>>,
    pub host_policy: Arc<RwLock<HostAccessPolicy>>,
    pub host_listen_port: AtomicU16,
    host_server: Mutex<Option<HostSessionServer>>,
    lan_node: RwLock<Option<Arc<LanDiscoveryNode>>>,
    pub network_status: RwLock<NetworkStatusPayload>,
    pub settings: RwLock<Settings>,
    client_sessions: Mutex<HashMap<String, ActiveClientSession>>,
    trusted_tokens: RwLock<HashMap<String, Vec<u8>>>,
    pub privacy: Arc<PrivacyManager>,
    pub audit: Arc<AuditLogRing>,
    pub session_chats: Mutex<HashMap<String, Vec<ChatMessage>>>,
    pub host_chat_inbox: Arc<Mutex<Vec<ChatMessage>>>,
    pub vault: AddressBookVault,
    pub pty_manager: PersistentPtyManager,
    pub pacer: Mutex<ScavengerPacer>,
}

fn now_epoch_ms() -> u64 {
    u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0)
}

fn default_app_data_dir() -> PathBuf {
    ProjectDirs::from("app", "omnidesk", "OmniDesk")
        .map(|p| p.data_local_dir().to_path_buf())
        .unwrap_or_else(|| std::env::temp_dir().join("omnidesk-desktop-data"))
}

fn load_or_create_identity(path: &Path) -> SigningKey {
    if let Ok(bytes) = fs::read(path)
        && bytes.len() == 32
    {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        return SigningKey::from_bytes(&seed);
    }
    let sk = SigningKey::generate(&mut OsRng);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(path, sk.to_bytes());
    sk
}

fn load_or_create_vault_passphrase(path: &Path) -> String {
    if let Ok(text) = fs::read_to_string(path) {
        let trimmed = text.trim();
        if trimmed.len() >= 32 {
            return trimmed.to_owned();
        }
    }
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let hex_key = hex::encode(entropy);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(path, &hex_key);
    hex_key
}

fn collect_lan_socket_addrs(port: u16, include_ipv6: bool) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            let ip = iface.ip();
            if ip.is_ipv6() && !include_ipv6 {
                continue;
            }
            out.push(SocketAddr::new(ip, port));
        }
    }
    out
}

fn detect_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "omnidesk-host".to_owned())
}

impl AppState {
    pub fn new() -> Self {
        Self::with_data_dir(default_app_data_dir(), true)
    }

    pub fn with_data_dir(data_dir: PathBuf, live_os_privacy: bool) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let identity_sk = load_or_create_identity(&data_dir.join("identity.key"));
        let device_id = derive_device_id(identity_sk.verifying_key().as_bytes());
        let vault_passphrase = load_or_create_vault_passphrase(&data_dir.join("vault.key"));

        let settings_path = data_dir.join("settings.toml");
        let settings = Settings::load_from_disk(&settings_path);
        if !settings_path.exists() {
            let _ = settings.save_to_disk(&settings_path);
        }

        let vault_path = data_dir.join("vault.enc");
        let vault = if let Ok(enc) = fs::read(&vault_path) {
            AddressBookVault::unlock_encrypted(&vault_passphrase, &enc)
                .unwrap_or_else(|_| AddressBookVault::new(Vec::new()))
        } else {
            AddressBookVault::new(Vec::new())
        };

        let tokens_path = data_dir.join("trusted_tokens.enc");
        let trusted_tokens: HashMap<String, Vec<u8>> = if let Ok(enc) = fs::read(&tokens_path)
            && let Ok(plain) = open_vault_blob(&vault_passphrase, &enc)
        {
            serde_json::from_slice(&plain).unwrap_or_default()
        } else {
            HashMap::new()
        };

        let audit_path = data_dir.join("audit.jsonl");
        let audit = if let Ok(jsonl) = fs::read_to_string(&audit_path) {
            Arc::new(AuditLogRing::load_jsonl(256, &jsonl))
        } else {
            let ring = Arc::new(AuditLogRing::new(256));
            ring.record(
                now_epoch_ms(),
                AuditKind::SessionAccepted,
                &device_id,
                "OmniDesk host runtime initialized",
            );
            let _ = fs::write(&audit_path, ring.export_jsonl());
            ring
        };

        let code = generate_one_time_code();
        let one_time_code = Arc::new(RwLock::new(code.clone()));

        let download_dir = UserDirs::new()
            .and_then(|u| u.download_dir().map(Path::to_path_buf))
            .unwrap_or_else(|| data_dir.join("Downloads"));
        let _ = fs::create_dir_all(&download_dir);

        let host_policy = Arc::new(RwLock::new(HostAccessPolicy {
            one_time_code: code,
            permanent_password: None,
            require_2fa: settings.security.require_2fa,
            totp_secret: None,
            allow_remote_input: settings.security.allow_remote_input,
            allow_clipboard_sync: settings.security.allow_clipboard_sync,
            allow_file_transfer: settings.security.allow_file_transfer,
            server_issued_cert: None,
            download_dir,
        }));

        let privacy = if live_os_privacy {
            Arc::new(PrivacyManager::with_system_adapter())
        } else {
            Arc::new(PrivacyManager::new(
                Box::new(omnidesk_privacy::SystemPrivacyAdapter::new()),
                5_000,
            ))
        };

        let initial_nodes = settings
            .network
            .bootstrap_servers
            .iter()
            .enumerate()
            .map(|(idx, srv)| SignalNodeProbeItem {
                node_id: srv.clone(),
                region: srv.clone(),
                rtt_ms: 0,
                jitter_ms: 0.0,
                loss_ratio: 0.0,
                available_mbps: 0,
                active_users: 0,
                max_users: 1000,
                selected: idx == 0,
                online: false,
            })
            .collect();

        Self {
            data_dir,
            identity_sk,
            device_id,
            vault_passphrase,
            one_time_code,
            host_policy,
            host_listen_port: AtomicU16::new(DEFAULT_SESSION_PORT),
            host_server: Mutex::new(None),
            lan_node: RwLock::new(None),
            network_status: RwLock::new(NetworkStatusPayload {
                nat_kind: "lan_ready".to_owned(),
                observed_addr: None,
                direct_port: DEFAULT_SESSION_PORT,
                nodes: initial_nodes,
            }),
            settings: RwLock::new(settings),
            client_sessions: Mutex::new(HashMap::new()),
            trusted_tokens: RwLock::new(trusted_tokens),
            privacy,
            audit,
            session_chats: Mutex::new(HashMap::new()),
            host_chat_inbox: Arc::new(Mutex::new(Vec::new())),
            vault,
            pty_manager: PersistentPtyManager::new(),
            pacer: Mutex::new(ScavengerPacer::new(
                PacerMode::AutoScavenger,
                12_000,
                120_000,
            )),
        }
    }

    pub fn settings_path(&self) -> PathBuf {
        self.data_dir.join("settings.toml")
    }

    pub fn persist_vault(&self) {
        if let Ok(blob) = self.vault.seal_encrypted(&self.vault_passphrase) {
            let _ = fs::write(self.data_dir.join("vault.enc"), blob);
        }
    }

    pub fn persist_trusted_tokens(&self) {
        if let Ok(json) = serde_json::to_vec(&*self.trusted_tokens.read())
            && let Ok(blob) = seal_vault_blob(&self.vault_passphrase, &json)
        {
            let _ = fs::write(self.data_dir.join("trusted_tokens.enc"), blob);
        }
    }

    pub fn persist_audit(&self) {
        let _ = fs::write(self.data_dir.join("audit.jsonl"), self.audit.export_jsonl());
    }

    pub fn record_audit(&self, kind: AuditKind, peer_id: &str, summary: impl Into<String>) {
        self.audit.record(now_epoch_ms(), kind, peer_id, summary);
        self.persist_audit();
    }

    pub fn save_account_session_value(
        &self,
        value: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        let path = self.data_dir.join("account.enc");
        match value {
            None => {
                if path.exists() {
                    let _ = fs::remove_file(path);
                }
                Ok(())
            }
            Some(v) => {
                let raw = serde_json::to_vec(v).map_err(|e| e.to_string())?;
                let sealed =
                    seal_vault_blob(&self.vault_passphrase, &raw).map_err(|e| e.to_string())?;
                fs::write(path, sealed).map_err(|e| e.to_string())
            }
        }
    }

    pub fn load_account_session_value(&self) -> Option<serde_json::Value> {
        let enc = fs::read(self.data_dir.join("account.enc")).ok()?;
        let plain = open_vault_blob(&self.vault_passphrase, &enc).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    pub fn host_port(&self) -> u16 {
        self.host_listen_port.load(Ordering::Relaxed)
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

fn start_background_services(state: Arc<AppState>) {
    // 1. Start E2EE TCP HostSessionServer + LAN Discovery Node
    let state_host = state.clone();
    tauri::async_runtime::spawn(async move {
        let state_for_audit = state_host.clone();
        let state_for_close = state_host.clone();

        let mut deps = HostRuntimeDeps::with_system_io(
            state_host.identity_sk.clone(),
            state_host.host_policy.clone(),
            state_host.audit.clone(),
            state_host.privacy.clone(),
        );
        deps.host_chat_log = state_host.host_chat_inbox.clone();
        deps.on_audit_persisted = Some(Arc::new(move || {
            state_for_audit.persist_audit();
        }));
        deps.on_session_closed = Some(Arc::new(move || {
            let next = generate_one_time_code();
            *state_for_close.one_time_code.write() = next.clone();
            state_for_close.host_policy.write().one_time_code = next;
        }));

        let preferred: SocketAddr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_SESSION_PORT);
        let fallback: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let server_res = match HostSessionServer::bind(preferred, deps.clone()).await {
            Ok(srv) => Ok(srv),
            Err(_) => HostSessionServer::bind(fallback, deps).await,
        };

        let bound_port = match server_res {
            Ok(srv) => {
                let port = srv.local_addr().port();
                state_host.host_listen_port.store(port, Ordering::Relaxed);
                state_host.network_status.write().direct_port = port;
                *state_host.host_server.lock() = Some(srv);
                info!(port, "HostSessionServer listening for E2EE connections");
                port
            }
            Err(err) => {
                warn!(error = %err, "Failed to bind HostSessionServer");
                DEFAULT_SESSION_PORT
            }
        };

        // Start authenticated LAN UDP discovery
        let lan_pref = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            DEFAULT_LAN_DISCOVERY_PORT,
        );
        let lan_fb = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let hostname = detect_hostname();
        let platform = current_platform_tag().to_owned();
        let node_res = match LanDiscoveryNode::bind_authenticated(
            lan_pref,
            state_host.identity_sk.clone(),
            hostname.clone(),
            platform.clone(),
            bound_port,
            None,
        )
        .await
        {
            Ok(n) => Ok(n),
            Err(_) => {
                LanDiscoveryNode::bind_authenticated(
                    lan_fb,
                    state_host.identity_sk.clone(),
                    hostname,
                    platform,
                    bound_port,
                    None,
                )
                .await
            }
        };

        if let Ok(node) = node_res {
            let arc_node = Arc::new(node);
            *state_host.lan_node.write() = Some(arc_node.clone());

            let rx_node = arc_node.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    let _ = rx_node.recv_once(now_epoch_ms()).await;
                }
            });

            let tx_node = arc_node;
            tauri::async_runtime::spawn(async move {
                let bcast =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), DEFAULT_LAN_DISCOVERY_PORT);
                let mut ticker = tokio::time::interval(Duration::from_secs(4));
                loop {
                    ticker.tick().await;
                    let now = now_epoch_ms();
                    let _ = tx_node.announce_to(bcast, now).await;
                    tx_node.prune_stale(20_000, now);
                }
            });
        }
    });

    // 2. Periodic STUN RTT probe + authenticated RegisterPeer keepalive
    let state_net = state.clone();
    tauri::async_runtime::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        loop {
            ticker.tick().await;
            probe_and_register_signaling(&state_net).await;
        }
    });

    // 3. Periodic Privacy Curtain Watchdog (1s)
    let state_priv = state;
    tauri::async_runtime::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            state_priv.privacy.poll_watchdog(now_epoch_ms());
        }
    });
}

async fn probe_and_register_signaling(state: &AppState) {
    let net_cfg = state.settings.read().network.clone();
    let lan_addrs = collect_lan_socket_addrs(state.host_port(), net_cfg.enable_ipv6);
    let mut probed_items = Vec::new();
    let mut best_idx: Option<usize> = None;
    let mut best_rtt = f64::MAX;
    let mut observed: Option<SocketAddr> = None;

    for raw_srv in &net_cfg.bootstrap_servers {
        let resolved = tokio::net::lookup_host(raw_srv.as_str())
            .await
            .ok()
            .and_then(|mut it| it.next());
        let Some(addr) = resolved else {
            probed_items.push(SignalNodeProbeItem {
                node_id: raw_srv.clone(),
                region: raw_srv.clone(),
                rtt_ms: 0,
                jitter_ms: 0.0,
                loss_ratio: 1.0,
                available_mbps: 0,
                active_users: 0,
                max_users: 1000,
                selected: false,
                online: false,
            });
            continue;
        };

        match probe_stun_node(addr, Duration::from_millis(1200)).await {
            Ok(res) => {
                if res.rtt_ms < best_rtt {
                    best_rtt = res.rtt_ms;
                    best_idx = Some(probed_items.len());
                    observed = Some(res.observed_addr);
                }
                let free_bps = res
                    .telemetry
                    .max_bandwidth_bps
                    .saturating_sub(res.telemetry.used_bandwidth_bps);
                let avail_mbps = if res.telemetry.max_bandwidth_bps > 0 {
                    (free_bps / 1_000_000) as u32
                } else {
                    1000
                };
                probed_items.push(SignalNodeProbeItem {
                    node_id: raw_srv.clone(),
                    region: addr.ip().to_string(),
                    rtt_ms: res.rtt_ms.round().max(1.0) as u32,
                    jitter_ms: (res.rtt_ms * 0.08) as f32,
                    loss_ratio: res.telemetry.server_egress_loss,
                    available_mbps: avail_mbps,
                    active_users: res.telemetry.active_users,
                    max_users: res.telemetry.max_users.max(100),
                    selected: false,
                    online: true,
                });

                let profile = NatProfile {
                    mapping: NatMappingKind::EndpointIndependent,
                    public_v4: match res.observed_addr {
                        SocketAddr::V4(v4) => {
                            Some(SocketAddr::new(IpAddr::V4(*v4.ip()), state.host_port()))
                        }
                        SocketAddr::V6(_) => None,
                    },
                    public_v6: match res.observed_addr {
                        SocketAddr::V6(v6) => {
                            Some(SocketAddr::new(IpAddr::V6(*v6.ip()), state.host_port()))
                        }
                        SocketAddr::V4(_) => None,
                    },
                    upnp_mapped_v4: None,
                    lan_addrs: lan_addrs.clone(),
                };
                if let Ok(reg) = register_peer_authenticated(
                    addr,
                    &state.identity_sk,
                    profile,
                    net_cfg.peer_relay_assist,
                    net_cfg.max_peer_relay_mbps * 1000,
                    None,
                    Duration::from_millis(1200),
                )
                .await
                {
                    state.host_policy.write().server_issued_cert = Some(reg.host_cert);
                }
            }
            Err(_) => {
                probed_items.push(SignalNodeProbeItem {
                    node_id: raw_srv.clone(),
                    region: raw_srv.clone(),
                    rtt_ms: 0,
                    jitter_ms: 0.0,
                    loss_ratio: 1.0,
                    available_mbps: 0,
                    active_users: 0,
                    max_users: 1000,
                    selected: false,
                    online: false,
                });
            }
        }
    }

    if let Some(sel) = best_idx
        && let Some(item) = probed_items.get_mut(sel)
    {
        item.selected = true;
    }

    let nat_kind = if observed.is_some() {
        "endpoint_independent".to_owned()
    } else if !lan_addrs.is_empty() {
        "lan_ready".to_owned()
    } else {
        "offline".to_owned()
    };

    *state.network_status.write() = NetworkStatusPayload {
        nat_kind,
        observed_addr: observed.map(|a| a.to_string()),
        direct_port: state.host_port(),
        nodes: probed_items,
    };
}

async fn resolve_session_candidates(
    state: &AppState,
    raw_target: &str,
) -> Result<(Vec<SocketAddr>, Option<String>), String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err("Target address cannot be empty".to_owned());
    }

    let compact = trimmed.replace(' ', "");
    let is_nine_digit_id = compact.len() == 9 && compact.chars().all(|c| c.is_ascii_digit());

    if !is_nine_digit_id {
        let host_port = if trimmed.contains(':') {
            trimmed.to_owned()
        } else {
            format!("{trimmed}:{DEFAULT_SESSION_PORT}")
        };
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&host_port)
            .await
            .map_err(|e| format!("Could not resolve {host_port}: {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("No IP addresses found for {host_port}"));
        }
        return Ok((addrs, None));
    }

    // Connecting to own device ID (local loopback verification)
    if compact == state.device_id {
        return Ok((
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                state.host_port(),
            )],
            Some(compact),
        ));
    }

    let mut candidates = Vec::new();

    // 1. Check authenticated LAN discovery table
    let lan_peer = state
        .lan_node
        .read()
        .as_ref()
        .and_then(|n| n.find_peer(&compact));
    if let Some(peer) = lan_peer {
        candidates.push(peer.addr);
    }

    // 2. Query configured signaling servers
    let net_cfg = state.settings.read().network.clone();
    let ctrl_profile = NatProfile {
        mapping: NatMappingKind::EndpointIndependent,
        public_v4: None,
        public_v6: None,
        upnp_mapped_v4: None,
        lan_addrs: collect_lan_socket_addrs(state.host_port(), net_cfg.enable_ipv6),
    };

    for raw_srv in &net_cfg.bootstrap_servers {
        let Ok(mut iter) = tokio::net::lookup_host(raw_srv.as_str()).await else {
            continue;
        };
        let Some(srv_addr) = iter.next() else {
            continue;
        };
        if let Ok(ack) = resolve_peer_candidates(
            srv_addr,
            &state.identity_sk,
            &compact,
            net_cfg.connection_mode,
            ctrl_profile.clone(),
            None,
            Duration::from_millis(1500),
        )
        .await
        {
            for addr in ack.host_profile.lan_addrs {
                if !candidates.contains(&addr) {
                    candidates.push(addr);
                }
            }
            if let Some(upnp) = ack.host_profile.upnp_mapped_v4
                && !candidates.contains(&upnp)
            {
                candidates.push(upnp);
            }
            if let Some(pub_v4) = ack.host_profile.public_v4 {
                let direct_v4 = SocketAddr::new(pub_v4.ip(), DEFAULT_SESSION_PORT);
                if !candidates.contains(&direct_v4) {
                    candidates.push(direct_v4);
                }
                if !candidates.contains(&pub_v4) {
                    candidates.push(pub_v4);
                }
            }
            if let Some(pub_v6) = ack.host_profile.public_v6 {
                let direct_v6 = SocketAddr::new(pub_v6.ip(), DEFAULT_SESSION_PORT);
                if !candidates.contains(&direct_v6) {
                    candidates.push(direct_v6);
                }
            }
            break;
        }
    }

    if candidates.is_empty() {
        return Err(format!(
            "Device {compact} was not found on your local network or signaling servers"
        ));
    }

    Ok((candidates, Some(compact)))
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
pub struct SessionFramePayload {
    pub rgba_base64: String,
    pub telemetry: SessionTelemetry,
    pub privacy_active: bool,
    pub displays: Vec<DisplayInfoWire>,
    pub messages: Vec<ChatMessage>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDirListingPayload {
    pub current_path: String,
    pub entries: Vec<DirectoryEntryInfo>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyChunkPayload {
    pub text: String,
    pub next_cursor: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInputPayload {
    pub scancode: u32,
    pub keysym: Option<u32>,
    pub text: Option<String>,
    pub pressed: bool,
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
fn bootstrap(state: State<'_, Arc<AppState>>) -> BootstrapPayload {
    BootstrapPayload {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: current_platform_tag().to_owned(),
        device_id: state.device_id.clone(),
        one_time_code: state.one_time_code.read().clone(),
        direct_port: state.host_port(),
        material_supported: material::supported(),
        system_accent: None,
        settings: state.settings.read().clone(),
    }
}

#[tauri::command]
fn save_settings(app: AppHandle, state: State<'_, Arc<AppState>>, settings: Settings) -> Settings {
    *state.settings.write() = settings.clone();
    let _ = settings.save_to_disk(&state.settings_path());
    {
        let mut policy = state.host_policy.write();
        policy.require_2fa = settings.security.require_2fa;
        policy.allow_remote_input = settings.security.allow_remote_input;
        policy.allow_clipboard_sync = settings.security.allow_clipboard_sync;
        policy.allow_file_transfer = settings.security.allow_file_transfer;
    }
    material::apply(&app, &settings);
    settings
}

#[tauri::command]
fn rotate_one_time_code(state: State<'_, Arc<AppState>>) -> String {
    let next = generate_one_time_code();
    *state.one_time_code.write() = next.clone();
    state.host_policy.write().one_time_code = next.clone();
    next
}

#[tauri::command]
fn get_network_status(state: State<'_, Arc<AppState>>) -> NetworkStatusPayload {
    state.network_status.read().clone()
}

#[tauri::command]
fn load_account_session(state: State<'_, Arc<AppState>>) -> Option<serde_json::Value> {
    state.load_account_session_value()
}

#[tauri::command]
fn save_account_session(
    state: State<'_, Arc<AppState>>,
    session: Option<serde_json::Value>,
) -> Result<(), String> {
    state.save_account_session_value(session.as_ref())
}

#[tauri::command]
async fn open_remote_session(
    state: State<'_, Arc<AppState>>,
    target_id: String,
    access_code: Option<String>,
) -> Result<String, String> {
    let (candidates, expected_host_id) = resolve_session_candidates(&state, &target_id).await?;
    let code = access_code.unwrap_or_default();
    let saved_token = expected_host_id
        .as_ref()
        .and_then(|id| state.trusted_tokens.read().get(id).cloned());
    let enable_clip = state.settings.read().security.allow_clipboard_sync;

    let mut last_err = "No reachable address".to_owned();
    let mut connected_client: Option<RemoteClientSession> = None;

    for addr in candidates {
        match RemoteClientSession::connect(ClientConnectConfig {
            addr,
            expected_host_id: expected_host_id.clone(),
            root_vk: None,
            client_sk: state.identity_sk.clone(),
            access_code: code.clone(),
            use_permanent_password: false,
            totp_code: None,
            trusted_device_token: saved_token.clone(),
            enable_clipboard_sync: enable_clip,
        })
        .await
        {
            Ok(client) => {
                connected_client = Some(client);
                break;
            }
            Err(err) => {
                last_err = err;
            }
        }
    }

    let client = connected_client.ok_or(last_err)?;
    let peer_id = client.host_device_id().to_owned();
    if let Some(tok) = client.trusted_device_token() {
        state
            .trusted_tokens
            .write()
            .insert(peer_id.clone(), tok.to_vec());
        state.persist_trusted_tokens();
    }

    let negotiated_codec = client.negotiated_codec();
    let session_id = Uuid::new_v4().to_string();
    state.client_sessions.lock().insert(
        session_id.clone(),
        ActiveClientSession {
            client: Arc::new(client),
            keyboard_mode: KeyboardMode::Auto,
            chroma: ChromaSubsampling::Yuv420,
            codec: negotiated_codec,
        },
    );
    state.record_audit(
        AuditKind::SessionAccepted,
        &peer_id,
        format!("Connected outbound E2EE session ({session_id})"),
    );
    Ok(session_id)
}

#[tauri::command]
async fn poll_session_frame(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<SessionFramePayload, String> {
    let client = {
        let map = state.client_sessions.lock();
        let entry = map
            .get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?;
        entry.client.clone()
    };

    if !client.is_connected() {
        return Err("Remote session disconnected".to_owned());
    }

    // Wait briefly on initial poll if the first keyframe is still in flight
    let mut frame_opt = client.latest_frame();
    if frame_opt.is_none() {
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            frame_opt = client.latest_frame();
            if frame_opt.is_some() {
                break;
            }
        }
    }

    let incoming = client.take_incoming_chats();
    let messages = {
        let mut chats = state.session_chats.lock();
        let list = chats.entry(session_id).or_default();
        list.extend(incoming);
        list.clone()
    };

    let displays = client.displays().to_vec();
    let privacy_active = client.privacy_enabled();

    match frame_opt {
        Some((rgba, telemetry)) => Ok(SessionFramePayload {
            rgba_base64: BASE64.encode(&rgba),
            telemetry,
            privacy_active,
            displays,
            messages,
        }),
        None => {
            let w = displays.first().map(|d| d.width).unwrap_or(640);
            let h = displays.first().map(|d| d.height).unwrap_or(360);
            Ok(SessionFramePayload {
                rgba_base64: String::new(),
                telemetry: SessionTelemetry {
                    seq: 0,
                    width: w,
                    height: h,
                    codec: client.negotiated_codec(),
                    chroma: ChromaSubsampling::Yuv420,
                    target_fps: 30,
                    target_bitrate_kbps: 12_000,
                    rtt_ms: 1.0,
                    queuing_delay_ms: 0.2,
                    dirty_tiles: 0,
                    encrypted_bytes: 0,
                },
                privacy_active,
                displays,
                messages,
            })
        }
    }
}

#[tauri::command]
fn configure_session_media(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    codec: CodecFormat,
    chroma: ChromaSubsampling,
    keyboard_mode: KeyboardMode,
) -> Result<(), String> {
    let mut map = state.client_sessions.lock();
    let entry = map
        .get_mut(&session_id)
        .ok_or_else(|| "session not found".to_owned())?;
    entry.codec = codec;
    entry.chroma = chroma;
    entry.keyboard_mode = keyboard_mode;
    Ok(())
}

#[tauri::command]
fn select_session_display(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    display_id: u32,
) -> Result<(), String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    client.send_message(SessionMessage::SelectDisplay { display_id })
}

#[tauri::command]
fn send_session_pointer(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    x: i32,
    y: i32,
) -> Result<(), String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    client.send_message(SessionMessage::PointerMove {
        x,
        y,
        relative: false,
    })
}

#[tauri::command]
fn send_session_button(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    button: MouseButtonWire,
    pressed: bool,
) -> Result<(), String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    client.send_message(SessionMessage::PointerButton { button, pressed })
}

#[tauri::command]
fn send_session_wheel(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    delta_x: i32,
    delta_y: i32,
) -> Result<(), String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    client.send_message(SessionMessage::PointerWheel { delta_x, delta_y })
}

#[tauri::command]
fn send_session_key(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    key: KeyInputPayload,
) -> Result<(), String> {
    let (client, mode) = {
        let map = state.client_sessions.lock();
        let entry = map
            .get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?;
        (entry.client.clone(), entry.keyboard_mode)
    };
    let msg = build_key_message(mode, key.scancode, key.keysym, key.text, key.pressed);
    client.send_message(msg)
}

#[tauri::command]
fn set_session_privacy(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    enabled: bool,
) -> Result<bool, String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    client.send_message(SessionMessage::PrivacyModeToggle { enable: enabled })?;
    Ok(enabled)
}

#[tauri::command]
fn close_remote_session(state: State<'_, Arc<AppState>>, session_id: String) {
    if let Some(entry) = state.client_sessions.lock().remove(&session_id) {
        let peer_id = entry.client.host_device_id().to_owned();
        entry.client.close();
        state.record_audit(
            AuditKind::SessionEnded,
            &peer_id,
            format!("Closed outbound remote session ({session_id})"),
        );
    }
    state.session_chats.lock().remove(&session_id);
}

#[tauri::command]
fn list_lan_peers(state: State<'_, Arc<AppState>>) -> Vec<LanPeerRecord> {
    state
        .lan_node
        .read()
        .as_ref()
        .map(|n| n.list_peers())
        .unwrap_or_default()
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
    state.record_audit(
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
) -> Result<Vec<ChatMessage>, String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    let ts = now_epoch_ms();
    client.send_message(SessionMessage::ChatMessage {
        sender: state.device_id.clone(),
        text: body.clone(),
        sent_at_ms: ts as i64,
    })?;
    let mut chats = state.session_chats.lock();
    let list = chats.entry(session_id).or_default();
    list.push(ChatMessage {
        sender_id: state.device_id.clone(),
        body,
        timestamp_ms: ts,
    });
    Ok(list.clone())
}

#[tauri::command]
fn list_vault_entries(state: State<'_, Arc<AppState>>) -> Vec<VaultEntry> {
    state.vault.list()
}

#[tauri::command]
fn upsert_vault_entry(state: State<'_, Arc<AppState>>, entry: VaultEntry) -> Vec<VaultEntry> {
    let updated = state.vault.upsert(entry);
    state.persist_vault();
    updated
}

#[tauri::command]
fn delete_vault_entry(state: State<'_, Arc<AppState>>, id: String) -> Vec<VaultEntry> {
    let updated = state.vault.remove(&id);
    state.persist_vault();
    updated
}

#[tauri::command]
fn open_pty_session(
    state: State<'_, Arc<AppState>>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    state
        .pty_manager
        .spawn_shell(cols, rows, None)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn write_pty_input(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    data: String,
) -> Result<(), String> {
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
    state
        .pty_manager
        .resize_with_redraw(&session_id, cols, rows)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn close_pty_session(state: State<'_, Arc<AppState>>, session_id: String) -> bool {
    state.pty_manager.close_session(&session_id)
}

#[tauri::command]
fn list_directory_entries(path: Option<String>) -> Result<Vec<DirectoryEntryInfo>, String> {
    let default_home = UserDirs::new()
        .map(|u| u.home_dir().to_path_buf())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| Path::new(".").to_path_buf());
    let target = match path.filter(|s| !s.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => default_home,
    };
    list_local_directory(&target).map_err(|e| e.to_string())
}

#[tauri::command]
fn browse_local_directory(path: Option<String>) -> Result<RemoteDirListingPayload, String> {
    let default_home = UserDirs::new()
        .map(|u| u.home_dir().to_path_buf())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| Path::new(".").to_path_buf());
    let target = match path.filter(|s| !s.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => default_home,
    };
    let entries = list_local_directory(&target).map_err(|e| e.to_string())?;
    Ok(RemoteDirListingPayload {
        current_path: target.to_string_lossy().into_owned(),
        entries,
    })
}

#[tauri::command]
async fn list_remote_directory(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    path: Option<String>,
) -> Result<RemoteDirListingPayload, String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    let (current_path, raw_entries) = client.list_remote_directory(path).await?;
    let entries = raw_entries
        .into_iter()
        .map(|e| DirectoryEntryInfo {
            name: e.name,
            path: e.path,
            is_dir: e.is_dir,
            size_bytes: e.size_bytes,
            modified_ms: e.modified_ms,
        })
        .collect();
    Ok(RemoteDirListingPayload {
        current_path,
        entries,
    })
}

#[tauri::command]
async fn send_file_to_remote(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    local_path: String,
) -> Result<String, String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    let saved = client.upload_file(Path::new(&local_path)).await?;
    state.record_audit(
        AuditKind::FileTransferCompleted,
        client.host_device_id(),
        format!("Uploaded {local_path} -> {saved}"),
    );
    Ok(saved)
}

#[tauri::command]
async fn pull_file_from_remote(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    remote_path: String,
    local_dest_dir: Option<String>,
) -> Result<String, String> {
    let client = {
        let map = state.client_sessions.lock();
        map.get(&session_id)
            .ok_or_else(|| "session not found".to_owned())?
            .client
            .clone()
    };
    let dest = local_dest_dir
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| state.host_policy.read().download_dir.clone());
    let saved = client.download_file(&remote_path, &dest).await?;
    let saved_str = saved.to_string_lossy().into_owned();
    state.record_audit(
        AuditKind::FileTransferCompleted,
        client.host_device_id(),
        format!("Downloaded {remote_path} -> {saved_str}"),
    );
    Ok(saved_str)
}

#[tauri::command]
fn launch_rdp_session(
    state: State<'_, Arc<AppState>>,
    target: String,
    username: Option<String>,
) -> Result<String, String> {
    let trimmed = target.trim();
    let (parsed_user, host_part) = match trimmed.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h),
        None => (None, trimmed),
    };
    let (host, port) = match host_part.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse::<u16>().unwrap_or(3389)),
        None => (host_part.to_owned(), 3389),
    };
    if host.is_empty() {
        return Err("Invalid RDP host".to_owned());
    }

    let user = username
        .filter(|u| !u.trim().is_empty())
        .or(parsed_user)
        .unwrap_or_else(|| "Administrator".to_owned());

    let profile = RdpSessionProfile {
        title: format!("OmniDesk RDP - {host}"),
        username: user,
        domain: None,
        transport: RdpTransportMode::DirectLan {
            host: host.clone(),
            port,
        },
        dynamic_resolution: true,
        clipboard_redirect: true,
        audio_redirect: true,
    };
    let rdp_text = generate_rdp_launch_config(&profile, None);
    let rdp_dir = state.data_dir.join("rdp");
    fs::create_dir_all(&rdp_dir).map_err(|e| e.to_string())?;
    let safe_name: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let rdp_file = rdp_dir.join(format!("{safe_name}-{port}.rdp"));
    fs::write(&rdp_file, rdp_text).map_err(|e| e.to_string())?;

    #[cfg(windows)]
    {
        Command::new("mstsc.exe")
            .arg(&rdp_file)
            .spawn()
            .map_err(|e| format!("Failed to launch mstsc.exe: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&rdp_file)
            .spawn()
            .map_err(|e| format!("Failed to launch RDP client: {e}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("xfreerdp")
            .arg(format!("/v:{host}:{port}"))
            .arg("/dynamic-resolution")
            .spawn()
            .or_else(|_| Command::new("xdg-open").arg(&rdp_file).spawn())
            .map_err(|e| format!("Failed to launch RDP client (xfreerdp/xdg-open): {e}"))?;
    }

    Ok(rdp_file.to_string_lossy().into_owned())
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

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "Open OmniDesk", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit OmniDesk", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("OmniDesk")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.show();
                    let _ = w.unminimize();
                    let _ = w.set_focus();
                }
            }
            "quit" => {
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
                && let Some(w) = tray.app_handle().get_webview_window("main")
            {
                let _ = w.show();
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    let _ = builder.build(app)?;
    Ok(())
}

pub fn run() {
    let state = Arc::new(AppState::new());
    let initial_settings = state.settings.read().clone();
    let state_for_shortcut = state.clone();
    let state_for_win = state.clone();
    let state_for_setup = state.clone();

    let emergency_shortcut = Shortcut::new(Some(Modifiers::CONTROL | Modifiers::ALT), Code::KeyP);

    tauri::Builder::default()
        .manage(state)
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .plugin(tauri_plugin_deep_link::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(move |_app, shortcut, event| {
                    if event.state() == ShortcutState::Pressed && shortcut == &emergency_shortcut {
                        let _ = state_for_shortcut.privacy.trigger_local_emergency_restore();
                    }
                })
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_window_state::Builder::default().build())
        .plugin(tauri_plugin_notification::init())
        .on_window_event(move |window, event| {
            if window.label() == "main"
                && let WindowEvent::CloseRequested { api, .. } = event
                && state_for_win.settings.read().close_to_tray
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(move |app| {
            create_main_window(app.handle(), &initial_settings)?;
            let _ = setup_tray(app.handle());
            let _ = app.global_shortcut().register(emergency_shortcut);
            start_background_services(state_for_setup);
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
    use omnidesk_core::VaultProtocol;

    #[test]
    fn app_state_persists_identity_encrypted_vault_and_encrypted_account_session() {
        let dir = tempfile::tempdir().expect("tempdir");

        let st1 = AppState::with_data_dir(dir.path().to_path_buf(), false);
        assert_eq!(st1.device_id.len(), 9);
        assert_eq!(st1.one_time_code.read().len(), 6);
        assert!(st1.vault.list().is_empty());

        st1.vault.upsert(VaultEntry {
            id: "v-prod-1".to_owned(),
            alias: "Studio Render Node".to_owned(),
            protocol: VaultProtocol::Desk,
            target: "310482915".to_owned(),
            port: 36588,
            username: String::new(),
            tags: vec!["desk".to_owned()],
            favorite: true,
        });
        st1.persist_vault();

        let raw_vault = fs::read(dir.path().join("vault.enc")).expect("vault.enc written");
        assert!(!String::from_utf8_lossy(&raw_vault).contains("Studio Render Node"));

        let acct_json = serde_json::json!({
            "consoleUrl": "http://127.0.0.1:36590",
            "accountToken": "secret-bearer-jwt-token",
            "accountUser": { "id": "u1", "username": "alice" }
        });
        st1.save_account_session_value(Some(&acct_json))
            .expect("save account");
        let raw_acct = fs::read(dir.path().join("account.enc")).expect("account.enc written");
        assert!(!String::from_utf8_lossy(&raw_acct).contains("secret-bearer-jwt-token"));

        // Reload from disk and verify permanent device_id + decrypted vault & account
        let st2 = AppState::with_data_dir(dir.path().to_path_buf(), false);
        assert_eq!(st2.device_id, st1.device_id);
        assert_eq!(st2.vault.list().len(), 1);
        assert_eq!(st2.vault.list()[0].alias, "Studio Render Node");
        assert_eq!(st2.load_account_session_value(), Some(acct_json));
    }
}
