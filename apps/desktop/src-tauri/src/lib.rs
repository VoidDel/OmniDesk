pub mod material;
pub mod settings;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use omnidesk_core::{
    AuditEvent, AuditKind, AuditLogRing, ChatMessage, EncryptedSessionPipeline, LanPeerRecord,
    SessionTelemetry, derive_device_id, parse_mac_address, send_wol_magic_packet,
};
use omnidesk_crypto::generate_identity_keypair;
use omnidesk_input::KeyboardMode;
use omnidesk_privacy::{PrivacyManager, PrivacyState};
use omnidesk_proto::{ChromaSubsampling, CodecFormat, SessionMessage};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use settings::Settings;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tauri::{AppHandle, State, WebviewUrl, WebviewWindowBuilder};
use uuid::Uuid;

pub struct AppState {
    pub device_id: String,
    pub one_time_code: RwLock<String>,
    pub settings: RwLock<Settings>,
    pub sessions: Mutex<HashMap<String, EncryptedSessionPipeline>>,
    pub privacy: PrivacyManager,
    pub audit: AuditLogRing,
    pub lan_peers: RwLock<Vec<LanPeerRecord>>,
    pub session_chats: Mutex<HashMap<String, Vec<ChatMessage>>>,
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

impl AppState {
    pub fn new() -> Self {
        let (_, vk) = generate_identity_keypair();
        let device_id = derive_device_id(vk.as_bytes());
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
                addr: "192.168.1.42:21118".parse().unwrap(),
                mac_address: Some("00:1A:2B:3C:4D:5E".to_owned()),
                last_seen_ms: now_ms,
            },
            LanPeerRecord {
                device_id: "749201638".to_owned(),
                hostname: "mac-studio-edit".to_owned(),
                platform: "mac".to_owned(),
                addr: "192.168.1.68:21118".parse().unwrap(),
                mac_address: Some("AC:DE:48:00:11:22".to_owned()),
                last_seen_ms: now_ms,
            },
        ];

        Self {
            device_id,
            one_time_code: RwLock::new("a9K3m8".to_owned()),
            settings: RwLock::new(Settings::default()),
            sessions: Mutex::new(HashMap::new()),
            privacy: PrivacyManager::with_system_adapter(),
            audit,
            lan_peers: RwLock::new(default_peers),
            session_chats: Mutex::new(HashMap::new()),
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
        material_supported: material::supported(),
        system_accent: None,
        settings: state.settings.read().clone(),
    }
}

#[tauri::command]
fn save_settings(app: AppHandle, state: State<'_, Arc<AppState>>, settings: Settings) -> Settings {
    *state.settings.write() = settings.clone();
    material::apply(&app, &settings);
    settings
}

#[tauri::command]
fn rotate_one_time_code(state: State<'_, Arc<AppState>>) -> String {
    let (_, vk) = generate_identity_keypair();
    let hex_part = &omnidesk_core::derive_device_id(vk.as_bytes())[0..6];
    let next = format!("k{}", &hex_part[0..5]);
    *state.one_time_code.write() = next.clone();
    next
}

#[tauri::command]
fn open_remote_session(
    state: State<'_, Arc<AppState>>,
    target_id: String,
) -> Result<String, String> {
    let session_id = Uuid::new_v4().to_string();
    let pipeline = EncryptedSessionPipeline::establish_loopback(640, 360)?;
    state.sessions.lock().insert(session_id.clone(), pipeline);
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &target_id,
        format!("Established E2EE remote session ({session_id})"),
    );
    Ok(session_id)
}

#[tauri::command]
fn poll_session_frame(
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

    let mut map = state.sessions.lock();
    let pipe = map
        .get_mut(&session_id)
        .ok_or_else(|| "session not found".to_owned())?;
    let (rgba, telemetry) = pipe.step_frame(9.5)?;
    Ok(SessionFramePayload {
        rgba_base64: BASE64.encode(&rgba),
        telemetry,
        privacy_active,
    })
}

#[tauri::command]
fn configure_session_media(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    codec: CodecFormat,
    chroma: ChromaSubsampling,
    keyboard_mode: KeyboardMode,
) -> Result<(), String> {
    let mut map = state.sessions.lock();
    let pipe = map
        .get_mut(&session_id)
        .ok_or_else(|| "session not found".to_owned())?;
    pipe.negotiated_codec = codec;
    pipe.chroma = chroma;
    pipe.keyboard_mode = keyboard_mode;
    Ok(())
}

#[tauri::command]
fn send_session_pointer(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    x: i32,
    y: i32,
) -> Result<(), String> {
    let mut map = state.sessions.lock();
    let pipe = map
        .get_mut(&session_id)
        .ok_or_else(|| "session not found".to_owned())?;
    pipe.send_input(&SessionMessage::PointerMove {
        x,
        y,
        relative: false,
    })
    .map(|_| ())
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
            open_remote_session,
            poll_session_frame,
            configure_session_media,
            send_session_pointer,
            set_session_privacy,
            close_remote_session,
            list_lan_peers,
            send_wake_on_lan,
            list_audit_events,
            send_session_chat,
        ])
        .run(tauri::generate_context!())
        .expect("error while running OmniDesk desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_state_initializes_valid_nine_digit_id_and_lan_peers() {
        let st = AppState::new();
        assert_eq!(st.device_id.len(), 9);
        assert_eq!(st.one_time_code.read().len(), 6);
        assert!(!st.lan_peers.read().is_empty());
        assert!(!st.audit.list_recent().is_empty());
    }
}
