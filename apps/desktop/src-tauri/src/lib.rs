pub mod material;
pub mod settings;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use omnidesk_core::{EncryptedSessionPipeline, SessionTelemetry, derive_device_id};
use omnidesk_crypto::generate_identity_keypair;
use omnidesk_input::KeyboardMode;
use omnidesk_proto::{ChromaSubsampling, CodecFormat, SessionMessage};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use settings::Settings;
use std::collections::HashMap;
use std::sync::Arc;
use tauri::{AppHandle, State, WebviewUrl, WebviewWindowBuilder};
use uuid::Uuid;

pub struct AppState {
    pub device_id: String,
    pub one_time_code: RwLock<String>,
    pub settings: RwLock<Settings>,
    pub sessions: Mutex<HashMap<String, EncryptedSessionPipeline>>,
}

impl AppState {
    pub fn new() -> Self {
        let (_, vk) = generate_identity_keypair();
        let device_id = derive_device_id(vk.as_bytes());
        Self {
            device_id,
            one_time_code: RwLock::new("a9K3m8".to_owned()),
            settings: RwLock::new(Settings::default()),
            sessions: Mutex::new(HashMap::new()),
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
    _target_id: String,
) -> Result<String, String> {
    let session_id = Uuid::new_v4().to_string();
    let pipeline = EncryptedSessionPipeline::establish_loopback(640, 360)?;
    state.sessions.lock().insert(session_id.clone(), pipeline);
    Ok(session_id)
}

#[tauri::command]
fn poll_session_frame(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<SessionFramePayload, String> {
    let mut map = state.sessions.lock();
    let pipe = map
        .get_mut(&session_id)
        .ok_or_else(|| "session not found".to_owned())?;
    let (rgba, telemetry) = pipe.step_frame(9.5)?;
    Ok(SessionFramePayload {
        rgba_base64: BASE64.encode(&rgba),
        telemetry,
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
fn close_remote_session(state: State<'_, Arc<AppState>>, session_id: String) {
    state.sessions.lock().remove(&session_id);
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
            close_remote_session,
        ])
        .run(tauri::generate_context!())
        .expect("error while running OmniDesk desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_state_initializes_valid_nine_digit_id() {
        let st = AppState::new();
        assert_eq!(st.device_id.len(), 9);
        assert_eq!(st.one_time_code.read().len(), 6);
    }
}
