//! Tauri commands for sessions: thin adapters over [`omnidesk_core::controller`].

use crate::AppState;
use omnidesk_core::ChatMessage;
use omnidesk_core::bulk_link::TransferSpeed;
use omnidesk_core::controller::{
    self, KeyInputPayload, LanPeersSnapshot, PtyChunkPayload, RdpLaunch, RemoteDirListingPayload,
    SessionCodecOptions, SessionHudSnapshot, TransferSpeedStatus,
};
use omnidesk_fs::DirectoryEntryInfo;
use omnidesk_input::KeyboardMode;
use omnidesk_net::SessionLinkSummary;
use omnidesk_proto::{ChromaSubsampling, CodecFormat, MouseButtonWire};
use std::sync::Arc;
use tauri::{AppHandle, State};

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_remote_session(
    state: State<'_, Arc<AppState>>,
    target_id: String,
    access_code: Option<String>,
    console_url: Option<String>,
    access_token: Option<String>,
    group_hash_hex: Option<String>,
    connection_mode: Option<omnidesk_proto::ConnectionMode>,
    preferred_node_id: Option<String>,
) -> Result<String, String> {
    controller::open_remote_session(
        &state.controller,
        &target_id,
        access_code,
        console_url,
        access_token,
        group_hash_hex,
        connection_mode,
        preferred_node_id,
    )
    .await
}

#[tauri::command]
pub(crate) async fn send_session_whiteboard_stroke(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    stroke_id: u64,
    color_rgba: u32,
    width_px: f32,
    points: Vec<(f32, f32)>,
    clear_all: bool,
) -> Result<(), String> {
    controller::send_session_whiteboard_stroke(
        &state.controller,
        session_id,
        stroke_id,
        color_rgba,
        width_px,
        points,
        clear_all,
    )
    .await
}

#[tauri::command]
pub(crate) async fn start_session_recording(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<String, String> {
    controller::start_session_recording(&state.controller, session_id).await
}

#[tauri::command]
pub(crate) async fn stop_session_recording(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<Option<String>, String> {
    controller::stop_session_recording(&state.controller, session_id).await
}

#[tauri::command]
pub(crate) async fn set_session_resolution(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    width: u32,
    height: u32,
    scale: f32,
) -> Result<(), String> {
    controller::set_session_resolution(&state.controller, session_id, width, height, scale).await
}

#[tauri::command]
pub(crate) async fn request_session_keyframe(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<(), String> {
    controller::request_session_keyframe(&state.controller, session_id).await
}

#[tauri::command]
pub(crate) async fn select_windows_session(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    windows_session_id: u32,
) -> Result<(), String> {
    controller::select_windows_session(&state.controller, session_id, windows_session_id).await
}

#[tauri::command]
pub(crate) async fn send_session_clipboard(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    text: String,
) -> Result<(), String> {
    controller::send_session_clipboard(&state.controller, session_id, text).await
}

#[tauri::command]
pub(crate) async fn sync_session_clipboard(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<bool, String> {
    controller::sync_session_clipboard_now(&state.controller, session_id).await
}

#[tauri::command]
pub(crate) async fn send_session_clipboard_files(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    relative_paths: Vec<String>,
    paste: bool,
) -> Result<(), String> {
    controller::send_session_clipboard_files(&state.controller, session_id, relative_paths, paste)
        .await
}

#[tauri::command]
pub(crate) fn get_session_link(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Option<SessionLinkSummary> {
    controller::get_session_link(&state.controller, session_id)
}

#[tauri::command]
pub(crate) fn get_session_hud_snapshot(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<SessionHudSnapshot, String> {
    controller::get_session_hud_snapshot(&state.controller, session_id)
}

#[tauri::command]
pub(crate) async fn poll_session_frame_binary(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<tauri::ipc::Response, String> {
    controller::poll_session_frame_binary(&state.controller, session_id.clone())
        .await
        .inspect_err(|err| {
            if let Some(reason) = err.strip_prefix("SESSION_CLOSED:") {
                state.frontend().session_closed(&session_id, reason);
            }
        })
        .map(tauri::ipc::Response::new)
}

#[tauri::command]
pub(crate) async fn configure_session_media(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    codec: CodecFormat,
    chroma: ChromaSubsampling,
    keyboard_mode: KeyboardMode,
) -> Result<(), String> {
    controller::configure_session_media(&state.controller, session_id, codec, chroma, keyboard_mode)
        .await
}

#[tauri::command]
pub(crate) async fn get_session_codec_options(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<SessionCodecOptions, String> {
    controller::get_session_codec_options(&state.controller, session_id).await
}

#[tauri::command]
pub(crate) async fn set_session_quality(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    preset: String,
    max_fps: Option<u32>,
    max_bitrate_kbps: Option<u32>,
) -> Result<(), String> {
    let renderer = state.wgpu_sessions.lock().get(&session_id).cloned();
    if let Some(ctrl) = renderer {
        ctrl.presenter
            .lock()
            .core
            .set_sharp_scaling(preset == "ultra");
    }
    controller::set_session_quality(
        &state.controller,
        session_id,
        preset,
        max_fps,
        max_bitrate_kbps,
    )
    .await
}

#[tauri::command]
pub(crate) async fn set_session_audio_muted(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    muted: bool,
) -> Result<bool, String> {
    controller::set_session_audio_muted(&state.controller, session_id, muted).await
}

#[tauri::command]
pub(crate) async fn send_session_pointer(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    x: i32,
    y: i32,
) -> Result<(), String> {
    controller::send_session_pointer(&state.controller, session_id, x, y).await
}

#[tauri::command]
pub(crate) async fn select_session_display(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    display_id: u32,
) -> Result<(), String> {
    controller::select_session_display(&state.controller, session_id, display_id).await
}

#[tauri::command]
pub(crate) async fn send_session_button(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    button: MouseButtonWire,
    pressed: bool,
) -> Result<(), String> {
    controller::send_session_button(&state.controller, session_id, button, pressed).await
}

#[tauri::command]
pub(crate) async fn send_session_wheel(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    delta_x: i32,
    delta_y: i32,
) -> Result<(), String> {
    controller::send_session_wheel(&state.controller, session_id, delta_x, delta_y).await
}

#[tauri::command]
pub(crate) async fn send_session_key(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    key: KeyInputPayload,
) -> Result<(), String> {
    controller::send_session_key(&state.controller, session_id, key).await
}

#[tauri::command]
pub(crate) fn browse_local_directory(
    path: Option<String>,
) -> Result<RemoteDirListingPayload, String> {
    controller::browse_local_directory(path)
}

#[tauri::command]
pub(crate) async fn list_remote_directory(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    path: Option<String>,
) -> Result<RemoteDirListingPayload, String> {
    controller::list_remote_directory(&state.controller, session_id, path).await
}

#[tauri::command]
pub(crate) fn cancel_file_transfer(state: State<'_, Arc<AppState>>, transfer_id: String) -> bool {
    controller::cancel_file_transfer(&state.controller, transfer_id)
}

#[tauri::command]
pub(crate) async fn send_file_to_remote(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    local_path: String,
    remote_dir: Option<String>,
    transfer_id: Option<String>,
    relative_dir: Option<String>,
) -> Result<String, String> {
    controller::send_file_to_remote(
        &state.controller,
        session_id,
        local_path,
        remote_dir,
        transfer_id,
        relative_dir,
    )
    .await
}

#[tauri::command]
pub(crate) async fn pull_file_from_remote(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    remote_path: String,
    local_dest_dir: Option<String>,
    transfer_id: Option<String>,
) -> Result<String, String> {
    controller::pull_file_from_remote(
        &state.controller,
        session_id,
        remote_path,
        local_dest_dir,
        transfer_id,
    )
    .await
}

#[tauri::command]
pub(crate) async fn open_p2p_tcp_tunnel(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    target_host: String,
    target_port: u16,
    local_port: Option<u16>,
) -> Result<u16, String> {
    controller::open_p2p_tcp_tunnel(
        &state.controller,
        session_id,
        target_host,
        target_port,
        local_port,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn launch_rdp_session(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    target: String,
    username: Option<String>,
    password: Option<String>,
    domain: Option<String>,
    via_session_id: Option<String>,
    use_native_client: Option<bool>,
    access_code: Option<String>,
    console_url: Option<String>,
    access_token: Option<String>,
    group_hash_hex: Option<String>,
    connection_mode: Option<omnidesk_proto::ConnectionMode>,
    accepted_cert_sha256: Option<String>,
) -> Result<String, String> {
    match controller::launch_rdp_session(
        &state.controller,
        target,
        username,
        password,
        domain,
        via_session_id,
        use_native_client,
        access_code,
        console_url,
        access_token,
        group_hash_hex,
        connection_mode,
        accepted_cert_sha256,
    )
    .await?
    {
        RdpLaunch::Embedded { session_id, title } => {
            crate::open_session_window(app, state, session_id.clone(), title).await?;
            Ok(session_id)
        }
        RdpLaunch::External(message) => Ok(message),
    }
}

#[tauri::command]
pub(crate) async fn set_session_privacy(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    enabled: bool,
) -> Result<bool, String> {
    controller::set_session_privacy(&state.controller, session_id, enabled).await
}

#[tauri::command]
pub(crate) fn close_remote_session(state: State<'_, Arc<AppState>>, session_id: String) {
    controller::close_remote_session(&state.controller, session_id);
}

#[tauri::command]
pub(crate) async fn list_lan_peers(
    state: State<'_, Arc<AppState>>,
    probe: Option<bool>,
) -> Result<LanPeersSnapshot, String> {
    controller::list_lan_peers(&state.controller, probe).await
}

#[tauri::command]
pub(crate) async fn send_wake_on_lan(
    state: State<'_, Arc<AppState>>,
    mac_address: String,
    broadcast_addr: String,
) -> Result<usize, String> {
    controller::send_wake_on_lan(&state.controller, mac_address, broadcast_addr).await
}

#[tauri::command]
pub(crate) async fn send_session_chat(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    body: String,
) -> Result<Vec<ChatMessage>, String> {
    controller::send_session_chat(&state.controller, session_id, body).await
}

#[tauri::command]
pub(crate) async fn open_pty_session(
    state: State<'_, Arc<AppState>>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    controller::open_pty_session(&state.controller, cols, rows).await
}

#[tauri::command]
pub(crate) async fn open_remote_pty_session(
    state: State<'_, Arc<AppState>>,
    p2p_session_id: String,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    controller::open_remote_pty_session(&state.controller, p2p_session_id, cols, rows).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_ssh_session(
    state: State<'_, Arc<AppState>>,
    host: String,
    port: u16,
    username: String,
    auth_kind: String,
    secret: String,
    passphrase: Option<String>,
    accepted_host_key: Option<String>,
    via_session_id: Option<String>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    controller::open_ssh_session(
        &state.controller,
        host,
        port,
        username,
        auth_kind,
        secret,
        passphrase,
        accepted_host_key,
        via_session_id,
        cols,
        rows,
    )
    .await
}

#[tauri::command]
pub(crate) async fn write_pty_input(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    controller::write_pty_input(&state.controller, session_id, data).await
}

#[tauri::command]
pub(crate) async fn read_pty_output(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    cursor: u64,
) -> Result<PtyChunkPayload, String> {
    controller::read_pty_output(&state.controller, session_id, cursor).await
}

#[tauri::command]
pub(crate) async fn resize_pty_session(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    controller::resize_pty_session(&state.controller, session_id, cols, rows).await
}

#[tauri::command]
pub(crate) async fn close_pty_session(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<bool, String> {
    controller::close_pty_session(&state.controller, session_id).await
}

#[tauri::command]
pub(crate) fn list_directory_entries(
    path: Option<String>,
) -> Result<Vec<DirectoryEntryInfo>, String> {
    controller::list_directory_entries(path)
}

#[tauri::command]
pub(crate) fn transfer_speed(
    state: State<'_, Arc<AppState>>,
    speed: Option<TransferSpeed>,
    session_id: Option<String>,
) -> TransferSpeedStatus {
    controller::transfer_speed(&state.controller, speed, session_id)
}
