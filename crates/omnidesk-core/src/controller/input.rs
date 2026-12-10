//! Pointer, keyboard and clipboard sent to the host.

use super::session::ActiveRemoteSession;
use super::{Controller, try_dispatch_p2p_input_fast};
use omnidesk_input::build_key_message;
use omnidesk_proto::{MouseButtonWire, SessionMessage};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInputPayload {
    pub scancode: u32,
    pub keysym: Option<u32>,
    pub text: Option<String>,
    pub pressed: bool,
}

pub async fn send_session_clipboard(
    state: &Arc<Controller>,
    session_id: String,
    text: String,
) -> Result<(), String> {
    let msg = SessionMessage::ClipboardText { text };
    if let Some(res) = try_dispatch_p2p_input_fast(state, &session_id, msg.clone()).await {
        return res;
    }
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
        ActiveRemoteSession::Rdp(_) => Ok(()),
    }
}

/// Puts files already uploaded to the host's paste staging folder on its clipboard and, with
/// `paste`, pastes them where the remote user's focus is.
pub async fn send_session_clipboard_files(
    state: &Arc<Controller>,
    session_id: String,
    relative_paths: Vec<String>,
    paste: bool,
) -> Result<(), String> {
    let msg = SessionMessage::ClipboardFiles {
        relative_paths,
        paste,
    };
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
        ActiveRemoteSession::Rdp(_) => Err("not supported over RDP".to_owned()),
    }
}

pub async fn send_session_pointer(
    state: &Arc<Controller>,
    session_id: String,
    x: i32,
    y: i32,
) -> Result<(), String> {
    let msg = SessionMessage::PointerMove {
        x,
        y,
        relative: false,
    };
    if let Some(res) = try_dispatch_p2p_input_fast(state, &session_id, msg.clone()).await {
        return res;
    }
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
        ActiveRemoteSession::Rdp(rdp) => rdp
            .client
            .send_pointer_move(
                u16::try_from(x.max(0)).unwrap_or(u16::MAX),
                u16::try_from(y.max(0)).unwrap_or(u16::MAX),
            )
            .await
            .map_err(|e| e.to_string()),
    }
}

pub async fn send_session_button(
    state: &Arc<Controller>,
    session_id: String,
    button: MouseButtonWire,
    pressed: bool,
) -> Result<(), String> {
    let msg = SessionMessage::PointerButton { button, pressed };
    if let Some(res) = try_dispatch_p2p_input_fast(state, &session_id, msg.clone()).await {
        return res;
    }
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
        ActiveRemoteSession::Rdp(rdp) => {
            let web_btn = match button {
                MouseButtonWire::Left => 0,
                MouseButtonWire::Middle => 1,
                MouseButtonWire::Right => 2,
                MouseButtonWire::Back => 3,
                MouseButtonWire::Forward => 4,
            };
            rdp.client
                .send_mouse_button(web_btn, pressed)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

pub async fn send_session_wheel(
    state: &Arc<Controller>,
    session_id: String,
    delta_x: i32,
    delta_y: i32,
) -> Result<(), String> {
    let msg = SessionMessage::PointerWheel { delta_x, delta_y };
    if let Some(res) = try_dispatch_p2p_input_fast(state, &session_id, msg.clone()).await {
        return res;
    }
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(pipe) => pipe.send_input(&msg).map(|_| ()),
        ActiveRemoteSession::P2p(live) => live.session.send_message(&msg).await.map(|_| ()),
        ActiveRemoteSession::Rdp(rdp) => {
            let vertical = delta_y.abs() >= delta_x.abs();
            let raw = if vertical { -delta_y } else { delta_x };
            let units = i16::try_from(raw.clamp(-1200, 1200)).unwrap_or(0);
            rdp.client
                .send_wheel(vertical, units)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

pub async fn send_session_key(
    state: &Arc<Controller>,
    session_id: String,
    key: KeyInputPayload,
) -> Result<(), String> {
    let kb_mode_opt = state.session_kb_modes.lock().get(&session_id).copied();
    if let Some(kb_mode) = kb_mode_opt {
        let msg = build_key_message(
            kb_mode,
            key.scancode,
            key.keysym,
            key.text.clone(),
            key.pressed,
        );
        if let Some(res) = try_dispatch_p2p_input_fast(state, &session_id, msg).await {
            return res;
        }
    }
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
        ActiveRemoteSession::Rdp(rdp) => {
            let sc = u16::try_from(key.scancode).unwrap_or(0);
            rdp.client
                .send_scancode(sc, key.pressed)
                .await
                .map_err(|e| e.to_string())
        }
    }
}
