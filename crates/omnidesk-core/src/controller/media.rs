//! Per-session picture, sound, display, privacy, recording, chat and whiteboard controls.

use super::session::ActiveRemoteSession;
use super::{
    Controller, SessionHudSnapshot, enqueue_session_cmd, now_epoch_ms, session_numeric_tag,
    try_dispatch_p2p_input_fast,
};
use crate::{AuditKind, ChatMessage};
use omnidesk_input::KeyboardMode;
use omnidesk_net::SessionLinkSummary as SessionLinkInfo;
use omnidesk_proto::{ChromaSubsampling, CodecFormat, SessionMessage};
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

pub async fn send_session_whiteboard_stroke(
    state: &Arc<Controller>,
    session_id: String,
    stroke_id: u64,
    color_rgba: u32,
    width_px: f32,
    points: Vec<(f32, f32)>,
    clear_all: bool,
) -> Result<(), String> {
    let _ = width_px;
    let msg = SessionMessage::WhiteboardStroke {
        stroke_id,
        color_rgba,
        points_norm: points,
        clear_all,
    };
    if let Some(res) = try_dispatch_p2p_input_fast(state, &session_id, msg).await {
        return res;
    }
    Ok(())
}

pub async fn start_session_recording(
    state: &Arc<Controller>,
    session_id: String,
) -> Result<String, String> {
    let target_id = state
        .session_meta
        .lock()
        .get(&session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| "remote".to_owned());
    let rec_dir = directories::UserDirs::new()
        .and_then(|u| {
            u.video_dir()
                .or_else(|| u.download_dir())
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| state.data_dir.join("recordings"));
    let _ = std::fs::create_dir_all(&rec_dir);
    let ts = now_epoch_ms();
    let out_path = rec_dir.join(format!("omnidesk-{target_id}-{ts}.omrec"));

    let session_arc = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = session_arc.lock().await;
    if let ActiveRemoteSession::P2p(live) = &mut *guard {
        let file = std::fs::File::create(&out_path)
            .map_err(|e| format!("failed to create recording file: {e}"))?;
        let meta = crate::RecordingMetadata {
            session_id: session_id.clone(),
            target_id,
            width: live.width.min(u32::from(u16::MAX)) as u16,
            height: live.height.min(u32::from(u16::MAX)) as u16,
            started_at_ms: ts,
        };
        let rec = crate::SessionRecorder::start(file, &meta)
            .map_err(|e| format!("failed to start .omrec recorder: {e}"))?;
        live.recorder = Some((rec, Instant::now(), out_path.clone()));
        return Ok(out_path.display().to_string());
    }
    Err("recording is supported for P2P remote desktop sessions".into())
}

pub async fn stop_session_recording(
    state: &Arc<Controller>,
    session_id: String,
) -> Result<Option<String>, String> {
    let session_arc = state.sessions.lock().get(&session_id).cloned();
    if let Some(arc) = session_arc {
        let mut guard = arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard
            && let Some((rec, _started, path)) = live.recorder.take()
        {
            let chunks = rec.chunks_written();
            let _ = rec.into_inner();
            return Ok(Some(format!("{} ({chunks} frames)", path.display())));
        }
    }
    Ok(None)
}

pub async fn set_session_resolution(
    state: &Arc<Controller>,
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
            live.seq_tracker.reset_stream_state();
            live.video_decoder.reset();
            live.awaiting_keyframe = true;
            live.force_keyframe = true;
            live.keyframe_requested_at = None;
            live.session.send_message(&msg).await?;
            Ok(())
        }
        ActiveRemoteSession::Rdp(_) => Ok(()),
    }
}

pub async fn request_session_keyframe(
    state: &Arc<Controller>,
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
        live.keyframe_requested_at = None;
        if live.requested_codec == CodecFormat::H264 && !live.video_decoder.has_h264_param_sets() {
            let kbps = live.last_target_bitrate_kbps.clamp(350, 2_500);
            live.force_remote_h264_header_reset(kbps).await;
        }
    }
    Ok(())
}

pub async fn select_windows_session(
    state: &Arc<Controller>,
    session_id: String,
    windows_session_id: u32,
) -> Result<(), String> {
    enqueue_session_cmd(
        state,
        &session_id,
        SessionMessage::SelectWindowsSession {
            session_id: windows_session_id,
        },
    )
}

/// How the session reaches its peer (LAN / direct / relay), for the session toolbar.
pub fn get_session_link(state: &Arc<Controller>, session_id: String) -> Option<SessionLinkInfo> {
    let metas = state.session_meta.lock();
    let meta = metas.get(&session_id)?;
    match &meta.link_via {
        Some(via) => metas.get(via).and_then(|m| m.link.clone()),
        None => meta.link.clone(),
    }
}

pub fn get_session_hud_snapshot(
    state: &Arc<Controller>,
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
        remote_cursor: None,
        windows_sessions: Vec::new(),
        windows_session_id: 0,
        windows_session_ok: true,
        windows_session_detail: None,
    })
}

pub async fn configure_session_media(
    state: &Arc<Controller>,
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
            state
                .session_kb_modes
                .lock()
                .insert(session_id.clone(), keyboard_mode);
            // Only codecs with hardware on both sides are offered; anything else is stale UI.
            let codec = if live.codec_allowed(codec) {
                codec
            } else {
                live.codec_options()[0]
            };
            live.codec_user_chosen = true;
            live.negotiated_codec = codec;
            live.requested_codec = codec;
            live.requested_codec_confirmed = false;
            live.stale_codec_frames = 0;
            live.chroma = chroma;
            live.keyboard_mode = keyboard_mode;
            live.video_decoder.reset();
            live.seq_tracker.reset_stream_state();
            live.force_keyframe = true;
            live.awaiting_keyframe = true;
            live.keyframe_requested_at = None;
            live.consecutive_decode_errors = 0;
            // Explicit user choice restarts the automatic recovery ladder.
            live.codec_fallback_stage = 0;
            let msg = SessionMessage::SetVideoCodec {
                codec,
                chroma,
                target_bitrate_kbps: live.qos.current_bitrate_kbps(),
            };
            live.session.send_message(&msg).await?;
        }
        ActiveRemoteSession::Rdp(_) => {}
    }
    Ok(())
}

#[derive(Serialize)]
pub struct SessionCodecOptions {
    /// Codecs to offer, best first.
    options: Vec<CodecFormat>,
    /// Codec the session asked the host for.
    current: Option<CodecFormat>,
    /// The host encodes H.264 in software.
    h264_software: bool,
}

pub async fn get_session_codec_options(
    state: &Arc<Controller>,
    session_id: String,
) -> Result<SessionCodecOptions, String> {
    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let guard = handle.lock().await;
    Ok(match &*guard {
        ActiveRemoteSession::Loopback(pipe) => SessionCodecOptions {
            options: omnidesk_media::session_codec_options(
                None,
                &omnidesk_media::HW_CODEC_PREFERENCE,
            ),
            current: Some(pipe.negotiated_codec),
            h264_software: !omnidesk_media::probe_hardware_acceleration_cached().hw_encode_h264,
        },
        ActiveRemoteSession::P2p(live) => SessionCodecOptions {
            options: live.codec_options(),
            current: Some(live.requested_codec),
            h264_software: live
                .host_hw_encoders
                .as_ref()
                .is_some_and(|hw| !hw.contains(&CodecFormat::H264)),
        },
        ActiveRemoteSession::Rdp(_) => SessionCodecOptions {
            options: Vec::new(),
            current: None,
            h264_software: false,
        },
    })
}

pub async fn set_session_quality(
    state: &Arc<Controller>,
    session_id: String,
    preset: String,
    max_fps: Option<u32>,
    max_bitrate_kbps: Option<u32>,
) -> Result<(), String> {
    let preset_enum = match preset.as_str() {
        "ultra" => omnidesk_media::VideoQualityPreset::Ultra,
        "low_latency" => omnidesk_media::VideoQualityPreset::LowLatency,
        "custom" => omnidesk_media::VideoQualityPreset::Custom,
        _ => omnidesk_media::VideoQualityPreset::Balanced,
    };

    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    if let ActiveRemoteSession::P2p(live) = &mut *guard {
        live.qos.apply_quality_preset(preset_enum);
        if matches!(preset_enum, omnidesk_media::VideoQualityPreset::Custom) {
            if let Some(fps) = max_fps {
                live.qos.set_max_fps(fps);
            }
            if let Some(kbps) = max_bitrate_kbps {
                live.qos.set_max_bitrate_kbps(kbps);
            }
        }
        live.last_target_fps = live.qos.max_fps().clamp(15, 144);
        let target_kbps = live.qos.current_bitrate_kbps();
        live.last_sent_bitrate_kbps = target_kbps;
        live.seq_tracker.mark_remote_epoch_reset();
        let msg = SessionMessage::SetVideoCodec {
            codec: live.requested_codec,
            chroma: live.chroma,
            target_bitrate_kbps: target_kbps,
        };
        live.session.send_message(&msg).await?;
    }
    Ok(())
}

pub async fn set_session_audio_muted(
    state: &Arc<Controller>,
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

pub async fn select_session_display(
    state: &Arc<Controller>,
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
        live.seq_tracker.reset_stream_state();
        live.video_decoder.reset();
        live.awaiting_keyframe = true;
        live.force_keyframe = true;
        live.keyframe_requested_at = None;
        live.session
            .send_message(&SessionMessage::SelectDisplay { display_id })
            .await?;
    }
    Ok(())
}

pub async fn set_session_privacy(
    state: &Arc<Controller>,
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
            ActiveRemoteSession::Loopback(_) | ActiveRemoteSession::Rdp(_) => {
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

pub async fn send_session_chat(
    state: &Arc<Controller>,
    session_id: String,
    body: String,
) -> Result<Vec<ChatMessage>, String> {
    let ts = now_epoch_ms();
    let session_arc = state.sessions.lock().get(&session_id).cloned();
    if let Some(arc) = session_arc {
        let mut guard = arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard {
            // Replies typed on the host arrive like any other message and are recorded by the
            // session's receive path; there is nothing to wait for here. (Waiting 450 ms for the
            // host's old auto-"ACK" held the session lock and froze the picture.)
            live.session
                .send_message(&SessionMessage::ChatMessage {
                    sender: state.device_id.clone(),
                    text: body.clone(),
                    sent_at_ms: i64::try_from(ts).unwrap_or(0),
                })
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    let mut chats = state.session_chats.lock();
    let list = chats.entry(session_id).or_default();
    list.push(ChatMessage {
        sender_id: state.device_id.clone(),
        body,
        timestamp_ms: ts,
    });
    Ok(list.clone())
}
