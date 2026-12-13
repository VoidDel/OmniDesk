//! The frame pump: receives, orders and decodes video, and answers the host's side messages.

use super::session::{ActiveRemoteSession, bitrate_push_due, p2p_link_info};
use super::video_order::{PendingOrderedFrame, RemoteCursorSnapshot, SeqOrderDecision};
use super::{Controller, SessionHudSnapshot, now_epoch_ms, session_numeric_tag};
use crate::bulk_link::relay_screen_kbps;
use crate::{ChatMessage, SessionTelemetry};
use omnidesk_media::{DecodedVideoOutput, TileDeltaDecoder};
use omnidesk_net::P2pTransportPath;
use omnidesk_privacy::PrivacyState;
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, SessionMessage, WindowsSessionWire,
};
use omnidesk_rdp::RdpFrameOutcome;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub enum NativeFramePixels {
    Decoded(DecodedVideoOutput),
    FullRgba(Vec<u8>),
    DirtyTiles(Vec<(u16, u16, u16, u16, Vec<u8>)>),
}

/// Extracts sub-rectangle `DirtyTiles` from an IronRDP RGBA framebuffer whenever `< 50%` of the
/// screen area changed after frame 0, avoiding full 33 MB (at 4K) CPU clones and GPU texture uploads.
fn extract_rdp_dirty_pixels(
    rgba: &[u8],
    fb_w: u32,
    fb_h: u32,
    seq: u64,
    rects: &[omnidesk_rdp::RdpDirtyRect],
) -> (NativeFramePixels, usize, usize) {
    let expected_len = (fb_w as usize)
        .saturating_mul(fb_h as usize)
        .saturating_mul(4);
    if seq == 0 || fb_w == 0 || fb_h == 0 || rects.is_empty() || rgba.len() < expected_len {
        return (
            NativeFramePixels::FullRgba(rgba.to_vec()),
            rects.len().max(1),
            rgba.len(),
        );
    }

    let mut clamped = Vec::with_capacity(rects.len());
    let mut dirty_area: u64 = 0;
    for r in rects {
        let x0 = u32::from(r.x).min(fb_w);
        let y0 = u32::from(r.y).min(fb_h);
        let x1 = x0.saturating_add(u32::from(r.width)).min(fb_w);
        let y1 = y0.saturating_add(u32::from(r.height)).min(fb_h);
        let rw = x1.saturating_sub(x0);
        let rh = y1.saturating_sub(y0);
        if rw > 0
            && rh > 0
            && let (Ok(ux), Ok(uy), Ok(uw), Ok(uh)) = (
                u16::try_from(x0),
                u16::try_from(y0),
                u16::try_from(rw),
                u16::try_from(rh),
            )
        {
            dirty_area = dirty_area.saturating_add(u64::from(rw) * u64::from(rh));
            clamped.push((ux, uy, uw, uh));
        }
    }

    if clamped.is_empty() {
        return (NativeFramePixels::DirtyTiles(Vec::new()), 0, 0);
    }

    let total_area = u64::from(fb_w) * u64::from(fb_h);
    if clamped.len() > 256 || dirty_area.saturating_mul(2) >= total_area {
        return (
            NativeFramePixels::FullRgba(rgba.to_vec()),
            clamped.len(),
            rgba.len(),
        );
    }

    let stride = (fb_w as usize) * 4;
    let mut tiles = Vec::with_capacity(clamped.len());
    let mut total_bytes = 0usize;
    for (ux, uy, uw, uh) in clamped {
        let x_bytes = (ux as usize) * 4;
        let row_bytes = (uw as usize) * 4;
        let rows = uh as usize;
        let mut sub = Vec::with_capacity(row_bytes * rows);
        for row in 0..rows {
            let off = ((uy as usize) + row) * stride + x_bytes;
            sub.extend_from_slice(&rgba[off..off + row_bytes]);
        }
        total_bytes += sub.len();
        tiles.push((ux, uy, uw, uh, sub));
    }
    let count = tiles.len();
    (NativeFramePixels::DirtyTiles(tiles), count, total_bytes)
}

pub struct NativeFrameResult {
    pub pixels: NativeFramePixels,
    pub net_rtt_ms: f64,
    pub frame_ms: f64,
    pub telemetry: SessionTelemetry,
    pub privacy_active: bool,
    pub displays: Vec<DisplayInfoWire>,
    pub messages: Vec<ChatMessage>,
    pub remote_cursor: Option<RemoteCursorSnapshot>,
    pub windows_sessions: Vec<WindowsSessionWire>,
    pub windows_session_id: u32,
    pub windows_session_ok: bool,
    pub windows_session_detail: Option<String>,
}

impl NativeFrameResult {
    /// Splits the picture from what the session window's toolbar shows.
    pub fn into_parts(self, renderer_backend: String) -> (NativeFramePixels, SessionHudSnapshot) {
        let hud = SessionHudSnapshot {
            renderer_backend,
            net_rtt_ms: self.net_rtt_ms,
            frame_ms: self.frame_ms,
            telemetry: Some(self.telemetry),
            privacy_active: self.privacy_active,
            displays: self.displays,
            messages: self.messages,
            remote_cursor: self.remote_cursor,
            windows_sessions: self.windows_sessions,
            windows_session_id: self.windows_session_id,
            windows_session_ok: self.windows_session_ok,
            windows_session_detail: self.windows_session_detail,
        };
        (self.pixels, hud)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BinaryPlanarYuvMeta {
    display_width: u32,
    display_height: u32,
    y_width: u32,
    y_height: u32,
    uv_width: u32,
    uv_height: u32,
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
    remote_cursor: Option<RemoteCursorSnapshot>,
    windows_sessions: Vec<WindowsSessionWire>,
    windows_session_id: u32,
    windows_session_ok: bool,
    windows_session_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    i420: Option<BinaryPlanarYuvMeta>,
}

pub async fn poll_session_frame_native(
    state: &Arc<Controller>,
    session_id: &str,
) -> Result<NativeFrameResult, String> {
    match poll_session_frame_native_inner(state, session_id).await {
        // Any failure (a send to a closed connection included) may mean the host is gone:
        // report that instead of a transient error the UI would retry forever on a frozen frame.
        Err(err) if !err.starts_with("SESSION_CLOSED:") => {
            let handle = state.sessions.lock().get(session_id).cloned();
            if let Some(handle) = handle
                && let ActiveRemoteSession::P2p(live) = &mut *handle.lock().await
                && let Some(closed) = live.peer_gone()
            {
                return Err(closed);
            }
            Err(err)
        }
        other => other,
    }
}

fn frame_retry_delay(rtt_ms: f64, keyframe: bool) -> Duration {
    let floor = if keyframe { 350.0 } else { 700.0 };
    Duration::from_millis((rtt_ms * 3.0).clamp(floor, 1200.0) as u64)
}

async fn poll_session_frame_native_inner(
    state: &Arc<Controller>,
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
                remote_cursor: None,
                windows_sessions: Vec::new(),
                windows_session_id: 0,
                windows_session_ok: true,
                windows_session_detail: None,
            })
        }
        ActiveRemoteSession::Rdp(rdp) => {
            let t0 = Instant::now();
            let outcome = rdp
                .client
                .step_pdu(Duration::from_millis(16))
                .await
                .map_err(|e| e.to_string())?;
            let (rw, rh) = rdp.client.dimensions();
            rdp.width = u32::from(rw);
            rdp.height = u32::from(rh);
            let frame_ms = t0.elapsed().as_secs_f64() * 1000.0;
            rdp.last_frame_at = Instant::now();
            let seq = rdp.seq;
            rdp.seq += 1;

            let (pixels, dirty_tiles, wire_bytes) = match outcome {
                RdpFrameOutcome::Terminated => {
                    return Err("RDP server terminated session".to_owned());
                }
                RdpFrameOutcome::Updated(rects) => extract_rdp_dirty_pixels(
                    rdp.client.rgba_bytes(),
                    rdp.width,
                    rdp.height,
                    seq,
                    &rects,
                ),
                RdpFrameOutcome::Idle if seq == 0 => {
                    let rgba = rdp.client.rgba_bytes().to_vec();
                    let bytes_len = rgba.len();
                    (NativeFramePixels::FullRgba(rgba), 1, bytes_len)
                }
                RdpFrameOutcome::Idle => (NativeFramePixels::DirtyTiles(Vec::new()), 0, 0),
            };

            let telemetry = SessionTelemetry {
                seq,
                width: rdp.width,
                height: rdp.height,
                codec: CodecFormat::TileLz4,
                chroma: ChromaSubsampling::Yuv444,
                target_fps: 60,
                target_bitrate_kbps: 8_000,
                rtt_ms: 1.5,
                queuing_delay_ms: frame_ms.min(16.0),
                dirty_tiles,
                encrypted_bytes: wire_bytes,
            };
            let displays = vec![DisplayInfoWire {
                id: 0,
                name: "IronRDP Session".to_owned(),
                x: 0,
                y: 0,
                width: rdp.width,
                height: rdp.height,
                scale: 1.0,
                primary: true,
            }];
            let messages = state
                .session_chats
                .lock()
                .get(session_id)
                .cloned()
                .unwrap_or_default();
            Ok(NativeFrameResult {
                pixels,
                net_rtt_ms: 1.5,
                frame_ms,
                telemetry,
                privacy_active,
                displays,
                messages,
                remote_cursor: None,
                windows_sessions: Vec::new(),
                windows_session_id: 0,
                windows_session_ok: true,
                windows_session_detail: None,
            })
        }
        ActiveRemoteSession::P2p(live) => {
            if live.remote_closed {
                return Err(live.closed_error());
            }
            // The host acks this probe on the same loop that encodes. Measuring while a
            // frame is in flight folds 4K encode time into "ping" and then into the pipeline
            // depth, so a LAN path stays pinned at the relay-sized RTT.
            let should_probe = live.inflight_frame_requests == 0
                && live
                    .last_probe_at
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
            if should_probe {
                let probe_start = Instant::now();
                if live
                    .session
                    .send_message(&SessionMessage::FrameTimingProbe {
                        probe_id: live.seq,
                        sent_at_us: 0,
                        target_bitrate_kbps: live.last_target_bitrate_kbps,
                    })
                    .await
                    .is_ok()
                    && live
                        .recv_matching(
                            session_id,
                            &state.session_chats,
                            Duration::from_secs(3),
                            |m| matches!(m, SessionMessage::FrameTimingAck { .. }),
                        )
                        .await
                        .is_ok()
                {
                    live.net_rtt_ms = probe_start.elapsed().as_secs_f64() * 1000.0;
                    live.last_probe_at = Some(Instant::now());
                    live.last_sent_bitrate_kbps = live.last_target_bitrate_kbps;
                    live.last_bitrate_push_at = Instant::now();
                }
            } else if live.inflight_frame_requests > 0
                && bitrate_push_due(
                    live.last_target_bitrate_kbps,
                    live.last_sent_bitrate_kbps,
                    live.last_bitrate_push_at.elapsed(),
                )
            {
                // A pipelined stream is rarely idle, so the idle RTT probe above stops carrying
                // bitrate updates. Push the new target without waiting for the ack.
                let _ = live
                    .session
                    .send_message(&SessionMessage::FrameTimingProbe {
                        probe_id: live.seq,
                        sent_at_us: 0,
                        target_bitrate_kbps: live.last_target_bitrate_kbps,
                    })
                    .await;
                live.last_sent_bitrate_kbps = live.last_target_bitrate_kbps;
                live.last_bitrate_push_at = Instant::now();
            }

            let t0 = Instant::now();
            let is_kf = live.seq == 0 || live.force_keyframe || live.awaiting_keyframe;
            // Credit window: each RequestFrame is one credit. Keep enough requests in flight to
            // cover the round trip at the target frame rate (~RTT / frame interval + 1), so the
            // frame rate is no longer capped at pipeline/RTT (e.g. 15 fps at 200 ms). Shrink the
            // window when frames start queuing so we never build a standing queue.
            let interval_ms = 1000.0 / f64::from(live.last_target_fps.clamp(10, 144));
            let rtt_est_ms = if live.session.is_lan_path() {
                live.net_rtt_ms
            } else {
                let min_latency = live.qos.min_rtt_ms();
                if min_latency.is_finite() && min_latency < 1000.0 {
                    min_latency
                } else {
                    live.net_rtt_ms
                }
            };
            let mut credits = ((rtt_est_ms / interval_ms).ceil() as u8)
                .saturating_add(1)
                .clamp(1, 8);
            if live.last_queuing_delay_ms > 120.0 {
                credits = (credits / 2).max(1);
            } else if live.last_queuing_delay_ms > 45.0 {
                credits = credits.saturating_sub(1).max(1);
            }
            let desired_pipeline: u8 = if is_kf { 1 } else { credits };
            if is_kf {
                // RTT-adaptive keyframe retry throttle: heals lost recovery keyframes quickly on
                // LAN/WAN (350 ms floor) without flooding high-latency relays with back-to-back IDRs.
                let kf_retry_interval = frame_retry_delay(live.net_rtt_ms, true);
                if live
                    .keyframe_requested_at
                    .is_none_or(|t| t.elapsed() >= kf_retry_interval)
                {
                    live.session
                        .send_message(&SessionMessage::RequestFrame { keyframe: true })
                        .await?;
                    live.inflight_frame_requests = live.inflight_frame_requests.saturating_add(1);
                    live.request_sent_at.push_back(Instant::now());
                    live.keyframe_requested_at = Some(Instant::now());
                }
            } else {
                while live.inflight_frame_requests < desired_pipeline {
                    live.session
                        .send_message(&SessionMessage::RequestFrame { keyframe: false })
                        .await?;
                    live.inflight_frame_requests += 1;
                    live.request_sent_at.push_back(Instant::now());
                }
            }
            let frame_timeout = if is_kf {
                Duration::from_secs(5)
            } else {
                Duration::from_secs(3)
            };
            // A lost request should not stall the entire 3–5 s receive budget. Retry
            // once inside that budget, keeping the original credit and latency sample.
            let deadline = Instant::now() + frame_timeout;
            let retry_after = frame_retry_delay(live.net_rtt_ms, is_kf);
            let video = |m: &SessionMessage| matches!(m, SessionMessage::VideoFrame { .. });
            let first = live
                .recv_matching(session_id, &state.session_chats, retry_after, video)
                .await;
            let next_video = match first {
                Err(err)
                    if err == super::session::MESSAGE_TIMEOUT
                        && !live.remote_closed
                        && Instant::now() < deadline =>
                {
                    if let Some(closed) = live.peer_gone() {
                        return Err(closed);
                    }
                    live.session
                        .send_message(&SessionMessage::RequestFrame { keyframe: is_kf })
                        .await?;
                    if is_kf {
                        live.keyframe_requested_at = Some(Instant::now());
                    }
                    live.recv_matching(
                        session_id,
                        &state.session_chats,
                        deadline.saturating_duration_since(Instant::now()),
                        video,
                    )
                    .await
                    .ok()
                }
                other => other.ok(),
            };
            match next_video {
                Some(SessionMessage::VideoFrame {
                    seq: wire_seq,
                    pts_us,
                    width,
                    height,
                    tiles,
                    bitstream,
                    codec,
                    chroma,
                    keyframe,
                    ..
                }) => {
                    live.inflight_frame_requests = live.inflight_frame_requests.saturating_sub(1);
                    let request_latency_ms = live
                        .request_sent_at
                        .pop_front()
                        .map(|t| t.elapsed().as_secs_f64() * 1000.0);
                    // Requests reset by timeouts/decode errors leave stale entries: trim to match.
                    while live.request_sent_at.len() > usize::from(live.inflight_frame_requests) {
                        live.request_sent_at.pop_front();
                    }
                    live.consecutive_frame_timeouts = 0;
                    let is_bitstream = !bitstream.is_empty() && codec != CodecFormat::TileLz4;
                    if is_bitstream
                        && codec != live.requested_codec
                        && keyframe
                        && live.codec_allowed(codec)
                    {
                        // A keyframe in another codec means the host substituted the codec (e.g. it
                        // has no GPU HEVC encoder and switched itself to H.264): adopt it.
                        tracing::warn!(
                            session_id,
                            requested = ?live.requested_codec,
                            received = ?codec,
                            "Host substituted video codec; adopting host codec"
                        );
                        live.video_decoder.reset();
                        live.seq_tracker.reset_stream_state();
                        live.requested_codec = codec;
                        live.requested_codec_confirmed = true;
                        live.awaiting_keyframe = false;
                    }
                    if is_bitstream && codec != live.requested_codec {
                        // Stale frame of the previous codec still in flight after a codec switch.
                        // Never decode it on the freshly reset decoder (that used to trip the
                        // recovery ladder and silently revert the host back to H.264).
                        live.stale_codec_frames = live.stale_codec_frames.saturating_add(1);
                        live.force_keyframe = true;
                        if live.stale_codec_frames % 8 == 0 {
                            // SetVideoCodec may have been lost on a lossy UDP path: resend it.
                            live.seq_tracker.mark_remote_epoch_reset();
                            let _ = live
                                .session
                                .send_message(&SessionMessage::SetVideoCodec {
                                    codec: live.requested_codec,
                                    chroma: live.chroma,
                                    target_bitrate_kbps: live.last_target_bitrate_kbps,
                                })
                                .await;
                            live.keyframe_requested_at = None;
                        }
                        if live.stale_codec_frames < 32 {
                            return Err(format!("正在切换到 {:?} 编码...", live.requested_codec));
                        }
                        // Host persistently ignores the switch (e.g. it cannot encode that codec):
                        // accept what it sends instead of hanging forever.
                        if !live.codec_allowed(codec) {
                            // This machine has no hardware decoder for it: use the tile codec.
                            tracing::warn!(
                                session_id,
                                requested = ?live.requested_codec,
                                received = ?codec,
                                "Host ignored codec switch with a codec this machine cannot decode in hardware; switching to TileLz4"
                            );
                            let kbps = live.last_target_bitrate_kbps;
                            live.switch_video_codec(CodecFormat::TileLz4, kbps).await;
                            return Err("正在切换到 TileLz4 编码...".to_owned());
                        }
                        tracing::warn!(
                            session_id,
                            requested = ?live.requested_codec,
                            received = ?codec,
                            "Host ignored codec switch; accepting host codec"
                        );
                        live.requested_codec = codec;
                        live.video_decoder.reset();
                        live.seq_tracker.reset_stream_state();
                        live.awaiting_keyframe = true;
                    }
                    live.stale_codec_frames = 0;

                    let reorder_budget =
                        Duration::from_millis((live.net_rtt_ms * 0.65).clamp(25.0, 65.0) as u64);
                    let seq_decision = live.seq_tracker.push(
                        PendingOrderedFrame {
                            seq: wire_seq,
                            pts_us,
                            width,
                            height,
                            codec,
                            chroma,
                            keyframe,
                            tiles,
                            bitstream,
                        },
                        live.awaiting_keyframe,
                        Instant::now(),
                        reorder_budget,
                    );

                    let mut out_width = width.max(1);
                    let mut out_height = height.max(1);
                    let mut out_codec = codec;
                    let mut out_chroma = chroma;
                    let mut new_picture = false;

                    let (pixels, dirty_tiles, wire_bytes) = match seq_decision {
                        SeqOrderDecision::NoOpIdle => {
                            live.force_keyframe = live.awaiting_keyframe;
                            if live.width > 0 && live.height > 0 {
                                out_width = live.width;
                                out_height = live.height;
                            }
                            (NativeFramePixels::DirtyTiles(Vec::new()), 0usize, 0usize)
                        }
                        SeqOrderDecision::NeedKeyframeGap {
                            expected_seq,
                            got_seq,
                        } => {
                            tracing::warn!(
                                session_id,
                                expected_seq,
                                got_seq,
                                ?codec,
                                rtt_ms = live.net_rtt_ms,
                                "VideoFrame sequence gap detected; resetting reference chain and requesting IDR keyframe"
                            );
                            if codec != CodecFormat::TileLz4 {
                                live.video_decoder.reset();
                            }
                            live.awaiting_keyframe = true;
                            live.force_keyframe = true;
                            let gap_kf_throttle = Duration::from_millis(
                                (live.net_rtt_ms * 1.5).clamp(120.0, 600.0) as u64,
                            );
                            if live
                                .keyframe_requested_at
                                .is_none_or(|t| t.elapsed() >= gap_kf_throttle)
                                && live
                                    .session
                                    .send_message(&SessionMessage::RequestFrame { keyframe: true })
                                    .await
                                    .is_ok()
                            {
                                live.inflight_frame_requests =
                                    live.inflight_frame_requests.saturating_add(1);
                                live.request_sent_at.push_back(Instant::now());
                                live.keyframe_requested_at = Some(Instant::now());
                            }
                            if live.width > 0 && live.height > 0 {
                                out_width = live.width;
                                out_height = live.height;
                            }
                            (NativeFramePixels::DirtyTiles(Vec::new()), 0usize, 0usize)
                        }
                        SeqOrderDecision::Ready(ordered_frames) => {
                            live.force_keyframe = false;
                            new_picture = live.seq_tracker.shows_new_picture(&ordered_frames);
                            let mut latest_decoded: Option<DecodedVideoOutput> = None;
                            let mut accumulated_tiles: Vec<(u16, u16, u16, u16, Vec<u8>)> =
                                Vec::new();
                            let mut total_dirty_units = 0usize;
                            let mut total_wire_bytes = 0usize;

                            for f in ordered_frames {
                                out_width = f.width;
                                out_height = f.height;
                                out_codec = f.codec;
                                out_chroma = f.chroma;
                                live.negotiated_codec = f.codec;
                                if live.width != f.width || live.height != f.height {
                                    live.width = f.width;
                                    live.height = f.height;
                                    live.qos.set_dimensions(f.width, f.height);
                                }

                                if !f.bitstream.is_empty() && f.codec != CodecFormat::TileLz4 {
                                    if let Some((rec, started, _)) = live.recorder.as_mut() {
                                        let offset_ms =
                                            started.elapsed().as_millis().min(u128::from(u32::MAX))
                                                as u32;
                                        let _ = rec.write_chunk(offset_ms, &f.bitstream);
                                    }
                                    match live.video_decoder.decode_native(
                                        f.codec,
                                        f.width,
                                        f.height,
                                        f.keyframe,
                                        &f.bitstream,
                                    ) {
                                        Ok(d) => {
                                            live.consecutive_decode_errors = 0;
                                            live.awaiting_keyframe = false;
                                            if f.codec == live.requested_codec {
                                                live.requested_codec_confirmed = true;
                                            }
                                            if f.keyframe {
                                                live.keyframe_requested_at = None;
                                            }
                                            total_wire_bytes += f.bitstream.len();
                                            total_dirty_units += 1;
                                            accumulated_tiles.clear();
                                            latest_decoded = Some(d);
                                        }
                                        Err(err) => {
                                            live.consecutive_decode_errors =
                                                live.consecutive_decode_errors.saturating_add(1);
                                            live.inflight_frame_requests = 0;
                                            live.request_sent_at.clear();
                                            live.video_decoder.reset();
                                            live.seq_tracker.reset_stream_state();
                                            live.awaiting_keyframe = true;
                                            live.force_keyframe = true;
                                            live.keyframe_requested_at = None;
                                            let fallback_kbps =
                                                live.last_target_bitrate_kbps.clamp(400, 1_200);
                                            live.last_target_bitrate_kbps = fallback_kbps;

                                            // Only true decode failures on sequence-verified frames
                                            // reach here, so each step is a genuine escalation signal.
                                            let next = if f.codec == CodecFormat::H264
                                                && live.requested_codec == CodecFormat::H264
                                                && live.codec_fallback_stage == 0
                                                && live.consecutive_decode_errors == 1
                                            {
                                                None
                                            } else {
                                                let mut target = f.codec;
                                                while (target == f.codec
                                                    || !live.codec_allowed(target))
                                                    && live.codec_fallback_stage < 3
                                                {
                                                    live.codec_fallback_stage += 1;
                                                    target = match live.codec_fallback_stage {
                                                        1 => CodecFormat::H265,
                                                        2 => CodecFormat::H264,
                                                        _ => CodecFormat::TileLz4,
                                                    };
                                                }
                                                Some(target)
                                            };
                                            match next {
                                                None => {
                                                    tracing::warn!(
                                                        session_id,
                                                        codec = ?f.codec,
                                                        width = f.width,
                                                        height = f.height,
                                                        keyframe = f.keyframe,
                                                        bytes = f.bitstream.len(),
                                                        error = %err,
                                                        "H.264 keyframe decode failed; resetting remote H.264 encoder headers"
                                                    );
                                                    live.force_remote_h264_header_reset(
                                                        fallback_kbps,
                                                    )
                                                    .await;
                                                }
                                                Some(target) if target != f.codec => {
                                                    tracing::warn!(
                                                        session_id,
                                                        from_codec = ?f.codec,
                                                        to_codec = ?target,
                                                        stage = live.codec_fallback_stage,
                                                        error = %err,
                                                        "Keyframe decode failed; escalating remote codec fallback"
                                                    );
                                                    live.negotiated_codec = target;
                                                    live.requested_codec = target;
                                                    live.requested_codec_confirmed = false;
                                                    live.seq_tracker.mark_remote_epoch_reset();
                                                    let _ = live
                                                        .session
                                                        .send_message(
                                                            &SessionMessage::SetVideoCodec {
                                                                codec: target,
                                                                chroma: live.chroma,
                                                                target_bitrate_kbps: fallback_kbps,
                                                            },
                                                        )
                                                        .await;
                                                }
                                                Some(_) => {}
                                            }
                                            return Err(format!(
                                                "远端视频流自动恢复中 (第 {} 次, 当前编码 {:?})...",
                                                live.consecutive_decode_errors,
                                                live.requested_codec
                                            ));
                                        }
                                    }
                                } else if f.codec == CodecFormat::TileLz4 || !f.tiles.is_empty() {
                                    live.awaiting_keyframe = false;
                                    if f.keyframe {
                                        live.keyframe_requested_at = None;
                                        accumulated_tiles.clear();
                                    }
                                    let wb: usize = f.tiles.iter().map(|t| t.lz4_rgba.len()).sum();
                                    let dec_tiles = TileDeltaDecoder::decode_dirty_tiles(&f.tiles)
                                        .map_err(|e| e.to_string())?;
                                    total_dirty_units += dec_tiles.len();
                                    total_wire_bytes += wb;
                                    latest_decoded = None;
                                    accumulated_tiles.extend(dec_tiles);
                                }
                            }

                            if let Some(d) = latest_decoded {
                                (
                                    NativeFramePixels::Decoded(d),
                                    total_dirty_units.max(1),
                                    total_wire_bytes,
                                )
                            } else {
                                (
                                    NativeFramePixels::DirtyTiles(accumulated_tiles),
                                    total_dirty_units,
                                    total_wire_bytes,
                                )
                            }
                        }
                    };
                    let width = out_width;
                    let height = out_height;
                    let codec = out_codec;
                    let chroma = out_chroma;

                    let frame_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let elapsed_ms = live.last_frame_at.elapsed().as_millis() as u64;
                    live.last_frame_at = Instant::now();
                    // frame_ms includes capture, encode and decode. Feeding it in here made a
                    // slow 4K encode look like queuing delay and collapsed bitrate to the floor.
                    // On relayed / public paths the request-to-frame latency is the real queuing
                    // signal once requests are pipelined (idle RTT probes become rare).
                    let delay_sample_ms = match request_latency_ms {
                        Some(lat) if !live.session.is_lan_path() => lat,
                        _ => live.net_rtt_ms,
                    };
                    live.qos
                        .set_path_cap_kbps(relay_screen_kbps(&live.session.path));
                    if dirty_tiles > 0 && !new_picture {
                        live.qos.on_refinement();
                    }
                    let qos_snap = live.qos.on_delay_sample(
                        delay_sample_ms,
                        dirty_tiles > 0 && new_picture,
                        elapsed_ms.max(1),
                    );
                    live.last_target_bitrate_kbps = qos_snap.target_bitrate_kbps;
                    live.last_target_fps = qos_snap.target_fps;
                    live.last_queuing_delay_ms = qos_snap.queuing_delay_ms;
                    live.bulk_link.set_video_kbps(qos_snap.target_bitrate_kbps);
                    live.bulk_link.set_path(&live.session.path);
                    if qos_snap.needs_quality_refresh {
                        live.force_keyframe = true;
                    }

                    let eff_privacy = live.remote_privacy_active.unwrap_or(privacy_active);
                    let net_rtt_ms = live.net_rtt_ms;
                    let live_path_prefix = if live.session.is_quic() { "QUIC " } else { "" };
                    let live_path_desc = if live.session.is_ws_bridged() {
                        format!("{live_path_prefix}{:?} (TCP-WS)", live.session.path)
                    } else {
                        format!("{live_path_prefix}{:?}", live.session.path)
                    };
                    if let Some(meta) = state.session_meta.lock().get_mut(session_id) {
                        meta.width = width;
                        meta.height = height;
                        meta.rtt_ms = net_rtt_ms;
                        meta.privacy_active = eff_privacy;
                        if meta.transport_path != live_path_desc {
                            meta.transport_path = live_path_desc;
                            // The path can change mid-session (relay upgraded to direct).
                            meta.link = Some(p2p_link_info(&live.session));
                        }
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
                        privacy_active: eff_privacy,
                        displays,
                        messages,
                        remote_cursor: live.cursor_state.clone(),
                        windows_sessions: live.windows_sessions.clone(),
                        windows_session_id: live.windows_session_id,
                        windows_session_ok: live.windows_session_ok,
                        windows_session_detail: live.windows_session_detail.clone(),
                    })
                }
                _ => {
                    if let Some(closed) = live.peer_gone() {
                        return Err(closed);
                    }
                    live.inflight_frame_requests = 0;
                    live.request_sent_at.clear();
                    live.force_keyframe = true;
                    live.consecutive_frame_timeouts =
                        live.consecutive_frame_timeouts.saturating_add(1);
                    let partial = live.session.take_partial_reassembly_diagnostic();
                    let next_bitrate = match live.consecutive_frame_timeouts {
                        1 => live.last_target_bitrate_kbps.min(1_200),
                        2 => live.last_target_bitrate_kbps.min(600),
                        _ => live.last_target_bitrate_kbps.min(350),
                    };
                    live.last_target_bitrate_kbps = next_bitrate;
                    live.keyframe_requested_at = None;
                    if live.requested_codec != CodecFormat::H264
                        && live.requested_codec != CodecFormat::TileLz4
                        && !live.requested_codec_confirmed
                        && live.consecutive_frame_timeouts >= 2
                    {
                        // The host never delivered the requested codec (older hosts fall back to
                        // 1-18s/frame software HEVC when the GPU lacks an encoder): revert to
                        // H.264 where both sides have it in hardware, else the next codec.
                        let failed = live.requested_codec;
                        let options = live.codec_options();
                        let fallback = if options.contains(&CodecFormat::H264) {
                            CodecFormat::H264
                        } else {
                            options
                                .into_iter()
                                .find(|c| *c != failed)
                                .unwrap_or(CodecFormat::TileLz4)
                        };
                        tracing::warn!(
                            session_id,
                            requested = ?failed,
                            ?fallback,
                            "Requested codec never arrived; reverting remote stream"
                        );
                        live.switch_video_codec(fallback, next_bitrate).await;
                        return Err(format!(
                            "对方设备无法实时输出 {failed:?} 编码（可能缺少硬件编码器），已自动切换到 {fallback:?}"
                        ));
                    }
                    // Only recreate the remote hardware encoder when we never received SPS/PPS or
                    // after repeated timeouts; a plain keyframe request is enough otherwise.
                    if live.requested_codec == CodecFormat::H264
                        && (!live.video_decoder.has_h264_param_sets()
                            || live.consecutive_frame_timeouts >= 2)
                    {
                        live.force_remote_h264_header_reset(next_bitrate).await;
                    } else {
                        // Re-assert the requested codec (also repairs a lost SetVideoCodec).
                        live.seq_tracker.mark_remote_epoch_reset();
                        let _ = live
                            .session
                            .send_message(&SessionMessage::SetVideoCodec {
                                codec: live.requested_codec,
                                chroma: live.chroma,
                                target_bitrate_kbps: next_bitrate,
                            })
                            .await;
                    }
                    if live.consecutive_frame_timeouts == 3 && live.width > 1280 {
                        let _ = live
                            .session
                            .send_message(&SessionMessage::SetDisplayResolution {
                                width: 1280,
                                height: 720,
                                scale: 1.0,
                            })
                            .await;
                    }
                    let path_kind = match live.session.path {
                        P2pTransportPath::DirectUdp(_) => "DirectUdp",
                        P2pTransportPath::BlindRelay { .. } => "BlindRelay",
                    };
                    let detail = if let Some((_mid, got, total)) = partial {
                        format!(
                            "UDP 分片丢包 ({got}/{total}, {path_kind}, RTT {:.0}ms)，已自动降码率至 {next_bitrate} kbps 重试；如持续丢包请右键目标选择「仅中转」",
                            live.net_rtt_ms
                        )
                    } else {
                        format!(
                            "未收到远端画面分片 ({path_kind}, RTT {:.0}ms, 第 {} 次重试，码率 {next_bitrate} kbps)；对方可能处于锁屏/息屏状态，或可右键选择「仅中转」",
                            live.net_rtt_ms, live.consecutive_frame_timeouts
                        )
                    };
                    tracing::warn!(
                        session_id,
                        seq = live.seq,
                        is_kf,
                        path = path_kind,
                        rtt_ms = live.net_rtt_ms,
                        ?partial,
                        next_bitrate,
                        timeouts = live.consecutive_frame_timeouts,
                        "Timed out waiting for VideoFrame; stepping down bitrate and requesting fresh keyframe"
                    );
                    Err(detail)
                }
            }
        }
    }
}

fn pack_strided_plane(out: &mut Vec<u8>, src: &[u8], width: u32, height: u32, stride: usize) {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 {
        return;
    }
    if stride == w && src.len() >= w * h {
        out.extend_from_slice(&src[..w * h]);
        return;
    }
    let eff_stride = stride.max(w);
    for row in 0..h {
        let start = row * eff_stride;
        let end = start + w;
        if end <= src.len() {
            out.extend_from_slice(&src[start..end]);
        } else if start < src.len() {
            let avail = src.len() - start;
            out.extend_from_slice(&src[start..]);
            out.resize(out.len() + (w - avail), 0);
        } else {
            out.resize(out.len() + w, 0);
        }
    }
}

/// Binary IPC frame transport (primary on Windows WebGL2 ANGLE D3D11, fallback on macOS/Linux).
/// Zero Base64 encoding and zero CPU YUV->RGBA conversion for planar I420/I444 frames:
/// `[header_len: u32 LE | header_json | tile_count: u32 LE | tiles... | optional Y+U+V planes]`.
pub async fn poll_session_frame_binary(
    state: &Arc<Controller>,
    session_id: String,
) -> Result<Vec<u8>, String> {
    let raw = poll_session_frame_native(state, &session_id).await?;
    let telemetry = raw.telemetry.clone();
    let w = telemetry.width;
    let h = telemetry.height;
    let (pixels, hud) = raw.into_parts("WebGL2".to_owned());
    state.hud_snapshots.lock().insert(session_id, hud.clone());

    enum PlanarPack {
        I420(omnidesk_media::I420Frame),
        I444(omnidesk_media::I444Frame),
    }

    let mut tiles: Vec<(u32, u32, u32, u32, Vec<u8>)> = Vec::new();
    let mut planar_source: Option<PlanarPack> = None;
    let mut planar_meta: Option<BinaryPlanarYuvMeta> = None;
    let mut planar_len: usize = 0;

    match pixels {
        NativeFramePixels::Decoded(DecodedVideoOutput::I420 {
            display_width,
            display_height,
            frame,
        }) => {
            let y_w = frame.width.max(2);
            let y_h = frame.height.max(2);
            let uv_w = y_w.div_ceil(2);
            let uv_h = y_h.div_ceil(2);
            planar_len = (y_w as usize) * (y_h as usize) + 2 * (uv_w as usize) * (uv_h as usize);
            planar_meta = Some(BinaryPlanarYuvMeta {
                display_width: display_width.max(1),
                display_height: display_height.max(1),
                y_width: y_w,
                y_height: y_h,
                uv_width: uv_w,
                uv_height: uv_h,
            });
            planar_source = Some(PlanarPack::I420(frame));
        }
        NativeFramePixels::Decoded(DecodedVideoOutput::Nv12 {
            display_width,
            display_height,
            frame,
            ..
        }) => {
            if let Ok(i420) = omnidesk_media::yuv::nv12_to_i420(
                &frame.data,
                frame.stride,
                frame.width,
                frame.height,
                display_width,
                display_height,
            ) {
                let y_w = i420.width.max(2);
                let y_h = i420.height.max(2);
                let uv_w = y_w.div_ceil(2);
                let uv_h = y_h.div_ceil(2);
                planar_len =
                    (y_w as usize) * (y_h as usize) + 2 * (uv_w as usize) * (uv_h as usize);
                planar_meta = Some(BinaryPlanarYuvMeta {
                    display_width: display_width.max(1),
                    display_height: display_height.max(1),
                    y_width: y_w,
                    y_height: y_h,
                    uv_width: uv_w,
                    uv_height: uv_h,
                });
                planar_source = Some(PlanarPack::I420(i420));
            }
        }
        NativeFramePixels::Decoded(DecodedVideoOutput::I444 {
            display_width,
            display_height,
            frame,
        }) => {
            let y_w = frame.width.max(2);
            let y_h = frame.height.max(2);
            planar_len = 3 * (y_w as usize) * (y_h as usize);
            planar_meta = Some(BinaryPlanarYuvMeta {
                display_width: display_width.max(1),
                display_height: display_height.max(1),
                y_width: y_w,
                y_height: y_h,
                uv_width: y_w,
                uv_height: y_h,
            });
            planar_source = Some(PlanarPack::I444(frame));
        }
        NativeFramePixels::Decoded(DecodedVideoOutput::Rgba(rgba_frame)) => {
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

    let header = BinaryFrameHeader {
        net_rtt_ms: hud.net_rtt_ms,
        frame_ms: hud.frame_ms,
        telemetry,
        privacy_active: hud.privacy_active,
        displays: hud.displays,
        messages: hud.messages,
        remote_cursor: hud.remote_cursor,
        windows_sessions: hud.windows_sessions,
        windows_session_id: hud.windows_session_id,
        windows_session_ok: hud.windows_session_ok,
        windows_session_detail: hud.windows_session_detail,
        i420: planar_meta,
    };
    let header_bytes = serde_json::to_vec(&header).map_err(|e| e.to_string())?;

    // Single exact-capacity allocation: pack Y/U/V planes directly into `out` without an
    // intermediate 3.1 MB (1080p) / 12.4 MB (4K) buffer!
    let pixel_bytes: usize = tiles.iter().map(|(_, _, _, _, b)| 20 + b.len()).sum();
    let mut out = Vec::with_capacity(8 + header_bytes.len() + pixel_bytes + planar_len);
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
    match planar_source {
        Some(PlanarPack::I420(frame)) => {
            let y_w = frame.width.max(2);
            let y_h = frame.height.max(2);
            let uv_w = y_w.div_ceil(2);
            let uv_h = y_h.div_ceil(2);
            pack_strided_plane(&mut out, &frame.y, y_w, y_h, frame.y_stride);
            pack_strided_plane(&mut out, &frame.u, uv_w, uv_h, frame.u_stride);
            pack_strided_plane(&mut out, &frame.v, uv_w, uv_h, frame.v_stride);
        }
        Some(PlanarPack::I444(frame)) => {
            let y_w = frame.width.max(2);
            let y_h = frame.height.max(2);
            pack_strided_plane(&mut out, &frame.y, y_w, y_h, frame.stride);
            pack_strided_plane(&mut out, &frame.u, y_w, y_h, frame.stride);
            pack_strided_plane(&mut out, &frame.v, y_w, y_h, frame.stride);
        }
        None => {}
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_retry_adapts_to_rtt_and_leaves_time_for_a_reply() {
        assert_eq!(frame_retry_delay(10.0, true), Duration::from_millis(350));
        assert_eq!(frame_retry_delay(10.0, false), Duration::from_millis(700));
        assert_eq!(frame_retry_delay(300.0, true), Duration::from_millis(900));
        assert_eq!(
            frame_retry_delay(1500.0, false),
            Duration::from_millis(1200)
        );
    }

    #[test]
    fn pack_strided_plane_strips_row_padding_for_webgl_upload() {
        // Simulate a 4x3 Y plane with OpenH264 stride=6 (2 padding bytes per row).
        let src = vec![
            10, 11, 12, 13, 0xFF, 0xFF, // row 0
            20, 21, 22, 23, 0xFF, 0xFF, // row 1
            30, 31, 32, 33, 0xFF, 0xFF, // row 2
        ];
        let mut out = Vec::new();
        pack_strided_plane(&mut out, &src, 4, 3, 6);
        assert_eq!(out, vec![10, 11, 12, 13, 20, 21, 22, 23, 30, 31, 32, 33]);
    }

    #[test]
    fn extract_rdp_dirty_pixels_uploads_subrects_only_for_partial_updates() {
        let w = 8u32;
        let h = 8u32;
        let mut fb = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let off = ((y * w + x) * 4) as usize;
                fb[off] = x as u8;
                fb[off + 1] = y as u8;
                fb[off + 2] = 0xAA;
                fb[off + 3] = 0xFF;
            }
        }
        let small_rect = [omnidesk_rdp::RdpDirtyRect {
            x: 2,
            y: 3,
            width: 2,
            height: 2,
        }];

        // Frame 0 always uploads full framebuffer to seed GPU texture.
        let (p0, _, b0) = extract_rdp_dirty_pixels(&fb, w, h, 0, &small_rect);
        assert!(matches!(p0, NativeFramePixels::FullRgba(_)));
        assert_eq!(b0, fb.len());

        // Subsequent small update (<50% area) uploads only the 2x2 sub-rectangle (16 bytes).
        let (p1, cnt1, b1) = extract_rdp_dirty_pixels(&fb, w, h, 1, &small_rect);
        assert_eq!(cnt1, 1);
        assert_eq!(b1, 16);
        match p1 {
            NativeFramePixels::DirtyTiles(tiles) => {
                assert_eq!(tiles.len(), 1);
                assert_eq!(
                    (tiles[0].0, tiles[0].1, tiles[0].2, tiles[0].3),
                    (2, 3, 2, 2)
                );
                assert_eq!(&tiles[0].4[0..4], &[2, 3, 0xAA, 0xFF]);
                assert_eq!(&tiles[0].4[12..16], &[3, 4, 0xAA, 0xFF]);
            }
            _ => panic!("expected DirtyTiles for small RDP update"),
        }
    }
}
