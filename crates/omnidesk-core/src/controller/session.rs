//! The live sessions a controller holds, why they end, and their keep-alive.

use super::video_order::{RemoteCursorSnapshot, VideoSeqTracker, encode_cursor_png_data_url};
use super::{ClipboardSync, Controller, SharedPtyBuffer, now_epoch_ms};
use crate::bulk_link::BulkLink;
use crate::{ChatMessage, EncryptedSessionPipeline};
use omnidesk_input::KeyboardMode;
use omnidesk_media::{
    OpusAudioDecoder, SystemAudioPlayer, TileDeltaDecoder, UnifiedVideoDecoder, VideoQosController,
};
use omnidesk_net::{BulkUdpLane, EncryptedUdpPeerSession, SessionLinkSummary as SessionLinkInfo};
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, SessionMessage, WindowsSessionWire,
};
use omnidesk_rdp::{IronRdpClientSession, PortForwardMux};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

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
    pub(crate) seq_tracker: VideoSeqTracker,
    pub force_keyframe: bool,
    pub inflight_frame_requests: u8,
    /// Send times of outstanding `RequestFrame`s (FIFO), for request-to-frame latency.
    pub request_sent_at: std::collections::VecDeque<Instant>,
    /// Most recent QoS frame-rate target and queuing delay (drive the credit window).
    pub last_target_fps: u32,
    pub last_queuing_delay_ms: f64,
    /// Bitrate last pushed to the host and when (pipelined sessions rarely go idle for probes).
    pub last_sent_bitrate_kbps: u32,
    pub last_bitrate_push_at: Instant,
    pub consecutive_frame_timeouts: u32,
    pub consecutive_decode_errors: u32,
    /// After a decode failure, discard stale in-flight inter frames until a fresh keyframe arrives.
    pub awaiting_keyframe: bool,
    /// Codec recovery ladder stage: 0 = H.264 header reset, 1 = H.265, 2 = H.264, 3 = TileLz4 (terminal).
    pub codec_fallback_stage: u8,
    /// Throttles keyframe requests so stale-frame draining never triggers a keyframe storm.
    pub keyframe_requested_at: Option<Instant>,
    pub net_rtt_ms: f64,
    pub last_probe_at: Option<Instant>,
    pub last_frame_at: Instant,
    pub negotiated_codec: CodecFormat,
    /// Codec the controller has asked the host to send (user choice or recovery fallback).
    /// Bitstream frames of any other codec are stale in-flight frames and are discarded.
    pub requested_codec: CodecFormat,
    /// Consecutive discarded frames whose codec mismatched `requested_codec`.
    pub stale_codec_frames: u32,
    /// Whether at least one frame of `requested_codec` decoded successfully since it was requested.
    pub requested_codec_confirmed: bool,
    /// Codecs the host encodes in hardware (`HostVideoCaps`); `None` until an older host is
    /// known not to say.
    pub host_hw_encoders: Option<Vec<CodecFormat>>,
    /// Whether the user picked the codec in the session menu (else the best one is chosen).
    pub codec_user_chosen: bool,
    /// Set once either side sent `SessionClose` (or the host stopped responding).
    pub remote_closed: bool,
    /// Why the session ended, shown to the user (see [`describe_peer_close`]).
    pub end_reason: Option<String>,
    /// Last time any message arrived from the host (liveness detection).
    pub last_rx_at: Instant,
    pub chroma: ChromaSubsampling,
    pub keyboard_mode: KeyboardMode,
    pub mux: Arc<PortForwardMux>,
    /// Commands (PTY input, reads, resizes) queued while the frame pump holds this session.
    pub cmd_rx: mpsc::UnboundedReceiver<SessionMessage>,
    pub tunnel_inbound: HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>,
    pub tunnel_open_acks: HashMap<u32, oneshot::Sender<Result<(), String>>>,
    pub(crate) pty_buffers: HashMap<String, Arc<SharedPtyBuffer>>,
    pub bulk_lane: Option<Arc<BulkUdpLane>>,
    pub bulk_link: Arc<BulkLink>,
    pub cursor_shapes: HashMap<u64, (u16, u16, u16, u16, String)>,
    pub cursor_state: Option<RemoteCursorSnapshot>,
    pub remote_privacy_active: Option<bool>,
    pub last_target_bitrate_kbps: u32,
    pub windows_sessions: Vec<WindowsSessionWire>,
    pub windows_session_id: u32,
    pub windows_session_ok: bool,
    pub windows_session_detail: Option<String>,
    /// Shared with the watcher that sends the local clipboard to the host.
    pub clipboard: Arc<ClipboardSync>,
    pub recorder: Option<(
        crate::SessionRecorder<std::fs::File>,
        Instant,
        std::path::PathBuf,
    )>,
}

pub(super) const MESSAGE_TIMEOUT: &str = "timed out waiting for expected P2P session message";

impl LiveP2pGuiSession {
    /// Records why the session ended and returns the `SESSION_CLOSED:` error for the UI.
    pub fn mark_closed(&mut self, reason: String) -> String {
        self.remote_closed = true;
        let err = format!("SESSION_CLOSED:{reason}");
        self.end_reason = Some(reason);
        err
    }

    /// The `SESSION_CLOSED:` error for a session already known to be over.
    pub fn closed_error(&self) -> String {
        format!(
            "SESSION_CLOSED:{}",
            self.end_reason.as_deref().unwrap_or(PEER_ENDED_SESSION)
        )
    }

    /// The `SESSION_CLOSED:` error if the host is gone: it ended the session, the connection
    /// closed, or nothing arrived for [`omnidesk_net::QUIC_PEER_TIMEOUT`]. `None` while alive.
    pub fn peer_gone(&mut self) -> Option<String> {
        if self.remote_closed {
            return Some(self.closed_error());
        }
        let reason = if let Some(reason) = self.session.closed_reason() {
            describe_peer_close(&reason)
        } else if self.last_rx_at.elapsed() >= omnidesk_net::QUIC_PEER_TIMEOUT {
            NETWORK_LOST_HEARTBEAT.to_owned()
        } else {
            return None;
        };
        Some(self.mark_closed(reason))
    }

    /// Codecs this session may use: video codecs that the host encodes and this machine
    /// decodes in hardware, and H.264 in any case, best first, then `TileLz4`.
    pub fn codec_options(&self) -> Vec<CodecFormat> {
        let local = omnidesk_media::hardware_decoders(
            &omnidesk_media::probe_hardware_acceleration_cached(),
        );
        omnidesk_media::session_codec_options(self.host_hw_encoders.as_deref(), &local)
    }

    pub fn codec_allowed(&self, codec: CodecFormat) -> bool {
        codec == CodecFormat::TileLz4 || self.codec_options().contains(&codec)
    }

    /// Asks the host for `codec` and drops the decoder state of the previous one.
    pub async fn switch_video_codec(&mut self, codec: CodecFormat, target_bitrate_kbps: u32) {
        self.negotiated_codec = codec;
        self.requested_codec = codec;
        self.requested_codec_confirmed = false;
        self.stale_codec_frames = 0;
        self.video_decoder.reset();
        self.seq_tracker.reset_stream_state();
        self.seq_tracker.mark_remote_epoch_reset();
        self.force_keyframe = true;
        self.awaiting_keyframe = true;
        self.keyframe_requested_at = None;
        let _ = self
            .session
            .send_message(&SessionMessage::SetVideoCodec {
                codec,
                chroma: self.chroma,
                target_bitrate_kbps,
            })
            .await;
    }

    /// Forces remote hosts (including older v0.2.0 Windows MFT encoders that only emit H.264
    /// SPS/PPS on encoder creation) to recreate their H.264 encoder and emit inline SPS+PPS+IDR.
    pub async fn force_remote_h264_header_reset(&mut self, target_bitrate_kbps: u32) {
        self.seq_tracker.reset_stream_state();
        let _ = self
            .session
            .send_message(&SessionMessage::SetVideoCodec {
                codec: CodecFormat::Vp9,
                chroma: self.chroma,
                target_bitrate_kbps,
            })
            .await;
        let _ = self
            .session
            .send_message(&SessionMessage::SetVideoCodec {
                codec: CodecFormat::H264,
                chroma: self.chroma,
                target_bitrate_kbps,
            })
            .await;
    }

    /// Flushes queued outbound commands in FIFO order while coalescing consecutive absolute
    /// `PointerMove` events so high-rate mouse bursts never build standing input lag.
    pub async fn flush_cmd_queue(&mut self, first: Option<SessionMessage>) {
        let mut pending_move: Option<SessionMessage> = None;
        let mut iter_first = first;
        loop {
            let next = match iter_first.take() {
                Some(c) => Some(c),
                None => self.cmd_rx.try_recv().ok(),
            };
            let Some(cmd) = next else {
                break;
            };
            if matches!(
                cmd,
                SessionMessage::PointerMove {
                    relative: false,
                    ..
                }
            ) {
                pending_move = Some(cmd);
            } else {
                if let Some(mv) = pending_move.take() {
                    let _ = self.session.send_message(&mv).await;
                }
                if matches!(cmd, SessionMessage::SelectWindowsSession { .. }) {
                    self.seq_tracker.reset_stream_state();
                    self.video_decoder.reset();
                    self.awaiting_keyframe = true;
                    self.force_keyframe = true;
                    self.keyframe_requested_at = None;
                }
                let _ = self.session.send_message(&cmd).await;
            }
        }
        if let Some(mv) = pending_move {
            let _ = self.session.send_message(&mv).await;
        }
    }

    /// Demultiplexes interleaved Opus audio, remote PTY output, PortForwardMux TCP tunnel data,
    /// Dual-Plane control, and chat frames while waiting for a message matching `pred`.
    pub async fn recv_matching<F>(
        &mut self,
        session_id: &str,
        session_chats: &Mutex<HashMap<String, Vec<ChatMessage>>>,
        timeout: Duration,
        mut pred: F,
    ) -> Result<SessionMessage, String>
    where
        F: FnMut(&SessionMessage) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            self.flush_cmd_queue(None).await;
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(MESSAGE_TIMEOUT.to_owned());
            }
            // Instantaneous zero-latency wakeup for outbound mouse/keyboard/PTY commands while
            // keeping `recv_message` uninterrupted so 20ms tail-stall NACK sweeps fire reliably!
            let recv_res = tokio::select! {
                biased;
                Some(cmd) = self.cmd_rx.recv() => {
                    self.flush_cmd_queue(Some(cmd)).await;
                    continue;
                }
                res = self.session.recv_message(rem) => res,
            };
            let msg = match recv_res {
                Ok(msg) => msg,
                // Checked first: a QUIC heartbeat timeout also reads "timed out", and treating it
                // as a quiet moment kept a dead session polling forever.
                Err(_) if let Some(reason) = self.session.closed_reason() => {
                    return Err(self.mark_closed(describe_peer_close(&reason)));
                }
                Err(err) if err.contains("timed out") => continue,
                Err(err) => return Err(err),
            };
            self.last_rx_at = Instant::now();
            if matches!(msg, SessionMessage::SessionClose) {
                // Hosts send it only when they end the session themselves.
                return Err(self.mark_closed(HOST_ENDED_SESSION.to_owned()));
            }
            let matched = pred(&msg);

            match &msg {
                SessionMessage::AudioFrame { opus_packet, .. } => {
                    if !self.audio_muted
                        && let (Some(dec), Some(player)) =
                            (self.audio_decoder.as_mut(), self.audio_player.as_ref())
                        && let Ok(pcm) = dec.decode_f32(opus_packet)
                    {
                        player.push_pcm_f32(&pcm);
                    }
                }
                SessionMessage::PtyOutput {
                    terminal_id, data, ..
                } => {
                    let entry = self
                        .pty_buffers
                        .entry(terminal_id.clone())
                        .or_insert_with(|| Arc::new(SharedPtyBuffer::new()));
                    if !data.is_empty() {
                        entry.ring.lock().push_bytes(data);
                    }
                    *entry.read_sent_at.lock() = None;
                }
                SessionMessage::TunnelOpenAck {
                    channel_id,
                    accepted,
                    error,
                } => {
                    if let Some(tx) = self.tunnel_open_acks.remove(channel_id) {
                        let res = if *accepted {
                            Ok(())
                        } else {
                            Err(error
                                .clone()
                                .unwrap_or_else(|| "remote tunnel rejected".to_owned()))
                        };
                        let _ = tx.send(res);
                    }
                }
                SessionMessage::TunnelData {
                    channel_id,
                    payload,
                    ..
                } => {
                    if let Some(tx) = self.tunnel_inbound.get(channel_id)
                        && tx.send(payload.clone()).is_err()
                    {
                        self.tunnel_inbound.remove(channel_id);
                    }
                }
                SessionMessage::TunnelAck {
                    channel_id,
                    ack_seq,
                } => {
                    let _ = self
                        .mux
                        .apply_window_update(*channel_id, (*ack_seq).max(65_536));
                }
                SessionMessage::TunnelClose { channel_id } => {
                    self.mux.close_channel(*channel_id);
                    self.tunnel_inbound.remove(channel_id);
                    if let Some(tx) = self.tunnel_open_acks.remove(channel_id) {
                        let _ = tx.send(Err("remote tunnel closed".to_owned()));
                    }
                }
                SessionMessage::BulkPlaneReady {
                    bulk_token,
                    host_bulk_addr,
                } => {
                    if let Some(lane) = &self.bulk_lane
                        && lane.bulk_token() == *bulk_token
                    {
                        lane.set_peer_addr(*host_bulk_addr);
                    }
                }
                SessionMessage::CursorShape {
                    cursor_id,
                    hot_x,
                    hot_y,
                    width,
                    height,
                    rgba,
                } => {
                    if let Some(url) = encode_cursor_png_data_url(*width, *height, rgba) {
                        self.cursor_shapes
                            .insert(*cursor_id, (*hot_x, *hot_y, *width, *height, url.clone()));
                        let (prev_x, prev_y) =
                            self.cursor_state.as_ref().map_or((0, 0), |c| (c.x, c.y));
                        self.cursor_state = Some(RemoteCursorSnapshot {
                            cursor_id: *cursor_id,
                            x: prev_x,
                            y: prev_y,
                            hot_x: *hot_x,
                            hot_y: *hot_y,
                            width: *width,
                            height: *height,
                            visible: true,
                            png_data_url: Some(url),
                        });
                    }
                }
                SessionMessage::CursorMove { cursor_id, x, y } => {
                    if *cursor_id == 0 {
                        self.cursor_state = Some(RemoteCursorSnapshot {
                            cursor_id: 0,
                            x: *x,
                            y: *y,
                            hot_x: 0,
                            hot_y: 0,
                            width: 0,
                            height: 0,
                            visible: false,
                            png_data_url: None,
                        });
                    } else if let Some((hx, hy, cw, ch, url)) =
                        self.cursor_shapes.get(cursor_id).cloned()
                    {
                        self.cursor_state = Some(RemoteCursorSnapshot {
                            cursor_id: *cursor_id,
                            x: *x,
                            y: *y,
                            hot_x: hx,
                            hot_y: hy,
                            width: cw,
                            height: ch,
                            visible: true,
                            png_data_url: Some(url),
                        });
                    }
                }
                SessionMessage::PrivacyModeStatus { enabled, .. } => {
                    self.remote_privacy_active = Some(*enabled);
                }
                SessionMessage::WindowsSessions { sessions } => {
                    self.windows_sessions = sessions.clone();
                }
                SessionMessage::HostVideoCaps { hardware_encoders } => {
                    self.host_hw_encoders = Some(hardware_encoders.clone());
                    let options = self.codec_options();
                    let target =
                        if self.codec_user_chosen && options.contains(&self.requested_codec) {
                            self.requested_codec
                        } else {
                            options[0]
                        };
                    tracing::info!(
                        session_id,
                        host = ?hardware_encoders,
                        ?options,
                        ?target,
                        "Host video capabilities"
                    );
                    let kbps = self.last_target_bitrate_kbps;
                    self.switch_video_codec(target, kbps).await;
                }
                SessionMessage::WindowsSessionStatus {
                    session_id,
                    ok,
                    detail,
                    displays,
                } => {
                    self.windows_session_id = *session_id;
                    self.windows_session_ok = *ok;
                    self.windows_session_detail = Some(detail.clone());
                    if *ok {
                        self.seq_tracker.mark_remote_epoch_reset();
                        self.force_keyframe = true;
                    }
                    if !displays.is_empty() {
                        self.displays = displays.clone();
                        if let Some(d) = displays
                            .iter()
                            .find(|d| d.id == self.active_display_id)
                            .or_else(|| displays.first())
                        {
                            self.width = d.width;
                            self.height = d.height;
                        }
                    }
                }
                SessionMessage::ClipboardText { text } => {
                    // Noted first, so the watcher never takes it for a local copy.
                    self.clipboard.note_remote(text);
                    let _ = omnidesk_fs::set_system_clipboard_text(text);
                }
                SessionMessage::ChatMessage {
                    sender,
                    text,
                    sent_at_ms,
                } if !matched => {
                    let ts = u64::try_from(*sent_at_ms).unwrap_or(0).max(now_epoch_ms());
                    session_chats
                        .lock()
                        .entry(session_id.to_owned())
                        .or_default()
                        .push(ChatMessage {
                            sender_id: sender.clone(),
                            body: text.clone(),
                            timestamp_ms: ts,
                        });
                }
                _ => {}
            }

            if matched {
                return Ok(msg);
            }
        }
    }
}

pub struct LiveRdpGuiSession {
    pub client: IronRdpClientSession,
    pub width: u32,
    pub height: u32,
    pub seq: u64,
    pub last_frame_at: Instant,
    pub tunnel_port: Option<u16>,
    pub owned_p2p_session_id: Option<String>,
}

pub enum ActiveRemoteSession {
    Loopback(Box<EncryptedSessionPipeline>),
    P2p(Box<LiveP2pGuiSession>),
    Rdp(Box<LiveRdpGuiSession>),
}

pub(super) fn p2p_link_info(p2p: &EncryptedUdpPeerSession) -> SessionLinkInfo {
    p2p.link_summary()
}

/// Sends `SessionClose` to the remote host in the background so it ends the session immediately
/// (instead of waiting for its idle timeout while staying unregistered => `PEER_OFFLINE`).
pub(super) fn spawn_graceful_p2p_close(
    state: &Controller,
    arc: Arc<tokio::sync::Mutex<ActiveRemoteSession>>,
) {
    state.runtime.spawn(async move {
        // The frame poller may hold the lock for up to one frame timeout (~5s).
        let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(8), arc.lock()).await else {
            return;
        };
        if let ActiveRemoteSession::P2p(live) = &mut *guard
            && !live.remote_closed
        {
            for _ in 0..3 {
                let _ = live
                    .session
                    .send_message(&SessionMessage::SessionClose)
                    .await;
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            live.remote_closed = true;
        }
    });
}

/// User-facing text for a QUIC close reason.
/// Shown when the host ended the session (its user disconnected).
const HOST_ENDED_SESSION: &str = "被控端已主动断开连接";

/// Shown when the host closed the connection without saying why (e.g. its service stopped).
const PEER_ENDED_SESSION: &str = "被控端已结束会话";

/// Shown when the host stopped answering: the network between the two is gone.
const NETWORK_LOST_HEARTBEAT: &str = "网络已断开（10 秒没有收到被控端的心跳）";

/// Shown when the host process is being replaced; it is back within seconds.
const HOST_RESTARTING: &str = "被控端正在切换登录用户或重启服务，请稍后重新连接";

/// Only transport loss and an announced service restart allow a fresh connection.
pub fn reconnectable_session_end(reason: &str) -> bool {
    reason == NETWORK_LOST_HEARTBEAT
        || reason == HOST_RESTARTING
        || reason.starts_with("网络已断开：")
}

/// Turns a closed connection's reason into the message the user sees.
fn describe_peer_close(reason: &str) -> String {
    if reason.contains(omnidesk_net::CLOSE_REASON_HOST_DISCONNECTED) {
        HOST_ENDED_SESSION.to_owned()
    } else if reason.contains(omnidesk_net::CLOSE_REASON_HOST_RESTARTING) {
        HOST_RESTARTING.to_owned()
    } else if reason.starts_with("application_closed") {
        PEER_ENDED_SESSION.to_owned()
    } else if reason.contains("timed out") {
        NETWORK_LOST_HEARTBEAT.to_owned()
    } else {
        format!("网络已断开：{reason}")
    }
}

/// Heartbeat for the controller side: sends a keep-alive every 2 s while the UI frame pump is
/// throttled (hidden/minimized windows), so the host's 10 s idle check holds, and tells the
/// session window when the host is gone even if its pump is not polling.
pub(super) fn spawn_p2p_keepalive(state: Arc<Controller>, session_id: String) {
    let runtime = state.runtime.clone();
    runtime.spawn(async move {
        loop {
            tokio::time::sleep(omnidesk_net::QUIC_HEARTBEAT_INTERVAL).await;
            let Some(arc) = state.sessions.lock().get(&session_id).cloned() else {
                break;
            };
            // Skip when the frame pump holds the lock: it is already talking to the host.
            let Ok(mut guard) = arc.try_lock() else {
                continue;
            };
            let ActiveRemoteSession::P2p(live) = &mut *guard else {
                break;
            };
            if live.remote_closed {
                break;
            }
            if let Some(reason) = live.session.closed_reason() {
                live.mark_closed(describe_peer_close(&reason));
                state
                    .frontend
                    .session_closed(&session_id, live.end_reason.as_deref().unwrap_or_default());
                break;
            }
            let _ = live
                .session
                .send_message(&SessionMessage::FrameTimingProbe {
                    probe_id: u64::MAX,
                    sent_at_us: 0,
                    target_bitrate_kbps: 0,
                })
                .await;
        }
    });
}

/// Whether a changed bitrate target should be sent to the host now, while frames are in flight.
/// Small drifts wait up to 2 s; a change of a quarter or more goes out within 300 ms, so the host
/// is not left encoding motion at a stale (often the starting) bitrate for seconds.
pub(super) fn bitrate_push_due(
    target_kbps: u32,
    sent_kbps: u32,
    since_last_push: Duration,
) -> bool {
    let diff = target_kbps.abs_diff(sent_kbps);
    if diff < 250 {
        return false;
    }
    since_last_push >= Duration::from_secs(2)
        || (since_last_push >= Duration::from_millis(300) && diff * 4 >= sent_kbps.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_close_reasons_tell_host_disconnect_from_network_loss() {
        let host = format!(
            "application_closed:{}",
            omnidesk_net::CLOSE_REASON_HOST_DISCONNECTED
        );
        assert!(!reconnectable_session_end(&describe_peer_close(&host)));
        assert!(!reconnectable_session_end(PEER_ENDED_SESSION));
        assert!(!reconnectable_session_end(&describe_peer_close(
            "application_closed:timed out"
        )));
        assert!(!reconnectable_session_end("session not found"));
        for reason in [
            "timed out",
            "connection reset",
            omnidesk_net::CLOSE_REASON_HOST_RESTARTING,
        ] {
            assert!(reconnectable_session_end(&describe_peer_close(reason)));
        }
        assert_eq!(describe_peer_close(&host), HOST_ENDED_SESSION);
        assert_eq!(
            describe_peer_close(omnidesk_net::CLOSE_REASON_HOST_RESTARTING),
            HOST_RESTARTING
        );
        assert_eq!(describe_peer_close("timed out"), NETWORK_LOST_HEARTBEAT);
        assert_eq!(
            describe_peer_close("application_closed:session_closed"),
            PEER_ENDED_SESSION
        );
        assert!(describe_peer_close("connection reset").starts_with("网络已断开"));
    }

    #[test]
    fn bitrate_push_sends_large_changes_quickly_and_small_ones_slowly() {
        let ms = Duration::from_millis;
        // Tiny changes never go out.
        assert!(!bitrate_push_due(2_600, 2_500, ms(5_000)));
        // A 40 % rise goes out after 300 ms, not before.
        assert!(!bitrate_push_due(3_500, 2_500, ms(100)));
        assert!(bitrate_push_due(3_500, 2_500, ms(300)));
        // A 10 % drift waits for the 2 s heartbeat.
        assert!(!bitrate_push_due(5_500, 5_000, ms(1_000)));
        assert!(bitrate_push_due(5_500, 5_000, ms(2_000)));
        // Cuts are just as prompt as rises.
        assert!(bitrate_push_due(1_800, 2_500, ms(300)));
    }
}
