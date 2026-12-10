mod host_service;
pub mod material;
pub mod settings;
pub mod wgpu_renderer;

use chrono::Utc;
use omnidesk_core::{
    AddressBookVault, AuditEvent, AuditKind, AuditLogRing, ChatMessage, EncryptedSessionPipeline,
    SessionTelemetry, VaultEntry, derive_device_id, lan_interfaces, parse_mac_address,
    send_wol_magic_packet,
};
use omnidesk_crypto::{
    generate_identity_keypair, generate_one_time_code, open_vault_blob, seal_vault_blob,
};
use omnidesk_fs::{
    DirectoryEntryInfo, FILE_PREPARING_MARKER, FileTransferManifest, PacerMode, PacerSnapshot,
    PacerTelemetryInput, QUIC_STREAM_CHUNK_SIZE, ResumableReceiver, ScavengerPacer,
    StreamingFileSender, TransferChunkWire, list_directory_or_drives,
};
use omnidesk_input::{KeyboardMode, build_key_message};
use omnidesk_media::{
    DecodedVideoOutput, OpusAudioDecoder, SystemAudioPlayer, TileDeltaDecoder, UnifiedVideoDecoder,
    VideoQosController,
};
use omnidesk_net::{
    BulkBurstPacer, BulkUdpLane, BulkUdpRouteKind, ConsoleNetClient, DaemonIpcRequest,
    DaemonIpcResponse, DaemonLanPeer, DaemonLanStatus, EncryptedUdpPeerSession, NodeScheduler,
    P2pTransportPath, QUIC_STREAM_TAG_FILE, authenticate_client_session,
    load_or_generate_access_code, load_or_generate_device_identity, local_ip_facing_peer,
    plan_dual_plane_routes, read_quic_stream_msg, resolve_peer_bulk_addr, send_daemon_ipc_request,
    write_quic_stream_msg,
};
use omnidesk_privacy::{PrivacyManager, PrivacyState};
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, MouseButtonWire, SessionMessage,
    WindowsSessionWire,
};
use omnidesk_rdp::{
    INITIAL_CHANNEL_CREDITS, IronRdpClientSession, IronRdpConnectOptions, MuxFrame, PortForwardMux,
    RdpFrameOutcome, RdpSessionProfile, RdpTransportMode, generate_rdp_launch_config,
};
use omnidesk_ssh::{
    DEFAULT_PTY_RING_BYTES, HostKeyPolicy, KnownHostsStore, PersistentPtyManager, RingScrollback,
    SshCredentials, SshSessionManager,
};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use settings::Settings;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;
use wgpu_renderer::{ViewportRect, WgpuAttachInfo, WgpuWindowPresenter};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteCursorSnapshot {
    pub cursor_id: u64,
    pub x: i32,
    pub y: i32,
    pub hot_x: u16,
    pub hot_y: u16,
    pub width: u16,
    pub height: u16,
    pub visible: bool,
    pub png_data_url: Option<String>,
}

fn encode_cursor_png_data_url(width: u16, height: u16, rgba: &[u8]) -> Option<String> {
    use base64::Engine as _;
    use image::ImageEncoder as _;
    let w = u32::from(width);
    let h = u32::from(height);
    if w == 0 || h == 0 || rgba.len() < (w * h * 4) as usize {
        return None;
    }
    let mut png = Vec::new();
    image::codecs::png::PngEncoder::new(&mut png)
        .write_image(
            &rgba[..(w * h * 4) as usize],
            w,
            h,
            image::ExtendedColorType::Rgba8,
        )
        .ok()?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
    Some(format!("data:image/png;base64,{b64}"))
}

#[derive(Debug, Clone)]
pub(crate) struct PendingOrderedFrame {
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub codec: CodecFormat,
    pub chroma: ChromaSubsampling,
    pub keyframe: bool,
    pub tiles: Vec<omnidesk_proto::VideoTileWire>,
    pub bitstream: Vec<u8>,
}

impl PendingOrderedFrame {
    pub(crate) fn is_bitstream(&self) -> bool {
        !self.bitstream.is_empty() && self.codec != CodecFormat::TileLz4
    }

    pub(crate) fn has_payload(&self) -> bool {
        self.keyframe || self.is_bitstream() || !self.tiles.is_empty()
    }
}

pub(crate) const MAX_REORDER_FRAMES: usize = 4;

#[derive(Debug)]
pub(crate) enum SeqOrderDecision {
    /// One or more consecutive payload frames ready to decode/apply in exact `seq` order.
    Ready(Vec<PendingOrderedFrame>),
    /// Static 0-byte keepalive, duplicate stale packet, or out-of-order frame buffered within grace budget.
    NoOpIdle,
    /// Unrecovered reference frame gap: caller must reset reference state and request an IDR keyframe.
    NeedKeyframeGap { expected_seq: u64, got_seq: u64 },
}

#[derive(Debug, Default)]
pub(crate) struct VideoSeqTracker {
    pub last_seq: Option<u64>,
    pub reorder_buf: std::collections::BTreeMap<u64, PendingOrderedFrame>,
    pub gap_since: Option<Instant>,
    pub seq_reset_pending: bool,
    /// True once the host exhibits v0.2.7+ non-incrementing static keepalives (`seq == last_seq`).
    pub host_static_seq_fixed: bool,
    /// Holds a single `seq == prev + 1` 0-byte keepalive until the next packet disambiguates v0.2.6 vs v0.2.7+.
    pub tentative_legacy_keepalive_seq: Option<u64>,
}

impl VideoSeqTracker {
    pub(crate) fn reset_stream_state(&mut self) {
        self.last_seq = None;
        self.reorder_buf.clear();
        self.gap_since = None;
        self.seq_reset_pending = false;
        self.tentative_legacy_keepalive_seq = None;
    }

    pub(crate) fn mark_remote_epoch_reset(&mut self) {
        self.seq_reset_pending = true;
    }

    fn insert_reorder_bounded(&mut self, frame: PendingOrderedFrame) {
        if !frame.has_payload() || self.reorder_buf.contains_key(&frame.seq) {
            return;
        }
        if self.reorder_buf.len() >= MAX_REORDER_FRAMES
            && let Some(&oldest_key) = self.reorder_buf.keys().next()
        {
            self.reorder_buf.remove(&oldest_key);
        }
        self.reorder_buf.insert(frame.seq, frame);
    }

    fn drain_consecutive_after(
        &mut self,
        mut cur_seq: u64,
        ready: &mut Vec<PendingOrderedFrame>,
    ) -> u64 {
        while let Some(next) = self.reorder_buf.remove(&(cur_seq + 1)) {
            cur_seq += 1;
            if next.has_payload() {
                ready.push(next);
            }
        }
        cur_seq
    }

    pub(crate) fn push(
        &mut self,
        frame: PendingOrderedFrame,
        awaiting_keyframe: bool,
        now: Instant,
        reorder_budget: Duration,
    ) -> SeqOrderDecision {
        let is_real_kf = frame.keyframe
            && (frame.is_bitstream()
                || !frame.tiles.is_empty()
                || frame.codec == CodecFormat::TileLz4);
        let has_payload = frame.has_payload();

        // 1. Keyframes reset the reference chain independently of prior sequence history.
        if is_real_kf {
            self.seq_reset_pending = false;
            self.tentative_legacy_keepalive_seq = None;
            let base_seq = frame.seq;
            let max_follow = base_seq.saturating_add((MAX_REORDER_FRAMES as u64) * 2);
            self.reorder_buf
                .retain(|&k, _| k > base_seq && k <= max_follow);
            let mut ready = vec![frame];
            let final_seq = self.drain_consecutive_after(base_seq, &mut ready);
            self.last_seq = Some(final_seq);
            self.gap_since = if self.reorder_buf.is_empty() {
                None
            } else {
                Some(now)
            };
            return SeqOrderDecision::Ready(ready);
        }

        // 2. While awaiting an IDR keyframe, hold up to 4 early inter frames in case a small
        //    P-frame `N+1` overtook a multi-chunk IDR `N` currently completing NACK reassembly.
        if awaiting_keyframe {
            self.insert_reorder_bounded(frame);
            return SeqOrderDecision::NoOpIdle;
        }

        let Some(mut prev) = self.last_seq else {
            if !has_payload {
                return SeqOrderDecision::NoOpIdle;
            }
            let got = frame.seq;
            self.insert_reorder_bounded(frame);
            return SeqOrderDecision::NeedKeyframeGap {
                expected_seq: 0,
                got_seq: got,
            };
        };

        // Resolve any tentative v0.2.6 vs v0.2.7+ static keepalive from the preceding packet.
        if let Some(t_seq) = self.tentative_legacy_keepalive_seq {
            if !has_payload && frame.seq == t_seq {
                // Same keepalive seq repeated -> v0.2.7+ host whose motion frame `t_seq` hasn't arrived!
                self.tentative_legacy_keepalive_seq = None;
                self.host_static_seq_fixed = true;
            } else if has_payload && frame.seq == t_seq {
                // Motion frame `t_seq` arrived right after keepalive `t_seq` -> v0.2.7+ host!
                self.tentative_legacy_keepalive_seq = None;
                self.host_static_seq_fixed = true;
            } else if frame.seq > t_seq {
                // Next packet advanced past `t_seq` -> legacy v0.2.5/v0.2.6 host consumed `t_seq` on keepalive.
                self.tentative_legacy_keepalive_seq = None;
                prev = t_seq;
                self.last_seq = Some(prev);
                if self.reorder_buf.is_empty() {
                    self.gap_since = None;
                }
            }
        }

        // Legacy v0.2.5/v0.2.6 hosts reset `frame_seq = 0` on SetVideoCodec / SelectDisplay / SetResolution:
        // if post-reset P-frame `1..7` overtakes post-reset keyframe `0`, hold it briefly for keyframe `0`.
        if self.seq_reset_pending && prev >= 8 && frame.seq > 0 && frame.seq < 8 && has_payload {
            self.insert_reorder_bounded(frame);
            let gap_started = *self.gap_since.get_or_insert(now);
            if now.saturating_duration_since(gap_started) >= reorder_budget {
                let got = self.reorder_buf.keys().next().copied().unwrap_or(1);
                self.reset_stream_state();
                return SeqOrderDecision::NeedKeyframeGap {
                    expected_seq: 0,
                    got_seq: got,
                };
            }
            return SeqOrderDecision::NoOpIdle;
        }

        // 3. Static 0-byte keepalive handling.
        if !has_payload {
            if frame.seq <= prev {
                if frame.seq == prev {
                    self.host_static_seq_fixed = true;
                }
                return SeqOrderDecision::NoOpIdle;
            }
            if !self.host_static_seq_fixed && frame.seq == prev + 1 && self.reorder_buf.is_empty() {
                self.tentative_legacy_keepalive_seq = Some(frame.seq);
                self.gap_since.get_or_insert(now);
                return SeqOrderDecision::NoOpIdle;
            }
            // Either `host_static_seq_fixed` is true (so `frame.seq > prev` proves payload frame
            // `prev + 1..=frame.seq` was emitted by the host), or `frame.seq > prev + 1`.
            let gap_started = *self.gap_since.get_or_insert(now);
            if now.saturating_duration_since(gap_started) >= reorder_budget {
                let got = frame.seq;
                self.reset_stream_state();
                return SeqOrderDecision::NeedKeyframeGap {
                    expected_seq: prev + 1,
                    got_seq: got,
                };
            }
            return SeqOrderDecision::NoOpIdle;
        }

        // 4. Payload inter-frame / delta-tile ordering.
        if frame.seq <= prev {
            // Late duplicate or stale pre-keyframe delta: drop silently without corrupting decoder DPB!
            return SeqOrderDecision::NoOpIdle;
        }

        if frame.seq == prev + 1 {
            let mut ready = vec![frame];
            let final_seq = self.drain_consecutive_after(prev + 1, &mut ready);
            self.last_seq = Some(final_seq);
            self.gap_since = if self.reorder_buf.is_empty() {
                None
            } else {
                Some(now)
            };
            return SeqOrderDecision::Ready(ready);
        }

        // `frame.seq > prev + 1`: out-of-order future frame! Buffer while NACK recovers `prev + 1`.
        let got_seq = frame.seq;
        self.reorder_buf.entry(got_seq).or_insert(frame);
        let gap_started = *self.gap_since.get_or_insert(now);
        if self.reorder_buf.len() > MAX_REORDER_FRAMES
            || now.saturating_duration_since(gap_started) >= reorder_budget
        {
            self.reset_stream_state();
            return SeqOrderDecision::NeedKeyframeGap {
                expected_seq: prev + 1,
                got_seq,
            };
        }
        SeqOrderDecision::NoOpIdle
    }
}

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
    pub cursor_shapes: HashMap<u64, (u16, u16, u16, u16, String)>,
    pub cursor_state: Option<RemoteCursorSnapshot>,
    pub remote_privacy_active: Option<bool>,
    pub last_target_bitrate_kbps: u32,
    pub windows_sessions: Vec<WindowsSessionWire>,
    pub windows_session_id: u32,
    pub windows_session_ok: bool,
    pub windows_session_detail: Option<String>,
    pub recorder: Option<(
        omnidesk_core::SessionRecorder<std::fs::File>,
        Instant,
        std::path::PathBuf,
    )>,
}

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
                return Err("timed out waiting for expected P2P session message".to_owned());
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
    /// How the session reaches the peer, for the session toolbar.
    pub link: Option<SessionLinkInfo>,
    /// For a session tunnelled through a P2P session (RDP over P2P): that session's id, whose
    /// link is the one to report.
    #[serde(skip)]
    pub link_via: Option<String>,
    /// `true` for a controller connected to this computer, `false` for a session this
    /// computer opened to control another one.
    pub incoming: bool,
}

/// How a session reaches its peer; shared with the host daemon's controller list.
pub use omnidesk_net::SessionLinkSummary as SessionLinkInfo;

fn p2p_link_info(p2p: &EncryptedUdpPeerSession) -> SessionLinkInfo {
    p2p.link_summary()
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
    /// Smoothed transfer rate while running (bytes/s); 0 otherwise.
    pub rate_bps: u64,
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

/// Local listener opened so one russh session can ride an E2EE P2P tunnel.
struct SshTunnelLease {
    local_port: u16,
    p2p_session_id: String,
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
    pub pending_consent: Option<omnidesk_net::DaemonPendingConsent>,
    pub has_permanent_password: bool,
    pub require_2fa: bool,
    /// Chat with controllers connected to this computer, oldest first.
    pub chats: Vec<omnidesk_net::DaemonChatMessage>,
}

/// Remote PTY scrollback shared by the frame pump and the terminal view.
/// The frame pump can hold the session lock for seconds; the terminal must not.
struct SharedPtyBuffer {
    ring: Mutex<RingScrollback>,
    read_sent_at: Mutex<Option<Instant>>,
}

impl SharedPtyBuffer {
    fn new() -> Self {
        Self {
            ring: Mutex::new(RingScrollback::new(DEFAULT_PTY_RING_BYTES)),
            read_sent_at: Mutex::new(None),
        }
    }
}

fn enqueue_session_cmd(state: &AppState, p2p_sid: &str, msg: SessionMessage) -> Result<(), String> {
    let tx = state
        .session_cmd_tx
        .lock()
        .get(p2p_sid)
        .cloned()
        .ok_or_else(|| "P2P session is not accepting input commands".to_owned())?;
    tx.send(msg)
        .map_err(|_| "P2P session command queue closed".to_owned())
}

/// Zero-lock P2P input fast-path: transmits immediately if the session mutex is free, or wakes
/// `recv_matching`'s `tokio::select!` in 0.00 ms via `session_cmd_tx` when a frame wait holds the lock.
async fn try_dispatch_p2p_input_fast(
    state: &AppState,
    session_id: &str,
    msg: SessionMessage,
) -> Option<Result<(), String>> {
    let tx = state.session_cmd_tx.lock().get(session_id).cloned()?;
    let handle = state.sessions.lock().get(session_id).cloned()?;
    if let Ok(mut guard) = handle.try_lock()
        && let ActiveRemoteSession::P2p(live) = &mut *guard
    {
        live.flush_cmd_queue(None).await;
        return Some(live.session.send_message(&msg).await.map(|_| ()));
    }
    Some(
        tx.send(msg)
            .map_err(|_| "P2P session command queue closed".to_owned()),
    )
}

pub struct WgpuSessionController {
    pub presenter: Mutex<WgpuWindowPresenter>,
    pub stop: AtomicBool,
}

pub struct AppState {
    pub device_id: String,
    pub identity_pubkey_hex: String,
    pub hostname: String,
    pub one_time_code: RwLock<String>,
    pub settings: RwLock<Settings>,
    pub sessions: Mutex<HashMap<String, Arc<tokio::sync::Mutex<ActiveRemoteSession>>>>,
    pub wgpu_sessions: Mutex<HashMap<String, Arc<WgpuSessionController>>>,
    pub hud_snapshots: Mutex<HashMap<String, SessionHudSnapshot>>,
    pub session_meta: Mutex<HashMap<String, SessionMonitorEntry>>,
    pub transfer_records: Mutex<Vec<TransferMonitorEntry>>,
    /// Cancel flags of running controller-side transfers, by transfer id.
    pub transfer_cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    pub ssh_records: Mutex<HashMap<String, SshMonitorEntry>>,
    pub privacy: PrivacyManager,
    pub audit: AuditLogRing,
    /// Last LAN peer list read from the host runtime; fallback when IPC is momentarily busy.
    pub lan_peers: RwLock<Vec<DaemonLanPeer>>,
    pub session_chats: Mutex<HashMap<String, Vec<ChatMessage>>>,
    pub vault: AddressBookVault,
    pub vault_key_phrase: String,
    pub scheduler: Mutex<NodeScheduler>,
    pub pty_manager: PersistentPtyManager,
    pub ssh_manager: SshSessionManager,
    pub remote_pty_map: Mutex<HashMap<String, (String, String)>>,
    pub(crate) remote_pty_rings: Mutex<HashMap<String, Arc<SharedPtyBuffer>>>,
    /// Cloned senders so mouse/keyboard/clipboard/terminal input can be queued without waiting on the session lock.
    pub(crate) session_cmd_tx: Mutex<HashMap<String, mpsc::UnboundedSender<SessionMessage>>>,
    /// Cached keyboard mode per P2P session so `send_session_key` never blocks on the frame poller lock.
    pub(crate) session_kb_modes: Mutex<HashMap<String, KeyboardMode>>,
    pub(crate) ssh_tunnel_leases: Mutex<HashMap<String, SshTunnelLease>>,
    /// P2P sessions opened only to carry SSH. Closed when the last SSH lease
    /// using them ends. Remote-control sessions are not in this set.
    pub(crate) ssh_created_p2p: Mutex<HashSet<String>>,
    /// Serializes device-id SSH dials so two clicks cannot each open a session.
    pub(crate) ssh_dial: tokio::sync::Mutex<()>,
    pub tunnel_listeners: Mutex<HashMap<u16, tauri::async_runtime::JoinHandle<()>>>,
    pub pacer: Mutex<ScavengerPacer>,
    pub host_reload_tx: tokio::sync::watch::Sender<u64>,
    pub active_account_identity: RwLock<Option<(String, String)>>,
    pub live_console_token: Arc<RwLock<String>>,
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

fn known_hosts_path() -> std::path::PathBuf {
    desktop_data_dir().join("known_hosts.json")
}

fn load_known_hosts_store() -> Arc<KnownHostsStore> {
    let map = std::fs::read_to_string(known_hosts_path())
        .ok()
        .and_then(|raw| serde_json::from_str::<HashMap<String, String>>(&raw).ok())
        .unwrap_or_default();
    Arc::new(KnownHostsStore::from_map(map))
}

fn persist_known_hosts_store(store: &KnownHostsStore) {
    let path = known_hosts_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&store.snapshot_map()) {
        let _ = std::fs::write(path, json);
    }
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
        let audit = AuditLogRing::new(256);

        let vault_path = encrypted_vault_path();
        let loaded_vault = std::fs::read(&vault_path)
            .ok()
            .and_then(|bytes| AddressBookVault::unlock_encrypted(&vault_key_phrase, &bytes).ok())
            .unwrap_or_else(|| AddressBookVault::new(Vec::new()));

        let loaded_settings = settings_file_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<Settings>(&raw).ok())
            .unwrap_or_default();

        Self {
            device_id,
            identity_pubkey_hex,
            hostname,
            one_time_code: RwLock::new(initial_code),
            settings: RwLock::new(loaded_settings),
            sessions: Mutex::new(HashMap::new()),
            wgpu_sessions: Mutex::new(HashMap::new()),
            hud_snapshots: Mutex::new(HashMap::new()),
            session_meta: Mutex::new(HashMap::new()),
            transfer_records: Mutex::new(Vec::new()),
            transfer_cancels: Mutex::new(HashMap::new()),
            ssh_records: Mutex::new(HashMap::new()),
            privacy: PrivacyManager::with_system_adapter(),
            audit,
            lan_peers: RwLock::new(Vec::new()),
            session_chats: Mutex::new(HashMap::new()),
            vault: loaded_vault,
            vault_key_phrase,
            scheduler: Mutex::new(NodeScheduler::default()),
            pty_manager: PersistentPtyManager::new(),
            ssh_manager: SshSessionManager::new(load_known_hosts_store()),
            remote_pty_map: Mutex::new(HashMap::new()),
            remote_pty_rings: Mutex::new(HashMap::new()),
            session_cmd_tx: Mutex::new(HashMap::new()),
            session_kb_modes: Mutex::new(HashMap::new()),
            ssh_tunnel_leases: Mutex::new(HashMap::new()),
            ssh_created_p2p: Mutex::new(HashSet::new()),
            ssh_dial: tokio::sync::Mutex::new(()),
            tunnel_listeners: Mutex::new(HashMap::new()),
            pacer: Mutex::new(ScavengerPacer::new(
                PacerMode::AutoScavenger,
                12_000,
                120_000,
            )),
            host_reload_tx: tokio::sync::watch::channel(0u64).0,
            active_account_identity: RwLock::new(None),
            live_console_token: Arc::new(RwLock::new(String::new())),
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
    pub remote_cursor: Option<RemoteCursorSnapshot>,
    pub windows_sessions: Vec<WindowsSessionWire>,
    pub windows_session_id: u32,
    pub windows_session_ok: bool,
    pub windows_session_detail: Option<String>,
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

fn read_persisted_account_session(
    state: &AppState,
) -> (String, Option<String>, Option<[u8; 32]>, Option<String>) {
    let mut console_url = state.settings.read().network.console_url.clone();
    let mut access_token: Option<String> = None;
    let mut group_hash: Option<[u8; 32]> = None;
    let mut user_id: Option<String> = None;

    if let Ok(blob) = std::fs::read(account_session_path())
        && let Ok(plain) = open_vault_blob(&state.vault_key_phrase, &blob)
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
    (console_url, access_token, group_hash, user_id)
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

fn parse_nine_digit_device_id(host: &str) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || c.is_ascii_whitespace())
    {
        return None;
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    (digits.len() == 9).then_some(digits)
}

/// Sends `SessionClose` to the remote host in the background so it ends the session immediately
/// (instead of waiting for its idle timeout while staying unregistered => `PEER_OFFLINE`).
fn spawn_graceful_p2p_close(arc: Arc<tokio::sync::Mutex<ActiveRemoteSession>>) {
    tauri::async_runtime::spawn(async move {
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

fn cleanup_session_resources(state: &Arc<AppState>, session_id: &str) {
    if let Some(ctrl) = state.wgpu_sessions.lock().remove(session_id) {
        ctrl.stop.store(true, Ordering::Relaxed);
    }
    state.hud_snapshots.lock().remove(session_id);
    state.session_cmd_tx.lock().remove(session_id);
    state.session_kb_modes.lock().remove(session_id);
    let stale_ptys: Vec<String> = state
        .remote_pty_map
        .lock()
        .iter()
        .filter(|(_, (sid, _))| sid == session_id)
        .map(|(id, _)| id.clone())
        .collect();
    for pty_id in stale_ptys {
        state.remote_pty_map.lock().remove(&pty_id);
        state.remote_pty_rings.lock().remove(&pty_id);
    }
    let tag = session_numeric_tag(session_id);
    let _ = state.privacy.deactivate(tag);
    let mut owned_p2p: Option<String> = None;
    let removed = state.sessions.lock().remove(session_id);
    if let Some(arc) = removed {
        if let Ok(guard) = arc.try_lock()
            && let ActiveRemoteSession::Rdp(rdp) = &*guard
        {
            if let Some(tp) = rdp.tunnel_port
                && let Some(abort) = state.tunnel_listeners.lock().remove(&tp)
            {
                abort.abort();
            }
            owned_p2p = rdp.owned_p2p_session_id.clone();
        }
        spawn_graceful_p2p_close(arc);
    }
    state.session_meta.lock().remove(session_id);
    state.session_chats.lock().remove(session_id);
    if let Some(p2p_sid) = owned_p2p {
        let removed_p2p = state.sessions.lock().remove(&p2p_sid);
        if let Some(arc) = removed_p2p {
            spawn_graceful_p2p_close(arc);
        }
        state.session_meta.lock().remove(&p2p_sid);
        state.session_chats.lock().remove(&p2p_sid);
    }
}

fn release_ssh_tunnel_lease(state: &Arc<AppState>, ssh_session_id: &str) {
    let Some(lease) = state.ssh_tunnel_leases.lock().remove(ssh_session_id) else {
        return;
    };
    if let Some(abort) = state.tunnel_listeners.lock().remove(&lease.local_port) {
        abort.abort();
    }
    let still_used = state
        .ssh_tunnel_leases
        .lock()
        .values()
        .any(|other| other.p2p_session_id == lease.p2p_session_id);
    if !still_used && state.ssh_created_p2p.lock().remove(&lease.p2p_session_id) {
        cleanup_session_resources(state, &lease.p2p_session_id);
    }
}

fn abort_ssh_tunnel_attempt(state: &Arc<AppState>, local_port: u16, owned_p2p: &Option<String>) {
    if let Some(abort) = state.tunnel_listeners.lock().remove(&local_port) {
        abort.abort();
    }
    if let Some(p2p_sid) = owned_p2p {
        cleanup_session_resources(state, p2p_sid);
    }
}

#[allow(clippy::too_many_arguments)]
async fn establish_remote_session_internal(
    state: &Arc<AppState>,
    target_id: &str,
    access_code: Option<String>,
    console_url: Option<String>,
    access_token: Option<String>,
    group_hash_hex: Option<String>,
    connection_mode: Option<omnidesk_proto::ConnectionMode>,
    preferred_node_id: Option<String>,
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
                link: Some(SessionLinkInfo {
                    kind: "loopback".to_owned(),
                    transport: "E2EE".to_owned(),
                    endpoint: None,
                }),
                link_via: None,
                incoming: false,
            },
        );
        return Ok(session_id);
    }

    let Some(clean_target) = parse_nine_digit_device_id(trimmed) else {
        return Err("请输入有效的 9 位设备识别码（例如 176878045）".to_owned());
    };

    let code_opt = access_code
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let effective_console = console_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| state.settings.read().network.console_url.clone());

    let data_dir = desktop_data_dir();
    let (sk, _, _) = load_or_generate_device_identity(&data_dir)?;

    // LAN first: a target found by LAN discovery is reached straight over the LAN, with no
    // signal server involved (works offline). Anything short of an explicit auth answer falls
    // through to the normal signalled path.
    let lan_mode = connection_mode.unwrap_or(state.settings.read().network.connection_mode);
    let lan_group_hash = access_token
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .and_then(|_| parse_group_hash_hex(group_hash_hex.as_deref()));
    let lan_attempt = if lan_mode != omnidesk_proto::ConnectionMode::ForceRelay
        && (code_opt.is_some() || lan_group_hash.is_some())
    {
        try_lan_session(
            state,
            &clean_target,
            &sk,
            code_opt.as_deref(),
            lan_group_hash,
        )
        .await?
    } else {
        None
    };
    let (mut p2p, displays) = 'connect: {
        if let Some(lan) = lan_attempt {
            if let Some(tok) = access_token.clone().filter(|t| !t.trim().is_empty()) {
                let console = effective_console.clone();
                let target = clean_target.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(c) = ConsoleNetClient::new(&console) {
                        let _ = c
                            .report_session_event(
                                &tok,
                                &target,
                                "session.connected",
                                Some("quic_direct_udp"),
                                "Desktop controller connected directly over the LAN",
                            )
                            .await;
                    }
                });
            }
            break 'connect lan;
        }
        let client = ConsoleNetClient::new(&effective_console)?;
        let root_vk = client.fetch_or_pin_root_vk(&data_dir).await;
        let cache_path = data_dir.join("netmap.cache.bin");
        let audit_token = access_token.clone().filter(|t| !t.trim().is_empty());

        let active_token = access_token.clone().filter(|t| !t.trim().is_empty());
        let (netmap, group_hash) = if let Some(tok) = access_token.filter(|t| !t.trim().is_empty())
        {
            let nm = match client.fetch_account_netmap(&tok).await {
                Ok(nm) => nm,
                Err(_) => match client.fetch_public_netmap().await {
                    Ok(nm) => nm,
                    Err(err) => ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref())
                        .ok_or(err)?,
                },
            };
            (nm, parse_group_hash_hex(group_hash_hex.as_deref()))
        } else if let (Ok(u), Ok(p)) = (
            std::env::var("OMNIDESK_USERNAME"),
            std::env::var("OMNIDESK_PASSWORD"),
        ) {
            let auth = client.login(&u, &p, "OmniDesk-Desktop").await?;
            let nm = client.fetch_account_netmap(&auth.access_token).await?;
            (nm, auth.group_hash)
        } else {
            let nm = match client.fetch_public_netmap().await {
                Ok(nm) => nm,
                Err(err) => ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref())
                    .ok_or(err)?,
            };
            (nm, None)
        };

        // If neither access code nor account session is available, prompt immediately before punching.
        if code_opt.is_none() && group_hash.is_none() {
            return Err("AUTH_REQUIRED:请输入对方设备的验证码或访问密码".to_owned());
        }

        let mut sched = state.scheduler.lock().clone();
        let (primary_node, backup_node, probes) = ConsoleNetClient::probe_and_select_nodes(
            &netmap,
            root_vk.as_ref(),
            Some(&cache_path),
            &mut sched,
        )
        .await?;
        *state.scheduler.lock() = sched;
        let candidate_nodes = ConsoleNetClient::rank_candidate_nodes(
            &netmap,
            &primary_node,
            backup_node.as_ref(),
            &probes,
            preferred_node_id.as_deref(),
        );
        let (preferred_mode, mut net_options) = {
            let net = &state.settings.read().network;
            (
                connection_mode.unwrap_or(net.connection_mode),
                omnidesk_net::P2pNetworkOptions {
                    enable_ipv6: net.enable_ipv6,
                    enable_upnp: net.enable_upnp,
                    vip_relay_ticket: None,
                },
            )
        };
        if preferred_mode == omnidesk_proto::ConnectionMode::ForceRelay
            && let Some(ref tok) = active_token
            && let Ok(ticket) = client.request_vip_relay_ticket(tok).await
        {
            net_options.vip_relay_ticket = Some(ticket);
        }
        let (mut p2p, node) = match omnidesk_net::connect_to_remote_host_across_nodes_with_options(
            &candidate_nodes,
            &sk,
            &clean_target,
            group_hash,
            preferred_mode,
            net_options.clone(),
        )
        .await
        {
            Ok(v) => v,
            Err(err) if err.contains("PEER_OFFLINE") => {
                // Right after a previous session ends the host needs ~1-3s to re-register on its
                // signal nodes; retry once before reporting the target as offline.
                tracing::info!(
                    target = %clean_target,
                    "Target reported offline; retrying once after host re-registration window"
                );
                tokio::time::sleep(Duration::from_millis(3000)).await;
                omnidesk_net::connect_to_remote_host_across_nodes_with_options(
                    &candidate_nodes,
                    &sk,
                    &clean_target,
                    group_hash,
                    preferred_mode,
                    net_options,
                )
                .await?
            }
            Err(err) => return Err(err),
        };
        let is_retriable_auth_transport_err = |err: &str| -> bool {
            let is_explicit_auth = err.starts_with("AUTH_REQUIRED:")
                || err.starts_with("AUTH_REJECTED:")
                || err.starts_with("CONTROL_DISABLED:")
                || err.starts_with("AUTH_2FA_REQUIRED:");
            !is_explicit_auth
                && (err.contains("超时")
                    || err.contains("timed out")
                    || err.contains("connection lost")
                    || err.contains("QUIC")
                    || err.contains("closed")
                    || err.contains("reset"))
        };
        let displays = match authenticate_client_session(&mut p2p, code_opt.as_deref(), group_hash)
            .await
        {
            Ok(d) => d,
            Err(auth_err)
                if !p2p.is_ws_bridged()
                    && preferred_mode != omnidesk_proto::ConnectionMode::ForceDirect
                    && is_retriable_auth_transport_err(&auth_err) =>
            {
                tracing::warn!(
                    target = %clean_target,
                    node_id = %node.node_id,
                    error = %auth_err,
                    "UDP post-handshake authentication timed out; retrying over TCP WebSocket /ws/session relay"
                );
                // Tell the host to abort its pending auth wait immediately (older v0.2.0 hosts
                // honor SessionClose too) so it re-registers before our TCP retry arrives.
                let _ = p2p.send_message(&SessionMessage::SessionClose).await;
                let _ = p2p.send_message(&SessionMessage::SessionClose).await;
                drop(p2p);
                tokio::time::sleep(Duration::from_millis(800)).await;
                p2p = omnidesk_net::connect_to_remote_host_via_tcp_ws(
                    &node,
                    &sk,
                    &clean_target,
                    group_hash,
                )
                .await?;
                authenticate_client_session(&mut p2p, code_opt.as_deref(), group_hash).await?
            }
            Err(auth_err) => return Err(auth_err),
        };
        if let Some(tok) = audit_token {
            let transport_str = match (&p2p.path, p2p.is_ws_bridged(), p2p.is_quic()) {
                (P2pTransportPath::DirectUdp(_), _, true) => "quic_direct_udp",
                (P2pTransportPath::DirectUdp(_), _, false) => "direct_udp",
                (P2pTransportPath::BlindRelay { .. }, true, true) => "quic_tcp_ws_relay",
                (P2pTransportPath::BlindRelay { .. }, true, false) => "tcp_ws_relay",
                (P2pTransportPath::BlindRelay { .. }, false, true) => "quic_blind_relay",
                (P2pTransportPath::BlindRelay { .. }, false, false) => "blind_relay",
            };
            let _ = client
                .report_session_event(
                    &tok,
                    &clean_target,
                    "session.connected",
                    Some(transport_str),
                    &format!("Desktop controller connected via {}", node.node_id),
                )
                .await;
        }
        (p2p, displays)
    };
    let (init_w, init_h) = displays
        .first()
        .map_or((1280, 720), |d| (d.width.max(320), d.height.max(200)));
    let path_prefix = if p2p.is_quic() { "QUIC " } else { "" };
    let path_desc = if p2p.is_ws_bridged() {
        format!("{path_prefix}{:?} (TCP-WS)", p2p.path)
    } else {
        format!("{path_prefix}{:?}", p2p.path)
    };
    let handshake_rtt = p2p.quic_rtt_ms().unwrap_or(p2p.handshake_rtt_ms as f64);
    let initial_link = p2p_link_info(&p2p);

    // Native QUIC sessions multiplex Bulk-Plane transfers natively over independent QUIC Bi-Streams.
    // Only negotiate legacy auxiliary Bulk-UDP sockets for non-QUIC (v0.2.3) peers on DirectUdp!
    let can_use_raw_bulk_udp = !p2p.is_quic() && matches!(p2p.path, P2pTransportPath::DirectUdp(_));
    let mut bulk_lane = None;
    if can_use_raw_bulk_udp && let Some((bulk_token, bulk_cipher)) = p2p.take_bulk_cipher() {
        let (direct_peer, direct_opt, relay_opt, peer_hint) = match p2p.path {
            P2pTransportPath::DirectUdp(addr) => (Some(addr), Some((addr, 0.0)), None, addr),
            P2pTransportPath::BlindRelay {
                relay_addr,
                session_tag,
            } => (None, None, Some((relay_addr, session_tag)), relay_addr),
        };
        if let Ok(lane) = BulkUdpLane::bind_for_peer(peer_hint, bulk_token, bulk_cipher, None).await
        {
            let client_bulk_addr = lane.local_addr().ok().map(|la| {
                if let Some(peer) = direct_peer
                    && let Some(my_ip) = local_ip_facing_peer(peer)
                {
                    std::net::SocketAddr::new(my_ip, la.port())
                } else {
                    la
                }
            });
            let _ = p2p
                .send_message(&SessionMessage::BulkPlaneBind {
                    bulk_token,
                    client_bulk_addr,
                })
                .await;
            let bind_deadline = Instant::now() + Duration::from_millis(750);
            let mut ready_host_addr = None;
            while Instant::now() < bind_deadline {
                let rem = bind_deadline.saturating_duration_since(Instant::now());
                match p2p.recv_message(rem).await {
                    Ok(SessionMessage::BulkPlaneReady {
                        bulk_token: ready_tok,
                        host_bulk_addr,
                    }) if ready_tok == bulk_token => {
                        ready_host_addr = Some(host_bulk_addr);
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
            if let Some(raw_host_bulk) = ready_host_addr {
                let host_bulk_addr = resolve_peer_bulk_addr(direct_peer, raw_host_bulk);
                let target_bulk_addr = if let Some(routes) = plan_dual_plane_routes(
                    direct_opt,
                    relay_opt,
                    None,
                    Some(host_bulk_addr),
                    bulk_token,
                ) {
                    match routes.bulk_udp_plane {
                        BulkUdpRouteKind::DedicatedBulkUdpSocket(a)
                        | BulkUdpRouteKind::OpportunisticDirectUdp(a) => a,
                        BulkUdpRouteKind::PeerRelayBulkUdp { .. } => host_bulk_addr,
                    }
                } else {
                    host_bulk_addr
                };
                lane.set_peer_addr(target_bulk_addr);
                // Punch/verify bidirectional NAT & stateful Windows Firewall pinholes on `BulkUdpLane`
                let mut lane_verified = false;
                for _ in 0..2 {
                    let _ = lane
                        .send_message(&SessionMessage::BulkPlaneBind {
                            bulk_token,
                            client_bulk_addr: None,
                        })
                        .await;
                    if let Ok(SessionMessage::BulkPlaneReady {
                        bulk_token: rtok, ..
                    }) = lane.recv_message(Duration::from_millis(140)).await
                        && rtok == bulk_token
                    {
                        lane_verified = true;
                        break;
                    }
                }
                while let Ok(SessionMessage::BulkPlaneReady { .. }) =
                    lane.recv_message(Duration::from_millis(8)).await
                {}
                if lane_verified {
                    bulk_lane = Some(Arc::new(lane));
                }
            }
        }
    }

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    // LAN keeps the resolution-based bitrate; relayed / public paths start at 1.5 Mbps so the
    // first keyframe is ~3x smaller (fewer UDP chunks to lose) and are capped below link limits.
    let is_lan = p2p.is_lan_path();
    let is_relay = matches!(p2p.path, P2pTransportPath::BlindRelay { .. });
    // 60 fps is the "Balanced" preset the toolbar shows by default. Allowing up to 144 spread
    // the same bitrate over more than twice as many frames, so each moving frame was blurrier.
    let qos = VideoQosController::new(init_w, init_h, 60).with_path_profile(is_lan, is_relay);
    let initial_bitrate_kbps = qos.current_bitrate_kbps();
    state
        .session_cmd_tx
        .lock()
        .insert(session_id.clone(), cmd_tx);
    state
        .session_kb_modes
        .lock()
        .insert(session_id.clone(), KeyboardMode::Auto);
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
                qos,
                displays,
                active_display_id: 0,
                width: init_w,
                height: init_h,
                seq: 0,
                seq_tracker: VideoSeqTracker::default(),
                force_keyframe: true,
                inflight_frame_requests: 0,
                request_sent_at: std::collections::VecDeque::new(),
                last_target_fps: 30,
                last_queuing_delay_ms: 0.0,
                last_sent_bitrate_kbps: initial_bitrate_kbps,
                last_bitrate_push_at: Instant::now(),
                consecutive_frame_timeouts: 0,
                consecutive_decode_errors: 0,
                awaiting_keyframe: false,
                codec_fallback_stage: 0,
                keyframe_requested_at: None,
                net_rtt_ms: handshake_rtt,
                last_probe_at: None,
                last_frame_at: Instant::now(),
                negotiated_codec: CodecFormat::H264,
                requested_codec: CodecFormat::H264,
                stale_codec_frames: 0,
                requested_codec_confirmed: true,
                host_hw_encoders: None,
                codec_user_chosen: false,
                remote_closed: false,
                end_reason: None,
                last_rx_at: Instant::now(),
                chroma: ChromaSubsampling::Yuv420,
                keyboard_mode: KeyboardMode::Auto,
                mux: Arc::new(PortForwardMux::new()),
                cmd_rx,
                tunnel_inbound: HashMap::new(),
                tunnel_open_acks: HashMap::new(),
                pty_buffers: HashMap::new(),
                bulk_lane,
                cursor_shapes: HashMap::new(),
                cursor_state: None,
                remote_privacy_active: None,
                last_target_bitrate_kbps: initial_bitrate_kbps,
                windows_sessions: Vec::new(),
                windows_session_id: 0,
                windows_session_ok: true,
                windows_session_detail: None,
                recorder: None,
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
            link: Some(initial_link),
            link_via: None,
            incoming: false,
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &clean_target,
        format!("Established real E2EE P2P session ({session_id}) via {path_desc}"),
    );
    spawn_p2p_keepalive(Arc::clone(state), session_id.clone());
    Ok(session_id)
}

/// Parses the 64-hex-digit account group hash.
fn parse_group_hash_hex(hex: Option<&str>) -> Option<[u8; 32]> {
    let h = hex?.trim();
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(h.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Errors that are the host's answer to the credentials; retrying elsewhere cannot help.
fn is_explicit_auth_error(err: &str) -> bool {
    [
        "AUTH_REQUIRED:",
        "AUTH_REJECTED:",
        "CONTROL_DISABLED:",
        "AUTH_2FA_REQUIRED:",
    ]
    .iter()
    .any(|p| err.contains(p))
}

/// Connects and authenticates over the LAN when `target` is a discovered LAN peer.
/// `Ok(None)` means "not on the LAN or not reachable there": use the signalled path.
async fn try_lan_session(
    state: &Arc<AppState>,
    target: &str,
    sk: &ed25519_dalek::SigningKey,
    code: Option<&str>,
    group_hash: Option<[u8; 32]>,
) -> Result<
    Option<(
        EncryptedUdpPeerSession,
        Vec<omnidesk_proto::DisplayInfoWire>,
    )>,
    String,
> {
    let Some(addr) = lan_peer_addr(state, target).await else {
        return Ok(None);
    };
    let mut p2p = match omnidesk_net::connect_lan_direct(
        addr,
        sk,
        target,
        Duration::from_millis(1200),
    )
    .await
    {
        Ok(p2p) => p2p,
        Err(err) => {
            tracing::info!(target = %target, lan_addr = %addr, error = %err, "LAN direct connect failed; using the server");
            return Ok(None);
        }
    };
    match authenticate_client_session(&mut p2p, code, group_hash).await {
        Ok(displays) => {
            tracing::info!(target = %target, lan_addr = %addr, "Connected directly over the LAN");
            Ok(Some((p2p, displays)))
        }
        Err(err) if is_explicit_auth_error(&err) => Err(err),
        Err(err) => {
            tracing::warn!(target = %target, error = %err, "LAN session authentication failed; using the server");
            let _ = p2p.send_message(&SessionMessage::SessionClose).await;
            Ok(None)
        }
    }
}

/// Set once at start-up so background tasks can notify windows.
static APP_HANDLE: std::sync::OnceLock<AppHandle> = std::sync::OnceLock::new();

/// Tells session windows that `session_id` is over and why.
fn emit_session_closed(session_id: &str, reason: String) {
    if let Some(app) = APP_HANDLE.get() {
        use tauri::Emitter as _;
        let _ = app.emit(
            "session-closed",
            SessionClosedEvent {
                session_id: session_id.to_owned(),
                reason,
            },
        );
    }
}

/// Payload of the `session-closed` event.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionClosedEvent {
    session_id: String,
    reason: String,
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

/// Turns a closed connection's reason into the message the user sees.
fn describe_peer_close(reason: &str) -> String {
    if reason.contains(omnidesk_net::CLOSE_REASON_HOST_DISCONNECTED) {
        HOST_ENDED_SESSION.to_owned()
    } else if reason.contains(omnidesk_net::CLOSE_REASON_HOST_RESTARTING) {
        HOST_RESTARTING.to_owned()
    } else if reason.contains("timed out") {
        NETWORK_LOST_HEARTBEAT.to_owned()
    } else if reason.starts_with("application_closed") {
        PEER_ENDED_SESSION.to_owned()
    } else {
        format!("网络已断开：{reason}")
    }
}

/// Heartbeat for the controller side: sends a keep-alive every 2 s while the UI frame pump is
/// throttled (hidden/minimized windows), so the host's 10 s idle check holds, and tells the
/// session window when the host is gone even if its pump is not polling.
fn spawn_p2p_keepalive(state: Arc<AppState>, session_id: String) {
    tauri::async_runtime::spawn(async move {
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
                emit_session_closed(&session_id, live.end_reason.clone().unwrap_or_default());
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

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn open_remote_session(
    state: State<'_, Arc<AppState>>,
    target_id: String,
    access_code: Option<String>,
    console_url: Option<String>,
    access_token: Option<String>,
    group_hash_hex: Option<String>,
    connection_mode: Option<omnidesk_proto::ConnectionMode>,
    preferred_node_id: Option<String>,
) -> Result<String, String> {
    establish_remote_session_internal(
        state.inner(),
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
            ActiveRemoteSession::Rdp(rdp) => (rdp.width, rdp.height),
            ActiveRemoteSession::Loopback(_) => (1280, 720),
        }
    } else {
        (1280, 720)
    };
    // Size the window to the controller's screen: the monitor the user is working on, not the
    // primary one. The window is created hidden, then moved and sized in physical pixels so a
    // monitor with a different DPI than the primary still gets an exact fit.
    let geometry = controller_monitor(&app).map(|m| {
        let wa = m.work_area();
        session_window_geometry(
            m.scale_factor(),
            (wa.position.x, wa.position.y, wa.size.width, wa.size.height),
            (remote_w, remote_h),
        )
    });

    let label = format!("session-{}", session_id.replace('-', ""));
    let url = format!("index.html?sessionId={session_id}&targetId={target_id}");
    let title = format!("OmniDesk — {target_id} ({remote_w}×{remote_h})");
    let win = WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(url.into()))
        .title(title)
        .inner_size(1280.0, 764.0)
        .min_inner_size(SESSION_MIN_W, SESSION_MIN_H)
        .decorations(true)
        .resizable(true)
        .transparent(true)
        .background_color(tauri::window::Color(0, 0, 0, 0))
        .visible(geometry.is_none())
        .build()
        .map_err(|e| format!("failed to open standalone session window: {e}"))?;

    // Before sizing: the size set below is then the page's own, title bar excluded.
    #[cfg(target_os = "macos")]
    end_content_at_title_bar(&win);

    if let Some(g) = geometry {
        // Position first: crossing onto a monitor with another DPI rescales the window, and the
        // exact size set afterwards must win.
        let _ = win.set_position(tauri::PhysicalPosition::new(g.x, g.y));
        let _ = win.set_size(tauri::PhysicalSize::new(g.width, g.height));
        let _ = win.show();
        let _ = win.set_focus();
    }

    #[cfg(target_os = "windows")]
    if let Ok(hwnd) = win.hwnd() {
        win_dpi_icons::apply_to_hwnd(hwnd);
    }

    let state_clone = Arc::clone(state.inner());
    let sid_clone = session_id.clone();
    win.on_window_event(move |event| {
        if matches!(event, tauri::WindowEvent::Destroyed) {
            cleanup_session_resources(&state_clone, &sid_clone);
        }
    });
    Ok(())
}

/// Whether a changed bitrate target should be sent to the host now, while frames are in flight.
/// Small drifts wait up to 2 s; a change of a quarter or more goes out within 300 ms, so the host
/// is not left encoding motion at a stale (often the starting) bitrate for seconds.
fn bitrate_push_due(target_kbps: u32, sent_kbps: u32, since_last_push: Duration) -> bool {
    let diff = target_kbps.abs_diff(sent_kbps);
    if diff < 250 {
        return false;
    }
    since_last_push >= Duration::from_secs(2)
        || (since_last_push >= Duration::from_millis(300) && diff * 4 >= sent_kbps.max(1))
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
async fn open_connection_manager_window(app: AppHandle) -> Result<(), String> {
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
        allow_file_transfer: settings.security.allow_file_transfer,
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
) -> Result<bool, String> {
    send_daemon_ipc_request(&DaemonIpcRequest::RespondConsent {
        request_id,
        accepted,
        allow_input,
        allow_clipboard,
        allow_file_transfer,
    })
    .await
    .map(|_| true)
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
async fn send_session_whiteboard_stroke(
    state: State<'_, Arc<AppState>>,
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
    if let Some(res) = try_dispatch_p2p_input_fast(&state, &session_id, msg).await {
        return res;
    }
    Ok(())
}

#[tauri::command]
async fn start_session_recording(
    state: State<'_, Arc<AppState>>,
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
        .unwrap_or_else(|| desktop_data_dir().join("recordings"));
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
        let meta = omnidesk_core::RecordingMetadata {
            session_id: session_id.clone(),
            target_id,
            width: live.width.min(u32::from(u16::MAX)) as u16,
            height: live.height.min(u32::from(u16::MAX)) as u16,
            started_at_ms: ts,
        };
        let rec = omnidesk_core::SessionRecorder::start(file, &meta)
            .map_err(|e| format!("failed to start .omrec recorder: {e}"))?;
        live.recorder = Some((rec, Instant::now(), out_path.clone()));
        return Ok(out_path.display().to_string());
    }
    Err("recording is supported for P2P remote desktop sessions".into())
}

#[tauri::command]
async fn stop_session_recording(
    state: State<'_, Arc<AppState>>,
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
    state.session_cmd_tx.lock().remove(&session_id);
    state.session_kb_modes.lock().remove(&session_id);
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
        state.session_cmd_tx.lock().remove(sid);
        state.session_kb_modes.lock().remove(sid);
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
        live.keyframe_requested_at = None;
        if live.requested_codec == CodecFormat::H264 && !live.video_decoder.has_h264_param_sets() {
            let kbps = live.last_target_bitrate_kbps.clamp(350, 2_500);
            live.force_remote_h264_header_reset(kbps).await;
        }
    }
    Ok(())
}

#[tauri::command]
async fn select_windows_session(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    windows_session_id: u32,
) -> Result<(), String> {
    enqueue_session_cmd(
        &state,
        &session_id,
        SessionMessage::SelectWindowsSession {
            session_id: windows_session_id,
        },
    )
}

#[tauri::command]
async fn send_session_clipboard(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    text: String,
) -> Result<(), String> {
    let msg = SessionMessage::ClipboardText { text };
    if let Some(res) = try_dispatch_p2p_input_fast(&state, &session_id, msg.clone()).await {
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

/// Puts files already uploaded to the host's paste staging folder on its clipboard and, with
/// `paste`, pastes them where the remote user's focus is.
#[tauri::command]
async fn send_session_clipboard_files(
    state: State<'_, Arc<AppState>>,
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

enum NativeFramePixels {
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

struct NativeFrameResult {
    pixels: NativeFramePixels,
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

async fn poll_session_frame_native(
    state: &Arc<AppState>,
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

async fn poll_session_frame_native_inner(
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
                let kf_retry_interval =
                    Duration::from_millis((live.net_rtt_ms * 3.0).clamp(350.0, 1200.0) as u64);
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
            let next_video = live
                .recv_matching(session_id, &state.session_chats, frame_timeout, |m| {
                    matches!(m, SessionMessage::VideoFrame { .. })
                })
                .await
                .ok();
            match next_video {
                Some(SessionMessage::VideoFrame {
                    seq: wire_seq,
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
                    let qos_snap = live.qos.on_delay_sample(
                        delay_sample_ms,
                        dirty_tiles > 0,
                        elapsed_ms.max(1),
                    );
                    live.last_target_bitrate_kbps = qos_snap.target_bitrate_kbps;
                    live.last_target_fps = qos_snap.target_fps;
                    live.last_queuing_delay_ms = qos_snap.queuing_delay_ms;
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
                        2 => 600,
                        _ => 350,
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
                            remote_cursor: frame.remote_cursor,
                            windows_sessions: frame.windows_sessions,
                            windows_session_id: frame.windows_session_id,
                            windows_session_ok: frame.windows_session_ok,
                            windows_session_detail: frame.windows_session_detail,
                        },
                    );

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
                        emit_session_closed(&session_id, reason.to_owned());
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

/// How the session reaches its peer (LAN / direct / relay), for the session toolbar.
#[tauri::command]
fn get_session_link(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Option<SessionLinkInfo> {
    let metas = state.session_meta.lock();
    let meta = metas.get(&session_id)?;
    match &meta.link_via {
        Some(via) => metas.get(via).and_then(|m| m.link.clone()),
        None => meta.link.clone(),
    }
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
        remote_cursor: None,
        windows_sessions: Vec::new(),
        windows_session_id: 0,
        windows_session_ok: true,
        windows_session_detail: None,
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
            remote_cursor: raw.remote_cursor.clone(),
            windows_sessions: raw.windows_sessions.clone(),
            windows_session_id: raw.windows_session_id,
            windows_session_ok: raw.windows_session_ok,
            windows_session_detail: raw.windows_session_detail.clone(),
        },
    );

    enum PlanarPack {
        I420(omnidesk_media::I420Frame),
        I444(omnidesk_media::I444Frame),
    }

    let mut tiles: Vec<(u32, u32, u32, u32, Vec<u8>)> = Vec::new();
    let mut planar_source: Option<PlanarPack> = None;
    let mut planar_meta: Option<BinaryPlanarYuvMeta> = None;
    let mut planar_len: usize = 0;

    match raw.pixels {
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
        net_rtt_ms: raw.net_rtt_ms,
        frame_ms: raw.frame_ms,
        telemetry: raw.telemetry,
        privacy_active: raw.privacy_active,
        displays: raw.displays,
        messages: raw.messages,
        remote_cursor: raw.remote_cursor,
        windows_sessions: raw.windows_sessions,
        windows_session_id: raw.windows_session_id,
        windows_session_ok: raw.windows_session_ok,
        windows_session_detail: raw.windows_session_detail,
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

#[tauri::command(async)]
fn get_hardware_accel_report() -> omnidesk_media::HardwareAccelReport {
    omnidesk_media::probe_hardware_acceleration_cached()
}

#[derive(Serialize)]
struct SessionCodecOptions {
    /// Codecs to offer, best first.
    options: Vec<CodecFormat>,
    /// Codec the session asked the host for.
    current: Option<CodecFormat>,
    /// The host encodes H.264 in software.
    h264_software: bool,
}

#[tauri::command]
async fn get_session_codec_options(
    state: State<'_, Arc<AppState>>,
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

#[tauri::command]
async fn set_session_quality(
    state: State<'_, Arc<AppState>>,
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

    if let Some(ctrl) = state.wgpu_sessions.lock().get(&session_id).cloned() {
        let mut presenter = ctrl.presenter.lock();
        presenter.core.set_sharp_scaling(matches!(
            preset_enum,
            omnidesk_media::VideoQualityPreset::Ultra
        ));
    }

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
    let msg = SessionMessage::PointerMove {
        x,
        y,
        relative: false,
    };
    if let Some(res) = try_dispatch_p2p_input_fast(&state, &session_id, msg.clone()).await {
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

#[tauri::command]
async fn send_session_button(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    button: MouseButtonWire,
    pressed: bool,
) -> Result<(), String> {
    let msg = SessionMessage::PointerButton { button, pressed };
    if let Some(res) = try_dispatch_p2p_input_fast(&state, &session_id, msg.clone()).await {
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

#[tauri::command]
async fn send_session_wheel(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    delta_x: i32,
    delta_y: i32,
) -> Result<(), String> {
    let msg = SessionMessage::PointerWheel { delta_x, delta_y };
    if let Some(res) = try_dispatch_p2p_input_fast(&state, &session_id, msg.clone()).await {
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

#[tauri::command]
async fn send_session_key(
    state: State<'_, Arc<AppState>>,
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
        if let Some(res) = try_dispatch_p2p_input_fast(&state, &session_id, msg).await {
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

#[tauri::command]
fn browse_local_directory(path: Option<String>) -> Result<RemoteDirListingPayload, String> {
    let target = match path.filter(|s| !s.trim().is_empty()) {
        Some(p) => p,
        None => default_browse_dir().display().to_string(),
    };
    let (current_path, entries) = list_directory_or_drives(&target).map_err(|e| e.to_string())?;
    Ok(RemoteDirListingPayload {
        current_path,
        entries,
    })
}

/// Where a file browser opens: the user's home folder, not the app's install directory.
fn default_browse_dir() -> std::path::PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| Path::new(".").to_path_buf())
}

#[tauri::command]
async fn list_remote_directory(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    path: Option<String>,
) -> Result<RemoteDirListingPayload, String> {
    if session_id.starts_with("ssh-") {
        let (canonical, sftp_entries) = state
            .ssh_manager
            .sftp_list_dir(&session_id, path.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        return Ok(RemoteDirListingPayload {
            current_path: canonical,
            entries: sftp_entries
                .into_iter()
                .map(|e| DirectoryEntryInfo {
                    name: e.name,
                    path: e.path,
                    is_dir: e.is_dir,
                    size_bytes: e.size_bytes,
                    modified_ms: e.modified_ms,
                })
                .collect(),
        });
    }

    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(_) | ActiveRemoteSession::Rdp(_) => {
            browse_local_directory(path)
        }
        ActiveRemoteSession::P2p(live) => {
            let req_id = now_epoch_ms();
            live.session
                .send_message(&SessionMessage::DirectoryListRequest {
                    request_id: req_id,
                    path: path.clone(),
                })
                .await?;
            let resp = live
                .recv_matching(
                    &session_id,
                    &state.session_chats,
                    Duration::from_secs(6),
                    // A reply to an earlier request that timed out must not be shown for this one.
                    |m| {
                        matches!(m, SessionMessage::DirectoryListResponse { request_id, .. }
                            if *request_id == req_id)
                    },
                )
                .await?;
            match resp {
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

fn pace_bulk_target_kbps(state: &AppState, session_id: &str, is_direct: bool) -> u64 {
    let hud = state.hud_snapshots.lock().get(session_id).cloned();
    let (video_kbps, rt_q_ms, in_motion) = match hud.and_then(|h| h.telemetry) {
        Some(t) => (t.target_bitrate_kbps, t.queuing_delay_ms, t.dirty_tiles > 2),
        None => (2_500, 2.0, false),
    };
    let default_cap = if is_direct { 120_000 } else { 32_000 };
    let snap = state.pacer.lock().update(PacerTelemetryInput {
        estimated_link_kbps: default_cap,
        video_target_kbps: u64::from(video_kbps),
        rt_queuing_delay_ms: rt_q_ms,
        bulk_queuing_delay_ms: rt_q_ms.max(2.5),
        screen_in_motion: in_motion,
    });
    let should_pace = snap.yielding_to_screen || matches!(snap.mode, PacerMode::FixedCapKbps(_));
    if should_pace && snap.allowed_bulk_kbps > 0 {
        snap.allowed_bulk_kbps.clamp(512, default_cap)
    } else {
        default_cap
    }
}

/// Status of a transfer while its file is being hashed, before any byte is sent.
const TRANSFER_PREPARING: &str = "preparing";
const TRANSFER_RUNNING: &str = "running";
/// Waiting for the receiving side to verify the whole-file BLAKE3 digest.
const TRANSFER_VERIFYING: &str = "verifying";
const TRANSFER_CANCELLED_STATUS: &str = "cancelled";
/// Error string a cancelled transfer command returns; the UI shows it as a cancellation.
const TRANSFER_CANCELLED: &str = "TRANSFER_CANCELLED";
/// How often a running transfer pushes `transfer-progress` to the UI.
const TRANSFER_PROGRESS_INTERVAL: Duration = Duration::from_millis(200);
/// A transfer is abandoned after this long without data. Not a whole-file limit: the old 12s/30s
/// total deadlines cut off every download that took longer.
const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
/// An older host ignores a download request on a QUIC stream; fall back after this long.
const QUIC_DOWNLOAD_FIRST_REPLY: Duration = Duration::from_secs(5);
/// The receiver verifies the whole file before confirming; allow for multi-GB files.
const TRANSFER_VERIFY_TIMEOUT: Duration = Duration::from_secs(180);

/// The UI's transfer id when it is a plausible id, otherwise a fresh one.
fn client_transfer_id(raw: Option<String>) -> String {
    raw.filter(|id| {
        (8..=64).contains(&id.len())
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
    .unwrap_or_else(|| Uuid::new_v4().to_string())
}

/// Live state of one controller-side transfer: kept in `transfer_records` while it runs, pushed to
/// the UI as throttled `transfer-progress` events, and cancellable through `cancel_file_transfer`.
/// Dropped without `finish` (an early `?` return), it records the transfer as failed.
struct TransferTracker {
    app: tauri::AppHandle,
    state: Arc<AppState>,
    entry: TransferMonitorEntry,
    cancel: Arc<AtomicBool>,
    last_emit: Instant,
    rate_mark: (Instant, u64),
}

impl TransferTracker {
    fn start(app: &tauri::AppHandle, state: &Arc<AppState>, entry: TransferMonitorEntry) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        state
            .transfer_cancels
            .lock()
            .insert(entry.transfer_id.clone(), Arc::clone(&cancel));
        let mut tracker = Self {
            app: app.clone(),
            state: Arc::clone(state),
            entry,
            cancel,
            last_emit: Instant::now(),
            rate_mark: (Instant::now(), 0),
        };
        tracker.publish();
        tracker
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn set_total(&mut self, total: u64) {
        self.entry.bytes_total = total;
    }

    fn set_status(&mut self, status: &str) {
        self.entry.status = status.to_owned();
        self.publish();
    }

    /// Starts counting again from zero (a fallback path resends the file).
    fn restart(&mut self) {
        self.entry.bytes_transferred = 0;
        self.rate_mark = (Instant::now(), 0);
    }

    fn add_bytes(&mut self, bytes: u64) {
        self.entry.bytes_transferred = self
            .entry
            .bytes_transferred
            .saturating_add(bytes)
            .min(self.entry.bytes_total.max(self.entry.bytes_transferred));
        if self.last_emit.elapsed() >= TRANSFER_PROGRESS_INTERVAL {
            self.publish();
        }
    }

    fn finish(&mut self, status: &str) {
        self.entry.status = status.to_owned();
        if status == "completed" {
            self.entry.bytes_transferred = self.entry.bytes_total;
        }
        self.entry.rate_bps = 0;
        self.publish();
    }

    fn publish(&mut self) {
        use tauri::Emitter as _;
        let (mark_at, mark_bytes) = self.rate_mark;
        let dt = mark_at.elapsed().as_secs_f64();
        if dt >= 0.5 && self.entry.status == TRANSFER_RUNNING {
            let instant = (self.entry.bytes_transferred.saturating_sub(mark_bytes)) as f64 / dt;
            let smoothed = if self.entry.rate_bps == 0 {
                instant
            } else {
                0.6 * self.entry.rate_bps as f64 + 0.4 * instant
            };
            self.entry.rate_bps = smoothed as u64;
            self.rate_mark = (Instant::now(), self.entry.bytes_transferred);
        }
        {
            let mut list = self.state.transfer_records.lock();
            if let Some(existing) = list
                .iter_mut()
                .find(|e| e.transfer_id == self.entry.transfer_id)
            {
                *existing = self.entry.clone();
            } else {
                list.insert(0, self.entry.clone());
                list.truncate(64);
            }
        }
        let _ = self.app.emit("transfer-progress", &self.entry);
        self.last_emit = Instant::now();
    }
}

impl Drop for TransferTracker {
    fn drop(&mut self) {
        if matches!(
            self.entry.status.as_str(),
            TRANSFER_PREPARING | TRANSFER_RUNNING | TRANSFER_VERIFYING
        ) {
            let status = if self.is_cancelled() {
                TRANSFER_CANCELLED_STATUS
            } else {
                "failed"
            };
            self.finish(status);
        }
        self.state
            .transfer_cancels
            .lock()
            .remove(&self.entry.transfer_id);
    }
}

enum WaitOutcome<T> {
    Ready(T),
    TimedOut,
    Cancelled,
}

/// Awaits `fut` for at most `limit`, checking the cancel flag every 250 ms.
async fn wait_cancellable<T>(
    fut: impl std::future::Future<Output = T>,
    limit: Duration,
    cancel: &AtomicBool,
) -> WaitOutcome<T> {
    tokio::pin!(fut);
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return WaitOutcome::Cancelled;
        }
        let tick = (tokio::time::Instant::now() + Duration::from_millis(250)).min(deadline);
        tokio::select! {
            value = &mut fut => return WaitOutcome::Ready(value),
            () = tokio::time::sleep_until(tick) => {
                if tokio::time::Instant::now() >= deadline {
                    return WaitOutcome::TimedOut;
                }
            }
        }
    }
}

enum DownloadStep {
    Continue,
    Done(Result<String, String>),
}

/// Controller side of one download: opens the receiver on the host's offer, writes chunks, and
/// verifies the whole file off the async workers on completion.
struct DownloadReceiver {
    dest: PathBuf,
    active_tid: String,
    rx: Option<ResumableReceiver>,
    acknowledged: bool,
}

impl DownloadReceiver {
    fn new(dest: &str, request_id: u64) -> Self {
        Self {
            dest: PathBuf::from(dest),
            active_tid: format!("dl-{request_id}"),
            rx: None,
            acknowledged: false,
        }
    }

    /// The host answered (heartbeat or offer), so it supports this path.
    fn started(&self) -> bool {
        self.acknowledged || self.rx.is_some()
    }

    fn cancel_message(&self) -> SessionMessage {
        SessionMessage::FileTransferComplete {
            transfer_id: self.active_tid.clone(),
            success: false,
            message: Some("Cancelled by receiver".to_owned()),
        }
    }

    async fn handle(&mut self, msg: SessionMessage, tracker: &mut TransferTracker) -> DownloadStep {
        match msg {
            SessionMessage::FileTransferOffer {
                transfer_id,
                relative_path,
                total_bytes,
                chunk_size,
                total_chunks,
                mtime_unix,
                file_blake3_hex,
                compressed,
            } => {
                self.active_tid = transfer_id.clone();
                tracker.set_total(total_bytes);
                tracker.restart();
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
                match ResumableReceiver::open(&self.dest, manifest) {
                    Ok(rx) => {
                        self.rx = Some(rx);
                        tracker.set_status(TRANSFER_RUNNING);
                        DownloadStep::Continue
                    }
                    Err(e) => {
                        DownloadStep::Done(Err(format!("failed to open local receiver: {e}")))
                    }
                }
            }
            SessionMessage::FileTransferChunk {
                transfer_id,
                chunk_index,
                uncompressed_len,
                chunk_blake3,
                compressed,
                payload,
            } if transfer_id == self.active_tid => {
                if let Some(rx) = self.rx.as_mut() {
                    let wire = TransferChunkWire {
                        chunk_index,
                        uncompressed_len,
                        chunk_blake3,
                        compressed,
                        payload,
                    };
                    if let Err(e) = rx.write_chunk(&wire) {
                        return DownloadStep::Done(Err(format!("chunk verify/write failed: {e}")));
                    }
                    tracker.add_bytes(u64::from(uncompressed_len));
                }
                DownloadStep::Continue
            }
            SessionMessage::FileTransferComplete {
                transfer_id,
                success,
                message,
            } if transfer_id == self.active_tid => {
                if success && self.rx.is_none() && message.as_deref() == Some(FILE_PREPARING_MARKER)
                {
                    // The host is still hashing a large file before its offer.
                    self.acknowledged = true;
                    return DownloadStep::Continue;
                }
                if !success {
                    return DownloadStep::Done(Err(
                        message.unwrap_or_else(|| "Remote host download failed".to_owned())
                    ));
                }
                let Some(rx) = self.rx.take() else {
                    return DownloadStep::Done(Err(
                        "Remote host completed without sending the file".to_owned(),
                    ));
                };
                tracker.set_status(TRANSFER_VERIFYING);
                DownloadStep::Done(
                    match tokio::task::spawn_blocking(move || rx.finalize()).await {
                        Ok(Ok(path)) => Ok(path.display().to_string()),
                        Ok(Err(e)) => Err(format!("BLAKE3 verification failed: {e}")),
                        Err(e) => Err(e.to_string()),
                    },
                )
            }
            _ => DownloadStep::Continue,
        }
    }
}

#[tauri::command]
fn cancel_file_transfer(state: State<'_, Arc<AppState>>, transfer_id: String) -> bool {
    match state.transfer_cancels.lock().get(&transfer_id) {
        Some(flag) => {
            flag.store(true, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

#[tauri::command]
async fn send_file_to_remote(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    session_id: String,
    local_path: String,
    remote_dir: Option<String>,
    transfer_id: Option<String>,
    relative_dir: Option<String>,
) -> Result<String, String> {
    let p = Path::new(&local_path);
    let file_name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&local_path)
        .to_owned();

    if session_id.starts_with("ssh-") {
        let bytes = std::fs::read(p).map_err(|e| format!("failed to read local file: {e}"))?;
        let size = bytes.len() as u64;
        let base = remote_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(".");
        let dest_path = if base == "/" {
            format!("/{file_name}")
        } else {
            format!("{}/{file_name}", base.trim_end_matches('/'))
        };
        state
            .ssh_manager
            .sftp_write_file(&session_id, &dest_path, &bytes)
            .await
            .map_err(|e| e.to_string())?;
        let host_label = state
            .ssh_manager
            .host_label(&session_id)
            .unwrap_or_else(|| "sftp-remote".to_owned());
        let rec = TransferMonitorEntry {
            transfer_id: Uuid::new_v4().to_string(),
            session_id: session_id.clone(),
            peer_device_id: host_label.clone(),
            direction: "upload".to_owned(),
            file_name: file_name.clone(),
            source_path: local_path,
            target_path: dest_path.clone(),
            bytes_total: size,
            bytes_transferred: size,
            status: "completed".to_owned(),
            started_at_ms: now_epoch_ms(),
            rate_bps: 0,
        };
        {
            let mut list = state.transfer_records.lock();
            list.insert(0, rec);
            list.truncate(64);
        }
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionAccepted,
            &host_label,
            format!("SFTP upload completed: {file_name} -> {dest_path} ({size} bytes)"),
        );
        return Ok(format!("Uploaded via SFTP to {dest_path}"));
    }

    let transfer_id = client_transfer_id(transfer_id);
    let peer_id = state
        .session_meta
        .lock()
        .get(&session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| "remote".to_owned());

    // The path under the destination folder: the file name, below the sub-folder it had in a
    // folder being sent (`relative_dir`).
    let relative_target = match relative_dir
        .as_deref()
        .map(|d| d.replace('\\', "/").trim_matches('/').to_owned())
        .filter(|d| !d.is_empty())
    {
        Some(dir) => {
            omnidesk_fs::sanitize_relative_path(&dir)
                .map_err(|e| format!("invalid folder in transfer: {e}"))?;
            format!("{dir}/{file_name}")
        }
        None => file_name.clone(),
    };
    // A folder open in the remote pane is where the file goes; without one the host keeps it in
    // its received-files folder.
    let remote_folder = remote_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_owned);
    let offer_path = match &remote_folder {
        Some(dir) => omnidesk_fs::encode_targeted_path(dir, &relative_target),
        None => relative_target.clone(),
    };
    let target_label = match &remote_folder {
        Some(dir) if dir == omnidesk_fs::PASTE_STAGING_TARGET => {
            format!("remote:/paste/{relative_target}")
        }
        Some(dir) => {
            let sep = if dir.contains('\\') { "\\" } else { "/" };
            format!(
                "{}{sep}{}",
                dir.trim_end_matches(['/', '\\']),
                relative_target.replace('/', sep)
            )
        }
        None => format!("remote:/{relative_target}"),
    };
    let size_hint = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let mut tracker = TransferTracker::start(
        &app,
        state.inner(),
        TransferMonitorEntry {
            transfer_id: transfer_id.clone(),
            session_id: session_id.clone(),
            peer_device_id: peer_id.clone(),
            direction: "upload".to_owned(),
            file_name: file_name.clone(),
            source_path: local_path.clone(),
            target_path: target_label,
            bytes_total: size_hint,
            bytes_transferred: 0,
            status: TRANSFER_PREPARING.to_owned(),
            started_at_ms: now_epoch_ms(),
            rate_bps: 0,
        },
    );
    // Hashing a multi-GB file takes seconds: keep it off the async workers.
    let sender = {
        let path = p.to_path_buf();
        let tid = transfer_id.clone();
        let rel = relative_target.clone();
        tokio::task::spawn_blocking(move || StreamingFileSender::open(&tid, &path, &rel, 24 * 1024))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("failed to open local file for streaming transfer: {e}"))?
    };
    if tracker.is_cancelled() {
        tracker.finish(TRANSFER_CANCELLED_STATUS);
        return Err(TRANSFER_CANCELLED.to_owned());
    }
    let manifest = sender.manifest().clone();
    let size = manifest.total_bytes;
    tracker.set_total(size);
    tracker.set_status(TRANSFER_RUNNING);
    let cancel_msg = |tid: &str| SessionMessage::FileTransferComplete {
        transfer_id: tid.to_owned(),
        success: false,
        message: Some("Cancelled by sender".to_owned()),
    };

    let session_arc = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "No active session for file upload".to_owned())?;
    let mut final_status = "completed".to_owned();
    let mut result_msg = format!("Uploaded {file_name} ({size} bytes)");
    let mut cancelled = false;

    {
        let arc = session_arc;
        // 1. Prefer lock-free QUIC Multi-Stream Bulk-Plane (works identically over DirectUdp,
        //    BlindRelay, and TCP-WS with BBR flow control and zero RT-Plane mutex contention),
        //    or legacy decoupled Bulk-UDP-Plane for non-QUIC peers.
        let (quic_peer, is_direct_path, bulk_lane) = {
            let guard = arc.lock().await;
            if let ActiveRemoteSession::P2p(live) = &*guard {
                let qp = live.session.quic_peer();
                let is_direct = matches!(live.session.path, P2pTransportPath::DirectUdp(_));
                let bl = live
                    .bulk_lane
                    .as_ref()
                    .filter(|l| l.peer_addr().is_some())
                    .cloned();
                (qp, is_direct, bl)
            } else {
                (None, false, None)
            }
        };

        let mut sent_via_bulk_plane = false;
        if let Some(qp) = quic_peer
            && let Ok((mut q_send, mut q_recv)) = qp.open_bulk_stream().await
        {
            // A reliable stream carries 256 KiB chunks: ten times fewer frames, chunk hashes and
            // pacer steps than the 24 KiB chunks the datagram lanes need.
            let q_sender = sender.with_chunk_size(QUIC_STREAM_CHUNK_SIZE);
            let qm = q_sender.manifest().clone();
            let offer_ok = q_send.write_all(QUIC_STREAM_TAG_FILE).await.is_ok()
                && write_quic_stream_msg(
                    &mut q_send,
                    &SessionMessage::FileTransferOffer {
                        transfer_id: qm.transfer_id.clone(),
                        relative_path: offer_path.clone(),
                        total_bytes: qm.total_bytes,
                        chunk_size: qm.chunk_size,
                        total_chunks: qm.total_chunks,
                        mtime_unix: qm.mtime_unix,
                        file_blake3_hex: qm.file_blake3_hex.clone(),
                        compressed: qm.compressed,
                    },
                )
                .await
                .is_ok();

            if offer_ok {
                let mut chunks_ok = true;
                let mut pacer =
                    BulkBurstPacer::new(pace_bulk_target_kbps(&state, &session_id, is_direct_path));
                for idx in 0..qm.total_chunks {
                    if tracker.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    let ch = q_sender
                        .read_chunk(idx)
                        .map_err(|e| format!("failed reading chunk {idx}: {e}"))?;
                    pacer.set_target_kbps(pace_bulk_target_kbps(
                        &state,
                        &session_id,
                        is_direct_path,
                    ));
                    let payload_len = ch.payload.len();
                    let raw_len = u64::from(ch.uncompressed_len);
                    if write_quic_stream_msg(
                        &mut q_send,
                        &SessionMessage::FileTransferChunk {
                            transfer_id: qm.transfer_id.clone(),
                            chunk_index: ch.chunk_index,
                            uncompressed_len: ch.uncompressed_len,
                            chunk_blake3: ch.chunk_blake3,
                            compressed: ch.compressed,
                            payload: ch.payload,
                        },
                    )
                    .await
                    .is_err()
                    {
                        chunks_ok = false;
                        break;
                    }
                    tracker.add_bytes(raw_len);
                    pacer.pace_bytes(payload_len).await;
                }
                if cancelled {
                    let _ = write_quic_stream_msg(&mut q_send, &cancel_msg(&qm.transfer_id)).await;
                    let _ = q_send.finish();
                } else if chunks_ok
                    && write_quic_stream_msg(
                        &mut q_send,
                        &SessionMessage::FileTransferComplete {
                            transfer_id: qm.transfer_id.clone(),
                            success: true,
                            message: None,
                        },
                    )
                    .await
                    .is_ok()
                {
                    let _ = q_send.finish();
                    tracker.set_status(TRANSFER_VERIFYING);
                    if let WaitOutcome::Ready(Ok(Some(SessionMessage::FileTransferComplete {
                        transfer_id: tid,
                        success,
                        message,
                    }))) = wait_cancellable(
                        read_quic_stream_msg(&mut q_recv),
                        TRANSFER_VERIFY_TIMEOUT,
                        &tracker.cancel,
                    )
                    .await
                        && tid == qm.transfer_id
                    {
                        sent_via_bulk_plane = true;
                        if !success {
                            final_status = "failed".to_owned();
                            result_msg = message
                                .unwrap_or_else(|| "Remote host rejected file transfer".to_owned());
                        } else if let Some(m) = message {
                            result_msg = format!("Saved remotely (QUIC-Stream) at {m}");
                        }
                    }
                    if tracker.is_cancelled() && !sent_via_bulk_plane {
                        cancelled = true;
                    }
                }
            }
        }

        if !sent_via_bulk_plane
            && !cancelled
            && let Some(lane) = bulk_lane
        {
            tracker.restart();
            tracker.set_status(TRANSFER_RUNNING);
            let offer_ok = lane
                .send_message(&SessionMessage::FileTransferOffer {
                    transfer_id: manifest.transfer_id.clone(),
                    relative_path: offer_path.clone(),
                    total_bytes: manifest.total_bytes,
                    chunk_size: manifest.chunk_size,
                    total_chunks: manifest.total_chunks,
                    mtime_unix: manifest.mtime_unix,
                    file_blake3_hex: manifest.file_blake3_hex.clone(),
                    compressed: manifest.compressed,
                })
                .await
                .is_ok();

            if offer_ok {
                let mut chunks_ok = true;
                let mut pacer =
                    BulkBurstPacer::new(pace_bulk_target_kbps(&state, &session_id, true));
                for idx in 0..manifest.total_chunks {
                    if tracker.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    let ch = sender
                        .read_chunk(idx)
                        .map_err(|e| format!("failed reading chunk {idx}: {e}"))?;
                    pacer.set_target_kbps(pace_bulk_target_kbps(&state, &session_id, true));
                    let payload_len = ch.payload.len();
                    let raw_len = u64::from(ch.uncompressed_len);
                    if lane
                        .send_message(&SessionMessage::FileTransferChunk {
                            transfer_id: manifest.transfer_id.clone(),
                            chunk_index: ch.chunk_index,
                            uncompressed_len: ch.uncompressed_len,
                            chunk_blake3: ch.chunk_blake3,
                            compressed: ch.compressed,
                            payload: ch.payload,
                        })
                        .await
                        .is_err()
                    {
                        chunks_ok = false;
                        break;
                    }
                    tracker.add_bytes(raw_len);
                    pacer.pace_bytes(payload_len).await;
                }
                if cancelled {
                    let _ = lane.send_message(&cancel_msg(&manifest.transfer_id)).await;
                } else if chunks_ok
                    && lane
                        .send_message(&SessionMessage::FileTransferComplete {
                            transfer_id: manifest.transfer_id.clone(),
                            success: true,
                            message: None,
                        })
                        .await
                        .is_ok()
                {
                    tracker.set_status(TRANSFER_VERIFYING);
                    for _round in 0..8 {
                        let reply = match wait_cancellable(
                            lane.recv_message(TRANSFER_VERIFY_TIMEOUT),
                            TRANSFER_VERIFY_TIMEOUT,
                            &tracker.cancel,
                        )
                        .await
                        {
                            WaitOutcome::Ready(reply) => reply,
                            WaitOutcome::Cancelled => {
                                cancelled = true;
                                break;
                            }
                            WaitOutcome::TimedOut => break,
                        };
                        let (tid, success, message) = match reply {
                            Ok(SessionMessage::FileTransferComplete {
                                transfer_id,
                                success,
                                message,
                            }) => (transfer_id, success, message),
                            Ok(_) => continue,
                            Err(_) => break,
                        };
                        if tid != manifest.transfer_id {
                            continue;
                        }
                        if !success
                            && let Some(ref m) = message
                            && let Some(csv) = m.strip_prefix("MISSING_CHUNKS:")
                        {
                            for part in csv.split(',') {
                                if let Ok(idx) = part.trim().parse::<u32>()
                                    && let Ok(ch) = sender.read_chunk(idx)
                                {
                                    let payload_len = ch.payload.len();
                                    let _ = lane
                                        .send_message(&SessionMessage::FileTransferChunk {
                                            transfer_id: manifest.transfer_id.clone(),
                                            chunk_index: ch.chunk_index,
                                            uncompressed_len: ch.uncompressed_len,
                                            chunk_blake3: ch.chunk_blake3,
                                            compressed: ch.compressed,
                                            payload: ch.payload,
                                        })
                                        .await;
                                    pacer.pace_bytes(payload_len).await;
                                }
                            }
                            let _ = lane
                                .send_message(&SessionMessage::FileTransferComplete {
                                    transfer_id: manifest.transfer_id.clone(),
                                    success: true,
                                    message: None,
                                })
                                .await;
                            continue;
                        }
                        sent_via_bulk_plane = true;
                        if !success {
                            final_status = "failed".to_owned();
                            result_msg = message
                                .unwrap_or_else(|| "Remote host rejected file transfer".to_owned());
                        } else if let Some(m) = message {
                            result_msg = format!("Saved remotely (Bulk-UDP) at {m}");
                        }
                        break;
                    }
                }
            }
        }

        // 2. Automatic fallback to primary E2EE session channel if auxiliary UDP port is firewalled
        if !sent_via_bulk_plane && !cancelled {
            let mut guard = arc.lock().await;
            if let ActiveRemoteSession::P2p(live) = &mut *guard {
                tracker.restart();
                tracker.set_status(TRANSFER_RUNNING);
                live.session
                    .send_message(&SessionMessage::FileTransferOffer {
                        transfer_id: manifest.transfer_id.clone(),
                        relative_path: offer_path.clone(),
                        total_bytes: manifest.total_bytes,
                        chunk_size: manifest.chunk_size,
                        total_chunks: manifest.total_chunks,
                        mtime_unix: manifest.mtime_unix,
                        file_blake3_hex: manifest.file_blake3_hex.clone(),
                        compressed: manifest.compressed,
                    })
                    .await?;

                let is_direct = matches!(live.session.path, P2pTransportPath::DirectUdp(_));
                let mut pacer =
                    BulkBurstPacer::new(pace_bulk_target_kbps(&state, &session_id, is_direct));
                for idx in 0..manifest.total_chunks {
                    if tracker.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    let ch = sender
                        .read_chunk(idx)
                        .map_err(|e| format!("failed reading chunk {idx}: {e}"))?;
                    pacer.set_target_kbps(pace_bulk_target_kbps(&state, &session_id, is_direct));
                    let payload_len = ch.payload.len();
                    let raw_len = u64::from(ch.uncompressed_len);
                    live.session
                        .send_message(&SessionMessage::FileTransferChunk {
                            transfer_id: manifest.transfer_id.clone(),
                            chunk_index: ch.chunk_index,
                            uncompressed_len: ch.uncompressed_len,
                            chunk_blake3: ch.chunk_blake3,
                            compressed: ch.compressed,
                            payload: ch.payload,
                        })
                        .await?;
                    tracker.add_bytes(raw_len);
                    pacer.pace_bytes(payload_len).await;
                }

                if cancelled {
                    let _ = live
                        .session
                        .send_message(&cancel_msg(&manifest.transfer_id))
                        .await;
                } else {
                    live.session
                        .send_message(&SessionMessage::FileTransferComplete {
                            transfer_id: manifest.transfer_id.clone(),
                            success: true,
                            message: None,
                        })
                        .await?;
                    tracker.set_status(TRANSFER_VERIFYING);

                    let target_tid = manifest.transfer_id.clone();
                    for _round in 0..4 {
                        let Ok(SessionMessage::FileTransferComplete {
                            success, message, ..
                        }) = live
                            .recv_matching(
                                &session_id,
                                &state.session_chats,
                                Duration::from_secs(10),
                                |m| {
                                    matches!(
                                        m,
                                        SessionMessage::FileTransferComplete { transfer_id, .. }
                                            if *transfer_id == target_tid
                                    )
                                },
                            )
                            .await
                        else {
                            break;
                        };
                        if !success
                            && let Some(ref m) = message
                            && let Some(csv) = m.strip_prefix("MISSING_CHUNKS:")
                        {
                            for part in csv.split(',') {
                                if let Ok(idx) = part.trim().parse::<u32>()
                                    && let Ok(ch) = sender.read_chunk(idx)
                                {
                                    let payload_len = ch.payload.len();
                                    live.session
                                        .send_message(&SessionMessage::FileTransferChunk {
                                            transfer_id: manifest.transfer_id.clone(),
                                            chunk_index: ch.chunk_index,
                                            uncompressed_len: ch.uncompressed_len,
                                            chunk_blake3: ch.chunk_blake3,
                                            compressed: ch.compressed,
                                            payload: ch.payload,
                                        })
                                        .await?;
                                    pacer.pace_bytes(payload_len).await;
                                }
                            }
                            live.session
                                .send_message(&SessionMessage::FileTransferComplete {
                                    transfer_id: manifest.transfer_id.clone(),
                                    success: true,
                                    message: None,
                                })
                                .await?;
                            continue;
                        }
                        if !success {
                            final_status = "failed".to_owned();
                            result_msg = message
                                .unwrap_or_else(|| "Remote host rejected file transfer".to_owned());
                        } else if let Some(m) = message {
                            result_msg = format!("Saved remotely at {m}");
                        }
                        break;
                    }
                }
            }
        }
    }

    if cancelled {
        tracker.finish(TRANSFER_CANCELLED_STATUS);
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionAccepted,
            &peer_id,
            format!("File upload cancelled: {file_name}"),
        );
        return Err(TRANSFER_CANCELLED.to_owned());
    }
    tracker.finish(&final_status);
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
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    session_id: String,
    remote_path: String,
    local_dest_dir: Option<String>,
    transfer_id: Option<String>,
) -> Result<String, String> {
    let file_name = Path::new(&remote_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&remote_path)
        .to_owned();
    let dest = local_dest_dir
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| desktop_data_dir().join("downloads").display().to_string());

    if session_id.starts_with("ssh-") {
        let bytes = state
            .ssh_manager
            .sftp_read_file(&session_id, &remote_path)
            .await
            .map_err(|e| e.to_string())?;
        let dest_dir_path = Path::new(&dest);
        std::fs::create_dir_all(dest_dir_path)
            .map_err(|e| format!("failed creating local directory: {e}"))?;
        let out_file = dest_dir_path.join(&file_name);
        std::fs::write(&out_file, &bytes)
            .map_err(|e| format!("failed saving downloaded SFTP file: {e}"))?;
        let saved = out_file.display().to_string();
        let size = bytes.len() as u64;
        let host_label = state
            .ssh_manager
            .host_label(&session_id)
            .unwrap_or_else(|| "sftp-remote".to_owned());
        let rec = TransferMonitorEntry {
            transfer_id: format!("sftp-dl-{}", now_epoch_ms()),
            session_id: session_id.clone(),
            peer_device_id: host_label.clone(),
            direction: "download".to_owned(),
            file_name: file_name.clone(),
            source_path: remote_path,
            target_path: saved.clone(),
            bytes_total: size,
            bytes_transferred: size,
            status: "completed".to_owned(),
            started_at_ms: now_epoch_ms(),
            rate_bps: 0,
        };
        {
            let mut list = state.transfer_records.lock();
            list.insert(0, rec);
            list.truncate(64);
        }
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionAccepted,
            &host_label,
            format!("SFTP download completed: {file_name} -> {saved}"),
        );
        return Ok(format!("Downloaded via SFTP to {saved}"));
    }

    let peer_id = state
        .session_meta
        .lock()
        .get(&session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| "remote".to_owned());

    let session_arc = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "No active session for file download".to_owned())?;

    let transfer_id = client_transfer_id(transfer_id);
    let mut tracker = TransferTracker::start(
        &app,
        state.inner(),
        TransferMonitorEntry {
            transfer_id,
            session_id: session_id.clone(),
            peer_device_id: peer_id.clone(),
            direction: "download".to_owned(),
            file_name: file_name.clone(),
            source_path: remote_path.clone(),
            target_path: dest.clone(),
            bytes_total: 0,
            bytes_transferred: 0,
            status: TRANSFER_PREPARING.to_owned(),
            started_at_ms: now_epoch_ms(),
            rate_bps: 0,
        },
    );
    let cancel = Arc::clone(&tracker.cancel);
    let req_id = now_epoch_ms();
    let request = SessionMessage::FileDownloadRequest {
        request_id: req_id,
        remote_path: remote_path.clone(),
    };

    let (quic_peer, bulk_lane) = {
        let guard = session_arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &*guard {
            (
                live.session.quic_peer(),
                live.bulk_lane
                    .as_ref()
                    .filter(|l| l.peer_addr().is_some())
                    .cloned(),
            )
        } else {
            (None, None)
        }
    };

    // `None` while the next path should be tried; `Some` once the download succeeded or failed.
    let mut outcome: Option<Result<String, String>> = None;

    // 1. QUIC bulk stream: the host serves it on its own task in 256 KiB chunks. An older host
    //    ignores the request, which shows as no reply within `QUIC_DOWNLOAD_FIRST_REPLY`.
    if let Some(qp) = quic_peer
        && let Ok((mut q_send, mut q_recv)) = qp.open_bulk_stream().await
        && q_send.write_all(QUIC_STREAM_TAG_FILE).await.is_ok()
        && write_quic_stream_msg(&mut q_send, &request).await.is_ok()
    {
        let mut rx = DownloadReceiver::new(&dest, req_id);
        loop {
            let limit = if rx.started() {
                TRANSFER_IDLE_TIMEOUT
            } else {
                QUIC_DOWNLOAD_FIRST_REPLY
            };
            match wait_cancellable(read_quic_stream_msg(&mut q_recv), limit, &cancel).await {
                WaitOutcome::Ready(Ok(Some(msg))) => {
                    if let DownloadStep::Done(res) = rx.handle(msg, &mut tracker).await {
                        outcome = Some(res);
                        break;
                    }
                }
                WaitOutcome::Cancelled => {
                    outcome = Some(Err(TRANSFER_CANCELLED.to_owned()));
                    break;
                }
                // Stalled or closed mid-file: the lane / session paths below resume the
                // `.omnipart` (same digest) instead of starting over.
                _ => break,
            }
        }
        let _ = q_send.finish();
    }

    // 2. Bulk-UDP lane: the host streams from a background task.
    if outcome.is_none()
        && let Some(lane) = bulk_lane
        && lane.send_message(&request).await.is_ok()
    {
        let mut rx = DownloadReceiver::new(&dest, req_id);
        loop {
            match wait_cancellable(
                lane.recv_message(TRANSFER_IDLE_TIMEOUT),
                TRANSFER_IDLE_TIMEOUT,
                &cancel,
            )
            .await
            {
                WaitOutcome::Ready(Ok(msg)) => {
                    if let DownloadStep::Done(res) = rx.handle(msg, &mut tracker).await {
                        outcome = Some(res);
                        break;
                    }
                }
                WaitOutcome::Cancelled => {
                    let _ = lane.send_message(&rx.cancel_message()).await;
                    outcome = Some(Err(TRANSFER_CANCELLED.to_owned()));
                    break;
                }
                _ => {
                    // Stop the host's lane task before falling back to the session channel.
                    let _ = lane.send_message(&rx.cancel_message()).await;
                    break;
                }
            }
        }
    }

    // 3. Primary E2EE session channel.
    if outcome.is_none() {
        let mut guard = session_arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard {
            live.session.send_message(&request).await?;
            let mut rx = DownloadReceiver::new(&dest, req_id);
            let mut last_rx = Instant::now();
            loop {
                if cancel.load(Ordering::Relaxed) {
                    let _ = live.session.send_message(&rx.cancel_message()).await;
                    outcome = Some(Err(TRANSFER_CANCELLED.to_owned()));
                    break;
                }
                let next_msg = live
                    .recv_matching(
                        &session_id,
                        &state.session_chats,
                        Duration::from_millis(500),
                        |m| {
                            matches!(
                                m,
                                SessionMessage::FileTransferOffer { .. }
                                    | SessionMessage::FileTransferChunk { .. }
                                    | SessionMessage::FileTransferComplete { .. }
                            )
                        },
                    )
                    .await;
                match next_msg {
                    Ok(msg) => {
                        last_rx = Instant::now();
                        if let DownloadStep::Done(res) = rx.handle(msg, &mut tracker).await {
                            outcome = Some(res);
                            break;
                        }
                    }
                    Err(e) if e.starts_with("timed out") => {
                        if last_rx.elapsed() >= TRANSFER_IDLE_TIMEOUT {
                            outcome = Some(Err(format!(
                                "download timed out: no data for {}s",
                                TRANSFER_IDLE_TIMEOUT.as_secs()
                            )));
                            break;
                        }
                    }
                    Err(e) => {
                        outcome = Some(Err(e));
                        break;
                    }
                }
            }
        } else {
            outcome = Some(Err(
                "Current session mode does not host P2P file transfers".to_owned()
            ));
        }
    }

    match outcome.unwrap_or_else(|| Err("download failed".to_owned())) {
        Ok(saved_path) => {
            tracker.entry.target_path = saved_path.clone();
            tracker.finish("completed");
            state.audit.record(
                now_epoch_ms(),
                AuditKind::SessionAccepted,
                &peer_id,
                format!("File download completed: {file_name} -> {saved_path}"),
            );
            Ok(format!("Downloaded to {saved_path}"))
        }
        Err(err) => {
            let cancelled = err == TRANSFER_CANCELLED;
            tracker.finish(if cancelled {
                TRANSFER_CANCELLED_STATUS
            } else {
                "failed"
            });
            state.audit.record(
                now_epoch_ms(),
                AuditKind::SessionAccepted,
                &peer_id,
                format!(
                    "File download {}: {file_name}",
                    if cancelled { "cancelled" } else { "failed" }
                ),
            );
            Err(err)
        }
    }
}

fn parse_user_host_port(raw: &str, default_port: u16) -> (Option<String>, String, u16) {
    let trimmed = raw
        .trim()
        .trim_start_matches("rdp://")
        .trim_start_matches("ssh://")
        .trim_start_matches("sftp://");
    let (user_opt, host_port) = match trimmed.rsplit_once('@') {
        Some((u, hp)) if !u.is_empty() => (Some(u.to_owned()), hp),
        _ => (None, trimmed),
    };
    if let Some((h, p_str)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        return (user_opt, h.to_owned(), p);
    }
    (user_opt, host_port.to_owned(), default_port)
}

/// Binds a local `127.0.0.1:<port>` TCP listener multiplexed over `PortForwardMux` on an active E2EE P2P session.
async fn bind_local_p2p_tunnel_listener(
    state: &Arc<AppState>,
    p2p_session_id: &str,
    target_host: String,
    target_port: u16,
    local_port: u16,
) -> Result<u16, String> {
    let session_arc = state
        .sessions
        .lock()
        .get(p2p_session_id)
        .cloned()
        .ok_or_else(|| "P2P session for port forwarding not found".to_owned())?;

    let listener = TcpListener::bind(("127.0.0.1", local_port))
        .await
        .map_err(|e| format!("failed binding local tunnel 127.0.0.1:{local_port}: {e}"))?;
    let bound_port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let state_clone = Arc::clone(state);
    let sid_owned = p2p_session_id.to_owned();
    let join = tauri::async_runtime::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let _ = tcp.set_nodelay(true);
            let arc = Arc::clone(&session_arc);
            let st = Arc::clone(&state_clone);
            let sid = sid_owned.clone();
            let thost = target_host.clone();
            tauri::async_runtime::spawn(async move {
                let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                let (ack_tx, ack_rx) = oneshot::channel::<Result<(), String>>();
                let channel_id = {
                    let mut guard = arc.lock().await;
                    let ActiveRemoteSession::P2p(live) = &mut *guard else {
                        return;
                    };
                    let Ok((cid, _)) = live.mux.open_channel(thost.clone(), target_port) else {
                        return;
                    };
                    live.tunnel_inbound.insert(cid, in_tx);
                    live.tunnel_open_acks.insert(cid, ack_tx);
                    if live
                        .session
                        .send_message(&SessionMessage::TunnelOpenHost {
                            channel_id: cid,
                            target_host: thost,
                            target_port,
                            initial_credits: INITIAL_CHANNEL_CREDITS,
                        })
                        .await
                        .is_err()
                    {
                        live.mux.close_channel(cid);
                        live.tunnel_inbound.remove(&cid);
                        live.tunnel_open_acks.remove(&cid);
                        return;
                    }
                    // Pump until TunnelOpenAck arrives if wgpu render pump isn't actively polling
                    if !st.wgpu_sessions.lock().contains_key(&sid) {
                        let _ = live
                            .recv_matching(&sid, &st.session_chats, Duration::from_secs(6), |m| {
                                matches!(
                                    m,
                                    SessionMessage::TunnelOpenAck { channel_id, .. }
                                        if *channel_id == cid
                                )
                            })
                            .await;
                    }
                    cid
                };

                match tokio::time::timeout(Duration::from_secs(7), ack_rx).await {
                    Ok(Ok(Ok(()))) => {}
                    _ => return,
                }

                let (mut rd, mut wr) = tcp.into_split();
                let writer_task = tauri::async_runtime::spawn(async move {
                    while let Some(chunk) = in_rx.recv().await {
                        if wr.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = wr.shutdown().await;
                });

                let arc_pump = Arc::clone(&arc);
                let st_pump = Arc::clone(&st);
                let sid_pump = sid.clone();
                let idle_rx_pump = tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        if st_pump.wgpu_sessions.lock().contains_key(&sid_pump) {
                            continue;
                        }
                        let mut guard = arc_pump.lock().await;
                        let ActiveRemoteSession::P2p(live) = &mut *guard else {
                            break;
                        };
                        if !live.tunnel_inbound.contains_key(&channel_id) {
                            break;
                        }
                        let _ = live
                            .recv_matching(
                                &sid_pump,
                                &st_pump.session_chats,
                                Duration::from_millis(8),
                                |_| false,
                            )
                            .await;
                    }
                });

                let mut buf = vec![0u8; 8192];
                let mut seq: u32 = 0;
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            seq = seq.wrapping_add(1);
                            let mut guard = arc.lock().await;
                            let ActiveRemoteSession::P2p(live) = &mut *guard else {
                                break;
                            };
                            if let Ok(MuxFrame::Data { payload, .. }) =
                                live.mux.send_data(channel_id, buf[..n].to_vec())
                            {
                                if live
                                    .session
                                    .send_message(&SessionMessage::TunnelData {
                                        channel_id,
                                        seq,
                                        payload,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            } else if live
                                .session
                                .send_message(&SessionMessage::TunnelData {
                                    channel_id,
                                    seq,
                                    payload: buf[..n].to_vec(),
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }

                idle_rx_pump.abort();
                writer_task.abort();
                let mut guard = arc.lock().await;
                if let ActiveRemoteSession::P2p(live) = &mut *guard {
                    live.mux.close_channel(channel_id);
                    live.tunnel_inbound.remove(&channel_id);
                    let _ = live
                        .session
                        .send_message(&SessionMessage::TunnelClose { channel_id })
                        .await;
                }
            });
        }
    });

    state.tunnel_listeners.lock().insert(bound_port, join);
    Ok(bound_port)
}

#[tauri::command]
async fn open_p2p_tcp_tunnel(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    target_host: String,
    target_port: u16,
    local_port: Option<u16>,
) -> Result<u16, String> {
    let port = bind_local_p2p_tunnel_listener(
        state.inner(),
        &session_id,
        target_host.clone(),
        target_port,
        local_port.unwrap_or(0),
    )
    .await?;
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &session_id,
        format!("Bound multiplexed P2P TCP tunnel 127.0.0.1:{port} -> {target_host}:{target_port}"),
    );
    Ok(port)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn launch_rdp_session(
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
) -> Result<String, String> {
    let (parsed_user, host, port) = parse_user_host_port(&target, 3389);
    let effective_user = username
        .filter(|s| !s.trim().is_empty())
        .or(parsed_user)
        .unwrap_or_else(|| "Administrator".to_owned());

    let device_id_opt = parse_nine_digit_device_id(&host);
    if let Some(ref dev_id) = device_id_opt
        && dev_id == &state.device_id
    {
        return Err(
            "不能通过本机设备 ID 发起远程桌面 (RDP) 连接（Windows 不支持本机回环 RDP）；请输入其他远程设备的 9 位 ID，或填写目标服务器 IP / 域名。"
                .to_owned(),
        );
    }

    let mut auto_opened_p2p_sid: Option<String> = None;
    let matched_p2p_sid = if let Some(sid) = via_session_id.filter(|s| !s.trim().is_empty()) {
        Some(sid)
    } else if let Some(ref dev_id) = device_id_opt {
        if let Some(existing) = state
            .session_meta
            .lock()
            .values()
            .find(|m| m.peer_device_id == *dev_id)
            .map(|m| m.session_id.clone())
        {
            Some(existing)
        } else {
            // Automatically establish a background E2EE P2P tunnel session to the 9-digit device ID!
            let new_sid = establish_remote_session_internal(
                state.inner(),
                dev_id,
                access_code,
                console_url,
                access_token,
                group_hash_hex,
                connection_mode,
                None,
            )
            .await?;
            auto_opened_p2p_sid = Some(new_sid.clone());
            Some(new_sid)
        }
    } else {
        None
    };

    let (connect_host, connect_port, bound_tunnel_port, transport_mode) =
        if let Some(p2p_sid) = matched_p2p_sid.as_deref() {
            let remote_host = if device_id_opt.is_some() {
                "127.0.0.1".to_owned()
            } else {
                host.clone()
            };
            let local_port =
                match bind_local_p2p_tunnel_listener(state.inner(), p2p_sid, remote_host, port, 0)
                    .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        if let Some(ref auto_sid) = auto_opened_p2p_sid {
                            cleanup_session_resources(state.inner(), auto_sid);
                        }
                        return Err(e);
                    }
                };
            (
                "127.0.0.1".to_owned(),
                local_port,
                Some(local_port),
                RdpTransportMode::P2pTunnel {
                    peer_device_id: device_id_opt.clone().unwrap_or_else(|| host.clone()),
                    remote_port: port,
                },
            )
        } else {
            (
                host.clone(),
                port,
                None,
                RdpTransportMode::DirectLan {
                    host: host.clone(),
                    port,
                },
            )
        };

    let pw_opt = password.filter(|p| !p.is_empty());
    if let Some(pw) = pw_opt
        && !use_native_client.unwrap_or(false)
    {
        let opts = IronRdpConnectOptions {
            host: connect_host.clone(),
            port: connect_port,
            server_name_override: Some(host.clone()),
            username: effective_user.clone(),
            password: pw,
            domain: domain.clone(),
            width: 1600,
            height: 900,
            enable_credssp: true,
        };
        let rdp_client = match IronRdpClientSession::connect(opts).await {
            Ok(c) => c,
            Err(e) => {
                if let Some(tp) = bound_tunnel_port
                    && let Some(abort) = state.tunnel_listeners.lock().remove(&tp)
                {
                    abort.abort();
                }
                if let Some(ref auto_sid) = auto_opened_p2p_sid {
                    cleanup_session_resources(state.inner(), auto_sid);
                }
                let hint = if bound_tunnel_port.is_some() {
                    "（已建立 E2EE P2P 隧道，但目标设备本机 3389 远程桌面服务连接失败，请确认对方已开启 Windows 远程桌面且凭据正确）"
                } else {
                    ""
                };
                return Err(format!("IronRDP connection failed: {e}{hint}"));
            }
        };
        let (rw, rh) = rdp_client.dimensions();
        let rdp_session_id = format!("rdp-{}", Uuid::new_v4());
        let path_label = match bound_tunnel_port {
            Some(lp) => format!("IronRDP over E2EE P2P Mux (127.0.0.1:{lp})"),
            None => format!("IronRDP Direct ({host}:{port})"),
        };

        state.sessions.lock().insert(
            rdp_session_id.clone(),
            Arc::new(tokio::sync::Mutex::new(ActiveRemoteSession::Rdp(Box::new(
                LiveRdpGuiSession {
                    client: rdp_client,
                    width: u32::from(rw),
                    height: u32::from(rh),
                    seq: 0,
                    last_frame_at: Instant::now(),
                    tunnel_port: bound_tunnel_port,
                    owned_p2p_session_id: auto_opened_p2p_sid,
                },
            )))),
        );
        state.session_meta.lock().insert(
            rdp_session_id.clone(),
            SessionMonitorEntry {
                session_id: rdp_session_id.clone(),
                peer_device_id: format!("rdp://{host}:{port}"),
                transport_path: path_label.clone(),
                width: u32::from(rw),
                height: u32::from(rh),
                rtt_ms: 1.5,
                connected_at_ms: now_epoch_ms(),
                privacy_active: false,
                link: match bound_tunnel_port {
                    Some(_) => None,
                    None => Some(SessionLinkInfo {
                        kind: "rdp".to_owned(),
                        transport: "TCP".to_owned(),
                        endpoint: Some(format!("{host}:{port}")),
                    }),
                },
                link_via: bound_tunnel_port.and(matched_p2p_sid.clone()),
                incoming: false,
            },
        );
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionAccepted,
            &host,
            format!("Opened embedded pure-Rust IronRDP session ({path_label})"),
        );

        open_session_window(app, state, rdp_session_id.clone(), format!("RDP · {host}")).await?;
        return Ok(rdp_session_id);
    }

    let profile = RdpSessionProfile {
        title: format!("OmniDesk RDP - {host}"),
        username: effective_user,
        domain,
        transport: transport_mode,
        dynamic_resolution: true,
        clipboard_redirect: true,
        audio_redirect: true,
    };
    let rdp_content = generate_rdp_launch_config(&profile, bound_tunnel_port);
    let rdp_dir = desktop_data_dir().join("rdp-profiles");
    let _ = std::fs::create_dir_all(&rdp_dir);
    let safe_name: String = host
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let rdp_file = rdp_dir.join(format!("{safe_name}_{connect_port}.rdp"));
    std::fs::write(&rdp_file, rdp_content)
        .map_err(|e| format!("failed writing .rdp launch profile: {e}"))?;

    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("mstsc")
            .arg(&rdp_file)
            .spawn()
            .map_err(|e| format!("failed to launch mstsc: {e}"))?;
        Ok(format!(
            "Launched mstsc ({}:{})",
            connect_host, connect_port
        ))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(format!(
            "RDP profile generated at {} ({}:{})",
            rdp_file.display(),
            connect_host,
            connect_port
        ))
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
fn close_remote_session(state: State<'_, Arc<AppState>>, session_id: String) {
    cleanup_session_resources(state.inner(), &session_id);
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionEnded,
        &session_id,
        "Closed E2EE remote session and restored display state",
    );
}

/// LAN discovery result for the Discovery page.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LanPeersSnapshot {
    peers: Vec<DaemonLanPeer>,
    /// `None` when the host runtime is not reachable (still starting, or an older service).
    discovery: Option<DaemonLanStatus>,
    error: Option<String>,
}

/// Discovery runs inside the host runtime (embedded in this app or the standalone service),
/// which owns the beacon port; the GUI reads its peer list over local IPC.
async fn fetch_lan_peers(
    probe: bool,
) -> Result<(Vec<DaemonLanPeer>, Option<DaemonLanStatus>), String> {
    let req = DaemonIpcRequest::ListLanPeers { probe };
    match tokio::time::timeout(Duration::from_millis(1500), send_daemon_ipc_request(&req)).await {
        Err(_) => Err("host runtime did not answer".to_owned()),
        Ok(Err(err)) => Err(err),
        Ok(Ok(DaemonIpcResponse::LanPeers { peers, discovery })) => Ok((peers, discovery)),
        Ok(Ok(DaemonIpcResponse::Error { message })) => Err(message),
        Ok(Ok(_)) => Err("unexpected host runtime response".to_owned()),
    }
}

#[tauri::command]
async fn list_lan_peers(
    state: State<'_, Arc<AppState>>,
    probe: Option<bool>,
) -> Result<LanPeersSnapshot, String> {
    Ok(match fetch_lan_peers(probe.unwrap_or(false)).await {
        Ok((peers, discovery)) => {
            *state.lan_peers.write() = peers.clone();
            LanPeersSnapshot {
                peers,
                discovery,
                error: None,
            }
        }
        Err(err) => LanPeersSnapshot {
            peers: state.lan_peers.read().clone(),
            discovery: None,
            error: Some(err),
        },
    })
}

/// LAN-direct address of `device_id` when it was discovered on this LAN.
async fn lan_peer_addr(state: &Arc<AppState>, device_id: &str) -> Option<SocketAddr> {
    let peers = match fetch_lan_peers(false).await {
        Ok((peers, _)) => {
            *state.lan_peers.write() = peers.clone();
            peers
        }
        Err(_) => state.lan_peers.read().clone(),
    };
    peers
        .iter()
        .find(|p| p.device_id.replace(' ', "") == device_id)
        .and_then(|p| p.addr.parse().ok())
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
    // `255.255.255.255` leaves on one adapter only; repeat on every local subnet so the packet
    // reaches the sleeping machine's LAN on multi-adapter PCs (VPN, Hyper-V, WSL, Docker).
    let mut targets = vec![addr.to_string()];
    if addr.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
        for iface in lan_interfaces() {
            let directed = SocketAddr::from((iface.broadcast, addr.port()));
            if send_wol_magic_packet(mac, directed).await.is_ok() {
                targets.push(directed.to_string());
            }
        }
    }
    state.audit.record(
        now_epoch_ms(),
        AuditKind::WakeOnLanSent,
        &mac_address,
        format!("Sent 102-byte WoL magic packet to {}", targets.join(", ")),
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

#[tauri::command]
async fn open_pty_session(
    state: State<'_, Arc<AppState>>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let app_state = Arc::clone(state.inner());
    let id =
        tokio::task::spawn_blocking(move || app_state.pty_manager.spawn_shell(cols, rows, None))
            .await
            .map_err(|e| format!("failed to join PTY spawn task: {e}"))?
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
        format!("Opened local persistent PTY session ({cols}x{rows})"),
    );
    Ok(id)
}

/// Opens a zero-port-22 remote interactive persistent PTY over an authenticated E2EE P2P session.
#[tauri::command]
async fn open_remote_pty_session(
    state: State<'_, Arc<AppState>>,
    p2p_session_id: String,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let handle = state
        .sessions
        .lock()
        .get(&p2p_session_id)
        .cloned()
        .ok_or_else(|| "P2P session not found for remote terminal".to_owned())?;
    let peer_label = state
        .session_meta
        .lock()
        .get(&p2p_session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| p2p_session_id.clone());

    let remote_term_id = format!("term-{p2p_session_id}");
    let (shell_name, pty_buf) = {
        let mut guard = handle.lock().await;
        let ActiveRemoteSession::P2p(live) = &mut *guard else {
            return Err("Remote P2P PTY requires an active OmniDesk P2P session".to_owned());
        };
        let pty_buf = live
            .pty_buffers
            .entry(remote_term_id.clone())
            .or_insert_with(|| Arc::new(SharedPtyBuffer::new()))
            .clone();
        live.session
            .send_message(&SessionMessage::PtyOpen {
                terminal_id: remote_term_id.clone(),
                cols,
                rows,
                shell: None,
            })
            .await?;
        let resp = live
            .recv_matching(
                &p2p_session_id,
                &state.session_chats,
                Duration::from_secs(6),
                |m| {
                    matches!(
                        m,
                        SessionMessage::PtyOpened { terminal_id, .. } if *terminal_id == remote_term_id
                    )
                },
            )
            .await?;
        let shell_name = match resp {
            SessionMessage::PtyOpened { shell, error, .. } => {
                if let Some(err) = error {
                    return Err(err);
                }
                shell
            }
            _ => "remote-shell".to_owned(),
        };
        (shell_name, pty_buf)
    };

    let local_pty_handle_id = format!("p2p-pty-{}", Uuid::new_v4());
    state.remote_pty_map.lock().insert(
        local_pty_handle_id.clone(),
        (p2p_session_id, remote_term_id),
    );
    state
        .remote_pty_rings
        .lock()
        .insert(local_pty_handle_id.clone(), pty_buf);
    state.ssh_records.lock().insert(
        local_pty_handle_id.clone(),
        SshMonitorEntry {
            pty_id: local_pty_handle_id.clone(),
            target: format!("p2p://{peer_label}"),
            command: shell_name.clone(),
            cols,
            rows,
            active: true,
            started_at_ms: now_epoch_ms(),
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &peer_label,
        format!("Opened zero-port-22 E2EE P2P remote PTY ({shell_name}, {cols}x{rows})"),
    );
    Ok(local_pty_handle_id)
}

/// Connects a pure-Rust `russh` SSHv2 interactive PTY + multiplexed SFTP client (Direct TCP or P2P-tunneled).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn open_ssh_session(
    state: State<'_, Arc<AppState>>,
    host: String,
    port: u16,
    username: String,
    auth_kind: String,
    secret: String,
    passphrase: Option<String>,
    strict_host_key: Option<bool>,
    via_session_id: Option<String>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let creds = if auth_kind == "private_key" {
        SshCredentials::PrivateKeyPem {
            pem: secret,
            passphrase: passphrase.filter(|p| !p.is_empty()),
        }
    } else {
        SshCredentials::Password(secret)
    };
    let policy = if strict_host_key.unwrap_or(false) {
        HostKeyPolicy::StrictKnownHosts
    } else {
        HostKeyPolicy::TrustOnFirstUse
    };

    let device_id_opt = parse_nine_digit_device_id(&host);
    // A device id names a peer. Do not send it through whatever remote-control
    // session happens to be open, and do not DNS-resolve the digits.
    let explicit_via = if device_id_opt.is_some() {
        None
    } else {
        via_session_id.filter(|s| !s.trim().is_empty())
    };
    if let Some(ref dev_id) = device_id_opt
        && dev_id == &state.device_id
    {
        return Err(
            "不能通过本机设备号发起 SSH。请填写 127.0.0.1，或其他远程设备的 9 位设备号。"
                .to_owned(),
        );
    }

    // Reuse a live session to that peer, or open one with the signed-in account,
    // then SSH to its localhost over the tunnel.
    let _dial_guard = if device_id_opt.is_some() {
        Some(state.ssh_dial.lock().await)
    } else {
        None
    };
    let mut auto_opened_p2p_sid: Option<String> = None;
    let matched_p2p_sid = if let Some(sid) = explicit_via {
        Some(sid)
    } else if let Some(ref dev_id) = device_id_opt {
        if let Some(existing) = state
            .session_meta
            .lock()
            .values()
            .find(|m| m.peer_device_id == *dev_id)
            .map(|m| m.session_id.clone())
        {
            Some(existing)
        } else {
            let (console_url, access_token, group_hash, _) =
                read_persisted_account_session(state.inner());
            let group_hash_hex = group_hash.map(|bytes| {
                bytes.iter().fold(String::with_capacity(64), |mut acc, b| {
                    use std::fmt::Write as _;
                    let _ = write!(acc, "{b:02x}");
                    acc
                })
            });
            let new_sid = establish_remote_session_internal(
                state.inner(),
                dev_id,
                None,
                Some(console_url).filter(|u| !u.trim().is_empty()),
                access_token,
                group_hash_hex,
                None,
                None,
            )
            .await?;
            auto_opened_p2p_sid = Some(new_sid.clone());
            Some(new_sid)
        }
    } else {
        None
    };
    drop(_dial_guard);

    let (connect_host, connect_port, label_override, bound_tunnel_port) =
        if let Some(p2p_sid) = matched_p2p_sid.as_deref() {
            let remote_host = if device_id_opt.is_some() {
                "127.0.0.1".to_owned()
            } else {
                host.clone()
            };
            let local_port =
                match bind_local_p2p_tunnel_listener(state.inner(), p2p_sid, remote_host, port, 0)
                    .await
                {
                    Ok(bound) => bound,
                    Err(err) => {
                        if let Some(ref auto_sid) = auto_opened_p2p_sid {
                            cleanup_session_resources(state.inner(), auto_sid);
                        }
                        return Err(err);
                    }
                };
            let label_host = device_id_opt.clone().unwrap_or_else(|| host.clone());
            (
                "127.0.0.1".to_owned(),
                local_port,
                Some(format!("p2p://{label_host}:{port}")),
                Some(local_port),
            )
        } else {
            (host.clone(), port, None, None)
        };

    let ssh_sid = match state
        .ssh_manager
        .connect_tcp(
            &connect_host,
            connect_port,
            label_override.as_deref(),
            &username,
            &creds,
            policy,
            cols,
            rows,
        )
        .await
    {
        Ok(id) => id,
        Err(err) => {
            if let Some(local_port) = bound_tunnel_port {
                abort_ssh_tunnel_attempt(state.inner(), local_port, &auto_opened_p2p_sid);
            }
            let msg = err.to_string();
            let hint = if bound_tunnel_port.is_some()
                && (msg.contains("TCP connect failed")
                    || msg.contains("timed out")
                    || msg.contains("Connection refused"))
            {
                format!(
                    "（已通过设备号建立 E2EE P2P 隧道，但对方本机 {port} 没有接受 SSH 连接，请确认 sshd 已开启）"
                )
            } else {
                String::new()
            };
            return Err(format!("{msg}{hint}"));
        }
    };

    if let (Some(local_port), Some(p2p_sid)) = (bound_tunnel_port, matched_p2p_sid) {
        if auto_opened_p2p_sid.is_some() {
            state.ssh_created_p2p.lock().insert(p2p_sid.clone());
        }
        state.ssh_tunnel_leases.lock().insert(
            ssh_sid.clone(),
            SshTunnelLease {
                local_port,
                p2p_session_id: p2p_sid,
            },
        );
    }

    persist_known_hosts_store(state.ssh_manager.known_hosts());

    let target_desc = label_override.unwrap_or_else(|| format!("{username}@{host}:{port}"));
    state.ssh_records.lock().insert(
        ssh_sid.clone(),
        SshMonitorEntry {
            pty_id: ssh_sid.clone(),
            target: target_desc.clone(),
            command: "russh SSHv2 PTY + SFTP".to_owned(),
            cols,
            rows,
            active: true,
            started_at_ms: now_epoch_ms(),
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &target_desc,
        format!("Connected pure-Rust russh SSHv2 session ({cols}x{rows})"),
    );
    Ok(ssh_sid)
}

#[tauri::command]
async fn write_pty_input(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    if session_id.starts_with("ssh-") {
        return state
            .ssh_manager
            .write_input(&session_id, data.as_bytes())
            .map_err(|e| e.to_string());
    }
    if session_id.starts_with("p2p-pty-") {
        let mapping = state.remote_pty_map.lock().get(&session_id).cloned();
        let Some((p2p_sid, term_id)) = mapping else {
            return Err("remote P2P PTY session not found".to_owned());
        };
        return enqueue_session_cmd(
            state.inner(),
            &p2p_sid,
            SessionMessage::PtyInput {
                terminal_id: term_id,
                data: data.into_bytes(),
            },
        );
    }

    let trimmed = data.trim();
    if trimmed.starts_with("ssh ")
        && let Some(rec) = state.ssh_records.lock().get_mut(&session_id)
    {
        rec.command = trimmed.to_owned();
        if let Some(host_token) = trimmed.split_whitespace().last() {
            rec.target = host_token.to_owned();
        }
    }
    state
        .pty_manager
        .write_input(&session_id, data.as_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn read_pty_output(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    cursor: u64,
) -> Result<PtyChunkPayload, String> {
    if session_id.starts_with("ssh-") {
        let (bytes, next_cursor, _active) = state
            .ssh_manager
            .read_output(&session_id, cursor)
            .map_err(|e| e.to_string())?;
        return Ok(PtyChunkPayload {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            next_cursor,
        });
    }
    if session_id.starts_with("p2p-pty-") {
        let mapping = state.remote_pty_map.lock().get(&session_id).cloned();
        let ring = state.remote_pty_rings.lock().get(&session_id).cloned();
        let Some((p2p_sid, term_id)) = mapping else {
            return Err("remote P2P PTY session not found".to_owned());
        };
        let Some(buf) = ring else {
            return Ok(PtyChunkPayload {
                text: String::new(),
                next_cursor: cursor,
            });
        };
        let host_cur = buf.ring.lock().read_since(u64::MAX).1;
        let should_poll = {
            let mut sent = buf.read_sent_at.lock();
            let due = sent.is_none_or(|at| at.elapsed() >= Duration::from_millis(200));
            if due {
                *sent = Some(Instant::now());
            }
            due
        };
        if should_poll {
            let _ = enqueue_session_cmd(
                state.inner(),
                &p2p_sid,
                SessionMessage::PtyRead {
                    terminal_id: term_id,
                    cursor: host_cur,
                },
            );
        }
        // If the frame pump isn't already receiving, drain the queue ourselves.
        // Clone the handle first so the session map lock is not held across the await.
        let handle = state.sessions.lock().get(&p2p_sid).cloned();
        if let Some(handle) = handle
            && let Ok(mut guard) = handle.try_lock()
            && let ActiveRemoteSession::P2p(live) = &mut *guard
        {
            let _ = live
                .recv_matching(
                    &p2p_sid,
                    &state.session_chats,
                    Duration::from_millis(20),
                    |_| false,
                )
                .await;
        }
        let (bytes, next_cursor) = buf.ring.lock().read_since(cursor);
        return Ok(PtyChunkPayload {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            next_cursor,
        });
    }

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
async fn resize_pty_session(
    state: State<'_, Arc<AppState>>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    if let Some(rec) = state.ssh_records.lock().get_mut(&session_id) {
        rec.cols = cols;
        rec.rows = rows;
    }
    if session_id.starts_with("ssh-") {
        return state
            .ssh_manager
            .resize(&session_id, cols, rows)
            .map_err(|e| e.to_string());
    }
    if session_id.starts_with("p2p-pty-") {
        let mapping = state.remote_pty_map.lock().get(&session_id).cloned();
        if let Some((p2p_sid, term_id)) = mapping {
            let _ = enqueue_session_cmd(
                state.inner(),
                &p2p_sid,
                SessionMessage::PtyResize {
                    terminal_id: term_id,
                    cols,
                    rows,
                },
            );
        }
        return Ok(());
    }
    state
        .pty_manager
        .resize_with_redraw(&session_id, cols, rows)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn close_pty_session(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<bool, String> {
    if let Some(rec) = state.ssh_records.lock().get_mut(&session_id) {
        rec.active = false;
    }
    if session_id.starts_with("ssh-") {
        let closed = state.ssh_manager.close_session(&session_id).await;
        release_ssh_tunnel_lease(state.inner(), &session_id);
        return Ok(closed);
    }
    if session_id.starts_with("p2p-pty-") {
        state.remote_pty_rings.lock().remove(&session_id);
        let removed = state.remote_pty_map.lock().remove(&session_id);
        if let Some((p2p_sid, term_id)) = removed {
            let _ = enqueue_session_cmd(
                state.inner(),
                &p2p_sid,
                SessionMessage::PtyClose {
                    terminal_id: term_id,
                },
            );
            return Ok(true);
        }
        return Ok(false);
    }
    Ok(state.pty_manager.close_session(&session_id))
}

#[tauri::command]
fn list_directory_entries(path: Option<String>) -> Result<Vec<DirectoryEntryInfo>, String> {
    let target = match path.filter(|s| !s.trim().is_empty()) {
        Some(p) => p,
        None => default_browse_dir().display().to_string(),
    };
    list_directory_or_drives(&target)
        .map(|(_, entries)| entries)
        .map_err(|e| e.to_string())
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

/// Whether these arguments ask for a start without the main window. The Windows session agent
/// does that to show who is connected.
fn starts_in_background(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--background")
}

fn create_main_window(app: &AppHandle, settings: &Settings) -> tauri::Result<()> {
    let builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("OmniDesk")
        .inner_size(1200.0, 760.0)
        .min_inner_size(900.0, 600.0)
        .visible(!starts_in_background(&std::env::args().collect::<Vec<_>>()));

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
                    let _ = WebviewWindowBuilder::new(
                        &app,
                        "cm-consent",
                        WebviewUrl::App("index.html?windowMode=consent".into()),
                    )
                    .title("OmniDesk — 远程连接请求")
                    .inner_size(420.0, 280.0)
                    .resizable(false)
                    .always_on_top(true)
                    .decorations(true)
                    .visible(true)
                    .build();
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
    #[cfg(not(target_os = "windows"))]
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
            host_service::host_service_status,
            host_service::enable_host_service,
            host_service::disable_host_service,
            host_service::bind_host_service,
            rotate_one_time_code,
            get_network_status,
            host_listen_status,
            load_account_session,
            save_account_session,
            begin_browser_auth,
            open_external_url,
            open_logs_dir,
            open_remote_session,
            open_session_window,
            set_window_fullscreen,
            open_transfer_window,
            open_ssh_window,
            open_connection_manager_window,
            get_controlled_monitor_snapshot,
            show_controlled_card,
            fit_controlled_card,
            read_local_clipboard_files,
            send_session_clipboard_files,
            respond_incoming_consent,
            set_host_permanent_password,
            configure_host_totp,
            send_session_whiteboard_stroke,
            start_session_recording,
            stop_session_recording,
            disconnect_controlled_peer,
            disconnect_all_controlled_peers,
            set_session_resolution,
            request_session_keyframe,
            send_session_clipboard,
            select_windows_session,
            attach_session_wgpu,
            set_session_viewport,
            detach_session_wgpu,
            get_session_hud_snapshot,
            get_session_link,
            send_controlled_chat,
            capture_session_screenshot_png,
            poll_session_frame_binary,
            configure_session_media,
            get_hardware_accel_report,
            get_session_codec_options,
            set_session_quality,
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
            export_encrypted_vault_blob,
            import_encrypted_vault_blob,
            open_pty_session,
            open_remote_pty_session,
            open_ssh_session,
            write_pty_input,
            read_pty_output,
            resize_pty_session,
            close_pty_session,
            list_directory_entries,
            browse_local_directory,
            list_remote_directory,
            send_file_to_remote,
            pull_file_from_remote,
            cancel_file_transfer,
            open_p2p_tcp_tunnel,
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
    fn peer_close_reasons_tell_host_disconnect_from_network_loss() {
        let host = format!(
            "application_closed:{}",
            omnidesk_net::CLOSE_REASON_HOST_DISCONNECTED
        );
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

    #[test]
    fn parse_nine_digit_device_id_distinguishes_ids_from_ipv4() {
        assert_eq!(
            parse_nine_digit_device_id("254 302 511").as_deref(),
            Some("254302511")
        );
        assert_eq!(
            parse_nine_digit_device_id("715779457").as_deref(),
            Some("715779457")
        );
        assert_eq!(parse_nine_digit_device_id("192.168.1.10"), None);
        assert_eq!(parse_nine_digit_device_id("10.0.10.120"), None);
        assert_eq!(parse_nine_digit_device_id("rdp.example.com"), None);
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

    fn dummy_h264_frame(seq: u64, keyframe: bool, payload: bool) -> PendingOrderedFrame {
        PendingOrderedFrame {
            seq,
            width: 1920,
            height: 1080,
            codec: CodecFormat::H264,
            chroma: ChromaSubsampling::Yuv420,
            keyframe,
            tiles: Vec::new(),
            bitstream: if payload {
                vec![0, 0, 0, 1, seq as u8]
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn video_seq_tracker_reorders_jittered_p_frames_and_recovers_on_gap() {
        let mut tracker = VideoSeqTracker::default();
        let t0 = Instant::now();
        let budget = Duration::from_millis(40);

        // Initial keyframe seq=0 ready immediately.
        match tracker.push(dummy_h264_frame(0, true, true), false, t0, budget) {
            SeqOrderDecision::Ready(frames) => {
                assert_eq!(frames.iter().map(|f| f.seq).collect::<Vec<_>>(), vec![0]);
            }
            other => panic!("expected Ready([0]), got {other:?}"),
        }

        // Out-of-order P-frame seq=2 arrives before seq=1: must hold in reorder_buf, NOT decode!
        assert!(matches!(
            tracker.push(dummy_h264_frame(2, false, true), false, t0, budget),
            SeqOrderDecision::NoOpIdle
        ));

        // Missing P-frame seq=1 completes NACK reassembly 12ms later -> drains [1, 2] in order!
        match tracker.push(
            dummy_h264_frame(1, false, true),
            false,
            t0 + Duration::from_millis(12),
            budget,
        ) {
            SeqOrderDecision::Ready(frames) => {
                assert_eq!(frames.iter().map(|f| f.seq).collect::<Vec<_>>(), vec![1, 2]);
            }
            other => panic!("expected Ready([1, 2]), got {other:?}"),
        }

        // Duplicate late retransmit of seq=1 is dropped silently.
        assert!(matches!(
            tracker.push(
                dummy_h264_frame(1, false, true),
                false,
                t0 + Duration::from_millis(15),
                budget
            ),
            SeqOrderDecision::NoOpIdle
        ));

        // v0.2.7+ static 0-byte keepalive repeats last emitted seq=2 without advancing or gaping.
        assert!(matches!(
            tracker.push(
                dummy_h264_frame(2, false, false),
                false,
                t0 + Duration::from_millis(20),
                budget
            ),
            SeqOrderDecision::NoOpIdle
        ));
        assert!(tracker.host_static_seq_fixed);

        // Suppose final motion frame seq=3 was lost, and static keepalives arrive with seq=3:
        // first keepalive starts gap timer; after `budget`, tracker triggers IDR keyframe recovery!
        let t_loss = t0 + Duration::from_millis(30);
        assert!(matches!(
            tracker.push(dummy_h264_frame(3, false, false), false, t_loss, budget),
            SeqOrderDecision::NoOpIdle
        ));
        match tracker.push(
            dummy_h264_frame(3, false, false),
            false,
            t_loss + Duration::from_millis(45),
            budget,
        ) {
            SeqOrderDecision::NeedKeyframeGap {
                expected_seq,
                got_seq,
            } => {
                assert_eq!(expected_seq, 3);
                assert_eq!(got_seq, 3);
            }
            other => panic!("expected NeedKeyframeGap, got {other:?}"),
        }
    }

    #[test]
    fn video_seq_tracker_supports_legacy_incrementing_static_keepalives() {
        let mut tracker = VideoSeqTracker::default();
        let t0 = Instant::now();
        let budget = Duration::from_millis(40);

        let _ = tracker.push(dummy_h264_frame(0, true, true), false, t0, budget);
        // Legacy v0.2.5/v0.2.6 host increments seq on 0-byte static keepalives (1, 2) then P-frame 3.
        assert!(matches!(
            tracker.push(
                dummy_h264_frame(1, false, false),
                false,
                t0 + Duration::from_millis(16),
                budget
            ),
            SeqOrderDecision::NoOpIdle
        ));
        assert!(matches!(
            tracker.push(
                dummy_h264_frame(2, false, false),
                false,
                t0 + Duration::from_millis(32),
                budget
            ),
            SeqOrderDecision::NoOpIdle
        ));
        match tracker.push(
            dummy_h264_frame(3, false, true),
            false,
            t0 + Duration::from_millis(48),
            budget,
        ) {
            SeqOrderDecision::Ready(frames) => {
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].seq, 3);
            }
            other => panic!("expected Ready([3]) after legacy keepalives, got {other:?}"),
        }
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
