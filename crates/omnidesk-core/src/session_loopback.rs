//! End-to-end encrypted peer session pipeline driving capture, codec, AEAD transport, and QoS.

use omnidesk_crypto::{
    AeadSessionCipher, HostHandshake, client_complete_handshake, generate_identity_keypair,
    issue_host_certificate,
};
use omnidesk_input::{InputSink, KeyboardMode, RecordedInputSink};
use omnidesk_media::{
    FrameSource, PeerCodecSupport, SyntheticFrameSource, TileDeltaDecoder, TileDeltaEncoder,
    VideoQosController, negotiate_codec,
};
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, SessionMessage, decode_frame, encode_frame,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::derive_device_id;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionTelemetry {
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub codec: CodecFormat,
    pub chroma: ChromaSubsampling,
    pub target_fps: u32,
    pub target_bitrate_kbps: u32,
    pub rtt_ms: f64,
    pub queuing_delay_ms: f64,
    pub dirty_tiles: usize,
    pub encrypted_bytes: usize,
}

/// Complete in-process E2EE remote session pair (Host + Client) for interactive sessions and tests.
pub struct EncryptedSessionPipeline {
    pub host_device_id: String,
    pub client_device_id: String,
    pub negotiated_codec: CodecFormat,
    pub chroma: ChromaSubsampling,
    pub keyboard_mode: KeyboardMode,
    source: Box<dyn FrameSource>,
    encoder: TileDeltaEncoder,
    decoder: TileDeltaDecoder,
    host_cipher: AeadSessionCipher,
    client_cipher: AeadSessionCipher,
    qos: VideoQosController,
    input_sink: Arc<RecordedInputSink>,
    seq: u64,
    width: u32,
    height: u32,
}

impl EncryptedSessionPipeline {
    pub fn establish_loopback(width: u32, height: u32) -> Result<Self, String> {
        let (root_sk, root_vk) = generate_identity_keypair();
        let (host_sk, host_vk) = generate_identity_keypair();
        let (client_sk, client_vk) = generate_identity_keypair();

        let host_id = derive_device_id(host_vk.as_bytes());
        let client_id = derive_device_id(client_vk.as_bytes());
        let cert = issue_host_certificate(&root_sk, &host_id, host_vk.to_bytes(), 1_750_000_000);

        let (responder, hello) = HostHandshake::begin(&host_sk, cert, None);
        let (client_keys, kx_reply) =
            client_complete_handshake(&root_vk, &host_id, &client_sk, &hello, None)
                .map_err(|e| e.to_string())?;
        let (host_keys, _) = responder.finish(&kx_reply).map_err(|e| e.to_string())?;

        let negotiated_codec =
            negotiate_codec(PeerCodecSupport::default(), &[PeerCodecSupport::default()]);

        Ok(Self {
            host_device_id: host_id,
            client_device_id: client_id,
            negotiated_codec,
            chroma: ChromaSubsampling::Yuv420,
            keyboard_mode: KeyboardMode::Auto,
            source: Box::new(SyntheticFrameSource::new(width, height)),
            encoder: TileDeltaEncoder::new(width, height),
            decoder: TileDeltaDecoder::new(width, height),
            host_cipher: AeadSessionCipher::new(&host_keys.tx_rt_key, &host_keys.rx_rt_key),
            client_cipher: AeadSessionCipher::new(&client_keys.tx_rt_key, &client_keys.rx_rt_key),
            qos: VideoQosController::new(width, height, 60),
            input_sink: Arc::new(RecordedInputSink::new()),
            seq: 0,
            width,
            height,
        })
    }

    pub fn displays(&self) -> Vec<DisplayInfoWire> {
        self.source.displays()
    }

    pub fn step_frame(
        &mut self,
        simulated_rtt_ms: f64,
    ) -> Result<(Vec<u8>, SessionTelemetry), String> {
        let is_keyframe = self.seq == 0;
        let (_, _, raw_rgba) = self.source.capture_rgba(0)?;
        let tiles = self
            .encoder
            .encode_rgba(&raw_rgba, is_keyframe, self.chroma)
            .map_err(|e| e.to_string())?;
        let dirty_tiles = tiles.len();

        let msg = SessionMessage::VideoFrame {
            seq: self.seq,
            pts_us: self.seq * 16_666,
            display_id: 0,
            width: self.width,
            height: self.height,
            codec: self.negotiated_codec,
            chroma: self.chroma,
            keyframe: is_keyframe,
            tiles,
            bitstream: Vec::new(),
        };
        self.seq += 1;

        let framed = encode_frame(&msg).map_err(|e| e.to_string())?;
        let sealed = self
            .host_cipher
            .seal_packet(&framed)
            .map_err(|e| e.to_string())?;
        let encrypted_bytes = sealed.len();

        let opened = self
            .client_cipher
            .open_packet(&sealed)
            .map_err(|e| e.to_string())?;
        let (decoded_msg, _): (SessionMessage, usize) =
            decode_frame(&opened).map_err(|e| e.to_string())?;

        let SessionMessage::VideoFrame { tiles, .. } = decoded_msg else {
            return Err("expected VideoFrame".to_owned());
        };
        let canvas = self
            .decoder
            .apply_tiles(&tiles)
            .map_err(|e| e.to_string())?
            .to_vec();

        let snap = self
            .qos
            .on_delay_sample(simulated_rtt_ms, dirty_tiles > 0, 16);
        Ok((
            canvas,
            SessionTelemetry {
                seq: self.seq,
                width: self.width,
                height: self.height,
                codec: self.negotiated_codec,
                chroma: self.chroma,
                target_fps: snap.target_fps,
                target_bitrate_kbps: snap.target_bitrate_kbps,
                rtt_ms: simulated_rtt_ms,
                queuing_delay_ms: snap.queuing_delay_ms,
                dirty_tiles,
                encrypted_bytes,
            },
        ))
    }

    pub fn send_input(&mut self, event: &SessionMessage) -> Result<usize, String> {
        let framed = encode_frame(event).map_err(|e| e.to_string())?;
        let sealed = self
            .client_cipher
            .seal_packet(&framed)
            .map_err(|e| e.to_string())?;
        let opened = self
            .host_cipher
            .open_packet(&sealed)
            .map_err(|e| e.to_string())?;
        let (decoded, _): (SessionMessage, usize) =
            decode_frame(&opened).map_err(|e| e.to_string())?;
        self.input_sink.dispatch(&decoded)?;
        Ok(sealed.len())
    }

    pub fn recorded_inputs(&self) -> Vec<SessionMessage> {
        self.input_sink.take_events()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_session_pipeline_streams_frames_and_dispatches_events() {
        let mut pipe = EncryptedSessionPipeline::establish_loopback(320, 180).unwrap();
        let (rgba, stats) = pipe.step_frame(11.5).unwrap();
        assert_eq!(rgba.len(), 320 * 180 * 4);
        assert!(stats.dirty_tiles > 0);
        assert!(stats.encrypted_bytes > 0);

        let ptr = SessionMessage::PointerMove {
            x: 120,
            y: 80,
            relative: false,
        };
        let bytes = pipe.send_input(&ptr).unwrap();
        assert!(bytes > 16);
        assert_eq!(pipe.recorded_inputs(), vec![ptr]);
    }

    fn paint_1080p() -> Vec<u8> {
        let (w, h) = (1920u32, 1080u32);
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            let g = if y < h / 2 { 176 } else { 48 };
            for x in 0..w {
                let i = ((y * w + x) * 4) as usize;
                rgba[i] = if x % 64 < 32 { 210 } else { 36 };
                rgba[i + 1] = g;
                rgba[i + 2] = 96;
                rgba[i + 3] = 255;
            }
        }
        rgba
    }

    /// Top-left 1920×1080 of a packed RGBA capture. Smaller desktops are padded.
    #[cfg(target_os = "windows")]
    fn fit_1080p(rgba: &[u8], width: u32, height: u32) -> Option<Vec<u8>> {
        let need = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        if rgba.len() < need || width == 0 || height == 0 {
            return None;
        }
        let copy_w = width.min(1920) as usize;
        let copy_h = height.min(1080);
        let mut out = vec![0u8; 1920 * 1080 * 4];
        for y in 0..copy_h {
            let src = (y as usize) * (width as usize) * 4;
            let dst = (y as usize) * 1920 * 4;
            out[dst..dst + copy_w * 4].copy_from_slice(&rgba[src..src + copy_w * 4]);
        }
        Some(out)
    }

    fn capture_1080p() -> (&'static str, Vec<u8>) {
        #[cfg(target_os = "windows")]
        {
            use omnidesk_media::FrameSource;
            if let Ok(mut src) = omnidesk_media::WindowsFrameSource::open()
                && let Ok((w, h, rgba)) = src.capture_rgba(0)
                && let Some(frame) = fit_1080p(&rgba, w, h)
            {
                return ("dxgi", frame);
            }
        }
        ("synthetic", paint_1080p())
    }

    #[test]
    fn keyboard_modes_cover_map_translate_legacy_and_auto() {
        use omnidesk_input::{KeyboardMode, build_key_message};
        let map = build_key_message(KeyboardMode::Map, 0x1E, Some(0x61), Some("a".into()), true);
        let translate = build_key_message(
            KeyboardMode::Translate,
            0x1E,
            Some(0x61),
            Some("a".into()),
            true,
        );
        let legacy = build_key_message(
            KeyboardMode::Legacy,
            0x1E,
            Some(0x61),
            Some("a".into()),
            true,
        );
        let auto = build_key_message(KeyboardMode::Auto, 0x1E, Some(0x61), Some("a".into()), true);
        assert!(matches!(
            map,
            SessionMessage::KeyEvent {
                scancode: 0x1E,
                keysym: None,
                text: None,
                pressed: true,
            }
        ));
        assert!(matches!(
            translate,
            SessionMessage::KeyEvent {
                scancode: 0,
                keysym: Some(0x61),
                pressed: true,
                ..
            }
        ));
        for msg in [legacy, auto] {
            assert!(matches!(
                msg,
                SessionMessage::KeyEvent {
                    scancode: 0x1E,
                    keysym: Some(0x61),
                    pressed: true,
                    ..
                }
            ));
        }
    }

    fn median_ms(samples: &mut [f64]) -> f64 {
        samples.sort_by(|a, b| a.total_cmp(b));
        samples[samples.len() / 2]
    }

    #[tokio::test]
    async fn repeated_udp_sessions_deliver_clipboard_both_ways() {
        use omnidesk_net::EncryptedUdpPeerSession;
        use std::time::Duration;

        for round in 0..100 {
            let (mut host, mut client) = EncryptedUdpPeerSession::establish_loopback_pair()
                .await
                .expect("udp handshake");
            for direction in ["host", "client"] {
                let (sender, receiver) = if direction == "host" {
                    (&mut host, &mut client)
                } else {
                    (&mut client, &mut host)
                };
                let message = SessionMessage::ClipboardText {
                    text: format!("{direction} 复制 ✓ {round}"),
                };
                sender.send_message(&message).await.expect("send clipboard");
                let received = receiver.recv_message(Duration::from_secs(3)).await;
                assert_eq!(received.unwrap(), message, "round {round} from {direction}");
            }
        }
    }

    // Keep one session open across many frames. Override the duration for soak runs.
    #[tokio::test]
    async fn sustained_udp_session() {
        use omnidesk_net::EncryptedUdpPeerSession;
        use std::time::{Duration, Instant};

        let seconds = std::env::var("OMNIDESK_SOAK_SECONDS")
            .map(|value| value.parse::<u64>().expect("invalid soak duration"))
            .unwrap_or(2);
        assert!(seconds > 0);
        let (mut host, mut client) = EncryptedUdpPeerSession::establish_loopback_pair()
            .await
            .expect("udp handshake");
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let start = Instant::now();
        let mut count = 0_u64;
        while start.elapsed() < Duration::from_secs(seconds) {
            tick.tick().await;
            let msg = SessionMessage::ClipboardText {
                text: format!("{count}:{}", "a".repeat(4096)),
            };
            let (sent, received) = tokio::join!(
                host.send_message(&msg),
                client.recv_message(Duration::from_secs(3)),
            );
            sent.expect("send multi-packet text");
            assert_eq!(received.unwrap(), msg, "message {count}");
            count += 1;
        }
        eprintln!("Delivered {count} messages in {:?}", start.elapsed());
        assert!(count >= seconds * 5, "session stalled: {count} messages");
    }

    /// M1 gate: 1080p H.264 over the real UDP E2EE session, then key / pointer / clipboard back.
    /// Steady P-frames are encode + encrypted UDP + `decode_native` (the I420 path the renderer
    /// uploads). CPU YUV→RGBA is not in the budget; wgpu present was measured separately in M0.
    /// The 25 ms bar is enforced on release builds that actually used a hardware encoder.
    /// Debug builds, and release builds on a software encoder, only check the loop is usable.
    /// This is not a 4-hour soak and not capture-to-vsync.
    #[tokio::test]
    async fn m1_1080p60_udp_session_roundtrip() {
        use omnidesk_input::{InputSink, RecordedInputSink};
        use omnidesk_media::{UnifiedVideoDecoder, UnifiedVideoEncoder, VideoQosController};
        use omnidesk_net::EncryptedUdpPeerSession;
        use omnidesk_proto::CodecFormat;
        use std::time::{Duration, Instant};

        let (source, rgba) = capture_1080p();
        assert_eq!(rgba.len(), 1920 * 1080 * 4, "{source} frame is not 1080p");

        let (mut host, mut client) = EncryptedUdpPeerSession::establish_loopback_pair()
            .await
            .expect("udp handshake");
        let mut encoder = UnifiedVideoEncoder::new(CodecFormat::H264, 8_000);
        let mut decoder = UnifiedVideoDecoder::new().with_hardware_preference(true);

        const WARMUP: usize = 2;
        const MEASURED: usize = 8;
        let mut totals = Vec::with_capacity(MEASURED);
        let mut encodes = Vec::with_capacity(MEASURED);
        let mut wires = Vec::with_capacity(MEASURED);
        let mut decodes = Vec::with_capacity(MEASURED);
        let mut p_frame_bytes = Vec::new();
        for i in 0..(WARMUP + MEASURED) {
            let encode_started = Instant::now();
            let pkt = encoder
                .encode_rgba(&rgba, 1920, 1080, i == 0)
                .expect("h264 encode");
            let encode_ms = encode_started.elapsed().as_secs_f64() * 1_000.0;
            let msg = SessionMessage::VideoFrame {
                seq: i as u64,
                pts_us: (i as u64) * 16_666,
                display_id: 0,
                width: 1920,
                height: 1080,
                codec: CodecFormat::H264,
                chroma: omnidesk_proto::ChromaSubsampling::Yuv420,
                keyframe: pkt.keyframe,
                tiles: Vec::new(),
                bitstream: pkt.bitstream,
            };
            let wire_started = Instant::now();
            let (sent, got) = tokio::join!(
                host.send_message(&msg),
                client.recv_message(Duration::from_secs(5)),
            );
            sent.expect("send frame");
            let got = got.expect("recv frame");
            let wire_ms = wire_started.elapsed().as_secs_f64() * 1_000.0;
            let SessionMessage::VideoFrame {
                width,
                height,
                codec,
                keyframe,
                bitstream,
                ..
            } = got
            else {
                panic!("expected VideoFrame");
            };
            assert_eq!((width, height, codec), (1920, 1080, CodecFormat::H264));
            let decode_started = Instant::now();
            let decoded = decoder
                .decode_native(codec, width, height, keyframe, &bitstream)
                .expect("h264 decode");
            let decode_ms = decode_started.elapsed().as_secs_f64() * 1_000.0;
            assert_eq!(decoded.dimensions(), (1920, 1080));
            if i >= WARMUP {
                encodes.push(encode_ms);
                wires.push(wire_ms);
                decodes.push(decode_ms);
                totals.push(encode_ms + wire_ms + decode_ms);
                p_frame_bytes.push(bitstream.len());
            }
        }

        let median = median_ms(&mut totals);
        let encode_med = median_ms(&mut encodes);
        let wire_med = median_ms(&mut wires);
        let decode_med = median_ms(&mut decodes);
        let hw = encoder.is_hardware_active();
        eprintln!(
            "M1 1080p60 median {median:.2} ms (encode {encode_med:.2} / udp {wire_med:.2} / decode {decode_med:.2}) hw={hw} source={source} p_bytes={p_frame_bytes:?}"
        );

        let bounded = p_frame_bytes.iter().all(|n| *n < 2_000_000);
        assert!(bounded, "P-frame grew without a bound: {p_frame_bytes:?}");

        let mut qos = VideoQosController::new(1920, 1080, 60);
        let mut snap = qos.on_delay_sample(median, false, 16);
        for _ in 0..8 {
            snap = qos.on_delay_sample(median, false, 16);
        }
        assert_eq!(
            snap.target_fps, 60,
            "flat delay must climb to 60 fps, got {}",
            snap.target_fps
        );

        if !cfg!(debug_assertions) && hw {
            assert!(
                median < 25.0,
                "1080p60 end-to-end median {median:.2} ms exceeds 25 ms (encode {encode_med:.2}, udp {wire_med:.2}, decode {decode_med:.2})"
            );
        } else {
            assert!(
                median < 250.0,
                "1080p median {median:.2} ms is not a usable loop (hw={hw})"
            );
        }

        let sink = RecordedInputSink::new();
        let events = [
            omnidesk_input::build_key_message(
                omnidesk_input::KeyboardMode::Map,
                0x1E,
                None,
                None,
                true,
            ),
            SessionMessage::PointerMove {
                x: 640,
                y: 360,
                relative: false,
            },
            SessionMessage::ClipboardText {
                text: "m1-clipboard".into(),
            },
        ];
        for event in &events {
            let (sent, got) = tokio::join!(
                client.send_message(event),
                host.recv_message(Duration::from_secs(2)),
            );
            sent.expect("send input");
            let got = got.expect("recv input");
            sink.dispatch(&got).unwrap();
        }
        assert_eq!(sink.take_events(), events);
    }
}
