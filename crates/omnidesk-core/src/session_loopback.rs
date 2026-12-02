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
        let (_, client_vk) = generate_identity_keypair();

        let host_id = derive_device_id(host_vk.as_bytes());
        let client_id = derive_device_id(client_vk.as_bytes());
        let cert = issue_host_certificate(&root_sk, &host_id, host_vk.to_bytes(), 1_750_000_000);

        let (responder, hello) = HostHandshake::begin(&host_sk, cert, None);
        let (client_keys, kx_reply) =
            client_complete_handshake(&root_vk, &host_id, &client_id, &hello, None)
                .map_err(|e| e.to_string())?;
        let SessionMessage::ClientKeyExchange {
            client_ephemeral_pk,
            ..
        } = kx_reply
        else {
            return Err("unexpected key exchange message".to_owned());
        };
        let host_keys = responder
            .finish(client_ephemeral_pk)
            .map_err(|e| e.to_string())?;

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
}
