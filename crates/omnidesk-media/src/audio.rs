//! Real RFC 6716 Opus audio encoding/decoding (`mousiki`, pure Rust MIT) and cross-platform
//! system audio loopback capture + low-latency jitter-buffered playback (`cpal`).

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig};
use mousiki::{
    Application, Bitrate, Channels, Decoder as MousikiDecoder, Encoder as MousikiEncoder,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const OPUS_SAMPLE_RATE: u32 = 48_000;
pub const OPUS_CHANNELS: u8 = 2;
/// 20 ms frame at 48 kHz = 960 samples per channel (1920 interleaved stereo samples).
pub const OPUS_FRAME_SAMPLES_PER_CH: usize = 960;
pub const OPUS_FRAME_PCM_LEN: usize = OPUS_FRAME_SAMPLES_PER_CH * (OPUS_CHANNELS as usize);
const MAX_OPUS_PACKET_BYTES: usize = 4000;

/// One encoded 20 ms Opus audio packet ready for E2EE transmission.
#[derive(Debug, Clone)]
pub struct CapturedAudioPacket {
    pub seq: u64,
    pub pts_us: u64,
    pub sample_rate: u32,
    pub channels: u8,
    pub opus_packet: Vec<u8>,
}

/// Real RFC 6716 Opus audio encoder (48 kHz stereo).
pub struct OpusAudioEncoder {
    inner: MousikiEncoder,
    packet_buf: Vec<u8>,
}

impl OpusAudioEncoder {
    pub fn new(bitrate_kbps: u32) -> Result<Self, String> {
        let mut inner = MousikiEncoder::new(OPUS_SAMPLE_RATE, Channels::Stereo, Application::Audio)
            .map_err(|e| format!("opus encoder init: {e:?}"))?;
        let bps = (bitrate_kbps.clamp(16, 510) as i32) * 1000;
        let _ = inner.set_bitrate(Bitrate::Bits(bps));
        Ok(Self {
            inner,
            packet_buf: vec![0u8; MAX_OPUS_PACKET_BYTES],
        })
    }

    pub fn set_bitrate_kbps(&mut self, bitrate_kbps: u32) {
        let bps = (bitrate_kbps.clamp(16, 510) as i32) * 1000;
        let _ = self.inner.set_bitrate(Bitrate::Bits(bps));
    }

    /// Encodes one 20 ms interleaved 48 kHz stereo `f32` frame (`1920` samples) into an Opus packet.
    pub fn encode_f32(&mut self, pcm_stereo: &[f32]) -> Result<Vec<u8>, String> {
        if pcm_stereo.len() != OPUS_FRAME_PCM_LEN {
            return Err(format!(
                "expected {OPUS_FRAME_PCM_LEN} interleaved stereo samples, got {}",
                pcm_stereo.len()
            ));
        }
        let len = self
            .inner
            .encode_float(pcm_stereo, &mut self.packet_buf)
            .map_err(|e| format!("opus encode_float: {e:?}"))?;
        Ok(self.packet_buf[..len].to_vec())
    }
}

/// Real RFC 6716 Opus audio decoder (48 kHz stereo).
pub struct OpusAudioDecoder {
    inner: MousikiDecoder,
}

impl OpusAudioDecoder {
    pub fn new() -> Result<Self, String> {
        let inner = MousikiDecoder::new(OPUS_SAMPLE_RATE, Channels::Stereo)
            .map_err(|e| format!("opus decoder init: {e:?}"))?;
        Ok(Self { inner })
    }

    /// Decodes an Opus packet into interleaved 48 kHz stereo `f32` PCM.
    pub fn decode_f32(&mut self, packet: &[u8]) -> Result<Vec<f32>, String> {
        // Max Opus frame is 120 ms = 5760 samples/channel.
        let mut out = vec![0.0f32; 5760 * (OPUS_CHANNELS as usize)];
        let samples_per_ch = self
            .inner
            .decode_float(packet, &mut out, false)
            .map_err(|e| format!("opus decode_float: {e:?}"))?;
        out.truncate(samples_per_ch * (OPUS_CHANNELS as usize));
        Ok(out)
    }

    /// Performs Packet Loss Concealment (PLC) for one missing 20 ms frame.
    pub fn decode_plc_f32(&mut self) -> Result<Vec<f32>, String> {
        let mut out = vec![0.0f32; OPUS_FRAME_PCM_LEN];
        let samples_per_ch = self
            .inner
            .decode_float(&[], &mut out, false)
            .map_err(|e| format!("opus decode plc: {e:?}"))?;
        out.truncate(samples_per_ch * (OPUS_CHANNELS as usize));
        Ok(out)
    }
}

/// Resamples arbitrary interleaved `f32` PCM (`src_channels`, `src_rate`) into 48 kHz stereo `f32`.
pub fn resample_to_stereo_48k(
    input: &[f32],
    src_channels: usize,
    src_rate: u32,
    out: &mut Vec<f32>,
) {
    if input.is_empty() || src_channels == 0 || src_rate == 0 {
        return;
    }
    let src_frames = input.len() / src_channels;
    if src_frames == 0 {
        return;
    }

    if src_rate == OPUS_SAMPLE_RATE {
        out.reserve(src_frames * 2);
        for f in 0..src_frames {
            let base = f * src_channels;
            let l = input[base];
            let r = if src_channels >= 2 {
                input[base + 1]
            } else {
                l
            };
            out.push(l);
            out.push(r);
        }
        return;
    }

    let ratio = f64::from(src_rate) / f64::from(OPUS_SAMPLE_RATE);
    let dst_frames = ((src_frames as f64) / ratio).round().max(1.0) as usize;
    out.reserve(dst_frames * 2);
    for i in 0..dst_frames {
        let pos = (i as f64) * ratio;
        let idx0 = (pos.floor() as usize).min(src_frames - 1);
        let idx1 = (idx0 + 1).min(src_frames - 1);
        let frac = (pos - (idx0 as f64)) as f32;

        let b0 = idx0 * src_channels;
        let b1 = idx1 * src_channels;
        let l0 = input[b0];
        let r0 = if src_channels >= 2 { input[b0 + 1] } else { l0 };
        let l1 = input[b1];
        let r1 = if src_channels >= 2 { input[b1 + 1] } else { l1 };

        out.push(l0 + (l1 - l0) * frac);
        out.push(r0 + (r1 - r0) * frac);
    }
}

/// Resamples 48 kHz stereo `f32` PCM to an arbitrary output device rate & channel count.
fn resample_from_stereo_48k(
    src_queue: &mut VecDeque<f32>,
    dst_frames: usize,
    dst_channels: usize,
    dst_rate: u32,
) -> Vec<f32> {
    let mut out = vec![0.0f32; dst_frames * dst_channels];
    if dst_frames == 0 || dst_channels == 0 || dst_rate == 0 {
        return out;
    }
    let avail_stereo_frames = src_queue.len() / 2;
    if avail_stereo_frames == 0 {
        return out;
    }

    if dst_rate == OPUS_SAMPLE_RATE {
        let take_frames = avail_stereo_frames.min(dst_frames);
        for f in 0..take_frames {
            let l = src_queue.pop_front().unwrap_or(0.0);
            let r = src_queue.pop_front().unwrap_or(0.0);
            let base = f * dst_channels;
            if dst_channels == 1 {
                out[base] = (l + r) * 0.5;
            } else {
                out[base] = l;
                out[base + 1] = r;
            }
        }
        return out;
    }

    let src_needed = (((dst_frames as f64) * f64::from(OPUS_SAMPLE_RATE)) / f64::from(dst_rate))
        .ceil()
        .max(1.0) as usize;
    let take_src = avail_stereo_frames.min(src_needed);
    let mut tmp = Vec::with_capacity(take_src * 2);
    for _ in 0..(take_src * 2) {
        tmp.push(src_queue.pop_front().unwrap_or(0.0));
    }
    if take_src == 0 {
        return out;
    }

    let ratio = (take_src as f64) / (dst_frames as f64);
    for f in 0..dst_frames {
        let pos = (f as f64) * ratio;
        let i0 = (pos.floor() as usize).min(take_src - 1);
        let i1 = (i0 + 1).min(take_src - 1);
        let frac = (pos - (i0 as f64)) as f32;
        let l = tmp[i0 * 2] + (tmp[i1 * 2] - tmp[i0 * 2]) * frac;
        let r = tmp[i0 * 2 + 1] + (tmp[i1 * 2 + 1] - tmp[i0 * 2 + 1]) * frac;
        let base = f * dst_channels;
        if dst_channels == 1 {
            out[base] = (l + r) * 0.5;
        } else {
            out[base] = l;
            out[base + 1] = r;
        }
    }
    out
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64)
}

// ---------------------------------------------------------------------------
// Host-side System Audio Capture -> Opus Packet Stream
// ---------------------------------------------------------------------------

/// Captures system loopback audio (Windows WASAPI loopback / OS audio input) on a dedicated
/// background thread and continuously encodes 20 ms 48 kHz stereo Opus packets.
pub struct SystemAudioCapture {
    rx: Mutex<mpsc::Receiver<CapturedAudioPacket>>,
    enabled: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl SystemAudioCapture {
    /// Starts system audio capture. Returns `Err` cleanly on headless systems without audio devices.
    pub fn start(bitrate_kbps: u32) -> Result<Self, String> {
        let (pkt_tx, pkt_rx) = mpsc::sync_channel::<CapturedAudioPacket>(32);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let enabled = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let enabled_bg = Arc::clone(&enabled);
        let stop_bg = Arc::clone(&stop);

        let join = std::thread::Builder::new()
            .name("omnidesk-audio-cap".to_owned())
            .spawn(move || {
                let host = cpal::default_host();

                // Prefer Windows WASAPI Loopback on the default output device so remote viewers hear
                // desktop audio; fall back to default input device on non-Windows or if loopback fails.
                let (device, supported_cfg) = {
                    #[cfg(target_os = "windows")]
                    {
                        if let Some(out_dev) = host.default_output_device() {
                            if let Ok(cfg) = out_dev.default_output_config() {
                                (out_dev, cfg)
                            } else if let Some(in_dev) = host.default_input_device() {
                                match in_dev.default_input_config() {
                                    Ok(cfg) => (in_dev, cfg),
                                    Err(e) => {
                                        let _ =
                                            init_tx.send(Err(format!("audio input config: {e}")));
                                        return;
                                    }
                                }
                            } else {
                                let _ =
                                    init_tx.send(Err("no Windows audio device found".to_owned()));
                                return;
                            }
                        } else {
                            let _ = init_tx
                                .send(Err("no Windows output audio device found".to_owned()));
                            return;
                        }
                    }
                    #[cfg(not(target_os = "windows"))]
                    {
                        if let Some(in_dev) = host.default_input_device() {
                            match in_dev.default_input_config() {
                                Ok(cfg) => (in_dev, cfg),
                                Err(e) => {
                                    let _ = init_tx.send(Err(format!("audio input config: {e}")));
                                    return;
                                }
                            }
                        } else {
                            let _ =
                                init_tx.send(Err("no system audio input device found".to_owned()));
                            return;
                        }
                    }
                };

                let sample_format = supported_cfg.sample_format();
                let stream_cfg: StreamConfig = supported_cfg.into();
                let src_channels = usize::from(stream_cfg.channels);
                let src_rate = stream_cfg.sample_rate;

                let (pcm_tx, pcm_rx) = mpsc::sync_channel::<Vec<f32>>(64);
                let enabled_cb = Arc::clone(&enabled_bg);
                let err_fn = |err| {
                    tracing::debug!(error = %err, "cpal audio capture stream warning");
                };

                let stream = match sample_format {
                    SampleFormat::F32 => device.build_input_stream(
                        stream_cfg,
                        move |data: &[f32], _| {
                            if enabled_cb.load(Ordering::Relaxed) {
                                let _ = pcm_tx.try_send(data.to_vec());
                            }
                        },
                        err_fn,
                        None,
                    ),
                    SampleFormat::I16 => device.build_input_stream(
                        stream_cfg,
                        move |data: &[i16], _| {
                            if enabled_cb.load(Ordering::Relaxed) {
                                let f32s: Vec<f32> =
                                    data.iter().map(|&s| f32::from(s) / 32768.0).collect();
                                let _ = pcm_tx.try_send(f32s);
                            }
                        },
                        err_fn,
                        None,
                    ),
                    SampleFormat::U16 => device.build_input_stream(
                        stream_cfg,
                        move |data: &[u16], _| {
                            if enabled_cb.load(Ordering::Relaxed) {
                                let f32s: Vec<f32> = data
                                    .iter()
                                    .map(|&s| (f32::from(s) - 32768.0) / 32768.0)
                                    .collect();
                                let _ = pcm_tx.try_send(f32s);
                            }
                        },
                        err_fn,
                        None,
                    ),
                    other => {
                        let _ = init_tx
                            .send(Err(format!("unsupported capture sample format {other:?}")));
                        return;
                    }
                };

                let stream = match stream {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = init_tx.send(Err(format!("build_input_stream: {e}")));
                        return;
                    }
                };
                if let Err(e) = stream.play() {
                    let _ = init_tx.send(Err(format!("audio capture play: {e}")));
                    return;
                }

                let mut encoder = match OpusAudioEncoder::new(bitrate_kbps) {
                    Ok(enc) => enc,
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };

                let _ = init_tx.send(Ok(()));

                let mut accum: Vec<f32> = Vec::with_capacity(OPUS_FRAME_PCM_LEN * 4);
                let mut seq = 0u64;

                while !stop_bg.load(Ordering::Relaxed) {
                    match pcm_rx.recv_timeout(Duration::from_millis(25)) {
                        Ok(raw_chunk) => {
                            resample_to_stereo_48k(&raw_chunk, src_channels, src_rate, &mut accum);
                            while accum.len() >= OPUS_FRAME_PCM_LEN {
                                let frame: Vec<f32> = accum.drain(..OPUS_FRAME_PCM_LEN).collect();
                                // Skip encoding pure-silence frames to save bandwidth on idle desktops.
                                let peak = frame.iter().fold(0.0f32, |m, &x| m.max(x.abs()));
                                if peak < 1e-4 {
                                    continue;
                                }
                                if let Ok(opus_packet) = encoder.encode_f32(&frame) {
                                    seq = seq.wrapping_add(1);
                                    let _ = pkt_tx.try_send(CapturedAudioPacket {
                                        seq,
                                        pts_us: now_us(),
                                        sample_rate: OPUS_SAMPLE_RATE,
                                        channels: OPUS_CHANNELS,
                                        opus_packet,
                                    });
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                drop(stream);
            })
            .map_err(|e| format!("spawn audio capture thread: {e}"))?;

        init_rx
            .recv()
            .map_err(|_| "audio capture worker exited during init".to_owned())??;

        Ok(Self {
            rx: Mutex::new(pkt_rx),
            enabled,
            stop,
            join: Some(join),
        })
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Drains up to `max` encoded Opus packets currently buffered from the capture thread.
    pub fn drain_packets(&self, max: usize) -> Vec<CapturedAudioPacket> {
        let mut out = Vec::new();
        if let Ok(rx) = self.rx.lock() {
            while out.len() < max {
                match rx.try_recv() {
                    Ok(pkt) => out.push(pkt),
                    Err(_) => break,
                }
            }
        }
        out
    }
}

impl Drop for SystemAudioCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Viewer-side Low-Latency Opus Audio Playback
// ---------------------------------------------------------------------------

/// Plays decoded 48 kHz stereo `f32` PCM on the local default output device via `cpal`.
pub struct SystemAudioPlayer {
    queue: Arc<Mutex<VecDeque<f32>>>,
    muted: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl SystemAudioPlayer {
    /// Starts local audio playback on a dedicated thread. Degrades cleanly if no speaker exists.
    pub fn start() -> Result<Self, String> {
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let queue = Arc::new(Mutex::new(VecDeque::<f32>::with_capacity(
            OPUS_FRAME_PCM_LEN * 8,
        )));
        let muted = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let queue_bg = Arc::clone(&queue);
        let muted_bg = Arc::clone(&muted);
        let stop_bg = Arc::clone(&stop);

        let join = std::thread::Builder::new()
            .name("omnidesk-audio-play".to_owned())
            .spawn(move || {
                let host = cpal::default_host();
                let Some(device) = host.default_output_device() else {
                    let _ = init_tx.send(Err("no system audio output device found".to_owned()));
                    return;
                };
                let supported_cfg = match device.default_output_config() {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = init_tx.send(Err(format!("audio output config: {e}")));
                        return;
                    }
                };
                let sample_format = supported_cfg.sample_format();
                let stream_cfg: StreamConfig = supported_cfg.into();
                let dst_channels = usize::from(stream_cfg.channels);
                let dst_rate = stream_cfg.sample_rate;
                let err_fn = |err| {
                    tracing::debug!(error = %err, "cpal audio playback stream warning");
                };

                let stream = match sample_format {
                    SampleFormat::F32 => {
                        let q = Arc::clone(&queue_bg);
                        let m = Arc::clone(&muted_bg);
                        device.build_output_stream(
                            stream_cfg,
                            move |data: &mut [f32], _| {
                                if m.load(Ordering::Relaxed) {
                                    data.fill(0.0);
                                    if let Ok(mut guard) = q.lock() {
                                        guard.clear();
                                    }
                                    return;
                                }
                                let frames = data.len() / dst_channels.max(1);
                                let rendered = if let Ok(mut guard) = q.lock() {
                                    resample_from_stereo_48k(
                                        &mut guard,
                                        frames,
                                        dst_channels,
                                        dst_rate,
                                    )
                                } else {
                                    vec![0.0; data.len()]
                                };
                                let n = data.len().min(rendered.len());
                                data[..n].copy_from_slice(&rendered[..n]);
                            },
                            err_fn,
                            None,
                        )
                    }
                    SampleFormat::I16 => {
                        let q = Arc::clone(&queue_bg);
                        let m = Arc::clone(&muted_bg);
                        device.build_output_stream(
                            stream_cfg,
                            move |data: &mut [i16], _| {
                                if m.load(Ordering::Relaxed) {
                                    data.fill(0);
                                    if let Ok(mut guard) = q.lock() {
                                        guard.clear();
                                    }
                                    return;
                                }
                                let frames = data.len() / dst_channels.max(1);
                                let rendered = if let Ok(mut guard) = q.lock() {
                                    resample_from_stereo_48k(
                                        &mut guard,
                                        frames,
                                        dst_channels,
                                        dst_rate,
                                    )
                                } else {
                                    vec![0.0; data.len()]
                                };
                                for (dst, src) in data.iter_mut().zip(rendered.iter()) {
                                    *dst = (src.clamp(-1.0, 1.0) * 32767.0) as i16;
                                }
                            },
                            err_fn,
                            None,
                        )
                    }
                    SampleFormat::U16 => {
                        let q = Arc::clone(&queue_bg);
                        let m = Arc::clone(&muted_bg);
                        device.build_output_stream(
                            stream_cfg,
                            move |data: &mut [u16], _| {
                                if m.load(Ordering::Relaxed) {
                                    data.fill(32768);
                                    if let Ok(mut guard) = q.lock() {
                                        guard.clear();
                                    }
                                    return;
                                }
                                let frames = data.len() / dst_channels.max(1);
                                let rendered = if let Ok(mut guard) = q.lock() {
                                    resample_from_stereo_48k(
                                        &mut guard,
                                        frames,
                                        dst_channels,
                                        dst_rate,
                                    )
                                } else {
                                    vec![0.0; data.len()]
                                };
                                for (dst, src) in data.iter_mut().zip(rendered.iter()) {
                                    *dst = ((src.clamp(-1.0, 1.0) * 32767.0) + 32768.0) as u16;
                                }
                            },
                            err_fn,
                            None,
                        )
                    }
                    other => {
                        let _ = init_tx.send(Err(format!("unsupported playback format {other:?}")));
                        return;
                    }
                };

                let stream = match stream {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = init_tx.send(Err(format!("build_output_stream: {e}")));
                        return;
                    }
                };
                if let Err(e) = stream.play() {
                    let _ = init_tx.send(Err(format!("audio playback play: {e}")));
                    return;
                }

                let _ = init_tx.send(Ok(()));

                while !stop_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(25));
                }
                drop(stream);
            })
            .map_err(|e| format!("spawn audio playback thread: {e}"))?;

        init_rx
            .recv()
            .map_err(|_| "audio playback worker exited during init".to_owned())??;

        Ok(Self {
            queue,
            muted,
            stop,
            join: Some(join),
        })
    }

    /// Enqueues decoded 48 kHz stereo `f32` PCM samples, capping total jitter buffer to ~160 ms.
    pub fn push_pcm_f32(&self, pcm_48k_stereo: &[f32]) {
        if self.muted.load(Ordering::Relaxed) || pcm_48k_stereo.is_empty() {
            return;
        }
        if let Ok(mut q) = self.queue.lock() {
            const MAX_BUFFERED_SAMPLES: usize = OPUS_FRAME_PCM_LEN * 8;
            if q.len() + pcm_48k_stereo.len() > MAX_BUFFERED_SAMPLES {
                let drop_n = (q.len() + pcm_48k_stereo.len()).saturating_sub(MAX_BUFFERED_SAMPLES);
                let aligned = drop_n - (drop_n % 2);
                let actual = aligned.min(q.len());
                q.drain(..actual);
            }
            q.extend(pcm_48k_stereo.iter().copied());
        }
    }

    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }

    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }
}

/// Shared monotonic session clock generating aligned microsecond presentation timestamps (`pts_us`)
/// for audio and video packets without system wall-clock jumps.
#[derive(Debug, Clone)]
pub struct AvSyncClock {
    origin: std::time::Instant,
}

impl Default for AvSyncClock {
    fn default() -> Self {
        Self::new()
    }
}

impl AvSyncClock {
    pub fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }

    pub fn now_pts_us(&self) -> u64 {
        self.origin.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
    }

    pub fn reset(&mut self) {
        self.origin = std::time::Instant::now();
    }
}

/// Client-side A/V synchronization tracker comparing incoming video and audio `pts_us`.
#[derive(Debug, Default)]
pub struct AvSyncTracker {
    last_audio_pts_us: Option<u64>,
    last_video_pts_us: Option<u64>,
}

impl AvSyncTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_audio_pts(&mut self, pts_us: u64) {
        self.last_audio_pts_us = Some(pts_us);
    }

    pub fn record_video_pts(&mut self, pts_us: u64) {
        self.last_video_pts_us = Some(pts_us);
    }

    /// Positive values mean video is ahead of audio; negative values mean video is behind audio.
    pub fn drift_ms(&self) -> i64 {
        match (self.last_video_pts_us, self.last_audio_pts_us) {
            (Some(v), Some(a)) => (v as i128 - a as i128) as i64 / 1000,
            _ => 0,
        }
    }

    /// Returns a brief pacing delay when video leads audio by 40ms..=500ms so playback stays aligned.
    pub fn should_hold_video_frame(&self, video_pts_us: u64) -> Option<std::time::Duration> {
        let audio_pts = self.last_audio_pts_us?;
        let lead_us = video_pts_us.checked_sub(audio_pts)?;
        if (40_000..=500_000).contains(&lead_us) {
            Some(std::time::Duration::from_micros(lead_us - 20_000))
        } else {
            None
        }
    }
}

impl Drop for SystemAudioPlayer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_real_sine_wave_encode_decode_roundtrip() {
        let mut enc = OpusAudioEncoder::new(96).expect("opus encoder");
        let mut dec = OpusAudioDecoder::new().expect("opus decoder");

        let freq = 440.0f32;
        let mut total_compressed_bytes = 0usize;
        let mut last_rms = 0.0f32;

        for frame_idx in 0..5usize {
            let mut pcm = Vec::with_capacity(OPUS_FRAME_PCM_LEN);
            for s in 0..OPUS_FRAME_SAMPLES_PER_CH {
                let t = ((frame_idx * OPUS_FRAME_SAMPLES_PER_CH + s) as f32)
                    / (OPUS_SAMPLE_RATE as f32);
                let sample = (2.0 * std::f32::consts::PI * freq * t).sin() * 0.5;
                pcm.push(sample);
                pcm.push(sample * 0.8);
            }

            let packet = enc.encode_f32(&pcm).expect("opus encode");
            assert!(!packet.is_empty());
            assert!(packet.len() < 1000, "unexpectedly large Opus packet");
            total_compressed_bytes += packet.len();

            let decoded = dec.decode_f32(&packet).expect("opus decode");
            assert_eq!(decoded.len(), OPUS_FRAME_PCM_LEN);
            let energy: f32 = decoded.iter().map(|x| x * x).sum();
            last_rms = (energy / (decoded.len() as f32)).sqrt();
        }

        // Raw 5 frames of 48kHz stereo f32 = 38,400 bytes; 96 kbps Opus ~ 1,200 bytes.
        assert!(total_compressed_bytes < 5000);
        // After Opus encoder algorithmic priming, RMS of a 0.5-amp sine wave is ~0.32.
        assert!(
            last_rms > 0.15,
            "decoded Opus audio RMS too low: {last_rms}"
        );
    }

    #[test]
    fn resampler_converts_44100_mono_to_48000_stereo() {
        let mono_10ms = vec![0.25f32; 441];
        let mut out = Vec::new();
        resample_to_stereo_48k(&mono_10ms, 1, 44_100, &mut out);
        // 10 ms at 48 kHz stereo = 480 frames * 2 = 960 samples
        assert!((out.len() as isize - 960).abs() <= 4);
        assert!((out[10] - 0.25).abs() < 1e-4);
    }

    #[test]
    fn av_sync_clock_and_tracker_hold_early_video() {
        let mut clock = AvSyncClock::new();
        let t0 = clock.now_pts_us();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let t1 = clock.now_pts_us();
        assert!(t1 > t0);
        clock.reset();
        assert!(clock.now_pts_us() < t1);

        let mut tracker = AvSyncTracker::new();
        tracker.record_audio_pts(100_000);
        tracker.record_video_pts(180_000);
        assert_eq!(tracker.drift_ms(), 80);
        assert_eq!(
            tracker.should_hold_video_frame(180_000),
            Some(std::time::Duration::from_micros(60_000))
        );
        assert_eq!(tracker.should_hold_video_frame(115_000), None);
    }
}
