//! Real multi-codec video encoding & decoding pipeline supporting:
//! - **H.265 / HEVC** (`zvidlib-hevc-encoder` + `zvidlib-hevc-decoder`, pure Rust MIT)
//! - **H.264 / AVC** (`openh264`, Cisco BSD-2-Clause)
//! - **AV1** (`rav1e` low-latency encoder + `rav1d` multi-threaded dav1d Rust decoder, BSD-2-Clause)
//! - **VP9** (`rusty_vp9`, pure Rust Apache-2.0, bit-exact libvpx conformance)
//!
//! All codecs accept arbitrary RGBA8 desktop resolutions (automatically edge-padding to
//! macroblock/CTU boundaries on encode and cropping back on decode), enforce rate control,
//! and support on-demand IDR/keyframe generation and dynamic runtime codec switching.

use crate::codec::PeerCodecSupport;
use crate::hw_gate::HwGate;
use crate::yuv::{
    I420Frame, I444Frame, Nv12Frame, bgrx_to_i420, bgrx_to_i420_planes, bgrx_to_i444,
    bgrx_to_i444_planes, bgrx_to_polyphase_nv12_pair_into, bgrx_to_rgba_into, crop_rgba,
    extract_tri_luma_to_i444, i420_to_rgba, i444_to_rgba, i444_to_stacked_i420, nv12_to_i420,
    pad_rgba_to_multiple, polyphase_nv12_pair_to_i444, rgba_to_i420, rgba_to_i420_planes,
    rgba_to_i444, rgba_to_i444_planes, rgba_to_polyphase_nv12_pair_into,
};
use omnidesk_proto::{ChromaSubsampling, CodecFormat};
use openh264::OpenH264API;
use openh264::decoder::Decoder as OpenH264Decoder;
use openh264::encoder::{
    BitRate, Complexity, Encoder as OpenH264Encoder, EncoderConfig as OpenH264EncoderConfig,
    FrameRate as OpenH264FrameRate, FrameType as OpenH264FrameType, IntraFramePeriod, QpRange,
    RateControlMode, UsageType,
};
use openh264::formats::{YUVSlices, YUVSource};
use rav1e::color::ChromaSampling;
use rav1e::config::SpeedSettings;
use rav1e::prelude::{
    Config as Rav1eConfig, Context as Rav1eContext, EncoderConfig as Rav1eEncoderConfig,
    EncoderStatus as Rav1eStatus, FrameParameters as Rav1eFrameParameters,
    FrameTypeOverride as Rav1eFrameTypeOverride, SceneDetectionSpeed, SegmentationLevel, Tune,
};
use rusty_vp9::{Vp9Decoder, Vp9Encoder, Vp9EncoderConfig};
use std::future::Future;
use std::sync::mpsc;
use std::task::{Context as TaskContext, Poll, RawWaker, RawWakerVTable, Waker};
use zvidlib_core::{
    CancellationToken, Codec as ZCodec, CodecProfile as ZProfile, ColorRange as ZColorRange,
    CpuFrameSource, EncodedVideoSample, FrameIndex, FrameSource as ZFrameSource,
    HardwarePreference, Limits as ZLimits, Orientation, PixelFormat as ZPixelFormat,
    Plane as ZPlane, VideoDecoder as ZVideoDecoder, VideoDecoderConfig, VideoDecoderFactory,
    VideoDimensions, VideoEncoderConfig, VideoEncoderFactory, VideoFrame as ZVideoFrame,
};
use zvidlib_hevc_decoder::native_hevc_video_decoder_factory;
use zvidlib_hevc_encoder::native_hevc_video_encoder_factory;

/// Magic header prepended to HEVC frames carrying an inline `hvcC` decoder configuration box:
/// `[b"ODHV" | hvcc_len_u32_be | hvcc_bytes | hevc_sample_bytes]`
const ODHV_MAGIC: &[u8; 4] = b"ODHV";

/// Magic header prepended to tri-luma `YUV444` (`I444`) frames compressed by any 4:2:0/luma codec:
/// `[b"OD44" | orig_even_height_u32_be | inner_bitstream]`
const OD44_MAGIC: &[u8; 4] = b"OD44";

/// Magic header prepended to polyphase dual-`1×` (`W × H`) `NV12` `YUV444` frames (`3.0 × W × H`
/// samples, enabling 4K-capped H.264 hardware MFTs and software OpenH264 to encode/decode 2K/4K 4:4:4):
/// `[b"OD42" | lane_a_len_u32_be | lane_a_bitstream | lane_b_bitstream]`
const OD42_MAGIC: &[u8; 4] = b"OD42";

/// Encoded bitstream packet emitted by [`UnifiedVideoEncoder`].
#[derive(Debug, Clone)]
pub struct EncodedVideoPacket {
    pub codec: CodecFormat,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
    pub bitstream: Vec<u8>,
}

/// Decoded full-frame RGBA8 picture emitted by [`UnifiedVideoDecoder`].
#[derive(Debug, Clone)]
pub struct DecodedRgbaFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Native GPU-ready decoded picture emitted by [`UnifiedVideoDecoder::decode_native`].
/// Allows `wgpu` to upload planar I420 (`4:2:0`) or I444 (`4:4:4`) directly into `R8Unorm`
/// GPU textures and run BT.601/BT.709 color conversion in a WGSL fragment shader without CPU overhead.
#[derive(Debug, Clone)]
pub enum DecodedVideoOutput {
    I420 {
        display_width: u32,
        display_height: u32,
        frame: I420Frame,
    },
    Nv12 {
        display_width: u32,
        display_height: u32,
        frame: Nv12Frame,
        bt709: bool,
    },
    I444 {
        display_width: u32,
        display_height: u32,
        frame: I444Frame,
    },
    Rgba(DecodedRgbaFrame),
}

impl DecodedVideoOutput {
    pub fn dimensions(&self) -> (u32, u32) {
        match self {
            Self::I420 {
                display_width,
                display_height,
                ..
            }
            | Self::Nv12 {
                display_width,
                display_height,
                ..
            }
            | Self::I444 {
                display_width,
                display_height,
                ..
            } => (*display_width, *display_height),
            Self::Rgba(f) => (f.width, f.height),
        }
    }

    pub fn into_rgba(self) -> DecodedRgbaFrame {
        match self {
            Self::Rgba(f) => f,
            Self::Nv12 {
                display_width,
                display_height,
                frame,
                ..
            } => {
                let i420 = nv12_to_i420(
                    &frame.data,
                    frame.stride,
                    frame.width,
                    frame.height,
                    display_width,
                    display_height,
                )
                .unwrap_or_else(|_| I420Frame {
                    width: display_width.max(2),
                    height: display_height.max(2),
                    y: vec![16; (display_width.max(2) * display_height.max(2)) as usize],
                    u: vec![
                        128;
                        ((display_width.max(2) / 2) * (display_height.max(2) / 2)) as usize
                    ],
                    v: vec![
                        128;
                        ((display_width.max(2) / 2) * (display_height.max(2) / 2)) as usize
                    ],
                    y_stride: display_width.max(2) as usize,
                    u_stride: (display_width.max(2) / 2) as usize,
                    v_stride: (display_width.max(2) / 2) as usize,
                });
                let raw = i420_to_rgba(
                    &i420.y,
                    i420.y_stride,
                    &i420.u,
                    i420.u_stride,
                    &i420.v,
                    i420.v_stride,
                    i420.width,
                    i420.height,
                );
                let rgba = crop_rgba(&raw, i420.width, i420.height, display_width, display_height);
                DecodedRgbaFrame {
                    width: display_width,
                    height: display_height,
                    rgba,
                }
            }
            Self::I444 {
                display_width,
                display_height,
                frame,
            } => DecodedRgbaFrame {
                width: display_width,
                height: display_height,
                rgba: i444_to_rgba(&frame, display_width, display_height),
            },
            Self::I420 {
                display_width,
                display_height,
                frame,
            } => {
                let raw = i420_to_rgba(
                    &frame.y,
                    frame.y_stride,
                    &frame.u,
                    frame.u_stride,
                    &frame.v,
                    frame.v_stride,
                    frame.width,
                    frame.height,
                );
                let rgba = crop_rgba(
                    &raw,
                    frame.width,
                    frame.height,
                    display_width,
                    display_height,
                );
                DecodedRgbaFrame {
                    width: display_width,
                    height: display_height,
                    rgba,
                }
            }
        }
    }
}

/// Reports real local codec support (all 4 bitstream codecs + TileLz4 are compiled in).
pub fn probe_local_codec_support() -> PeerCodecSupport {
    PeerCodecSupport {
        h265: true,
        av1: true,
        h264: true,
        vp9: true,
        tile_lz4: true,
    }
}

/// Polls a synchronous `zvidlib` `EncoderFuture` to completion without needing an async runtime.
fn block_on_immediate<F: Future>(fut: F) -> F::Output {
    fn noop_clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(noop_clone, noop, noop, noop);
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = TaskContext::from_waker(&waker);
    let mut pinned = std::pin::pin!(fut);
    loop {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
}

// ---------------------------------------------------------------------------
// HEVC (H.265) thread-isolated encoder wrapper (zvidlib VideoEncoder is !Send)
// ---------------------------------------------------------------------------

enum HevcEncCmd {
    Encode {
        width: u32,
        height: u32,
        rgba: Vec<u8>,
        reply: mpsc::SyncSender<Result<(Vec<u8>, bool), String>>,
    },
    Shutdown,
}

struct HevcWorkerEncoder {
    coded_w: u32,
    coded_h: u32,
    bitrate_kbps: u32,
    tx: mpsc::SyncSender<HevcEncCmd>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl HevcWorkerEncoder {
    fn new(coded_w: u32, coded_h: u32, bitrate_kbps: u32) -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel::<HevcEncCmd>(2);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        let join = std::thread::Builder::new()
            .name("omnidesk-hevc-enc".to_owned())
            .spawn(move || {
                let limits = ZLimits::default();
                let dims = match VideoDimensions::new(coded_w, coded_h, &limits) {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = init_tx.send(Err(format!("hevc dims: {e}")));
                        return;
                    }
                };
                // 8-byte rate-controlled operating point: [bitrate_bps_be_u32, keyframe_interval=1]
                // keyframe_interval=1 guarantees zero B-frame buffering (immediate 1-in-1-out low latency).
                let bps = (bitrate_kbps.max(200)).saturating_mul(1000);
                let mut cfg_bytes = Vec::with_capacity(8);
                cfg_bytes.extend_from_slice(&bps.to_be_bytes());
                cfg_bytes.extend_from_slice(&1u32.to_be_bytes());

                let enc_cfg = VideoEncoderConfig {
                    codec: ZCodec::Hevc,
                    profile: ZProfile::HevcMain,
                    coded_dimensions: dims,
                    input_format: ZPixelFormat::Rgba8,
                    color_range: ZColorRange::Limited,
                    hardware: HardwarePreference::Avoid,
                    timescale: 30,
                    frame_duration: 1,
                    configuration: cfg_bytes,
                };
                let factory = native_hevc_video_encoder_factory();
                let mut encoder = match factory.create(&enc_cfg, &limits) {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = init_tx.send(Err(format!("hevc encoder init: {e}")));
                        return;
                    }
                };
                let hvcc = encoder.config().decoder_config.clone();
                let _ = init_tx.send(Ok(()));

                let mut frame_idx = 0u64;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        HevcEncCmd::Shutdown => break,
                        HevcEncCmd::Encode {
                            width,
                            height,
                            rgba,
                            reply,
                        } => {
                            let res = (|| -> Result<(Vec<u8>, bool), String> {
                                let vf = ZVideoFrame::new(
                                    dims,
                                    ZPixelFormat::Rgba8,
                                    ZColorRange::Limited,
                                    vec![ZPlane {
                                        data: rgba,
                                        stride: (width as usize) * 4,
                                    }],
                                    &limits,
                                )
                                .map_err(|e| format!("hevc video frame: {e}"))?;
                                let src = ZFrameSource::Cpu(CpuFrameSource {
                                    frame: &vf,
                                    orientation: Orientation::TopLeft,
                                });
                                let samples =
                                    block_on_immediate(encoder.encode(FrameIndex(frame_idx), src))
                                        .map_err(|e| format!("hevc encode: {e}"))?;
                                frame_idx = frame_idx.wrapping_add(1);
                                let sample = samples
                                    .into_iter()
                                    .next()
                                    .ok_or_else(|| "hevc encoder emitted no sample".to_owned())?;

                                // Wrap with ODHV header carrying hvcC so any decoder (even mid-stream)
                                // can initialize immediately with exact parameter sets.
                                let _ = height;
                                let mut framed =
                                    Vec::with_capacity(4 + 4 + hvcc.len() + sample.data.len());
                                framed.extend_from_slice(ODHV_MAGIC);
                                framed.extend_from_slice(&(hvcc.len() as u32).to_be_bytes());
                                framed.extend_from_slice(&hvcc);
                                framed.extend_from_slice(&sample.data);
                                Ok((framed, sample.is_sync))
                            })();
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn hevc thread: {e}"))?;

        init_rx
            .recv()
            .map_err(|_| "hevc worker exited during init".to_owned())??;

        Ok(Self {
            coded_w,
            coded_h,
            bitrate_kbps,
            tx,
            join: Some(join),
        })
    }

    fn encode(&self, padded_rgba: Vec<u8>) -> Result<(Vec<u8>, bool), String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(HevcEncCmd::Encode {
                width: self.coded_w,
                height: self.coded_h,
                rgba: padded_rgba,
                reply: reply_tx,
            })
            .map_err(|_| "hevc worker channel closed".to_owned())?;
        reply_rx
            .recv()
            .map_err(|_| "hevc worker dropped reply".to_owned())?
    }
}

impl Drop for HevcWorkerEncoder {
    fn drop(&mut self) {
        let _ = self.tx.send(HevcEncCmd::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

// ---------------------------------------------------------------------------
// AV1 low-latency rav1e encoder wrapper
// ---------------------------------------------------------------------------

struct Av1EncoderState {
    coded_w: u32,
    coded_h: u32,
    bitrate_kbps: u32,
    target_fps: u32,
    chroma_sampling: ChromaSampling,
    ctx: Rav1eContext<u8>,
    /// A frame has gone into `ctx`: a forced keyframe now needs a fresh context.
    started: bool,
}

impl Av1EncoderState {
    fn new(coded_w: u32, coded_h: u32, bitrate_kbps: u32, target_fps: u32) -> Result<Self, String> {
        Self::new_with_chroma(
            coded_w,
            coded_h,
            bitrate_kbps,
            target_fps,
            ChromaSampling::Cs420,
        )
    }

    fn new_with_chroma(
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
        target_fps: u32,
        chroma_sampling: ChromaSampling,
    ) -> Result<Self, String> {
        let mut speed = SpeedSettings::from_preset(10);
        // Ultra-low-latency real-time screen-content tuning:
        // - Pin lookahead to 1 and disable scene-cut, CDEF, LRF, segmentation stats, and inter TX splits.
        speed.rdo_lookahead_frames = 1;
        speed.scene_detection_mode = SceneDetectionSpeed::None;
        speed.cdef = false;
        speed.lrf = false;
        speed.lru_on_skip = false;
        speed.segmentation = SegmentationLevel::Disabled;
        speed.fast_deblock = true;
        speed.multiref = false;
        speed.transform.tx_domain_distortion = true;
        speed.transform.tx_domain_rate = true;
        speed.transform.reduced_tx_set = true;
        speed.transform.rdo_tx_decision = false;
        speed.transform.enable_inter_tx_split = false;
        speed.prediction.fine_directional_intra = false;
        speed.motion.use_satd_subpel = false;
        speed.motion.include_near_mvs = false;
        speed.motion.me_allow_full_search = false;

        let sb_cols = (coded_w as usize / 64).max(1);
        let sb_rows = (coded_h as usize / 64).max(1);
        let max_sb_tiles = sb_cols.saturating_mul(sb_rows).max(1);
        let hw_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 16);
        let tiles = hw_threads
            .next_power_of_two()
            .min(max_sb_tiles)
            .clamp(1, 16);

        let eff_fps = u64::from(target_fps.clamp(15, 144));
        let mut enc_cfg = Rav1eEncoderConfig {
            width: coded_w as usize,
            height: coded_h as usize,
            bit_depth: 8,
            chroma_sampling,
            speed_settings: speed,
            // `Tune::Psnr` is essential for real-time desktop text: `Default` is `Tune::Psychovisual`,
            // which disables `tx_domain_distortion` and runs heavy scalar `cdef_dist_wxh` + activity
            // variance masking on every block!
            tune: Tune::Psnr,
            low_latency: true,
            error_resilient: true,
            min_key_frame_interval: 1,
            // Effectively no keyframes on a timer (rav1e caps this at i32::MAX / 3); the viewer
            // requests one after a loss.
            max_key_frame_interval: 600_000_000,
            reservoir_frame_delay: Some(12),
            bitrate: (bitrate_kbps.max(200) as i32).saturating_mul(1000),
            min_quantizer: 20,
            quantizer: 100,
            tiles,
            ..Default::default()
        };
        enc_cfg.time_base = rav1e::prelude::Rational::new(1, eff_fps);

        // `with_threads(0)` shares Rayon's global worker pool across all tiles with zero thread-spawn cost.
        let cfg = Rav1eConfig::new()
            .with_encoder_config(enc_cfg)
            .with_threads(0);
        let ctx = cfg
            .new_context::<u8>()
            .map_err(|e| format!("rav1e context init: {e}"))?;
        Ok(Self {
            coded_w,
            coded_h,
            bitrate_kbps,
            target_fps,
            chroma_sampling,
            ctx,
            started: false,
        })
    }

    /// rav1e holds frames back for keyframe placement, about four frames even in low-latency
    /// mode, so a keyframe forced mid-stream came out four encoded frames later, and never while
    /// the screen stood still, which left a recovering viewer waiting. A fresh context starts
    /// with a keyframe of the very frame it is given, returned by the same call.
    fn restart_for_keyframe(&mut self, force_keyframe: bool) -> Result<(), String> {
        if force_keyframe && self.started {
            *self = Self::new_with_chroma(
                self.coded_w,
                self.coded_h,
                self.bitrate_kbps,
                self.target_fps,
                self.chroma_sampling,
            )?;
        }
        self.started = true;
        Ok(())
    }

    fn fill_frame_from_pixels_444<const BGRX: bool>(
        frame: &mut rav1e::prelude::Frame<u8>,
        pixels: &[u8],
        width: u32,
        height: u32,
    ) -> Result<(), String> {
        let (first, rest) = frame.planes.split_at_mut(1);
        let (second, third) = rest.split_at_mut(1);
        let p0 = &mut first[0];
        let p1 = &mut second[0];
        let p2 = &mut third[0];
        let ys = p0.cfg.stride;
        let us = p1.cfg.stride;
        let vs = p2.cfg.stride;
        if BGRX {
            bgrx_to_i444_planes(
                pixels,
                width,
                height,
                p0.data_origin_mut(),
                ys,
                p1.data_origin_mut(),
                us,
                p2.data_origin_mut(),
                vs,
            )?;
        } else {
            rgba_to_i444_planes(
                pixels,
                width,
                height,
                p0.data_origin_mut(),
                ys,
                p1.data_origin_mut(),
                us,
                p2.data_origin_mut(),
                vs,
            )?;
        }
        Ok(())
    }

    fn encode_pixels_444<const BGRX: bool>(
        &mut self,
        pixels: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        self.restart_for_keyframe(force_keyframe)?;
        let mut frame = self.ctx.new_frame();
        Self::fill_frame_from_pixels_444::<BGRX>(&mut frame, pixels, width, height)?;

        let params = Rav1eFrameParameters {
            frame_type_override: if force_keyframe {
                Rav1eFrameTypeOverride::Key
            } else {
                Rav1eFrameTypeOverride::No
            },
            opaque: None,
            t35_metadata: Box::new([]),
        };

        self.ctx
            .send_frame((frame, params))
            .map_err(|e| format!("rav1e 444 send_frame: {e}"))?;

        loop {
            match self.ctx.receive_packet() {
                Ok(mut pkt) => {
                    let mut is_key = pkt.frame_type == rav1e::data::FrameType::KEY;
                    while let Ok(newer) = self.ctx.receive_packet() {
                        is_key |= newer.frame_type == rav1e::data::FrameType::KEY;
                        pkt = newer;
                    }
                    return Ok((pkt.data, is_key));
                }
                Err(Rav1eStatus::Encoded) => continue,
                Err(Rav1eStatus::NeedMoreData) => {
                    let mut dup = self.ctx.new_frame();
                    Self::fill_frame_from_pixels_444::<BGRX>(&mut dup, pixels, width, height)?;
                    self.ctx
                        .send_frame(dup)
                        .map_err(|e| format!("rav1e 444 prime send_frame: {e}"))?;
                }
                Err(e) => return Err(format!("rav1e 444 receive_packet: {e:?}")),
            }
        }
    }

    fn fill_frame_from_pixels<const BGRX: bool>(
        frame: &mut rav1e::prelude::Frame<u8>,
        pixels: &[u8],
        width: u32,
        height: u32,
    ) -> Result<(), String> {
        let (first, rest) = frame.planes.split_at_mut(1);
        let (second, third) = rest.split_at_mut(1);
        let p0 = &mut first[0];
        let p1 = &mut second[0];
        let p2 = &mut third[0];
        let y_stride = p0.cfg.stride;
        let u_stride = p1.cfg.stride;
        let v_stride = p2.cfg.stride;
        if BGRX {
            bgrx_to_i420_planes(
                pixels,
                width,
                height,
                p0.data_origin_mut(),
                y_stride,
                p1.data_origin_mut(),
                u_stride,
                p2.data_origin_mut(),
                v_stride,
            )?;
        } else {
            rgba_to_i420_planes(
                pixels,
                width,
                height,
                p0.data_origin_mut(),
                y_stride,
                p1.data_origin_mut(),
                u_stride,
                p2.data_origin_mut(),
                v_stride,
            )?;
        }
        Ok(())
    }

    fn encode_pixels<const BGRX: bool>(
        &mut self,
        pixels: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        self.restart_for_keyframe(force_keyframe)?;
        let mut frame = self.ctx.new_frame();
        Self::fill_frame_from_pixels::<BGRX>(&mut frame, pixels, width, height)?;

        let params = Rav1eFrameParameters {
            frame_type_override: if force_keyframe {
                Rav1eFrameTypeOverride::Key
            } else {
                Rav1eFrameTypeOverride::No
            },
            opaque: None,
            t35_metadata: Box::new([]),
        };

        self.ctx
            .send_frame((frame, params))
            .map_err(|e| format!("rav1e send_frame: {e}"))?;

        loop {
            match self.ctx.receive_packet() {
                Ok(mut pkt) => {
                    let mut is_key = pkt.frame_type == rav1e::data::FrameType::KEY;
                    while let Ok(newer) = self.ctx.receive_packet() {
                        is_key |= newer.frame_type == rav1e::data::FrameType::KEY;
                        pkt = newer;
                    }
                    return Ok((pkt.data, is_key));
                }
                Err(Rav1eStatus::Encoded) => continue,
                Err(Rav1eStatus::NeedMoreData) => {
                    let mut dup = self.ctx.new_frame();
                    Self::fill_frame_from_pixels::<BGRX>(&mut dup, pixels, width, height)?;
                    self.ctx
                        .send_frame(dup)
                        .map_err(|e| format!("rav1e prime send_frame: {e}"))?;
                }
                Err(e) => return Err(format!("rav1e receive_packet: {e:?}")),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_i420(
        &mut self,
        y: &[u8],
        y_stride: usize,
        u: &[u8],
        u_stride: usize,
        v: &[u8],
        v_stride: usize,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        self.restart_for_keyframe(force_keyframe)?;
        let mut frame = self.ctx.new_frame();
        frame.planes[0].copy_from_raw_u8(y, y_stride, 1);
        frame.planes[1].copy_from_raw_u8(u, u_stride, 1);
        frame.planes[2].copy_from_raw_u8(v, v_stride, 1);

        let params = Rav1eFrameParameters {
            frame_type_override: if force_keyframe {
                Rav1eFrameTypeOverride::Key
            } else {
                Rav1eFrameTypeOverride::No
            },
            opaque: None,
            t35_metadata: Box::new([]),
        };

        self.ctx
            .send_frame((frame, params))
            .map_err(|e| format!("rav1e send_frame: {e}"))?;

        loop {
            match self.ctx.receive_packet() {
                Ok(mut pkt) => {
                    let mut is_key = pkt.frame_type == rav1e::data::FrameType::KEY;
                    while let Ok(newer) = self.ctx.receive_packet() {
                        is_key |= newer.frame_type == rav1e::data::FrameType::KEY;
                        pkt = newer;
                    }
                    return Ok((pkt.data, is_key));
                }
                Err(Rav1eStatus::Encoded) => continue,
                Err(Rav1eStatus::NeedMoreData) => {
                    // Low-latency single-frame prime: duplicate frame once if rav1e's 1-frame
                    // lookahead hasn't emitted yet so P2P RequestFrame always gets an immediate packet.
                    let mut dup = self.ctx.new_frame();
                    dup.planes[0].copy_from_raw_u8(y, y_stride, 1);
                    dup.planes[1].copy_from_raw_u8(u, u_stride, 1);
                    dup.planes[2].copy_from_raw_u8(v, v_stride, 1);
                    self.ctx
                        .send_frame(dup)
                        .map_err(|e| format!("rav1e prime send_frame: {e}"))?;
                }
                Err(e) => return Err(format!("rav1e receive_packet: {e:?}")),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unified Multi-Codec Video Encoder (H.265 / H.264 / AV1 / VP9)
// ---------------------------------------------------------------------------

/// Software encoders cannot change bitrate in place: rebuilding one starts over with a keyframe,
/// and a keyframe squeezed into one frame's budget is a visibly blurry frame. The controller nudges
/// the target every few seconds while the screen moves, so rebuild only once the encoder's bitrate
/// is `factor_x10 / 10` times off the target.
fn sw_bitrate_drifted(encoder_kbps: u32, target_kbps: u32, factor_x10: u32) -> bool {
    let hi = encoder_kbps.max(target_kbps);
    let lo = encoder_kbps.min(target_kbps).max(1);
    hi.saturating_mul(10) >= lo.saturating_mul(factor_x10)
}

/// Rebuild threshold for OpenH264, VP9 and software HEVC.
const SW_REBUILD_FACTOR_X10: u32 = 15;
/// OpenH264 uses several threads only when it may cut a frame into slices of limited size. This is
/// far above what a usual frame needs, and the 35 slices it allows still hold any 4K keyframe.
const OPENH264_SLICE_BYTES: u32 = 400_000;
/// Finest quantizer for OpenH264. A window of 1080p text reaches a PSNR of 42 dB at it, and its first
/// frame takes 0.8 MB rather than the 1.1 MB of the encoder's own limit of 12.
const OPENH264_MIN_QP: u8 = 24;
/// Coarsest quantizer for OpenH264. Text stays readable at it. The encoder's own limit of 42
/// leaves text blurred after a scroll, for as long as it pays back the bits it overspent.
const OPENH264_MAX_QP: u8 = 36;
/// `rav1e` rebuilds also reallocate ~50 ms of buffers, so they wait for a larger shift.
const AV1_REBUILD_FACTOR_X10: u32 = 22;

/// A GPU encoder, or for H.264 the software encoder of Windows. On an error the caller uses its own
/// software encoder.
#[cfg(target_os = "windows")]
fn new_mft_encoder(
    codec: CodecFormat,
    coded_w: u32,
    coded_h: u32,
    kbps: u32,
    fps: u32,
) -> Result<crate::win_mft::MftHardwareEncoder, String> {
    use crate::win_mft::MftHardwareEncoder;
    MftHardwareEncoder::try_new_with_fps(codec, coded_w, coded_h, kbps, fps).or_else(|e| {
        if codec != CodecFormat::H264 {
            return Err(e);
        }
        MftHardwareEncoder::try_new_software_h264(coded_w, coded_h, kbps, fps)
    })
}

enum ActiveEncoder {
    #[cfg(target_os = "windows")]
    MftHw(crate::win_mft::MftHardwareEncoder),
    #[cfg(target_os = "macos")]
    MacVt(crate::mac_vt::MacVtEncoder),
    H265(HevcWorkerEncoder),
    H264 {
        encoder: Box<OpenH264Encoder>,
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
    },
    Av1(Box<Av1EncoderState>),
    Vp9 {
        encoder: Box<Vp9Encoder>,
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
        has_emitted: bool,
    },
}

/// Real multi-codec video encoder supporting H.265, H.264, AV1, and VP9, with GPU hardware
/// MFT acceleration (plus zero-drop software fallback) and true `YUV444` (`I444`) support.
pub struct UnifiedVideoEncoder {
    codec: CodecFormat,
    chroma: ChromaSubsampling,
    target_bitrate_kbps: u32,
    target_fps: u32,
    /// Set while the host refines a picture that stopped moving; see [`SETTLE_INTERVAL`].
    settling: bool,
    prefer_hardware: bool,
    hw_disabled: bool,
    /// Back-off state that lets `hw_disabled` clear after a transient hardware failure.
    hw_gate: HwGate,
    #[allow(dead_code)]
    d3d11_zero_copy_disabled: bool,
    hw_verified: bool,
    inner: Option<ActiveEncoder>,
    aux_444_lane: Option<Box<UnifiedVideoEncoder>>,
    polyphase_nv12_a: Vec<u8>,
    polyphase_nv12_b: Vec<u8>,
}

/// Time between the frames that refine a picture after it stopped moving. Nothing else is sent
/// then, so each of them may use the bits of this whole interval rather than of one frame at the
/// target rate, and the stream still stays within its target bitrate.
pub const SETTLE_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// Largest frame (in pixels) the software HEVC fallback may encode in real time (~640x360).
const MAX_SOFTWARE_HEVC_PIXELS: u64 = 640 * 360;

/// Largest frame (in pixels) pure-Rust software `rav1e` may encode in real time (up to 1920x1200;
/// 2K/4K+ without a GPU hardware AV1 encoder switches immediately to hardware H.265/H.264 instead of stalling).
const MAX_SOFTWARE_AV1_PIXELS: u64 = 1920 * 1200;

fn default_prefer_hardware_mft_encoder() -> bool {
    #[cfg(target_os = "windows")]
    {
        // Enable GPU hardware MFT encoding (NVENC / AMF / QSV) by default with 1-frame decode
        // self-verification and zero-drop software fallback; opt out via OMNIDESK_WIN_MFT_HW=0.
        std::env::var("OMNIDESK_WIN_MFT_HW").ok().as_deref() != Some("0")
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("OMNIDESK_MAC_VT_HW").ok().as_deref() != Some("0")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        true
    }
}

fn default_prefer_hardware_mft() -> bool {
    #[cfg(target_os = "windows")]
    {
        // Enable D3D11VA hardware MFT decoding (H.264 & HEVC -> planar NV12/I420) by default
        // with automatic per-codec fallback to OpenH264 / zvidlib; opt out via OMNIDESK_WIN_MFT_HW=0.
        std::env::var("OMNIDESK_WIN_MFT_HW").ok().as_deref() != Some("0")
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("OMNIDESK_MAC_VT_HW").ok().as_deref() != Some("0")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        true
    }
}

impl UnifiedVideoEncoder {
    pub fn new(codec: CodecFormat, target_bitrate_kbps: u32) -> Self {
        Self {
            codec,
            chroma: ChromaSubsampling::Yuv420,
            target_bitrate_kbps: target_bitrate_kbps.clamp(250, 100_000),
            target_fps: 60,
            settling: false,
            prefer_hardware: default_prefer_hardware_mft_encoder(),
            hw_disabled: false,
            hw_gate: HwGate::default(),
            d3d11_zero_copy_disabled: false,
            hw_verified: false,
            inner: None,
            aux_444_lane: None,
            polyphase_nv12_a: Vec::new(),
            polyphase_nv12_b: Vec::new(),
        }
    }

    pub fn with_hardware_preference(mut self, prefer_hardware: bool) -> Self {
        self.prefer_hardware = prefer_hardware;
        if let Some(aux) = &mut self.aux_444_lane {
            aux.prefer_hardware = prefer_hardware;
        }
        self
    }

    pub fn with_target_fps(mut self, fps: u32) -> Self {
        let clamped = fps.clamp(15, 144);
        self.target_fps = clamped;
        if let Some(aux) = &mut self.aux_444_lane {
            aux.set_framerate(clamped);
        }
        self
    }

    pub fn set_framerate(&mut self, fps: u32) {
        let clamped = fps.clamp(15, 144);
        if self.target_fps == clamped {
            return;
        }
        self.target_fps = clamped;
        if let Some(aux) = &mut self.aux_444_lane {
            aux.set_framerate(clamped);
        }
        #[cfg(target_os = "windows")]
        if let Some(ActiveEncoder::MftHw(hw)) = &mut self.inner {
            hw.set_framerate(clamped);
        }
        #[cfg(target_os = "macos")]
        self.apply_hw_bitrate();
    }

    pub fn is_hardware_active(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            matches!(&self.inner, Some(ActiveEncoder::MftHw(hw)) if hw.is_hardware())
        }
        #[cfg(target_os = "macos")]
        {
            matches!(self.inner, Some(ActiveEncoder::MacVt(_)))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            false
        }
    }

    pub fn is_d3d11_zero_copy_active(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            matches!(&self.inner, Some(ActiveEncoder::MftHw(hw)) if hw.is_d3d11_zero_copy())
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    pub fn can_attempt_d3d11_zero_copy(&self, chroma: ChromaSubsampling) -> bool {
        #[cfg(target_os = "windows")]
        {
            self.prefer_hardware
                && !self.hw_disabled
                && !self.d3d11_zero_copy_disabled
                && chroma == ChromaSubsampling::Yuv420
                && matches!(
                    self.codec,
                    CodecFormat::H264 | CodecFormat::H265 | CodecFormat::Av1
                )
                && std::env::var("OMNIDESK_WIN_D3D11_ZEROCOPY").ok().as_deref() != Some("0")
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = chroma;
            false
        }
    }

    pub fn codec(&self) -> CodecFormat {
        self.codec
    }

    pub fn chroma(&self) -> ChromaSubsampling {
        self.chroma
    }

    pub fn target_bitrate_kbps(&self) -> u32 {
        self.target_bitrate_kbps
    }

    /// Reconfigures target codec and/or bitrate dynamically; resets internal encoder state if changed.
    pub fn reconfigure(&mut self, codec: CodecFormat, target_bitrate_kbps: u32) {
        self.reconfigure_with_chroma(codec, self.chroma, target_bitrate_kbps);
    }

    /// Reconfigures target codec, chroma subsampling (`Yuv420` / `Yuv444`), and bitrate dynamically.
    /// Hardware MFT encoders update bitrate in-place via `ICodecAPI` without tearing down the encoder.
    pub fn reconfigure_with_chroma(
        &mut self,
        codec: CodecFormat,
        chroma: ChromaSubsampling,
        target_bitrate_kbps: u32,
    ) {
        let clamped = target_bitrate_kbps.clamp(250, 100_000);
        if self.codec != codec || self.chroma != chroma {
            if self.codec != codec {
                self.hw_disabled = false;
                self.hw_gate.reset();
                self.d3d11_zero_copy_disabled = false;
                self.hw_verified = false;
            }
            self.codec = codec;
            self.chroma = chroma;
            self.target_bitrate_kbps = clamped;
            self.inner = None;
            self.aux_444_lane = None;
            return;
        }
        if self.target_bitrate_kbps.abs_diff(clamped) >= 250 {
            self.target_bitrate_kbps = clamped;
            if let Some(aux) = &mut self.aux_444_lane {
                let eff_444 = (clamped.saturating_mul(3) / 2).clamp(600, 100_000);
                aux.reconfigure(codec, (eff_444 * 2 / 5).max(250));
            }
            // Software encoders compare their own bitrate with the new target at the next encode
            // and rebuild only once it has drifted far enough (`sw_bitrate_drifted`).
            self.apply_hw_bitrate();
        }
    }

    /// Starts or stops refining a picture that stopped moving: hardware encoders then get the
    /// bits of a whole [`SETTLE_INTERVAL`] per frame. Software encoders keep their bitrate, as
    /// changing it means a new encoder and a keyframe.
    pub fn set_settling_boost(&mut self, enabled: bool) {
        self.settling = enabled;
        self.apply_hw_bitrate();
    }

    /// The bitrate to give a hardware encoder that should average `kbps`.
    #[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
    fn hw_kbps(&self, kbps: u32) -> u32 {
        if !self.settling {
            return kbps;
        }
        let frames = f64::from(self.target_fps) * SETTLE_INTERVAL.as_secs_f64();
        ((f64::from(kbps) * frames.max(1.0)) as u32).min(100_000)
    }

    /// Passes the current bitrate and frame rate to a running 4:2:0 hardware encoder. The 4:4:4
    /// paths split the bitrate over their planes and set it with every frame instead.
    fn apply_hw_bitrate(&mut self) {
        if self.chroma == ChromaSubsampling::Yuv444 {
            return;
        }
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let kbps = self.hw_kbps(self.target_bitrate_kbps);
        match &mut self.inner {
            #[cfg(target_os = "windows")]
            Some(ActiveEncoder::MftHw(hw)) => hw.set_bitrate(kbps),
            #[cfg(target_os = "macos")]
            Some(ActiveEncoder::MacVt(vt)) => {
                let _ = vt.set_bitrate_and_fps(kbps, self.target_fps);
            }
            _ => {}
        }
    }

    /// Encodes a full RGBA8 desktop frame using the encoder's configured chroma subsampling.
    pub fn encode_rgba(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        self.encode_rgba_with_chroma(rgba, width, height, self.chroma, force_keyframe)
    }

    /// Encodes a high-clarity static idle refresh keyframe at temporarily doubled bitrate budget.
    pub fn encode_rgba_quality_boost(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
        chroma: ChromaSubsampling,
    ) -> Result<EncodedVideoPacket, String> {
        let orig = self.target_bitrate_kbps;
        let boosted = orig.saturating_mul(2).clamp(1_000, 100_000);
        self.reconfigure_with_chroma(self.codec, chroma, boosted);
        let res = self.encode_rgba_with_chroma(rgba, width, height, chroma, true);
        self.reconfigure_with_chroma(self.codec, chroma, orig);
        res
    }

    /// Encodes a full RGBA8 desktop frame into a real compressed bitstream (`Yuv420` or `Yuv444`).
    pub fn encode_rgba_with_chroma(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
        chroma: ChromaSubsampling,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        // A re-enabled hardware encoder starts a fresh stream, so it must open with a keyframe.
        let force_keyframe = self
            .hw_gate
            .refresh(&mut self.hw_disabled, std::time::Instant::now())
            || force_keyframe;
        if width == 0 || height == 0 {
            return Err("video frame dimensions must be nonzero".to_owned());
        }
        if self.chroma != chroma {
            self.chroma = chroma;
            self.inner = None;
            self.aux_444_lane = None;
        }

        if chroma == ChromaSubsampling::Yuv444 {
            return self.encode_yuv444_pixels::<false>(rgba, width, height, force_keyframe);
        }

        match self.codec {
            CodecFormat::H265 => self.encode_h265(rgba, width, height, force_keyframe),
            CodecFormat::H264 => self.encode_h264(rgba, width, height, force_keyframe),
            CodecFormat::Av1 => self.encode_av1(rgba, width, height, force_keyframe),
            CodecFormat::Vp9 => {
                let i420 = rgba_to_i420(rgba, width, height)?;
                self.encode_vp9_i420(&i420, width, height, force_keyframe)
            }
            CodecFormat::TileLz4 => Err(
                "TileLz4 uses TileDeltaEncoder instead of bitstream UnifiedVideoEncoder".to_owned(),
            ),
        }
    }

    /// Encodes a packed `BGRX8`/`BGRA8` desktop capture buffer directly (single-pass AVX2 `BGRX -> NV12/I420`),
    /// eliminating the `BGRX -> RGBA` full-frame pass on Windows CPU fallback paths.
    pub fn encode_bgrx(
        &mut self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        self.encode_bgrx_with_chroma(bgrx, width, height, self.chroma, force_keyframe)
    }

    pub fn encode_bgrx_with_chroma(
        &mut self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        chroma: ChromaSubsampling,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        // A re-enabled hardware encoder starts a fresh stream, so it must open with a keyframe.
        let force_keyframe = self
            .hw_gate
            .refresh(&mut self.hw_disabled, std::time::Instant::now())
            || force_keyframe;
        if width == 0 || height == 0 {
            return Err("video frame dimensions must be nonzero".to_owned());
        }
        if self.chroma != chroma {
            self.chroma = chroma;
            self.inner = None;
            self.aux_444_lane = None;
        }
        if chroma == ChromaSubsampling::Yuv444 {
            return self.encode_yuv444_pixels::<true>(bgrx, width, height, force_keyframe);
        }
        match self.codec {
            CodecFormat::H265 => self.encode_h265_bgrx(bgrx, width, height, force_keyframe),
            CodecFormat::H264 => self.encode_h264_bgrx(bgrx, width, height, force_keyframe),
            CodecFormat::Av1 => self.encode_av1_bgrx(bgrx, width, height, force_keyframe),
            CodecFormat::Vp9 => {
                #[cfg(target_os = "macos")]
                if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
                    let coded_w = width.div_ceil(16) * 16;
                    let coded_h = height.div_ceil(16) * 16;
                    let need_init = match &self.inner {
                        Some(ActiveEncoder::MacVt(vt)) => {
                            vt.codec != CodecFormat::H264
                                || vt.coded_w != coded_w
                                || vt.coded_h != coded_h
                                || vt.bitrate_kbps != self.target_bitrate_kbps
                                || vt.fps != self.target_fps
                        }
                        _ => true,
                    };
                    let init_ok = if need_init {
                        self.hw_verified = false;
                        match crate::mac_vt::MacVtEncoder::try_new(
                            CodecFormat::H264,
                            coded_w,
                            coded_h,
                            self.target_bitrate_kbps,
                            self.target_fps,
                        ) {
                            Ok(vt) => {
                                self.inner = Some(ActiveEncoder::MacVt(vt));
                                true
                            }
                            Err(e) => {
                                tracing::debug!(
                                    "VideoToolbox H.264 BGRX encoder unavailable, falling back to OpenH264: {e}"
                                );
                                self.hw_gate.fail(
                                    &mut self.hw_disabled,
                                    self.hw_verified,
                                    std::time::Instant::now(),
                                );
                                self.inner = None;
                                false
                            }
                        }
                    } else {
                        true
                    };
                    if init_ok && let Some(ActiveEncoder::MacVt(vt)) = &mut self.inner {
                        match vt.encode_bgrx(bgrx, width, height, force_keyframe) {
                            Ok((bitstream, keyframe)) => {
                                self.hw_verified = true;
                                return Ok(EncodedVideoPacket {
                                    codec: CodecFormat::H264,
                                    width,
                                    height,
                                    keyframe,
                                    bitstream,
                                });
                            }
                            Err(e) => {
                                tracing::debug!(
                                    "VideoToolbox H.264 BGRX encode failed, falling back to OpenH264: {e}"
                                );
                                self.hw_gate.fail(
                                    &mut self.hw_disabled,
                                    self.hw_verified,
                                    std::time::Instant::now(),
                                );
                                self.inner = None;
                            }
                        }
                    }
                }

                let i420 = bgrx_to_i420(bgrx, width, height)?;
                self.encode_vp9_i420(&i420, width, height, force_keyframe)
            }
            CodecFormat::TileLz4 => Err(
                "TileLz4 uses TileDeltaEncoder instead of bitstream UnifiedVideoEncoder".to_owned(),
            ),
        }
    }

    /// Zero-copy Windows D3D11 VRAM path: encodes a GPU-resident `DXGI_FORMAT_NV12` texture directly
    /// via `IMFDXGIDeviceManager` + `MFCreateDXGISurfaceBuffer` without touching CPU RAM.
    #[cfg(target_os = "windows")]
    pub(crate) fn encode_d3d11_nv12(
        &mut self,
        d3d_device: &windows::Win32::Graphics::Direct3D11::ID3D11Device,
        adapter_luid: Option<i64>,
        nv12_tex: &windows::Win32::Graphics::Direct3D11::ID3D11Texture2D,
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        use windows::core::Interface as _;
        if width == 0 || height == 0 || width > 4096 || height > 4096 {
            return Err(format!(
                "unsupported D3D11 zero-copy dimensions {width}x{height}"
            ));
        }
        let force_keyframe = self
            .hw_gate
            .refresh(&mut self.hw_disabled, std::time::Instant::now())
            || force_keyframe;
        if !self.can_attempt_d3d11_zero_copy(ChromaSubsampling::Yuv420) {
            return Err("hardware D3D11 zero-copy disabled on encoder".to_owned());
        }
        if self.chroma != ChromaSubsampling::Yuv420 {
            self.chroma = ChromaSubsampling::Yuv420;
            self.inner = None;
        }
        let codec = self.codec;
        let coded_w = width.div_ceil(16) * 16;
        let coded_h = height.div_ceil(16) * 16;
        let dev_key = d3d_device.as_raw() as usize;

        let need_init = match &self.inner {
            Some(ActiveEncoder::MftHw(hw)) => {
                hw.codec != codec
                    || hw.coded_w != coded_w
                    || hw.coded_h != coded_h
                    || hw.d3d11_device_key() != dev_key
            }
            _ => true,
        };
        if need_init {
            self.hw_verified = false;
            match crate::win_mft::MftHardwareEncoder::try_new_with_d3d11_and_fps(
                codec,
                coded_w,
                coded_h,
                self.target_bitrate_kbps,
                self.target_fps,
                d3d_device.clone(),
                adapter_luid,
            ) {
                Ok(hw) => {
                    self.inner = Some(ActiveEncoder::MftHw(hw));
                }
                Err(e) => {
                    // Latch D3D11 zero-copy off (e.g. hybrid Optimus iGPU capture + dGPU NVENC AV1)
                    // so subsequent frames keep the dGPU's CPU-NV12 MftHardwareEncoder alive!
                    self.d3d11_zero_copy_disabled = true;
                    return Err(e);
                }
            }
        }

        let Some(ActiveEncoder::MftHw(hw)) = &self.inner else {
            return Err("D3D11 MFT hardware encoder not initialized".to_owned());
        };
        let (bitstream, keyframe) = match hw.encode_d3d11_nv12(nv12_tex, force_keyframe) {
            Ok(v) => v,
            Err(e) => {
                // Reset inner and latch D3D11 zero-copy off so caller's immediate BGRX->NV12 fallback succeeds
                self.d3d11_zero_copy_disabled = true;
                self.inner = None;
                return Err(e);
            }
        };

        if !self.hw_verified {
            let stream_valid = match codec {
                CodecFormat::Av1 => {
                    !bitstream.is_empty() && (!keyframe || is_av1_obu_keyframe(&bitstream))
                }
                CodecFormat::H265 => {
                    let mut probe_dec = UnifiedVideoDecoder::new();
                    probe_dec
                        .decode_native(codec, width, height, keyframe, &bitstream)
                        .is_ok()
                }
                _ => !bitstream.is_empty(),
            };
            if !stream_valid {
                self.hw_gate.fail(
                    &mut self.hw_disabled,
                    self.hw_verified,
                    std::time::Instant::now(),
                );
                self.d3d11_zero_copy_disabled = true;
                self.inner = None;
                return Err(format!(
                    "D3D11 MFT {codec:?} stream failed bitstream verification"
                ));
            }
        }
        if !self.hw_verified {
            tracing::info!(
                codec = ?codec,
                width,
                height,
                "D3D11 VRAM zero-copy hardware encoder active"
            );
        }
        self.hw_verified = true;
        Ok(EncodedVideoPacket {
            codec,
            width,
            height,
            keyframe,
            bitstream,
        })
    }

    fn encode_yuv444_pixels<const BGRX: bool>(
        &mut self,
        pixels: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        if self.codec == CodecFormat::TileLz4 {
            return Err("TileLz4 uses TileDeltaEncoder instead of UnifiedVideoEncoder".to_owned());
        }
        let eff_kbps = (self.target_bitrate_kbps.saturating_mul(3) / 2).clamp(600, 100_000);
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let hw_kbps = self.hw_kbps(eff_kbps);
        let orig_eh = height.div_ceil(2) * 2;
        let stacked_w = width.div_ceil(2) * 2;
        let stacked_h = orig_eh.saturating_mul(3);
        // Both tri-planar luma dims are only read by the Windows and macOS hardware paths below.
        #[cfg_attr(
            not(any(target_os = "windows", target_os = "macos")),
            allow(unused_variables)
        )]
        let tri_cw = stacked_w.div_ceil(16) * 16;
        #[cfg_attr(
            not(any(target_os = "windows", target_os = "macos")),
            allow(unused_variables)
        )]
        let tri_ch = stacked_h.div_ceil(16) * 16;

        // 1. Single-Surface GPU Hardware `OD44` Fast Path (100% wire-compatible with v0.2.5+ & Web):
        //    - H.264 hardware supports up to 4096x4096 (`<= 1360p` displays, including 1080p `1920x3248`).
        //    - H.265 & AV1 hardware MFTs support up to 8192x8192 (covering 2K `2560x4320` & 4K `3840x6480`!).
        #[cfg(target_os = "windows")]
        if self.prefer_hardware
            && !self.hw_disabled
            && matches!(
                self.codec,
                CodecFormat::H264 | CodecFormat::H265 | CodecFormat::Av1
            )
        {
            let max_hw_dim = if self.codec == CodecFormat::H264 {
                4096
            } else {
                8192
            };
            if tri_cw <= max_hw_dim && tri_ch <= max_hw_dim {
                let codec = self.codec;
                let need_init = match &self.inner {
                    Some(ActiveEncoder::MftHw(hw)) => {
                        hw.codec != codec
                            || hw.coded_w != tri_cw
                            || hw.coded_h != tri_ch
                            || hw.is_d3d11_zero_copy()
                    }
                    _ => true,
                };
                let init_ok = if need_init {
                    self.hw_verified = false;
                    match new_mft_encoder(codec, tri_cw, tri_ch, hw_kbps, self.target_fps) {
                        Ok(hw) => {
                            self.inner = Some(ActiveEncoder::MftHw(hw));
                            true
                        }
                        Err(e) => {
                            tracing::debug!(
                                ?codec,
                                tri_cw,
                                tri_ch,
                                "MFT tri-luma OD44 encoder init unavailable ({e}); trying dual-1x OD42 / software"
                            );
                            if tri_ch <= 4096 {
                                self.hw_gate.fail(
                                    &mut self.hw_disabled,
                                    self.hw_verified,
                                    std::time::Instant::now(),
                                );
                            }
                            self.inner = None;
                            false
                        }
                    }
                } else {
                    if let Some(ActiveEncoder::MftHw(hw)) = &mut self.inner {
                        hw.set_bitrate(hw_kbps);
                    }
                    true
                };

                if init_ok && let Some(ActiveEncoder::MftHw(hw)) = &self.inner {
                    let hw_res = if BGRX {
                        hw.encode_tri_nv12_bgrx(pixels, width, height, force_keyframe)
                    } else {
                        hw.encode_tri_nv12_rgba(pixels, width, height, force_keyframe)
                    };
                    match hw_res {
                        Ok((inner_bs, keyframe)) if !inner_bs.is_empty() => {
                            self.hw_verified = true;
                            let mut framed = Vec::with_capacity(8 + inner_bs.len());
                            framed.extend_from_slice(OD44_MAGIC);
                            framed.extend_from_slice(&orig_eh.to_be_bytes());
                            framed.extend_from_slice(&inner_bs);
                            return Ok(EncodedVideoPacket {
                                codec,
                                width,
                                height,
                                keyframe,
                                bitstream: framed,
                            });
                        }
                        _ => {
                            if tri_ch <= 4096 {
                                self.hw_gate.fail(
                                    &mut self.hw_disabled,
                                    self.hw_verified,
                                    std::time::Instant::now(),
                                );
                            }
                            self.inner = None;
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        if self.prefer_hardware
            && !self.hw_disabled
            && matches!(self.codec, CodecFormat::H264 | CodecFormat::H265)
        {
            let max_hw_dim = if self.codec == CodecFormat::H264 {
                4096
            } else {
                8192
            };
            if tri_cw <= max_hw_dim && tri_ch <= max_hw_dim {
                let codec = self.codec;
                let need_init = match &self.inner {
                    Some(ActiveEncoder::MacVt(vt)) => {
                        vt.codec != codec || vt.coded_w != tri_cw || vt.coded_h != tri_ch
                    }
                    _ => true,
                };
                let init_ok = if need_init {
                    self.hw_verified = false;
                    match crate::mac_vt::MacVtEncoder::try_new(
                        codec,
                        tri_cw,
                        tri_ch,
                        hw_kbps,
                        self.target_fps,
                    ) {
                        Ok(vt) => {
                            self.inner = Some(ActiveEncoder::MacVt(vt));
                            true
                        }
                        Err(_) => {
                            if tri_ch <= 4096 {
                                self.hw_gate.fail(
                                    &mut self.hw_disabled,
                                    self.hw_verified,
                                    std::time::Instant::now(),
                                );
                            }
                            self.inner = None;
                            false
                        }
                    }
                } else {
                    if let Some(ActiveEncoder::MacVt(vt)) = &mut self.inner {
                        let _ = vt.set_bitrate_and_fps(hw_kbps, self.target_fps);
                    }
                    true
                };
                if init_ok && let Some(ActiveEncoder::MacVt(vt)) = &mut self.inner {
                    let vt_res = if BGRX {
                        vt.encode_tri_nv12_bgrx(pixels, width, height, force_keyframe)
                    } else {
                        vt.encode_tri_nv12_rgba(pixels, width, height, force_keyframe)
                    };
                    if let Ok((inner_bs, keyframe)) = vt_res
                        && !inner_bs.is_empty()
                    {
                        self.hw_verified = true;
                        let mut framed = Vec::with_capacity(8 + inner_bs.len());
                        framed.extend_from_slice(OD44_MAGIC);
                        framed.extend_from_slice(&orig_eh.to_be_bytes());
                        framed.extend_from_slice(&inner_bs);
                        return Ok(EncodedVideoPacket {
                            codec,
                            width,
                            height,
                            keyframe,
                            bitstream: framed,
                        });
                    }
                }
            }
        }

        // 2. Native 1x AV1 Profile 1 (`ChromaSampling::Cs444`) Software Fast Path (`rav1e` -> `rav1d`):
        //    Encodes 1x Superblock grid (`3.0x` samples instead of `4.5x` stacked samples) in ~1/3 the time!
        if self.codec == CodecFormat::Av1 {
            let ew = width.div_ceil(2) * 2;
            let eh = height.div_ceil(2) * 2;
            if ew >= 16 && eh >= 16 {
                if u64::from(width) * u64::from(height) > MAX_SOFTWARE_AV1_PIXELS {
                    // Above 1920x1200 without 8K AV1 hardware: try dual-1x hardware AV1 (`OD42`) first!
                    if self.prefer_hardware
                        && !self.hw_disabled
                        && width <= 4096
                        && height <= 4096
                        && let Ok(pkt) = self.encode_polyphase_od42_hw::<BGRX>(
                            pixels,
                            width,
                            height,
                            eff_kbps,
                            force_keyframe,
                        )
                    {
                        return Ok(pkt);
                    }
                    return Err(format!(
                        "no hardware AV1 encoder available; software AV1 4:4:4 too slow for {width}x{height}"
                    ));
                }
                let need_init = !matches!(
                    &self.inner,
                    Some(ActiveEncoder::Av1(st))
                        if st.coded_w == ew
                            && st.coded_h == eh
                            && st.chroma_sampling == ChromaSampling::Cs444
                            && !sw_bitrate_drifted(st.bitrate_kbps, eff_kbps, AV1_REBUILD_FACTOR_X10)
                );
                if need_init {
                    let st = Av1EncoderState::new_with_chroma(
                        ew,
                        eh,
                        eff_kbps,
                        self.target_fps,
                        ChromaSampling::Cs444,
                    )?;
                    self.inner = Some(ActiveEncoder::Av1(Box::new(st)));
                }
                let Some(ActiveEncoder::Av1(st)) = &mut self.inner else {
                    unreachable!();
                };
                let (bitstream, keyframe) =
                    st.encode_pixels_444::<BGRX>(pixels, width, height, force_keyframe)?;
                return Ok(EncodedVideoPacket {
                    codec: CodecFormat::Av1,
                    width,
                    height,
                    keyframe,
                    bitstream,
                });
            }
        }

        // 3. Dual-1x (`W x H`) Polyphase `OD42` Fast Path for 2K/4K H.264 & 4K-capped H.265 drivers
        //    (and software OpenH264 whenever `3 * orig_eh` exceeds OpenH264's `3840x2160` limit!).
        if matches!(self.codec, CodecFormat::H264 | CodecFormat::H265) {
            if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
                match self.encode_polyphase_od42_hw::<BGRX>(
                    pixels,
                    width,
                    height,
                    eff_kbps,
                    force_keyframe,
                ) {
                    Ok(pkt) => return Ok(pkt),
                    Err(e) => {
                        tracing::debug!(
                            "OD42 hardware encoder unavailable, falling back to software: {e}"
                        );
                        // Otherwise every frame looks for one again.
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                    }
                }
            }
            if self.codec == CodecFormat::H264 && (stacked_h > 3840 || stacked_w > 2160) {
                return self.encode_polyphase_od42_sw_h264::<BGRX>(
                    pixels,
                    width,
                    height,
                    eff_kbps,
                    force_keyframe,
                );
            }
        }

        // 4. Universal Software `OD44` Fallback (VP9, small <256px test frames, <=720p software H.264)
        let i444 = if BGRX {
            bgrx_to_i444(pixels, width, height)?
        } else {
            rgba_to_i444(pixels, width, height)?
        };
        let stacked = i444_to_stacked_i420(&i444);

        let inner_pkt = match self.codec {
            CodecFormat::H264 => {
                self.encode_h264_i420_sw(&stacked, stacked.width, stacked.height, force_keyframe)?
            }
            CodecFormat::Av1 => {
                self.encode_av1_i420(&stacked, stacked.width, stacked.height, force_keyframe)?
            }
            CodecFormat::Vp9 => {
                self.encode_vp9_i420(&stacked, stacked.width, stacked.height, force_keyframe)?
            }
            CodecFormat::H265 => {
                if u64::from(stacked.width) * u64::from(stacked.height) > MAX_SOFTWARE_HEVC_PIXELS {
                    return Err(format!(
                        "no hardware HEVC encoder available; software H.265 4:4:4 too slow for {width}x{height}"
                    ));
                }
                let mut gray_rgba = vec![255u8; stacked.y.len() * 4];
                for (&s, px) in stacked
                    .y
                    .iter()
                    .zip(gray_rgba.as_chunks_mut::<4>().0.iter_mut())
                {
                    let g = (((i32::from(s) - 16) * 255 + 112) / 224).clamp(0, 255) as u8;
                    px[0] = g;
                    px[1] = g;
                    px[2] = g;
                    px[3] = 255;
                }
                self.encode_h265(&gray_rgba, stacked.width, stacked.height, force_keyframe)?
            }
            CodecFormat::TileLz4 => unreachable!(),
        };

        let mut framed = Vec::with_capacity(8 + inner_pkt.bitstream.len());
        framed.extend_from_slice(OD44_MAGIC);
        framed.extend_from_slice(&i444.height.to_be_bytes());
        framed.extend_from_slice(&inner_pkt.bitstream);

        Ok(EncodedVideoPacket {
            codec: self.codec,
            width,
            height,
            keyframe: inner_pkt.keyframe,
            bitstream: framed,
        })
    }

    #[allow(unused_variables)]
    fn encode_polyphase_od42_hw<const BGRX: bool>(
        &mut self,
        pixels: &[u8],
        width: u32,
        height: u32,
        eff_kbps: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        let codec = self.codec;
        let eff_kbps = self.hw_kbps(eff_kbps);
        let kbps_a = (eff_kbps * 3 / 5).max(350);
        let kbps_b = (eff_kbps * 2 / 5).max(250);

        #[cfg(target_os = "windows")]
        {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;

            let need_init_a = !matches!(
                &self.inner,
                Some(ActiveEncoder::MftHw(hw))
                    if hw.codec == codec
                        && hw.coded_w == coded_w
                        && hw.coded_h == coded_h
                        && !hw.is_d3d11_zero_copy()
            );
            if need_init_a {
                let hw_a = new_mft_encoder(codec, coded_w, coded_h, kbps_a, self.target_fps)?;
                self.inner = Some(ActiveEncoder::MftHw(hw_a));
            } else if let Some(ActiveEncoder::MftHw(hw_a)) = &mut self.inner {
                hw_a.set_bitrate(kbps_a);
            }

            if self.aux_444_lane.as_ref().is_none_or(|l| l.codec != codec) {
                self.aux_444_lane = Some(Box::new(
                    UnifiedVideoEncoder::new(codec, kbps_b)
                        .with_hardware_preference(true)
                        .with_target_fps(self.target_fps),
                ));
            }
            let aux = self.aux_444_lane.as_mut().unwrap();
            let need_init_b = !matches!(
                &aux.inner,
                Some(ActiveEncoder::MftHw(hw))
                    if hw.codec == codec
                        && hw.coded_w == coded_w
                        && hw.coded_h == coded_h
                        && !hw.is_d3d11_zero_copy()
            );
            if need_init_b {
                let hw_b = new_mft_encoder(codec, coded_w, coded_h, kbps_b, self.target_fps)?;
                aux.inner = Some(ActiveEncoder::MftHw(hw_b));
            } else if let Some(ActiveEncoder::MftHw(hw_b)) = &mut aux.inner {
                hw_b.set_bitrate(kbps_b);
            }

            let (Some(ActiveEncoder::MftHw(hw_a)), Some(ActiveEncoder::MftHw(hw_b))) =
                (&self.inner, &aux.inner)
            else {
                return Err("OD42 MFT hardware lanes unavailable".to_owned());
            };

            let mut buf_a = hw_a.take_pooled_nv12();
            let mut buf_b = hw_b.take_pooled_nv12();
            let conv_res = if BGRX {
                bgrx_to_polyphase_nv12_pair_into(pixels, width, height, 16, &mut buf_a, &mut buf_b)
            } else {
                rgba_to_polyphase_nv12_pair_into(pixels, width, height, 16, &mut buf_a, &mut buf_b)
            };
            let (nw, nh) = match conv_res {
                Ok(v) => v,
                Err(e) => {
                    hw_a.return_pooled_nv12(buf_a);
                    hw_b.return_pooled_nv12(buf_b);
                    return Err(e);
                }
            };

            // Dispatch BOTH 1x frames concurrently across the two MFT GPU worker threads!
            let need_kf = force_keyframe || need_init_a || need_init_b;
            let rx_a = hw_a.begin_encode_nv12(buf_a, nw, nh, need_kf)?;
            let rx_b = hw_b.begin_encode_nv12(buf_b, nw, nh, need_kf)?;
            let (res_a, ret_a) = rx_a
                .recv()
                .map_err(|_| "OD42 MFT lane A dropped reply".to_owned())?;
            let (res_b, ret_b) = rx_b
                .recv()
                .map_err(|_| "OD42 MFT lane B dropped reply".to_owned())?;
            hw_a.return_pooled_nv12(ret_a);
            hw_b.return_pooled_nv12(ret_b);

            let (bs_a, kf_a) = res_a?;
            let (bs_b, kf_b) = res_b?;
            self.hw_verified = true;
            aux.hw_verified = true;

            let mut framed = Vec::with_capacity(8 + bs_a.len() + bs_b.len());
            framed.extend_from_slice(OD42_MAGIC);
            framed.extend_from_slice(&(bs_a.len() as u32).to_be_bytes());
            framed.extend_from_slice(&bs_a);
            framed.extend_from_slice(&bs_b);
            Ok(EncodedVideoPacket {
                codec,
                width,
                height,
                keyframe: kf_a && kf_b,
                bitstream: framed,
            })
        }

        #[cfg(target_os = "macos")]
        {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init_a = !matches!(
                &self.inner,
                Some(ActiveEncoder::MacVt(vt))
                    if vt.codec == codec && vt.coded_w == coded_w && vt.coded_h == coded_h
            );
            if need_init_a {
                let vt_a = crate::mac_vt::MacVtEncoder::try_new(
                    codec,
                    coded_w,
                    coded_h,
                    kbps_a,
                    self.target_fps,
                )?;
                self.inner = Some(ActiveEncoder::MacVt(vt_a));
            } else if let Some(ActiveEncoder::MacVt(vt_a)) = &mut self.inner {
                let _ = vt_a.set_bitrate_and_fps(kbps_a, self.target_fps);
            }

            if self.aux_444_lane.as_ref().is_none_or(|l| l.codec != codec) {
                self.aux_444_lane = Some(Box::new(
                    UnifiedVideoEncoder::new(codec, kbps_b)
                        .with_hardware_preference(true)
                        .with_target_fps(self.target_fps),
                ));
            }
            let aux = self.aux_444_lane.as_mut().unwrap();
            let need_init_b = !matches!(
                &aux.inner,
                Some(ActiveEncoder::MacVt(vt))
                    if vt.codec == codec && vt.coded_w == coded_w && vt.coded_h == coded_h
            );
            if need_init_b {
                let vt_b = crate::mac_vt::MacVtEncoder::try_new(
                    codec,
                    coded_w,
                    coded_h,
                    kbps_b,
                    self.target_fps,
                )?;
                aux.inner = Some(ActiveEncoder::MacVt(vt_b));
            } else if let Some(ActiveEncoder::MacVt(vt_b)) = &mut aux.inner {
                let _ = vt_b.set_bitrate_and_fps(kbps_b, self.target_fps);
            }

            if BGRX {
                bgrx_to_polyphase_nv12_pair_into(
                    pixels,
                    width,
                    height,
                    16,
                    &mut self.polyphase_nv12_a,
                    &mut self.polyphase_nv12_b,
                )?;
            } else {
                rgba_to_polyphase_nv12_pair_into(
                    pixels,
                    width,
                    height,
                    16,
                    &mut self.polyphase_nv12_a,
                    &mut self.polyphase_nv12_b,
                )?;
            }
            let need_kf = force_keyframe || need_init_a || need_init_b;
            let (Some(ActiveEncoder::MacVt(vt_a)), Some(ActiveEncoder::MacVt(vt_b))) =
                (&mut self.inner, &mut aux.inner)
            else {
                return Err("OD42 VideoToolbox lanes unavailable".to_owned());
            };
            let (bs_a, kf_a) = vt_a.encode_raw_nv12(&self.polyphase_nv12_a, need_kf)?;
            let (bs_b, kf_b) = vt_b.encode_raw_nv12(&self.polyphase_nv12_b, need_kf)?;
            self.hw_verified = true;
            aux.hw_verified = true;

            let mut framed = Vec::with_capacity(8 + bs_a.len() + bs_b.len());
            framed.extend_from_slice(OD42_MAGIC);
            framed.extend_from_slice(&(bs_a.len() as u32).to_be_bytes());
            framed.extend_from_slice(&bs_a);
            framed.extend_from_slice(&bs_b);
            Ok(EncodedVideoPacket {
                codec,
                width,
                height,
                keyframe: kf_a && kf_b,
                bitstream: framed,
            })
        }

        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            Err("no platform hardware MFT/VideoToolbox encoder".to_owned())
        }
    }

    fn encode_polyphase_od42_sw_h264<const BGRX: bool>(
        &mut self,
        pixels: &[u8],
        width: u32,
        height: u32,
        eff_kbps: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        // Software OpenH264 supports up to 3840x2160 (`align = 2`), enabling full 4K 4:4:4 even on CPU-only VMs!
        let (pw, ph) = if BGRX {
            bgrx_to_polyphase_nv12_pair_into(
                pixels,
                width,
                height,
                2,
                &mut self.polyphase_nv12_a,
                &mut self.polyphase_nv12_b,
            )?
        } else {
            rgba_to_polyphase_nv12_pair_into(
                pixels,
                width,
                height,
                2,
                &mut self.polyphase_nv12_a,
                &mut self.polyphase_nv12_b,
            )?
        };
        let i420_a = nv12_to_i420(&self.polyphase_nv12_a, pw as usize, pw, ph, pw, ph)?;
        let i420_b = nv12_to_i420(&self.polyphase_nv12_b, pw as usize, pw, ph, pw, ph)?;

        let kbps_b = (eff_kbps * 2 / 5).max(250);
        if self
            .aux_444_lane
            .as_ref()
            .is_none_or(|l| l.codec != CodecFormat::H264)
        {
            let mut lane = UnifiedVideoEncoder::new(CodecFormat::H264, kbps_b)
                .with_hardware_preference(false)
                .with_target_fps(self.target_fps);
            lane.chroma = ChromaSubsampling::Yuv420;
            self.aux_444_lane = Some(Box::new(lane));
        }
        let pkt_a = self.encode_h264_i420_sw(&i420_a, width, height, force_keyframe)?;
        let aux = self.aux_444_lane.as_mut().unwrap();
        let pkt_b =
            aux.encode_h264_i420_sw(&i420_b, width, height, force_keyframe || pkt_a.keyframe)?;

        let mut framed = Vec::with_capacity(8 + pkt_a.bitstream.len() + pkt_b.bitstream.len());
        framed.extend_from_slice(OD42_MAGIC);
        framed.extend_from_slice(&(pkt_a.bitstream.len() as u32).to_be_bytes());
        framed.extend_from_slice(&pkt_a.bitstream);
        framed.extend_from_slice(&pkt_b.bitstream);
        Ok(EncodedVideoPacket {
            codec: CodecFormat::H264,
            width,
            height,
            keyframe: pkt_a.keyframe && pkt_b.keyframe,
            bitstream: framed,
        })
    }

    #[allow(unused_variables)]
    fn encode_h265(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MftHw(hw)) => {
                    hw.codec != CodecFormat::H265
                        || hw.coded_w != coded_w
                        || hw.coded_h != coded_h
                        || hw.is_d3d11_zero_copy()
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match crate::win_mft::MftHardwareEncoder::try_new(
                    CodecFormat::H265,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                ) {
                    Ok(hw) => {
                        self.inner = Some(ActiveEncoder::MftHw(hw));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "MFT H.265 hardware encoder unavailable, falling back to software HEVC: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };

            if init_ok && let Some(ActiveEncoder::MftHw(hw)) = &self.inner {
                match hw.encode_rgba(rgba, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        let compat_ok = if !self.hw_verified {
                            let mut probe_dec =
                                UnifiedVideoDecoder::new().with_hardware_preference(false);
                            probe_dec
                                .decode_native(
                                    CodecFormat::H265,
                                    width,
                                    height,
                                    keyframe,
                                    &bitstream,
                                )
                                .is_ok()
                        } else {
                            true
                        };
                        if compat_ok {
                            self.hw_verified = true;
                            return Ok(EncodedVideoPacket {
                                codec: CodecFormat::H265,
                                width,
                                height,
                                keyframe,
                                bitstream,
                            });
                        }
                        tracing::debug!(
                            "MFT H.265 hardware stream incompatible with universal decoder; falling back"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                    Err(e) => {
                        tracing::debug!("MFT H.265 hardware encode fallback to software HEVC: {e}");
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MacVt(vt)) => {
                    vt.codec != CodecFormat::H265
                        || vt.coded_w != coded_w
                        || vt.coded_h != coded_h
                        || vt.fps != self.target_fps
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match crate::mac_vt::MacVtEncoder::try_new(
                    CodecFormat::H265,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                    self.target_fps,
                ) {
                    Ok(vt) => {
                        self.inner = Some(ActiveEncoder::MacVt(vt));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.265 encoder unavailable, falling back to software HEVC: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };
            if init_ok && let Some(ActiveEncoder::MacVt(vt)) = &mut self.inner {
                match vt.encode_rgba(rgba, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        if !self.hw_verified {
                            tracing::info!(
                                width,
                                height,
                                "VideoToolbox H.265 hardware encoder active"
                            );
                        }
                        self.hw_verified = true;
                        return Ok(EncodedVideoPacket {
                            codec: CodecFormat::H265,
                            width,
                            height,
                            keyframe,
                            bitstream,
                        });
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.265 encode failed, falling back to software HEVC: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        // Software HEVC (zvidlib) measures 1-18s per 1080p frame: unusable for live remote desktop.
        // Refuse it above thumbnail sizes so hosts switch to H.264 instead of stalling the session.
        if u64::from(width) * u64::from(height) > MAX_SOFTWARE_HEVC_PIXELS {
            return Err(format!(
                "no hardware HEVC encoder available; software H.265 too slow for {width}x{height}"
            ));
        }
        let (pw, ph, padded) = pad_rgba_to_multiple(rgba, width, height, 16);
        let need_init = !matches!(
            &self.inner,
            Some(ActiveEncoder::H265(w))
                if w.coded_w == pw
                    && w.coded_h == ph
                    && !sw_bitrate_drifted(
                        w.bitrate_kbps,
                        self.target_bitrate_kbps,
                        SW_REBUILD_FACTOR_X10,
                    )
        );
        if need_init {
            let worker = HevcWorkerEncoder::new(pw, ph, self.target_bitrate_kbps)?;
            self.inner = Some(ActiveEncoder::H265(worker));
        }
        let Some(ActiveEncoder::H265(worker)) = &self.inner else {
            unreachable!();
        };
        let (bitstream, keyframe) = worker.encode(padded)?;
        Ok(EncodedVideoPacket {
            codec: CodecFormat::H265,
            width,
            height,
            keyframe,
            bitstream,
        })
    }

    #[allow(unused_variables)]
    fn encode_h265_bgrx(
        &mut self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MftHw(hw)) => {
                    hw.codec != CodecFormat::H265
                        || hw.coded_w != coded_w
                        || hw.coded_h != coded_h
                        || hw.is_d3d11_zero_copy()
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match crate::win_mft::MftHardwareEncoder::try_new(
                    CodecFormat::H265,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                ) {
                    Ok(hw) => {
                        self.inner = Some(ActiveEncoder::MftHw(hw));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "MFT H.265 hardware encoder unavailable, falling back to software HEVC: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };

            if init_ok && let Some(ActiveEncoder::MftHw(hw)) = &self.inner {
                match hw.encode_bgrx(bgrx, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        let compat_ok = if !self.hw_verified {
                            let mut probe_dec =
                                UnifiedVideoDecoder::new().with_hardware_preference(false);
                            probe_dec
                                .decode_native(
                                    CodecFormat::H265,
                                    width,
                                    height,
                                    keyframe,
                                    &bitstream,
                                )
                                .is_ok()
                        } else {
                            true
                        };
                        if compat_ok {
                            self.hw_verified = true;
                            return Ok(EncodedVideoPacket {
                                codec: CodecFormat::H265,
                                width,
                                height,
                                keyframe,
                                bitstream,
                            });
                        }
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                    Err(e) => {
                        tracing::debug!("MFT H.265 BGRX encode fallback to software HEVC: {e}");
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MacVt(vt)) => {
                    vt.codec != CodecFormat::H265
                        || vt.coded_w != coded_w
                        || vt.coded_h != coded_h
                        || vt.fps != self.target_fps
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match crate::mac_vt::MacVtEncoder::try_new(
                    CodecFormat::H265,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                    self.target_fps,
                ) {
                    Ok(vt) => {
                        self.inner = Some(ActiveEncoder::MacVt(vt));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.265 BGRX encoder unavailable, falling back to software HEVC: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };
            if init_ok && let Some(ActiveEncoder::MacVt(vt)) = &mut self.inner {
                match vt.encode_bgrx(bgrx, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        self.hw_verified = true;
                        return Ok(EncodedVideoPacket {
                            codec: CodecFormat::H265,
                            width,
                            height,
                            keyframe,
                            bitstream,
                        });
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.265 BGRX encode failed, falling back to software HEVC: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        if u64::from(width) * u64::from(height) > MAX_SOFTWARE_HEVC_PIXELS {
            return Err(format!(
                "no hardware HEVC encoder available; software H.265 too slow for {width}x{height}"
            ));
        }
        let mut rgba = Vec::with_capacity(bgrx.len());
        bgrx_to_rgba_into(bgrx, &mut rgba);
        self.encode_h265(&rgba, width, height, force_keyframe)
    }

    fn encode_h264(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MftHw(hw)) => {
                    hw.codec != CodecFormat::H264
                        || hw.coded_w != coded_w
                        || hw.coded_h != coded_h
                        || hw.is_d3d11_zero_copy()
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match new_mft_encoder(
                    CodecFormat::H264,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                    60,
                ) {
                    Ok(hw) => {
                        self.inner = Some(ActiveEncoder::MftHw(hw));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "MFT H.264 hardware encoder unavailable, falling back to OpenH264: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };

            if init_ok && let Some(ActiveEncoder::MftHw(hw)) = &self.inner {
                match hw.encode_rgba(rgba, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        // NVENC/QuickSync often emit Main/High even when Baseline was requested.
                        // OpenH264 cannot decode that, but the desktop decoder uses Media Foundation
                        // and a decode failure already walks the client codec ladder. Dropping
                        // hardware here forced a software 4K encode (hundreds of ms, and the delay
                        // was then read as congestion).
                        if !self.hw_verified {
                            tracing::info!(
                                width,
                                height,
                                gpu = hw.is_hardware(),
                                "H.264 Media Foundation encoder active"
                            );
                        }
                        self.hw_verified = true;
                        return Ok(EncodedVideoPacket {
                            codec: CodecFormat::H264,
                            width,
                            height,
                            keyframe,
                            bitstream,
                        });
                    }
                    Err(e) => {
                        tracing::info!("MFT H.264 hardware encode fallback to OpenH264: {e}");
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MacVt(vt)) => {
                    vt.codec != CodecFormat::H264
                        || vt.coded_w != coded_w
                        || vt.coded_h != coded_h
                        || vt.fps != self.target_fps
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match crate::mac_vt::MacVtEncoder::try_new(
                    CodecFormat::H264,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                    self.target_fps,
                ) {
                    Ok(vt) => {
                        self.inner = Some(ActiveEncoder::MacVt(vt));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.264 encoder unavailable, falling back to OpenH264: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };
            if init_ok && let Some(ActiveEncoder::MacVt(vt)) = &mut self.inner {
                match vt.encode_rgba(rgba, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        if !self.hw_verified {
                            tracing::info!(
                                width,
                                height,
                                "VideoToolbox H.264 hardware encoder active"
                            );
                        }
                        self.hw_verified = true;
                        return Ok(EncodedVideoPacket {
                            codec: CodecFormat::H264,
                            width,
                            height,
                            keyframe,
                            bitstream,
                        });
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.264 encode failed, falling back to OpenH264: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        let i420 = rgba_to_i420(rgba, width, height)?;
        self.encode_h264_i420_sw(&i420, width, height, force_keyframe)
    }

    fn encode_h264_bgrx(
        &mut self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MftHw(hw)) => {
                    hw.codec != CodecFormat::H264
                        || hw.coded_w != coded_w
                        || hw.coded_h != coded_h
                        || hw.is_d3d11_zero_copy()
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match new_mft_encoder(
                    CodecFormat::H264,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                    60,
                ) {
                    Ok(hw) => {
                        self.inner = Some(ActiveEncoder::MftHw(hw));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "MFT H.264 hardware encoder unavailable, falling back to OpenH264: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };

            if init_ok && let Some(ActiveEncoder::MftHw(hw)) = &self.inner {
                match hw.encode_bgrx(bgrx, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        if !self.hw_verified {
                            tracing::info!(
                                width,
                                height,
                                gpu = hw.is_hardware(),
                                "H.264 Media Foundation encoder active (single-pass BGRX->NV12)"
                            );
                        }
                        self.hw_verified = true;
                        return Ok(EncodedVideoPacket {
                            codec: CodecFormat::H264,
                            width,
                            height,
                            keyframe,
                            bitstream,
                        });
                    }
                    Err(e) => {
                        tracing::info!("MFT H.264 BGRX hardware encode fallback to OpenH264: {e}");
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MacVt(vt)) => {
                    vt.codec != CodecFormat::H264
                        || vt.coded_w != coded_w
                        || vt.coded_h != coded_h
                        || vt.fps != self.target_fps
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match crate::mac_vt::MacVtEncoder::try_new(
                    CodecFormat::H264,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                    self.target_fps,
                ) {
                    Ok(vt) => {
                        self.inner = Some(ActiveEncoder::MacVt(vt));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.264 BGRX encoder unavailable, falling back to OpenH264: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };
            if init_ok && let Some(ActiveEncoder::MacVt(vt)) = &mut self.inner {
                match vt.encode_bgrx(bgrx, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        self.hw_verified = true;
                        return Ok(EncodedVideoPacket {
                            codec: CodecFormat::H264,
                            width,
                            height,
                            keyframe,
                            bitstream,
                        });
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.264 BGRX encode failed, falling back to OpenH264: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        let i420 = bgrx_to_i420(bgrx, width, height)?;
        self.encode_h264_i420_sw(&i420, width, height, force_keyframe)
    }

    fn encode_h264_i420_sw(
        &mut self,
        i420: &I420Frame,
        out_width: u32,
        out_height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        let eff_kbps = if self.chroma == ChromaSubsampling::Yuv444 {
            self.target_bitrate_kbps
                .saturating_mul(2)
                .clamp(500, 100_000)
        } else {
            self.target_bitrate_kbps
        };
        let need_init = !matches!(
            &self.inner,
            Some(ActiveEncoder::H264 {
                coded_w,
                coded_h,
                bitrate_kbps,
                ..
            }) if *coded_w == i420.width
                && *coded_h == i420.height
                && !sw_bitrate_drifted(*bitrate_kbps, eff_kbps, SW_REBUILD_FACTOR_X10)
        );
        if need_init {
            let bps = eff_kbps.saturating_mul(1000);
            let cfg = OpenH264EncoderConfig::new()
                // The camera mode, as the screen mode runs on one thread and searches several
                // times longer: 94 ms against 9 ms for a 1080p frame of scrolling text.
                .usage_type(UsageType::CameraVideoRealTime)
                // Reads scrolling text as a new scene every second or so and sends a keyframe.
                .scene_change_detect(false)
                .max_slice_len(OPENH264_SLICE_BYTES)
                .qp(QpRange::new(OPENH264_MIN_QP, OPENH264_MAX_QP))
                .rate_control_mode(RateControlMode::Bitrate)
                .bitrate(BitRate::from_bps(bps))
                .max_frame_rate(OpenH264FrameRate::from_hz(
                    self.target_fps.clamp(15, 144) as f32
                ))
                .complexity(Complexity::Low)
                .num_threads(0)
                .adaptive_quantization(false)
                .background_detection(false)
                .debug(false)
                .skip_frames(false)
                // No keyframes on a timer: each one costs a burst of bits and a blurry frame in
                // the middle of motion. The viewer asks for one when it loses a frame.
                .intra_frame_period(IntraFramePeriod::from_num_frames(0));
            let encoder = OpenH264Encoder::with_api_config(OpenH264API::from_source(), cfg)
                .map_err(|e| format!("openh264 encoder init: {e}"))?;
            self.inner = Some(ActiveEncoder::H264 {
                encoder: Box::new(encoder),
                coded_w: i420.width,
                coded_h: i420.height,
                bitrate_kbps: eff_kbps,
            });
        }
        let Some(ActiveEncoder::H264 { encoder, .. }) = &mut self.inner else {
            unreachable!();
        };
        if force_keyframe {
            encoder.force_intra_frame();
        }
        let yuv = YUVSlices::new(
            (&i420.y, &i420.u, &i420.v),
            (i420.width as usize, i420.height as usize),
            (i420.y_stride, i420.u_stride, i420.v_stride),
        );
        let bs = encoder
            .encode(&yuv)
            .map_err(|e| format!("openh264 encode: {e}"))?;
        let keyframe = matches!(
            bs.frame_type(),
            OpenH264FrameType::IDR | OpenH264FrameType::I
        );
        let bitstream = bs.to_vec();
        if bitstream.is_empty() {
            return Err("openh264 emitted empty bitstream".to_owned());
        }
        Ok(EncodedVideoPacket {
            codec: CodecFormat::H264,
            width: out_width,
            height: out_height,
            keyframe,
            bitstream,
        })
    }

    fn encode_av1(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MftHw(hw)) => {
                    hw.codec != CodecFormat::Av1
                        || hw.coded_w != coded_w
                        || hw.coded_h != coded_h
                        || hw.is_d3d11_zero_copy()
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match crate::win_mft::MftHardwareEncoder::try_new_with_fps(
                    CodecFormat::Av1,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                    self.target_fps,
                ) {
                    Ok(hw) => {
                        self.inner = Some(ActiveEncoder::MftHw(hw));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "MFT AV1 hardware encoder unavailable, falling back to rav1e: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };

            if init_ok && let Some(ActiveEncoder::MftHw(hw)) = &self.inner {
                match hw.encode_rgba(rgba, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        let compat_ok =
                            !bitstream.is_empty() && (!keyframe || is_av1_obu_keyframe(&bitstream));
                        if compat_ok {
                            if !self.hw_verified {
                                tracing::info!(width, height, "AV1 hardware encoder active");
                            }
                            self.hw_verified = true;
                            return Ok(EncodedVideoPacket {
                                codec: CodecFormat::Av1,
                                width,
                                height,
                                keyframe,
                                bitstream,
                            });
                        }
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                    Err(e) => {
                        tracing::debug!("MFT AV1 hardware encode fallback to rav1e: {e}");
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        self.encode_av1_pixels_sw::<false>(rgba, width, height, force_keyframe)
    }

    fn encode_av1_bgrx(
        &mut self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_disabled && width <= 4096 && height <= 4096 {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = match &self.inner {
                Some(ActiveEncoder::MftHw(hw)) => {
                    hw.codec != CodecFormat::Av1
                        || hw.coded_w != coded_w
                        || hw.coded_h != coded_h
                        || hw.is_d3d11_zero_copy()
                }
                _ => true,
            };
            let init_ok = if need_init {
                self.hw_verified = false;
                match crate::win_mft::MftHardwareEncoder::try_new_with_fps(
                    CodecFormat::Av1,
                    coded_w,
                    coded_h,
                    self.target_bitrate_kbps,
                    self.target_fps,
                ) {
                    Ok(hw) => {
                        self.inner = Some(ActiveEncoder::MftHw(hw));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "MFT AV1 hardware encoder unavailable, falling back to rav1e: {e}"
                        );
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };

            if init_ok && let Some(ActiveEncoder::MftHw(hw)) = &self.inner {
                match hw.encode_bgrx(bgrx, width, height, force_keyframe) {
                    Ok((bitstream, keyframe)) => {
                        let compat_ok =
                            !bitstream.is_empty() && (!keyframe || is_av1_obu_keyframe(&bitstream));
                        if compat_ok {
                            if !self.hw_verified {
                                tracing::info!(
                                    width,
                                    height,
                                    "AV1 hardware encoder active (single-pass BGRX->NV12)"
                                );
                            }
                            self.hw_verified = true;
                            return Ok(EncodedVideoPacket {
                                codec: CodecFormat::Av1,
                                width,
                                height,
                                keyframe,
                                bitstream,
                            });
                        }
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                    Err(e) => {
                        tracing::debug!("MFT AV1 BGRX hardware encode fallback to rav1e: {e}");
                        self.hw_gate.fail(
                            &mut self.hw_disabled,
                            self.hw_verified,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        self.encode_av1_pixels_sw::<true>(bgrx, width, height, force_keyframe)
    }

    fn encode_av1_pixels_sw<const BGRX: bool>(
        &mut self,
        pixels: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        if u64::from(width) * u64::from(height) > MAX_SOFTWARE_AV1_PIXELS {
            return Err(format!(
                "no hardware AV1 encoder available; software AV1 too slow for {width}x{height}"
            ));
        }
        let ew = width.div_ceil(2) * 2;
        let eh = height.div_ceil(2) * 2;
        // `rav1e` requires `coded_w >= 16` and `coded_h >= 16`.
        if ew < 16 || eh < 16 {
            let i420 = if BGRX {
                bgrx_to_i420(pixels, width, height)?
            } else {
                rgba_to_i420(pixels, width, height)?
            };
            return self.encode_av1_i420(&i420, width, height, force_keyframe);
        }
        let need_init = !matches!(
            &self.inner,
            Some(ActiveEncoder::Av1(st))
                if st.coded_w == ew
                    && st.coded_h == eh
                    && st.chroma_sampling == ChromaSampling::Cs420
                    && !sw_bitrate_drifted(
                        st.bitrate_kbps,
                        self.target_bitrate_kbps,
                        AV1_REBUILD_FACTOR_X10,
                    )
        );
        if need_init {
            let st = Av1EncoderState::new(ew, eh, self.target_bitrate_kbps, self.target_fps)?;
            self.inner = Some(ActiveEncoder::Av1(Box::new(st)));
        }
        let Some(ActiveEncoder::Av1(st)) = &mut self.inner else {
            unreachable!();
        };
        let (bitstream, keyframe) =
            st.encode_pixels::<BGRX>(pixels, width, height, force_keyframe)?;
        Ok(EncodedVideoPacket {
            codec: CodecFormat::Av1,
            width,
            height,
            keyframe,
            bitstream,
        })
    }

    fn encode_av1_i420(
        &mut self,
        i420: &I420Frame,
        out_width: u32,
        out_height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        let need_init = !matches!(
            &self.inner,
            Some(ActiveEncoder::Av1(st))
                if st.coded_w == i420.width
                    && st.coded_h == i420.height
                    && !sw_bitrate_drifted(
                        st.bitrate_kbps,
                        self.target_bitrate_kbps,
                        AV1_REBUILD_FACTOR_X10,
                    )
                    && st.chroma_sampling == ChromaSampling::Cs420
        );
        if need_init {
            let st = Av1EncoderState::new(
                i420.width,
                i420.height,
                self.target_bitrate_kbps,
                self.target_fps,
            )?;
            self.inner = Some(ActiveEncoder::Av1(Box::new(st)));
        }
        let Some(ActiveEncoder::Av1(st)) = &mut self.inner else {
            unreachable!();
        };
        let (bitstream, keyframe) = st.encode_i420(
            &i420.y,
            i420.y_stride,
            &i420.u,
            i420.u_stride,
            &i420.v,
            i420.v_stride,
            force_keyframe,
        )?;
        Ok(EncodedVideoPacket {
            codec: CodecFormat::Av1,
            width: out_width,
            height: out_height,
            keyframe,
            bitstream,
        })
    }

    fn encode_vp9_i420(
        &mut self,
        i420: &I420Frame,
        out_width: u32,
        out_height: u32,
        force_keyframe: bool,
    ) -> Result<EncodedVideoPacket, String> {
        let need_reinit = match &self.inner {
            Some(ActiveEncoder::Vp9 {
                coded_w,
                coded_h,
                bitrate_kbps,
                has_emitted,
                ..
            }) => {
                *coded_w != i420.width
                    || *coded_h != i420.height
                    || sw_bitrate_drifted(
                        *bitrate_kbps,
                        self.target_bitrate_kbps,
                        SW_REBUILD_FACTOR_X10,
                    )
                    || (force_keyframe && *has_emitted)
            }
            _ => true,
        };
        if need_reinit {
            let mut enc = Vp9Encoder::default();
            let cfg = Vp9EncoderConfig {
                qindex: Some(if self.chroma == ChromaSubsampling::Yuv444 {
                    56
                } else {
                    88
                }),
                crf: None,
                q: None,
                bitrate_bps: Some(f64::from(self.target_bitrate_kbps) * 1000.0),
                fps: Some(30.0),
                lag: Some(0),
                arnr_strength: Some(0.0),
                dispatch_budget_ms: None,
                two_pass: false,
                speed: Some(6),
                // 0 = no keyframes on a timer; the viewer requests one after a loss.
                keyframe_interval: Some(0),
                chain: Some(true),
                lag_motion_thresh: None,
                arf_qscale: None,
            };
            enc.configure(&cfg)
                .map_err(|e| format!("vp9 configure: {e:?}"))?;
            self.inner = Some(ActiveEncoder::Vp9 {
                encoder: Box::new(enc),
                coded_w: i420.width,
                coded_h: i420.height,
                bitrate_kbps: self.target_bitrate_kbps,
                has_emitted: false,
            });
        }
        let Some(ActiveEncoder::Vp9 {
            encoder,
            has_emitted,
            ..
        }) = &mut self.inner
        else {
            unreachable!();
        };

        encoder
            .push_frame(
                [&i420.y, &i420.u, &i420.v],
                [i420.y_stride, i420.u_stride, i420.v_stride],
                i420.width,
                i420.height,
            )
            .map_err(|e| format!("vp9 push_frame: {e:?}"))?;

        let pkt = encoder
            .next_packet()
            .map_err(|e| format!("vp9 next_packet: {e:?}"))?;
        *has_emitted = true;

        Ok(EncodedVideoPacket {
            codec: CodecFormat::Vp9,
            width: out_width,
            height: out_height,
            keyframe: pkt.keyframe,
            bitstream: pkt.data,
        })
    }
}

// ---------------------------------------------------------------------------
// Unified Multi-Codec Video Decoder (H.265 / H.264 / AV1 / VP9)
// ---------------------------------------------------------------------------

/// Multi-threaded low-latency AV1 software decoder powered by `rav1d` (VideoLAN `dav1d` in Rust),
/// outputting planar `I420` directly to `wgpu` with `max_frame_delay = 1` (zero frame-buffering latency).
struct Rav1dSoftwareDecoder {
    ctx: Option<rav1d::include::dav1d::dav1d::Dav1dContext>,
}

// SAFETY: `Dav1dContext` (`RawArc<Rav1dContext>`) is thread-safe and accessed exclusively via `&mut self`.
unsafe impl Send for Rav1dSoftwareDecoder {}

impl Rav1dSoftwareDecoder {
    fn new() -> Result<Self, String> {
        use rav1d::include::dav1d::dav1d::{Dav1dContext, Dav1dSettings};
        use rav1d::src::lib::{dav1d_default_settings, dav1d_open};
        use std::ptr::NonNull;

        let mut settings = std::mem::MaybeUninit::<Dav1dSettings>::zeroed();
        // SAFETY: `settings` points to writable stack storage for `Dav1dSettings`.
        let mut settings = unsafe {
            dav1d_default_settings(NonNull::new_unchecked(settings.as_mut_ptr()));
            settings.assume_init()
        };
        settings.n_threads = 0;
        settings.max_frame_delay = 1;
        settings.apply_grain = 0;

        let mut ctx: Option<Dav1dContext> = None;
        // SAFETY: `ctx` and `settings` are valid stack pointers for `dav1d_open`.
        let res = unsafe {
            dav1d_open(
                Some(NonNull::from(&mut ctx)),
                Some(NonNull::from(&settings)),
            )
        };
        if res.0 != 0 || ctx.is_none() {
            return Err(format!("rav1d_open failed ({})", res.0));
        }
        Ok(Self { ctx })
    }

    fn decode_native_output(
        &mut self,
        bitstream: &[u8],
        dst_w: u32,
        dst_h: u32,
    ) -> Result<DecodedVideoOutput, String> {
        use rav1d::include::dav1d::data::Dav1dData;
        use rav1d::include::dav1d::picture::Dav1dPicture;
        use rav1d::src::lib::{
            dav1d_data_create, dav1d_data_unref, dav1d_get_picture, dav1d_picture_unref,
            dav1d_send_data,
        };
        use std::ptr::NonNull;

        let mut data = Dav1dData::default();
        let dst_ptr = unsafe { dav1d_data_create(Some(NonNull::from(&mut data)), bitstream.len()) };
        if dst_ptr.is_null() {
            return Err("rav1d_data_create out of memory".to_owned());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bitstream.as_ptr(), dst_ptr, bitstream.len());
        }

        let mut latest_pic: Option<Dav1dPicture> = None;
        let mut send_attempts = 0u8;
        while data.sz > 0 {
            let send_res = unsafe { dav1d_send_data(self.ctx, Some(NonNull::from(&mut data))) };
            if send_res.0 == 0 {
                break;
            }
            send_attempts = send_attempts.saturating_add(1);
            let mut pic = Dav1dPicture::default();
            let pic_res = unsafe { dav1d_get_picture(self.ctx, Some(NonNull::from(&mut pic))) };
            if pic_res.0 == 0 {
                if let Some(mut prev) = latest_pic.replace(pic) {
                    unsafe { dav1d_picture_unref(Some(NonNull::from(&mut prev))) };
                }
            } else if send_attempts >= 2 {
                unsafe { dav1d_data_unref(Some(NonNull::from(&mut data))) };
                if let Some(mut prev) = latest_pic.take() {
                    unsafe { dav1d_picture_unref(Some(NonNull::from(&mut prev))) };
                }
                return Err(format!("rav1d_send_data failed ({})", send_res.0));
            }
        }

        loop {
            let mut pic = Dav1dPicture::default();
            let pic_res = unsafe { dav1d_get_picture(self.ctx, Some(NonNull::from(&mut pic))) };
            if pic_res.0 == 0 {
                if let Some(mut prev) = latest_pic.replace(pic) {
                    unsafe { dav1d_picture_unref(Some(NonNull::from(&mut prev))) };
                }
            } else {
                break;
            }
        }

        let mut pic = latest_pic.ok_or_else(|| "rav1d decoded no visible picture".to_owned())?;
        let out = if pic.p.bpc == 8 && pic.p.layout == 3 {
            unsafe { extract_rav1d_picture_i444(&pic, dst_w, dst_h) }.map(|frame| {
                DecodedVideoOutput::I444 {
                    display_width: dst_w,
                    display_height: dst_h,
                    frame,
                }
            })
        } else {
            unsafe { extract_rav1d_picture_i420(&pic, dst_w, dst_h) }.map(|frame| {
                DecodedVideoOutput::I420 {
                    display_width: dst_w,
                    display_height: dst_h,
                    frame,
                }
            })
        };
        unsafe { dav1d_picture_unref(Some(NonNull::from(&mut pic))) };
        out
    }
}

unsafe fn extract_rav1d_picture_i444(
    pic: &rav1d::include::dav1d::picture::Dav1dPicture,
    dst_w: u32,
    dst_h: u32,
) -> Result<I444Frame, String> {
    let src_w = pic.p.w.max(0) as u32;
    let src_h = pic.p.h.max(0) as u32;
    if src_w == 0 || src_h == 0 {
        return Err("rav1d returned zero-dimension I444 picture".to_owned());
    }
    let (Some(y_nn), Some(u_nn), Some(v_nn)) = (pic.data[0], pic.data[1], pic.data[2]) else {
        return Err("rav1d I444 picture missing plane pointer".to_owned());
    };
    let y_base = y_nn.as_ptr().cast::<u8>();
    let u_base = u_nn.as_ptr().cast::<u8>();
    let v_base = v_nn.as_ptr().cast::<u8>();
    let y_stride = pic.stride[0];
    let uv_stride = pic.stride[1];
    let ew = (dst_w.min(src_w).max(2)).div_ceil(2) * 2;
    let eh = (dst_h.min(src_h).max(2)).div_ceil(2) * 2;
    let w = ew as usize;
    let h = eh as usize;
    let mut y_out = Vec::with_capacity(w * h);
    let mut u_out = Vec::with_capacity(w * h);
    let mut v_out = Vec::with_capacity(w * h);
    for r in 0..h {
        let yp = unsafe { y_base.offset((r as isize) * y_stride) };
        let up = unsafe { u_base.offset((r as isize) * uv_stride) };
        let vp = unsafe { v_base.offset((r as isize) * uv_stride) };
        y_out.extend_from_slice(unsafe { std::slice::from_raw_parts(yp, w) });
        u_out.extend_from_slice(unsafe { std::slice::from_raw_parts(up, w) });
        v_out.extend_from_slice(unsafe { std::slice::from_raw_parts(vp, w) });
    }
    Ok(I444Frame {
        width: ew,
        height: eh,
        y: y_out,
        u: u_out,
        v: v_out,
        stride: w,
    })
}

impl Drop for Rav1dSoftwareDecoder {
    fn drop(&mut self) {
        if self.ctx.is_some() {
            // SAFETY: Closes `Dav1dContext` once and joins internal tile worker threads.
            unsafe {
                rav1d::src::lib::dav1d_close(Some(std::ptr::NonNull::from(&mut self.ctx)));
            }
        }
    }
}

unsafe fn extract_rav1d_picture_i420(
    pic: &rav1d::include::dav1d::picture::Dav1dPicture,
    dst_w: u32,
    dst_h: u32,
) -> Result<I420Frame, String> {
    let src_w = pic.p.w.max(0) as u32;
    let src_h = pic.p.h.max(0) as u32;
    if src_w == 0 || src_h == 0 {
        return Err("rav1d returned zero-dimension picture".to_owned());
    }
    let bpc = pic.p.bpc;
    let layout = pic.p.layout; // 0=I400, 1=I420, 2=I422, 3=I444
    let y_base = pic.data[0]
        .ok_or_else(|| "rav1d picture missing Y plane".to_owned())?
        .as_ptr()
        .cast::<u8>();
    let y_stride = pic.stride[0];
    let uv_stride = pic.stride[1];

    let ew = (dst_w.min(src_w).max(2)).div_ceil(2) * 2;
    let eh = (dst_h.min(src_h).max(2)).div_ceil(2) * 2;
    let w = ew as usize;
    let h = eh as usize;
    let cw = w / 2;
    let ch = h / 2;

    if bpc == 8 {
        let mut y_out = Vec::with_capacity(w * h);
        for r in 0..h {
            let row_ptr = unsafe { y_base.offset((r as isize) * y_stride) };
            let row_slice = unsafe { std::slice::from_raw_parts(row_ptr, w) };
            y_out.extend_from_slice(row_slice);
        }

        let (u_out, v_out) = if layout == 1
            && let (Some(u_nn), Some(v_nn)) = (pic.data[1], pic.data[2])
        {
            let u_base = u_nn.as_ptr().cast::<u8>();
            let v_base = v_nn.as_ptr().cast::<u8>();
            let mut u_buf = Vec::with_capacity(cw * ch);
            let mut v_buf = Vec::with_capacity(cw * ch);
            for r in 0..ch {
                let u_ptr = unsafe { u_base.offset((r as isize) * uv_stride) };
                let v_ptr = unsafe { v_base.offset((r as isize) * uv_stride) };
                u_buf.extend_from_slice(unsafe { std::slice::from_raw_parts(u_ptr, cw) });
                v_buf.extend_from_slice(unsafe { std::slice::from_raw_parts(v_ptr, cw) });
            }
            (u_buf, v_buf)
        } else if layout == 2
            && let (Some(u_nn), Some(v_nn)) = (pic.data[1], pic.data[2])
        {
            let u_base = u_nn.as_ptr().cast::<u8>();
            let v_base = v_nn.as_ptr().cast::<u8>();
            let mut u_buf = Vec::with_capacity(cw * ch);
            let mut v_buf = Vec::with_capacity(cw * ch);
            for r in 0..ch {
                let u_ptr = unsafe { u_base.offset(((r * 2) as isize) * uv_stride) };
                let v_ptr = unsafe { v_base.offset(((r * 2) as isize) * uv_stride) };
                u_buf.extend_from_slice(unsafe { std::slice::from_raw_parts(u_ptr, cw) });
                v_buf.extend_from_slice(unsafe { std::slice::from_raw_parts(v_ptr, cw) });
            }
            (u_buf, v_buf)
        } else if layout == 3
            && let (Some(u_nn), Some(v_nn)) = (pic.data[1], pic.data[2])
        {
            let u_base = u_nn.as_ptr().cast::<u8>();
            let v_base = v_nn.as_ptr().cast::<u8>();
            let mut u_buf = Vec::with_capacity(cw * ch);
            let mut v_buf = Vec::with_capacity(cw * ch);
            for r in 0..ch {
                let u_row = unsafe {
                    std::slice::from_raw_parts(u_base.offset(((r * 2) as isize) * uv_stride), w)
                };
                let v_row = unsafe {
                    std::slice::from_raw_parts(v_base.offset(((r * 2) as isize) * uv_stride), w)
                };
                for c in 0..cw {
                    u_buf.push(u_row[c * 2]);
                    v_buf.push(v_row[c * 2]);
                }
            }
            (u_buf, v_buf)
        } else {
            (vec![128u8; cw * ch], vec![128u8; cw * ch])
        };

        return Ok(I420Frame {
            width: ew,
            height: eh,
            y: y_out,
            u: u_out,
            v: v_out,
            y_stride: w,
            u_stride: cw,
            v_stride: cw,
        });
    }

    // 10-bit / 12-bit high-bitdepth fallback: right-shift to 8-bit planar I420.
    let shift = (bpc - 8).clamp(2, 4) as u32;
    let mut y_out = Vec::with_capacity(w * h);
    for r in 0..h {
        let row_ptr = unsafe { y_base.offset((r as isize) * y_stride).cast::<u16>() };
        let row_slice = unsafe { std::slice::from_raw_parts(row_ptr, w) };
        for &px in row_slice {
            y_out.push((px >> shift) as u8);
        }
    }
    let (u_out, v_out) = if layout == 1
        && let (Some(u_nn), Some(v_nn)) = (pic.data[1], pic.data[2])
    {
        let u_base = u_nn.as_ptr().cast::<u8>();
        let v_base = v_nn.as_ptr().cast::<u8>();
        let mut u_buf = Vec::with_capacity(cw * ch);
        let mut v_buf = Vec::with_capacity(cw * ch);
        for r in 0..ch {
            let u_row = unsafe {
                std::slice::from_raw_parts(
                    u_base.offset((r as isize) * uv_stride).cast::<u16>(),
                    cw,
                )
            };
            let v_row = unsafe {
                std::slice::from_raw_parts(
                    v_base.offset((r as isize) * uv_stride).cast::<u16>(),
                    cw,
                )
            };
            for c in 0..cw {
                u_buf.push((u_row[c] >> shift) as u8);
                v_buf.push((v_row[c] >> shift) as u8);
            }
        }
        (u_buf, v_buf)
    } else {
        (vec![128u8; cw * ch], vec![128u8; cw * ch])
    };

    Ok(I420Frame {
        width: ew,
        height: eh,
        y: y_out,
        u: u_out,
        v: v_out,
        y_stride: w,
        u_stride: cw,
        v_stride: cw,
    })
}

enum ActiveDecoder {
    #[cfg(target_os = "windows")]
    MftHw(crate::win_mft::MftHardwareDecoder),
    #[cfg(target_os = "macos")]
    MacVt(crate::mac_vt::MacVtDecoder),
    H265 {
        decoder: Box<dyn ZVideoDecoder>,
        coded_w: u32,
        coded_h: u32,
        hvcc: Vec<u8>,
        frame_idx: u64,
    },
    H264(OpenH264Decoder),
    Av1(Rav1dSoftwareDecoder),
    Vp9 {
        decoder: Box<Vp9Decoder>,
        pts: i64,
    },
}

/// Real multi-codec video decoder supporting H.265, H.264, AV1, and VP9,
/// with Windows Media Foundation GPU hardware decode + true `YUV444` (`I444`) output.
pub struct UnifiedVideoDecoder {
    prefer_hardware: bool,
    #[allow(dead_code)]
    hw_h264_disabled: bool,
    #[allow(dead_code)]
    hw_h265_disabled: bool,
    #[allow(dead_code)]
    hw_av1_disabled: bool,
    /// Back-off state per codec; a disabled path is retried only on a keyframe.
    hw_gates: [HwGate; 3],
    cached_h264_sps: Vec<u8>,
    cached_h264_pps: Vec<u8>,
    cached_h264_dims: (u32, u32),
    #[allow(dead_code)]
    cached_hevc_hvcc: Vec<u8>,
    #[allow(dead_code)]
    cached_hevc_param_annexb: Vec<u8>,
    #[allow(dead_code)]
    cached_hevc_dims: (u32, u32),
    cached_av1_seq_obu: Vec<u8>,
    cached_av1_dims: (u32, u32),
    inner: Option<ActiveDecoder>,
    aux_444_dec: Option<Box<UnifiedVideoDecoder>>,
}

impl Default for UnifiedVideoDecoder {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn scan_h264_annexb_nalus(data: &[u8]) -> Vec<&[u8]> {
    let mut nalus = Vec::new();
    let len = data.len();
    let mut cur_start: Option<usize> = None;
    let mut i = 0;
    while i + 3 <= len {
        let sc_len = if i + 4 <= len
            && data[i] == 0
            && data[i + 1] == 0
            && data[i + 2] == 0
            && data[i + 3] == 1
        {
            4
        } else if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            3
        } else {
            0
        };
        if sc_len > 0 {
            if let Some(s) = cur_start
                && i > s
            {
                nalus.push(&data[s..i]);
            }
            i += sc_len;
            cur_start = Some(i);
        } else {
            i += 1;
        }
    }
    if let Some(s) = cur_start
        && s < len
    {
        nalus.push(&data[s..len]);
    }
    nalus
}

/// Caches H.264 `SPS` (`NAL 7`) and `PPS` (`NAL 8`) from Annex-B access units and prepends them
/// whenever a keyframe / fresh-decoder access unit omits inline parameter sets (preventing
/// OpenH264 `dsNoParamSets` / `Native:16` errors on Windows GPU MFT forced IDR frames).
pub(crate) fn normalize_h264_annexb_with_param_sets(
    annexb: &[u8],
    force_param_sets: bool,
    cached_sps: &mut Vec<u8>,
    cached_pps: &mut Vec<u8>,
) -> (Vec<u8>, bool) {
    let mut has_sps = false;
    let mut has_pps = false;
    let mut has_idr = false;
    for nalu in scan_h264_annexb_nalus(annexb) {
        let Some(&hdr) = nalu.first() else {
            continue;
        };
        match hdr & 0x1F {
            7 => {
                *cached_sps = nalu.to_vec();
                has_sps = true;
            }
            8 => {
                *cached_pps = nalu.to_vec();
                has_pps = true;
            }
            5 => {
                has_idr = true;
            }
            _ => {}
        }
    }
    let is_kf = has_idr || force_param_sets;
    if is_kf && (!has_sps || !has_pps) && !cached_sps.is_empty() && !cached_pps.is_empty() {
        let mut out = Vec::with_capacity(8 + cached_sps.len() + cached_pps.len() + annexb.len());
        if !has_sps {
            out.extend_from_slice(&[0, 0, 0, 1]);
            out.extend_from_slice(cached_sps);
        }
        if !has_pps {
            out.extend_from_slice(&[0, 0, 0, 1]);
            out.extend_from_slice(cached_pps);
        }
        out.extend_from_slice(annexb);
        (out, true)
    } else {
        (annexb.to_vec(), is_kf)
    }
}

/// Unpacks OmniDesk's `ODHV` (`[b"ODHV"][hvcc_len_be][hvcC][length-prefixed NALUs]`) container
/// into standard ITU-T H.265 Annex-B (`00 00 00 01 <VPS/SPS/PPS> ... 00 00 00 01 <slice>`)
/// for hardware decoders (`Windows D3D11VA MFT`, `VideoToolbox`, `VAAPI`).
#[cfg(any(target_os = "windows", target_os = "macos"))]
fn odhv_to_annexb_hevc(
    bitstream: &[u8],
    force_param_sets: bool,
    cached_hvcc: &mut Vec<u8>,
    cached_param_annexb: &mut Vec<u8>,
) -> Result<Vec<u8>, String> {
    if bitstream.len() < 8 || &bitstream[0..4] != ODHV_MAGIC {
        return Ok(bitstream.to_vec());
    }
    let hvcc_len =
        u32::from_be_bytes([bitstream[4], bitstream[5], bitstream[6], bitstream[7]]) as usize;
    if bitstream.len() < 8 + hvcc_len {
        return Err("truncated ODHV hvcC header".to_owned());
    }
    let hvcc = &bitstream[8..8 + hvcc_len];
    let sample_bytes = &bitstream[8 + hvcc_len..];
    if hvcc.len() < 23 {
        return Err("invalid hvcC configuration record (< 23 bytes)".to_owned());
    }

    let length_size = ((hvcc[21] & 0x03) as usize) + 1;
    let hvcc_changed = hvcc != cached_hvcc.as_slice();
    if hvcc_changed || cached_param_annexb.is_empty() {
        cached_hvcc.clear();
        cached_hvcc.extend_from_slice(hvcc);
        cached_param_annexb.clear();
        let num_arrays = hvcc[22] as usize;
        let mut pos = 23usize;
        for _ in 0..num_arrays {
            if pos + 3 > hvcc.len() {
                return Err("truncated hvcC parameter array header".to_owned());
            }
            let num_nalus = u16::from_be_bytes([hvcc[pos + 1], hvcc[pos + 2]]) as usize;
            pos += 3;
            for _ in 0..num_nalus {
                if pos + 2 > hvcc.len() {
                    return Err("truncated hvcC NALU length".to_owned());
                }
                let nlen = u16::from_be_bytes([hvcc[pos], hvcc[pos + 1]]) as usize;
                pos += 2;
                if pos + nlen > hvcc.len() {
                    return Err("truncated hvcC NALU payload".to_owned());
                }
                if nlen > 0 {
                    cached_param_annexb.extend_from_slice(&[0, 0, 0, 1]);
                    cached_param_annexb.extend_from_slice(&hvcc[pos..pos + nlen]);
                }
                pos += nlen;
            }
        }
    }

    let include_params = force_param_sets || hvcc_changed;
    let extra = if include_params {
        cached_param_annexb.len()
    } else {
        0
    };
    let mut annexb = Vec::with_capacity(extra + sample_bytes.len() + 16);
    if include_params {
        annexb.extend_from_slice(cached_param_annexb);
    }

    let mut spos = 0usize;
    while spos + length_size <= sample_bytes.len() {
        let mut nlen = 0usize;
        for &b in &sample_bytes[spos..spos + length_size] {
            nlen = (nlen << 8) | usize::from(b);
        }
        spos += length_size;
        if spos + nlen > sample_bytes.len() {
            return Err("truncated ODHV sample NALU".to_owned());
        }
        if nlen > 0 {
            annexb.extend_from_slice(&[0, 0, 0, 1]);
            annexb.extend_from_slice(&sample_bytes[spos..spos + nlen]);
        }
        spos += nlen;
    }
    if annexb.is_empty() {
        return Err("ODHV sample contained no NAL units".to_owned());
    }
    Ok(annexb)
}

pub(crate) fn parse_av1_leb128(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut val = 0u64;
    for (i, &b) in bytes.iter().take(8).enumerate() {
        val |= u64::from(b & 0x7F) << (i * 7);
        if (b & 0x80) == 0 {
            if val > (u32::MAX as u64) {
                return None;
            }
            return Some((val as usize, i + 1));
        }
    }
    None
}

struct Av1BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> Av1BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn flag(&mut self) -> Option<bool> {
        let byte_idx = self.bit_pos >> 3;
        let bit_idx = 7 - (self.bit_pos & 7);
        let b = *self.data.get(byte_idx)?;
        self.bit_pos += 1;
        Some(((b >> bit_idx) & 1) != 0)
    }

    fn bits(&mut self, n: usize) -> Option<u32> {
        if n > 32 {
            return None;
        }
        let mut out = 0u32;
        for _ in 0..n {
            out = (out << 1) | u32::from(self.flag()?);
        }
        Some(out)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        if self.bit_pos.checked_add(n)? > self.data.len() * 8 {
            return None;
        }
        self.bit_pos += n;
        Some(())
    }

    fn uvlc(&mut self) -> Option<u32> {
        let mut leading_zeros = 0usize;
        while !self.flag()? {
            leading_zeros += 1;
            if leading_zeros >= 32 {
                return Some(u32::MAX);
            }
        }
        if leading_zeros == 0 {
            return Some(0);
        }
        let value = self.bits(leading_zeros)?;
        Some(value.saturating_add((1u32 << leading_zeros) - 1))
    }
}

fn parse_av1_seq_payload_dims(payload: &[u8]) -> Option<(u32, u32, bool)> {
    let mut b = Av1BitReader::new(payload);
    let seq_profile = b.bits(3)?;
    if seq_profile > 2 {
        return None;
    }
    let _still_picture = b.flag()?;
    let reduced = b.flag()?;
    if reduced {
        b.skip(5)?;
    } else {
        let mut decoder_model_info_present = false;
        let mut buffer_delay_length = 0usize;
        if b.flag()? {
            // timing_info (num_units_in_display_tick + time_scale = 64 bits)
            b.skip(64)?;
            if b.flag()? {
                let _ = b.uvlc()?;
            }
            decoder_model_info_present = b.flag()?;
            if decoder_model_info_present {
                buffer_delay_length = (b.bits(5)? as usize) + 1;
                b.skip(32 + 5 + 5)?;
            }
        }
        let initial_display_delay_present = b.flag()?;
        let op_count = (b.bits(5)? as usize) + 1;
        for _ in 0..op_count {
            b.skip(12)?;
            let level = b.bits(5)?;
            if level > 7 {
                let _ = b.flag()?;
            }
            if decoder_model_info_present && b.flag()? {
                b.skip(buffer_delay_length * 2 + 1)?;
            }
            if initial_display_delay_present && b.flag()? {
                b.skip(4)?;
            }
        }
    }
    let fw_bits = (b.bits(4)? as usize) + 1;
    let fh_bits = (b.bits(4)? as usize) + 1;
    let max_w = b.bits(fw_bits)?.checked_add(1)?;
    let max_h = b.bits(fh_bits)?.checked_add(1)?;
    Some((max_w, max_h, reduced))
}

/// Extracts `(max_frame_width, max_frame_height)` from a cached AV1 `OBU_SEQUENCE_HEADER` OBU.
fn parse_av1_seq_header_dimensions(seq_obu: &[u8]) -> Option<(u32, u32)> {
    let first = *seq_obu.first()?;
    if ((first >> 3) & 0x0F) != 1 {
        return None;
    }
    let mut pos = 1usize + usize::from((first & 0x04) != 0);
    let payload = if (first & 0x02) != 0 {
        let (sz, used) = parse_av1_leb128(seq_obu.get(pos..)?)?;
        pos += used;
        seq_obu.get(pos..pos.checked_add(sz)?)?
    } else {
        seq_obu.get(pos..)?
    };
    let (w, h, _) = parse_av1_seq_payload_dims(payload)?;
    Some((w, h))
}

/// Returns `true` if a Low-Overhead AV1 Temporal Unit contains an `OBU_SEQUENCE_HEADER` or a
/// `KEY_FRAME` (`OBU_FRAME` / `OBU_FRAME_HEADER` with `show_existing_frame == 0 && frame_type == 0`).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn is_av1_obu_keyframe(data: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut reduced = false;
    while pos < data.len() {
        let first = data[pos];
        if (first & 0x80) != 0 {
            break;
        }
        let obu_type = (first >> 3) & 0x0F;
        let has_ext = (first & 0x04) != 0;
        let has_size = (first & 0x02) != 0;
        let hdr_len = 1usize + usize::from(has_ext);
        if pos + hdr_len > data.len() {
            break;
        }
        let (payload_start, payload_len) = if has_size {
            let Some((sz, used)) = parse_av1_leb128(&data[pos + hdr_len..]) else {
                break;
            };
            let ps = pos + hdr_len + used;
            if ps.saturating_add(sz) > data.len() {
                break;
            }
            (ps, sz)
        } else {
            (pos + hdr_len, data.len() - (pos + hdr_len))
        };
        let payload = &data[payload_start..payload_start + payload_len];
        if obu_type == 1
            && let Some(&b0) = payload.first()
        {
            reduced = ((b0 >> 3) & 1) != 0;
        } else if matches!(obu_type, 3 | 6)
            && let Some(&b0) = payload.first()
            && (reduced || (b0 & 0xE0) == 0)
        {
            return true;
        }
        pos = payload_start + payload_len;
    }
    false
}

/// Caches the raw AV1 `OBU_SEQUENCE_HEADER` (`obu_type = 1`) from Low-Overhead OBU Temporal Units
/// and injects it (immediately after any leading `OBU_TEMPORAL_DELIMITER`, per AV1 Spec §7.5)
/// whenever a keyframe or newly initialized decoder needs inline sequence headers.
pub(crate) fn normalize_av1_obus_with_seq_header(
    bitstream: &[u8],
    force_seq_hdr: bool,
    cached_seq_obu: &mut Vec<u8>,
) -> (Vec<u8>, bool) {
    let mut pos = 0usize;
    let mut has_seq_hdr = false;
    let mut has_key_frame = false;
    let mut leading_td_end = 0usize;
    let mut reduced = cached_seq_obu
        .first()
        .and_then(|&first| {
            let hdr_len = 1usize + usize::from((first & 0x04) != 0);
            if (first & 0x02) != 0 {
                let (_, used) = parse_av1_leb128(cached_seq_obu.get(hdr_len..)?)?;
                cached_seq_obu.get(hdr_len + used).copied()
            } else {
                cached_seq_obu.get(hdr_len).copied()
            }
        })
        .is_some_and(|b0| ((b0 >> 3) & 1) != 0);

    while pos < bitstream.len() {
        let first = bitstream[pos];
        if (first & 0x80) != 0 {
            break;
        }
        let obu_type = (first >> 3) & 0x0F;
        let has_ext = (first & 0x04) != 0;
        let has_size = (first & 0x02) != 0;
        let hdr_len = 1usize + usize::from(has_ext);
        if pos + hdr_len > bitstream.len() {
            break;
        }
        let (payload_start, payload_len) = if has_size {
            let Some((sz, used)) = parse_av1_leb128(&bitstream[pos + hdr_len..]) else {
                break;
            };
            let ps = pos + hdr_len + used;
            if ps.saturating_add(sz) > bitstream.len() {
                break;
            }
            (ps, sz)
        } else {
            (pos + hdr_len, bitstream.len() - (pos + hdr_len))
        };
        let obu_end = payload_start + payload_len;
        let payload = &bitstream[payload_start..obu_end];

        if pos == 0 && obu_type == 2 {
            leading_td_end = obu_end;
        } else if obu_type == 1 {
            has_seq_hdr = true;
            if let Some(&b0) = payload.first() {
                reduced = ((b0 >> 3) & 1) != 0;
            }
            if has_size {
                cached_seq_obu.clear();
                cached_seq_obu.extend_from_slice(&bitstream[pos..obu_end]);
            }
        } else if matches!(obu_type, 3 | 6)
            && let Some(&b0) = payload.first()
            && (reduced || (b0 & 0xE0) == 0)
        {
            has_key_frame = true;
        }
        pos = obu_end;
    }

    let is_kf = has_key_frame || force_seq_hdr;
    if is_kf && !has_seq_hdr && !cached_seq_obu.is_empty() {
        let mut out = Vec::with_capacity(cached_seq_obu.len() + bitstream.len());
        out.extend_from_slice(&bitstream[..leading_td_end]);
        out.extend_from_slice(cached_seq_obu);
        out.extend_from_slice(&bitstream[leading_td_end..]);
        (out, true)
    } else {
        (bitstream.to_vec(), is_kf)
    }
}

/// Returns `true` if a cached AV1 `OBU_SEQUENCE_HEADER` encodes Profile 1 (`seq_profile == 1`, 4:4:4).
fn av1_seq_header_is_444(seq_obu: &[u8]) -> bool {
    let Some(&first) = seq_obu.first() else {
        return false;
    };
    if ((first >> 3) & 0x0F) != 1 {
        return false;
    }
    let mut pos = 1usize + usize::from((first & 0x04) != 0);
    if (first & 0x02) != 0 {
        let Some((_, used)) = parse_av1_leb128(seq_obu.get(pos..).unwrap_or(&[])) else {
            return false;
        };
        pos += used;
    }
    seq_obu.get(pos).is_some_and(|&b0| ((b0 >> 5) & 0x07) == 1)
}

fn decoded_output_to_nv12_frame(out: DecodedVideoOutput) -> Result<Nv12Frame, String> {
    match out {
        DecodedVideoOutput::Nv12 { frame, .. } => Ok(frame),
        DecodedVideoOutput::I420 { frame, .. } => {
            let w = frame.width as usize;
            let h = frame.height as usize;
            let cw = w / 2;
            let ch = h / 2;
            let mut data = Vec::with_capacity(w * h + w * ch);
            for r in 0..h {
                let s = r * frame.y_stride;
                data.extend_from_slice(&frame.y[s..s + w]);
            }
            for r in 0..ch {
                let su = r * frame.u_stride;
                let sv = r * frame.v_stride;
                for c in 0..cw {
                    data.push(frame.u[su + c]);
                    data.push(frame.v[sv + c]);
                }
            }
            Ok(Nv12Frame {
                width: frame.width,
                height: frame.height,
                data,
                stride: w,
            })
        }
        _ => Err("expected NV12 or I420 plane from OD42 lane decoder".to_owned()),
    }
}

impl UnifiedVideoDecoder {
    pub fn new() -> Self {
        Self {
            prefer_hardware: default_prefer_hardware_mft(),
            hw_h264_disabled: false,
            hw_h265_disabled: false,
            hw_av1_disabled: false,
            hw_gates: Default::default(),
            cached_h264_sps: Vec::new(),
            cached_h264_pps: Vec::new(),
            cached_h264_dims: (0, 0),
            cached_hevc_hvcc: Vec::new(),
            cached_hevc_param_annexb: Vec::new(),
            cached_hevc_dims: (0, 0),
            cached_av1_seq_obu: Vec::new(),
            cached_av1_dims: (0, 0),
            inner: None,
            aux_444_dec: None,
        }
    }

    pub fn with_hardware_preference(mut self, prefer_hardware: bool) -> Self {
        self.prefer_hardware = prefer_hardware;
        if let Some(aux) = &mut self.aux_444_dec {
            aux.prefer_hardware = prefer_hardware;
        }
        self
    }

    pub fn is_hardware_active(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            matches!(self.inner, Some(ActiveDecoder::MftHw(_)))
        }
        #[cfg(target_os = "macos")]
        {
            matches!(self.inner, Some(ActiveDecoder::MacVt(_)))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            false
        }
    }

    /// Returns `true` if this decoder has already observed and cached H.264 `SPS` + `PPS` parameter sets.
    pub fn has_h264_param_sets(&self) -> bool {
        !self.cached_h264_sps.is_empty() && !self.cached_h264_pps.is_empty()
    }

    /// Resets active decoder state (preserving cached H.264 SPS/PPS across mid-stream keyframe recovery).
    pub fn reset(&mut self) {
        self.inner = None;
        if let Some(aux) = &mut self.aux_444_dec {
            aux.reset();
        }
    }

    #[cfg(target_os = "windows")]
    #[allow(clippy::too_many_arguments)]
    fn try_decode_od44_tri_luma_hw(
        &mut self,
        codec: CodecFormat,
        stacked_w: u32,
        stacked_h: u32,
        orig_eh: u32,
        orig_h: u32,
        keyframe: bool,
        raw_bs: &[u8],
    ) -> Option<I444Frame> {
        if !self.prefer_hardware {
            return None;
        }
        match codec {
            CodecFormat::H264 if !self.hw_h264_disabled => {
                if self.cached_h264_dims != (0, 0)
                    && self.cached_h264_dims != (stacked_w, stacked_h)
                {
                    self.cached_h264_sps.clear();
                    self.cached_h264_pps.clear();
                }
                self.cached_h264_dims = (stacked_w, stacked_h);
                let need_fresh = keyframe || self.inner.is_none();
                let (eff_bs, _) = normalize_h264_annexb_with_param_sets(
                    raw_bs,
                    need_fresh,
                    &mut self.cached_h264_sps,
                    &mut self.cached_h264_pps,
                );
                let cw = stacked_w.div_ceil(16) * 16;
                let ch = stacked_h.div_ceil(16) * 16;
                if cw > 4096 || ch > 4096 {
                    return None;
                }
                let need_init = !matches!(
                    &self.inner,
                    Some(ActiveDecoder::MftHw(hw))
                        if hw.codec == CodecFormat::H264 && hw.coded_w == cw && hw.coded_h == ch
                );
                if need_init {
                    match crate::win_mft::MftHardwareDecoder::try_new(CodecFormat::H264, cw, ch) {
                        Ok(hw) => self.inner = Some(ActiveDecoder::MftHw(hw)),
                        Err(_) => {
                            self.hw_gates[0].fail(
                                &mut self.hw_h264_disabled,
                                false,
                                std::time::Instant::now(),
                            );
                            self.inner = None;
                            return None;
                        }
                    }
                }
                if let Some(ActiveDecoder::MftHw(hw)) = &self.inner
                    && let Ok(f) = hw.decode_tri_luma_i444(&eff_bs, stacked_w, orig_eh, orig_h)
                {
                    return Some(f);
                }
                self.inner = None;
                None
            }
            CodecFormat::H265 if !self.hw_h265_disabled => {
                if self.cached_hevc_dims != (0, 0)
                    && self.cached_hevc_dims != (stacked_w, stacked_h)
                {
                    self.cached_hevc_hvcc.clear();
                    self.cached_hevc_param_annexb.clear();
                }
                self.cached_hevc_dims = (stacked_w, stacked_h);
                let cw = stacked_w.div_ceil(16) * 16;
                let ch = stacked_h.div_ceil(16) * 16;
                let need_init = !matches!(
                    &self.inner,
                    Some(ActiveDecoder::MftHw(hw))
                        if hw.codec == CodecFormat::H265 && hw.coded_w == cw && hw.coded_h == ch
                );
                let annexb = odhv_to_annexb_hevc(
                    raw_bs,
                    keyframe || need_init,
                    &mut self.cached_hevc_hvcc,
                    &mut self.cached_hevc_param_annexb,
                )
                .ok()?;
                if need_init {
                    match crate::win_mft::MftHardwareDecoder::try_new(CodecFormat::H265, cw, ch) {
                        Ok(hw) => self.inner = Some(ActiveDecoder::MftHw(hw)),
                        Err(_) => {
                            if ch <= 4096 {
                                self.hw_gates[1].fail(
                                    &mut self.hw_h265_disabled,
                                    false,
                                    std::time::Instant::now(),
                                );
                            }
                            self.inner = None;
                            return None;
                        }
                    }
                }
                if let Some(ActiveDecoder::MftHw(hw)) = &self.inner
                    && let Ok(f) = hw.decode_tri_luma_i444(&annexb, stacked_w, orig_eh, orig_h)
                {
                    return Some(f);
                }
                self.inner = None;
                None
            }
            CodecFormat::Av1 if !self.hw_av1_disabled => {
                if self.cached_av1_dims != (0, 0) && self.cached_av1_dims != (stacked_w, stacked_h)
                {
                    self.cached_av1_seq_obu.clear();
                }
                self.cached_av1_dims = (stacked_w, stacked_h);
                let (eff_bs, _) = normalize_av1_obus_with_seq_header(
                    raw_bs,
                    keyframe || self.inner.is_none(),
                    &mut self.cached_av1_seq_obu,
                );
                if av1_seq_header_is_444(&self.cached_av1_seq_obu) {
                    return None;
                }
                let (seq_w, seq_h) = parse_av1_seq_header_dimensions(&self.cached_av1_seq_obu)
                    .unwrap_or((stacked_w, stacked_h));
                let cw = seq_w.max(stacked_w).div_ceil(16) * 16;
                let ch = seq_h.max(stacked_h).div_ceil(16) * 16;
                let need_init = !matches!(
                    &self.inner,
                    Some(ActiveDecoder::MftHw(hw))
                        if hw.codec == CodecFormat::Av1 && hw.coded_w == cw && hw.coded_h == ch
                );
                if need_init {
                    match crate::win_mft::MftHardwareDecoder::try_new(CodecFormat::Av1, cw, ch) {
                        Ok(hw) => self.inner = Some(ActiveDecoder::MftHw(hw)),
                        Err(_) => {
                            if ch <= 4096 {
                                self.hw_gates[2].fail(
                                    &mut self.hw_av1_disabled,
                                    false,
                                    std::time::Instant::now(),
                                );
                            }
                            self.inner = None;
                            return None;
                        }
                    }
                }
                if let Some(ActiveDecoder::MftHw(hw)) = &self.inner
                    && let Ok(f) = hw.decode_tri_luma_i444(&eff_bs, stacked_w, orig_eh, orig_h)
                {
                    return Some(f);
                }
                self.inner = None;
                None
            }
            _ => None,
        }
    }

    /// Decodes a compressed video bitstream into native GPU-ready format (`I444` for 4:4:4 streams,
    /// `I420` planar for 4:2:0 H.264/VP9, `Rgba` for 4:2:0 HEVC/AV1) to eliminate CPU color-space
    /// conversion when rendering via `wgpu`.
    pub fn decode_native(
        &mut self,
        codec: CodecFormat,
        width: u32,
        height: u32,
        keyframe: bool,
        bitstream: &[u8],
    ) -> Result<DecodedVideoOutput, String> {
        let gate = match codec {
            CodecFormat::H264 => Some(0),
            CodecFormat::H265 => Some(1),
            CodecFormat::Av1 => Some(2),
            _ => None,
        };
        // Switching decoders mid-GOP would corrupt the picture, so retry hardware on keyframes only.
        if keyframe && let Some(i) = gate {
            let now = std::time::Instant::now();
            match i {
                0 => self.hw_gates[0].refresh(&mut self.hw_h264_disabled, now),
                1 => self.hw_gates[1].refresh(&mut self.hw_h265_disabled, now),
                _ => self.hw_gates[2].refresh(&mut self.hw_av1_disabled, now),
            };
        }
        let out = self.decode_native_inner(codec, width, height, keyframe, bitstream);
        if out.is_ok()
            && self.is_hardware_active()
            && let Some(i) = gate
        {
            self.hw_gates[i].note_ok();
        }
        out
    }

    fn decode_native_inner(
        &mut self,
        codec: CodecFormat,
        width: u32,
        height: u32,
        keyframe: bool,
        bitstream: &[u8],
    ) -> Result<DecodedVideoOutput, String> {
        if bitstream.is_empty() {
            return Err("empty video bitstream".to_owned());
        }

        // 1. Polyphase Dual-1x (`W x H`) `OD42` 4:4:4 framing (2K/4K H.264 & 4K-capped GPUs)
        if bitstream.len() > 8 && &bitstream[0..4] == OD42_MAGIC {
            let len_a = u32::from_be_bytes([bitstream[4], bitstream[5], bitstream[6], bitstream[7]])
                as usize;
            if bitstream.len() <= 8 + len_a {
                return Err("truncated OD42 polyphase 4:4:4 packet".to_owned());
            }
            let bs_a = &bitstream[8..8 + len_a];
            let bs_b = &bitstream[8 + len_a..];
            let pw = width.div_ceil(2) * 2;
            let ph = height.div_ceil(2) * 2;

            if self.aux_444_dec.is_none() {
                self.aux_444_dec = Some(Box::new(
                    UnifiedVideoDecoder::new().with_hardware_preference(self.prefer_hardware),
                ));
            }
            let mut aux_box = self.aux_444_dec.take().unwrap();
            let pair_res = (|| -> Result<I444Frame, String> {
                // Parallel D3D11VA GPU decode fast path when both OD42 MFT lanes are warm!
                #[cfg(target_os = "windows")]
                if codec == CodecFormat::H264
                    && let (Some(ActiveDecoder::MftHw(_)), Some(ActiveDecoder::MftHw(_))) =
                        (&self.inner, &aux_box.inner)
                {
                    let (eff_a, _) = normalize_h264_annexb_with_param_sets(
                        bs_a,
                        keyframe,
                        &mut self.cached_h264_sps,
                        &mut self.cached_h264_pps,
                    );
                    let (eff_b, _) = normalize_h264_annexb_with_param_sets(
                        bs_b,
                        keyframe,
                        &mut aux_box.cached_h264_sps,
                        &mut aux_box.cached_h264_pps,
                    );
                    if let (Some(ActiveDecoder::MftHw(hw_a)), Some(ActiveDecoder::MftHw(hw_b))) =
                        (&self.inner, &aux_box.inner)
                        && let (Ok(pend_a), Ok(pend_b)) = (
                            hw_a.start_decode_nv12(&eff_a, pw, ph),
                            hw_b.start_decode_nv12(&eff_b, pw, ph),
                        )
                        && let (Ok(nv12_a), Ok(nv12_b)) = (pend_a.finish(), pend_b.finish())
                    {
                        return polyphase_nv12_pair_to_i444(&nv12_a, &nv12_b, width, height);
                    }
                }

                let out_a = self.decode_raw(codec, pw, ph, keyframe, bs_a)?;
                let out_b = aux_box.decode_raw(codec, pw, ph, keyframe, bs_b)?;
                let nv12_a = decoded_output_to_nv12_frame(out_a)?;
                let nv12_b = decoded_output_to_nv12_frame(out_b)?;
                polyphase_nv12_pair_to_i444(&nv12_a, &nv12_b, width, height)
            })();
            self.aux_444_dec = Some(aux_box);
            let i444 = pair_res?;
            return Ok(DecodedVideoOutput::I444 {
                display_width: width,
                display_height: height,
                frame: i444,
            });
        }

        // 2. True YUV444 (`OD44` tri-luma framing)
        if bitstream.len() > 8 && &bitstream[0..4] == OD44_MAGIC {
            let orig_eh =
                u32::from_be_bytes([bitstream[4], bitstream[5], bitstream[6], bitstream[7]]);
            let stacked_w = width.div_ceil(2) * 2;
            let stacked_h = orig_eh.saturating_mul(3);

            // Fast Path: Direct Luma-only D3D11VA hardware extraction (skips reading the unused
            // NV12 chroma half across USWC staging RAM and skips `nv12_to_i420` + `stacked_i420_to_i444`)!
            #[cfg(target_os = "windows")]
            if let Some(i444) = self.try_decode_od44_tri_luma_hw(
                codec,
                stacked_w,
                stacked_h,
                orig_eh,
                height,
                keyframe,
                &bitstream[8..],
            ) {
                return Ok(DecodedVideoOutput::I444 {
                    display_width: width,
                    display_height: height,
                    frame: i444,
                });
            }

            let inner = self.decode_raw(codec, stacked_w, stacked_h, keyframe, &bitstream[8..])?;
            let i444 = match inner {
                DecodedVideoOutput::I420 { frame, .. } => {
                    extract_tri_luma_to_i444(&frame.y, frame.y_stride, width, orig_eh, height)?
                }
                DecodedVideoOutput::Nv12 { frame, .. } => {
                    // `Nv12Frame` begins with `frame.height` rows of Luma (`stride == frame.stride`):
                    // slice `Y`, `U`, `V` directly from Luma without touching or deinterleaving `UV`!
                    extract_tri_luma_to_i444(&frame.data, frame.stride, width, orig_eh, height)?
                }
                DecodedVideoOutput::I444 { frame, .. } => frame,
                DecodedVideoOutput::Rgba(rgba_f) => {
                    let w = (rgba_f.width as usize).max(2);
                    let h = rgba_f.height as usize;
                    let mut y_plane = Vec::with_capacity(w * h);
                    for px in rgba_f.rgba.as_chunks::<4>().0 {
                        let s = ((i32::from(px[0]) * 224 + 127) / 255 + 16).clamp(16, 240) as u8;
                        y_plane.push(s);
                    }
                    extract_tri_luma_to_i444(&y_plane, w, width, orig_eh, height)?
                }
            };
            return Ok(DecodedVideoOutput::I444 {
                display_width: width,
                display_height: height,
                frame: i444,
            });
        }

        self.decode_raw(codec, width, height, keyframe, bitstream)
    }

    fn decode_raw(
        &mut self,
        codec: CodecFormat,
        width: u32,
        height: u32,
        keyframe: bool,
        bitstream: &[u8],
    ) -> Result<DecodedVideoOutput, String> {
        match codec {
            CodecFormat::H265 => self.decode_h265_native(width, height, keyframe, bitstream),
            CodecFormat::H264 => self.decode_h264_i420(width, height, keyframe, bitstream),
            CodecFormat::Av1 => self.decode_av1_native(width, height, keyframe, bitstream),
            CodecFormat::Vp9 => self.decode_vp9_i420(width, height, bitstream),
            CodecFormat::TileLz4 => Err(
                "TileLz4 uses TileDeltaDecoder instead of bitstream UnifiedVideoDecoder".to_owned(),
            ),
        }
    }

    /// Decodes a compressed video bitstream into tightly packed RGBA8 cropped to `(width, height)`.
    pub fn decode_to_rgba(
        &mut self,
        codec: CodecFormat,
        width: u32,
        height: u32,
        keyframe: bool,
        bitstream: &[u8],
    ) -> Result<DecodedRgbaFrame, String> {
        self.decode_native(codec, width, height, keyframe, bitstream)
            .map(DecodedVideoOutput::into_rgba)
    }

    fn decode_h265_native(
        &mut self,
        width: u32,
        height: u32,
        keyframe: bool,
        bitstream: &[u8],
    ) -> Result<DecodedVideoOutput, String> {
        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_h265_disabled {
            if self.cached_hevc_dims != (0, 0) && self.cached_hevc_dims != (width, height) {
                self.cached_hevc_hvcc.clear();
                self.cached_hevc_param_annexb.clear();
            }
            self.cached_hevc_dims = (width, height);
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = !matches!(
                &self.inner,
                Some(ActiveDecoder::MftHw(hw))
                    if hw.codec == CodecFormat::H265
                        && hw.coded_w == coded_w
                        && hw.coded_h == coded_h
            );
            let force_params = keyframe || need_init;
            if let Ok(annexb) = odhv_to_annexb_hevc(
                bitstream,
                force_params,
                &mut self.cached_hevc_hvcc,
                &mut self.cached_hevc_param_annexb,
            ) {
                let init_ok = if need_init {
                    match crate::win_mft::MftHardwareDecoder::try_new(
                        CodecFormat::H265,
                        coded_w,
                        coded_h,
                    ) {
                        Ok(hw) => {
                            self.inner = Some(ActiveDecoder::MftHw(hw));
                            true
                        }
                        Err(e) => {
                            tracing::debug!(
                                "MFT H.265 hardware decoder unavailable, falling back to zvidlib: {e}"
                            );
                            self.hw_gates[1].fail(
                                &mut self.hw_h265_disabled,
                                false,
                                std::time::Instant::now(),
                            );
                            self.inner = None;
                            false
                        }
                    }
                } else {
                    true
                };
                if init_ok && let Some(ActiveDecoder::MftHw(hw)) = &self.inner {
                    match hw.decode_nv12(&annexb, width, height) {
                        Ok(frame) => {
                            return Ok(DecodedVideoOutput::Nv12 {
                                display_width: width,
                                display_height: height,
                                frame,
                                bt709: false,
                            });
                        }
                        Err(e) => {
                            tracing::debug!(
                                "MFT H.265 hardware decode fallback to software zvidlib: {e}"
                            );
                            self.hw_gates[1].fail(
                                &mut self.hw_h265_disabled,
                                false,
                                std::time::Instant::now(),
                            );
                            self.inner = None;
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        if self.prefer_hardware && !self.hw_h265_disabled {
            if self.cached_hevc_dims != (0, 0) && self.cached_hevc_dims != (width, height) {
                self.cached_hevc_hvcc.clear();
                self.cached_hevc_param_annexb.clear();
            }
            self.cached_hevc_dims = (width, height);
            let need_init = !matches!(
                &self.inner,
                Some(ActiveDecoder::MacVt(vt)) if vt.codec == CodecFormat::H265
            );
            let force_params = keyframe || need_init;
            if let Ok(annexb) = odhv_to_annexb_hevc(
                bitstream,
                force_params,
                &mut self.cached_hevc_hvcc,
                &mut self.cached_hevc_param_annexb,
            ) {
                let init_ok = if need_init {
                    match crate::mac_vt::MacVtDecoder::try_new(CodecFormat::H265) {
                        Ok(vt) => {
                            self.inner = Some(ActiveDecoder::MacVt(vt));
                            true
                        }
                        Err(e) => {
                            tracing::debug!(
                                "VideoToolbox H.265 decoder unavailable, falling back to zvidlib: {e}"
                            );
                            self.hw_gates[1].fail(
                                &mut self.hw_h265_disabled,
                                false,
                                std::time::Instant::now(),
                            );
                            self.inner = None;
                            false
                        }
                    }
                } else {
                    true
                };
                if init_ok && let Some(ActiveDecoder::MacVt(vt)) = &mut self.inner {
                    match vt.decode_nv12(&annexb) {
                        Ok(frame) => {
                            return Ok(DecodedVideoOutput::Nv12 {
                                display_width: width,
                                display_height: height,
                                frame,
                                bt709: true,
                            });
                        }
                        Err(e) => {
                            tracing::debug!(
                                "VideoToolbox H.265 decode failed, falling back to zvidlib: {e}"
                            );
                            self.hw_gates[1].fail(
                                &mut self.hw_h265_disabled,
                                false,
                                std::time::Instant::now(),
                            );
                            self.inner = None;
                        }
                    }
                }
            }
        }

        self.decode_h265_sw(width, height, keyframe, bitstream)
            .map(DecodedVideoOutput::Rgba)
    }

    fn decode_h265_sw(
        &mut self,
        width: u32,
        height: u32,
        keyframe: bool,
        bitstream: &[u8],
    ) -> Result<DecodedRgbaFrame, String> {
        let coded_w = width.div_ceil(16) * 16;
        let coded_h = height.div_ceil(16) * 16;

        let (inline_hvcc, sample_bytes): (Option<&[u8]>, &[u8]) =
            if bitstream.len() >= 8 && &bitstream[0..4] == ODHV_MAGIC {
                let hvcc_len =
                    u32::from_be_bytes([bitstream[4], bitstream[5], bitstream[6], bitstream[7]])
                        as usize;
                if bitstream.len() < 8 + hvcc_len {
                    return Err("truncated ODHV hvcC header".to_owned());
                }
                (
                    Some(&bitstream[8..8 + hvcc_len]),
                    &bitstream[8 + hvcc_len..],
                )
            } else {
                (None, bitstream)
            };

        let need_init = match &self.inner {
            Some(ActiveDecoder::H265 {
                coded_w: cw,
                coded_h: ch,
                hvcc,
                ..
            }) => {
                *cw != coded_w
                    || *ch != coded_h
                    || inline_hvcc.is_some_and(|new_hvcc| new_hvcc != hvcc.as_slice())
            }
            _ => true,
        };

        if need_init {
            let hvcc = inline_hvcc
                .ok_or_else(|| "HEVC decoder requires initial hvcC configuration".to_owned())?
                .to_vec();
            let limits = ZLimits::default();
            let dims = VideoDimensions::new(coded_w, coded_h, &limits)
                .map_err(|e| format!("hevc dec dims: {e}"))?;
            let dec_cfg = VideoDecoderConfig {
                codec: ZCodec::Hevc,
                profile: ZProfile::HevcMain,
                coded_dimensions: dims,
                output_format: ZPixelFormat::Rgba8,
                color_range: ZColorRange::Limited,
                hardware: HardwarePreference::Avoid,
                configuration: hvcc.clone(),
            };
            let factory = native_hevc_video_decoder_factory();
            let decoder = factory
                .create(&dec_cfg, &limits)
                .map_err(|e| format!("hevc decoder create: {e}"))?;
            self.inner = Some(ActiveDecoder::H265 {
                decoder,
                coded_w,
                coded_h,
                hvcc,
                frame_idx: 0,
            });
        }

        let Some(ActiveDecoder::H265 {
            decoder, frame_idx, ..
        }) = &mut self.inner
        else {
            unreachable!();
        };

        let cancel = CancellationToken::new();
        let sample = EncodedVideoSample {
            presentation_index: FrameIndex(*frame_idx),
            random_access: keyframe,
            data: sample_bytes.to_vec(),
        };
        *frame_idx = frame_idx.wrapping_add(1);

        let mut frames = decoder
            .submit(&sample, &cancel)
            .map_err(|e| format!("hevc decode submit: {e}"))?;
        if frames.is_empty() {
            frames = decoder
                .drain(&cancel)
                .map_err(|e| format!("hevc decode drain: {e}"))?;
        }
        let decoded = frames
            .into_iter()
            .next_back()
            .ok_or_else(|| "hevc decoder produced no frame".to_owned())?;

        let plane = decoded
            .frame
            .planes
            .first()
            .ok_or_else(|| "hevc decoded frame missing RGBA plane".to_owned())?;
        let dec_w = decoded.frame.dimensions.width;
        let dec_h = decoded.frame.dimensions.height;
        let rgba = unpack_and_crop_rgba(&plane.data, plane.stride, dec_w, dec_h, width, height);
        Ok(DecodedRgbaFrame {
            width,
            height,
            rgba,
        })
    }

    fn decode_h264_i420(
        &mut self,
        width: u32,
        height: u32,
        keyframe: bool,
        bitstream: &[u8],
    ) -> Result<DecodedVideoOutput, String> {
        if self.cached_h264_dims != (0, 0) && self.cached_h264_dims != (width, height) {
            self.cached_h264_sps.clear();
            self.cached_h264_pps.clear();
        }
        self.cached_h264_dims = (width, height);
        let need_fresh_params = keyframe || self.inner.is_none();
        let (effective_bs, _) = normalize_h264_annexb_with_param_sets(
            bitstream,
            need_fresh_params,
            &mut self.cached_h264_sps,
            &mut self.cached_h264_pps,
        );
        let bitstream = effective_bs.as_slice();

        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_h264_disabled {
            let coded_w = width.div_ceil(16) * 16;
            let coded_h = height.div_ceil(16) * 16;
            let need_init = !matches!(
                &self.inner,
                Some(ActiveDecoder::MftHw(hw))
                    if hw.codec == CodecFormat::H264
                        && hw.coded_w == coded_w
                        && hw.coded_h == coded_h
            );
            let init_ok = if need_init {
                match crate::win_mft::MftHardwareDecoder::try_new(
                    CodecFormat::H264,
                    coded_w,
                    coded_h,
                ) {
                    Ok(hw) => {
                        self.inner = Some(ActiveDecoder::MftHw(hw));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "MFT H.264 hardware decoder unavailable, falling back to OpenH264: {e}"
                        );
                        self.hw_gates[0].fail(
                            &mut self.hw_h264_disabled,
                            false,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };
            if init_ok && let Some(ActiveDecoder::MftHw(hw)) = &self.inner {
                match hw.decode_nv12(bitstream, width, height) {
                    Ok(frame) => {
                        return Ok(DecodedVideoOutput::Nv12 {
                            display_width: width,
                            display_height: height,
                            frame,
                            bt709: false,
                        });
                    }
                    Err(e) => {
                        tracing::debug!("MFT H.264 hardware decode fallback to OpenH264: {e}");
                        self.hw_gates[0].fail(
                            &mut self.hw_h264_disabled,
                            false,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        if self.prefer_hardware && !self.hw_h264_disabled {
            let need_init = !matches!(
                &self.inner,
                Some(ActiveDecoder::MacVt(vt)) if vt.codec == CodecFormat::H264
            );
            let init_ok = if need_init {
                match crate::mac_vt::MacVtDecoder::try_new(CodecFormat::H264) {
                    Ok(vt) => {
                        self.inner = Some(ActiveDecoder::MacVt(vt));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.264 decoder unavailable, falling back to OpenH264: {e}"
                        );
                        self.hw_gates[0].fail(
                            &mut self.hw_h264_disabled,
                            false,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };
            if init_ok && let Some(ActiveDecoder::MacVt(vt)) = &mut self.inner {
                match vt.decode_nv12(bitstream) {
                    Ok(frame) => {
                        return Ok(DecodedVideoOutput::Nv12 {
                            display_width: width,
                            display_height: height,
                            frame,
                            bt709: true,
                        });
                    }
                    Err(e) => {
                        tracing::debug!(
                            "VideoToolbox H.264 decode failed, falling back to OpenH264: {e}"
                        );
                        self.hw_gates[0].fail(
                            &mut self.hw_h264_disabled,
                            false,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }

        if !matches!(self.inner, Some(ActiveDecoder::H264(_))) {
            let dec = OpenH264Decoder::new().map_err(|e| format!("openh264 decoder init: {e}"))?;
            self.inner = Some(ActiveDecoder::H264(dec));
        }
        let Some(ActiveDecoder::H264(decoder)) = &mut self.inner else {
            unreachable!();
        };
        let maybe_yuv = match decoder.decode(bitstream) {
            Ok(v) => v,
            Err(sw_err) => {
                // On Windows, if the stream carries SPS+PPS in Main/High CABAC profile (rejected
                // by OpenH264's Constrained-Baseline decoder), fall back to Media Foundation H.264 MFT.
                #[cfg(target_os = "windows")]
                if self.has_h264_param_sets() && !self.hw_h264_disabled {
                    let coded_w = width.div_ceil(16) * 16;
                    let coded_h = height.div_ceil(16) * 16;
                    if let Ok(hw) = crate::win_mft::MftHardwareDecoder::try_new(
                        CodecFormat::H264,
                        coded_w,
                        coded_h,
                    ) {
                        if let Ok(frame) = hw.decode_i420(bitstream, width, height) {
                            self.prefer_hardware = true;
                            self.inner = Some(ActiveDecoder::MftHw(hw));
                            return Ok(DecodedVideoOutput::I420 {
                                display_width: width,
                                display_height: height,
                                frame,
                            });
                        }
                    } else {
                        self.hw_gates[0].fail(
                            &mut self.hw_h264_disabled,
                            false,
                            std::time::Instant::now(),
                        );
                    }
                }
                return Err(format!("openh264 decode: {sw_err}"));
            }
        };
        let yuv = maybe_yuv.ok_or_else(|| "openh264 decoded no picture yet".to_owned())?;
        let (dw, dh) = yuv.dimensions();
        let (ys, us, vs) = yuv.strides();
        let frame = pack_i420_planes(
            yuv.y(),
            ys,
            yuv.u(),
            us,
            yuv.v(),
            vs,
            dw as u32,
            dh as u32,
            width,
            height,
        );
        Ok(DecodedVideoOutput::I420 {
            display_width: width,
            display_height: height,
            frame,
        })
    }

    fn decode_av1_native(
        &mut self,
        width: u32,
        height: u32,
        keyframe: bool,
        bitstream: &[u8],
    ) -> Result<DecodedVideoOutput, String> {
        if self.cached_av1_dims != (0, 0) && self.cached_av1_dims != (width, height) {
            self.cached_av1_seq_obu.clear();
        }
        self.cached_av1_dims = (width, height);
        let need_fresh_seq = keyframe || self.inner.is_none();
        let (effective_bs, _) = normalize_av1_obus_with_seq_header(
            bitstream,
            need_fresh_seq,
            &mut self.cached_av1_seq_obu,
        );
        let bitstream = effective_bs.as_slice();
        let is_av1_444 = av1_seq_header_is_444(&self.cached_av1_seq_obu);
        #[cfg(target_os = "windows")]
        if self.prefer_hardware && !self.hw_av1_disabled && !is_av1_444 {
            let (seq_w, seq_h) = parse_av1_seq_header_dimensions(&self.cached_av1_seq_obu)
                .unwrap_or((width.div_ceil(2) * 2, height.div_ceil(2) * 2));
            let coded_w = seq_w.max(width).div_ceil(16) * 16;
            let coded_h = seq_h.max(height).div_ceil(16) * 16;
            let need_init = !matches!(
                &self.inner,
                Some(ActiveDecoder::MftHw(hw))
                    if hw.codec == CodecFormat::Av1
                        && hw.coded_w == coded_w
                        && hw.coded_h == coded_h
            );
            let init_ok = if need_init {
                match crate::win_mft::MftHardwareDecoder::try_new(
                    CodecFormat::Av1,
                    coded_w,
                    coded_h,
                ) {
                    Ok(hw) => {
                        self.inner = Some(ActiveDecoder::MftHw(hw));
                        true
                    }
                    Err(e) => {
                        tracing::debug!(
                            "MFT AV1 hardware decoder unavailable, falling back to rav1d: {e}"
                        );
                        self.hw_gates[2].fail(
                            &mut self.hw_av1_disabled,
                            false,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                        false
                    }
                }
            } else {
                true
            };
            if init_ok && let Some(ActiveDecoder::MftHw(hw)) = &self.inner {
                match hw.decode_nv12(bitstream, width, height) {
                    Ok(frame) => {
                        return Ok(DecodedVideoOutput::Nv12 {
                            display_width: width,
                            display_height: height,
                            frame,
                            bt709: false,
                        });
                    }
                    Err(e) => {
                        tracing::debug!("MFT AV1 hardware decode fallback to software rav1d: {e}");
                        self.hw_gates[2].fail(
                            &mut self.hw_av1_disabled,
                            false,
                            std::time::Instant::now(),
                        );
                        self.inner = None;
                    }
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = (
            is_av1_444,
            parse_av1_seq_header_dimensions(&self.cached_av1_seq_obu),
        );

        self.decode_av1_sw_native(width, height, bitstream)
    }

    fn decode_av1_sw_native(
        &mut self,
        width: u32,
        height: u32,
        bitstream: &[u8],
    ) -> Result<DecodedVideoOutput, String> {
        if !matches!(self.inner, Some(ActiveDecoder::Av1(_))) {
            let dec = Rav1dSoftwareDecoder::new()?;
            self.inner = Some(ActiveDecoder::Av1(dec));
        }
        let Some(ActiveDecoder::Av1(decoder)) = &mut self.inner else {
            unreachable!();
        };
        decoder.decode_native_output(bitstream, width, height)
    }

    fn decode_vp9_i420(
        &mut self,
        width: u32,
        height: u32,
        bitstream: &[u8],
    ) -> Result<DecodedVideoOutput, String> {
        if !matches!(self.inner, Some(ActiveDecoder::Vp9 { .. })) {
            self.inner = Some(ActiveDecoder::Vp9 {
                decoder: Box::new(Vp9Decoder::new()),
                pts: 0,
            });
        }
        let Some(ActiveDecoder::Vp9 { decoder, pts }) = &mut self.inner else {
            unreachable!();
        };

        decoder
            .push(bitstream, Some(*pts))
            .map_err(|e| format!("vp9 decode push: {e:?}"))?;
        *pts = pts.wrapping_add(1);

        let frame = decoder
            .next_frame()
            .map_err(|e| format!("vp9 next_frame: {e:?}"))?;
        if frame.planes.len() < 3 || frame.strides.len() < 3 {
            return Err("vp9 decoded frame missing YUV planes".to_owned());
        }
        let packed = pack_i420_planes(
            &frame.planes[0],
            frame.strides[0],
            &frame.planes[1],
            frame.strides[1],
            &frame.planes[2],
            frame.strides[2],
            frame.width,
            frame.height,
            width,
            height,
        );
        Ok(DecodedVideoOutput::I420 {
            display_width: width,
            display_height: height,
            frame: packed,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn pack_i420_planes(
    y_src: &[u8],
    y_stride: usize,
    u_src: &[u8],
    u_stride: usize,
    v_src: &[u8],
    v_stride: usize,
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> I420Frame {
    let ew = (dst_w.min(src_w).max(2)).div_ceil(2) * 2;
    let eh = (dst_h.min(src_h).max(2)).div_ceil(2) * 2;
    let w = ew as usize;
    let h = eh as usize;
    let cw = w / 2;
    let ch = h / 2;

    let mut y_out = vec![16u8; w * h];
    let mut u_out = vec![128u8; cw * ch];
    let mut v_out = vec![128u8; cw * ch];

    let copy_w = w.min(src_w as usize);
    let copy_h = h.min(src_h as usize);
    for r in 0..copy_h {
        let s = r * y_stride;
        let d = r * w;
        if s + copy_w <= y_src.len() {
            y_out[d..d + copy_w].copy_from_slice(&y_src[s..s + copy_w]);
        }
    }

    let copy_cw = cw.min((src_w as usize).div_ceil(2));
    let copy_ch = ch.min((src_h as usize).div_ceil(2));
    for r in 0..copy_ch {
        let su = r * u_stride;
        let sv = r * v_stride;
        let d = r * cw;
        if su + copy_cw <= u_src.len() {
            u_out[d..d + copy_cw].copy_from_slice(&u_src[su..su + copy_cw]);
        }
        if sv + copy_cw <= v_src.len() {
            v_out[d..d + copy_cw].copy_from_slice(&v_src[sv..sv + copy_cw]);
        }
    }

    I420Frame {
        width: ew,
        height: eh,
        y: y_out,
        u: u_out,
        v: v_out,
        y_stride: w,
        u_stride: cw,
        v_stride: cw,
    }
}

fn unpack_and_crop_rgba(
    plane: &[u8],
    stride: usize,
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Vec<u8> {
    let copy_w = src_w.min(dst_w) as usize;
    let copy_h = src_h.min(dst_h) as usize;
    let dst_stride = (dst_w as usize) * 4;
    let mut out = vec![255u8; dst_stride * (dst_h as usize)];
    for y in 0..copy_h {
        let s = y * stride;
        let d = y * dst_stride;
        if s + copy_w * 4 <= plane.len() && d + copy_w * 4 <= out.len() {
            out[d..d + copy_w * 4].copy_from_slice(&plane[s..s + copy_w * 4]);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn synthetic_test_rgba(width: u32, height: u32, shift: u32) -> Vec<u8> {
        let mut rgba = vec![0u8; (width * height * 4) as usize];
        for y in 0..height {
            for x in 0..width {
                let idx = ((y * width + x) * 4) as usize;
                let band = (x + shift) % width;
                rgba[idx] = if band < width / 2 { 210 } else { 40 };
                rgba[idx + 1] = if y < height / 2 { 170 } else { 55 };
                rgba[idx + 2] = 95;
                rgba[idx + 3] = 255;
            }
        }
        rgba
    }

    fn mean_abs_diff(a: &[u8], b: &[u8]) -> f64 {
        assert_eq!(a.len(), b.len());
        let mut sum = 0u64;
        for (pa, pb) in a.as_chunks::<4>().0.iter().zip(b.as_chunks::<4>().0.iter()) {
            sum += u64::from(pa[0].abs_diff(pb[0]));
            sum += u64::from(pa[1].abs_diff(pb[1]));
            sum += u64::from(pa[2].abs_diff(pb[2]));
        }
        sum as f64 / ((a.len() / 4) * 3) as f64
    }

    /// Timing benchmark across all codecs at 1080p (run: cargo test --release -p omnidesk-media
    /// codec_speed_bench -- --ignored --nocapture).
    #[test]
    #[ignore]
    fn codec_speed_bench() {
        let (w, h) = (1920u32, 1080u32);
        let sample_bgrx = synthetic_test_rgba(w, h, 0);
        let mut rgba_reuse = Vec::with_capacity(sample_bgrx.len());
        let mut nv12_reuse = Vec::new();
        // Warm up buffers once
        crate::yuv::bgrx_to_rgba_into(&sample_bgrx, &mut rgba_reuse);
        let _ = crate::yuv::rgba_to_nv12_into(&rgba_reuse, w, h, 16, &mut nv12_reuse);
        let _ = crate::yuv::bgrx_to_nv12_into(&sample_bgrx, w, h, 16, &mut nv12_reuse);
        let t_bgrx = std::time::Instant::now();
        crate::yuv::bgrx_to_rgba_into(&sample_bgrx, &mut rgba_reuse);
        let bgrx_ms = t_bgrx.elapsed().as_secs_f64() * 1000.0;
        let t_nv12 = std::time::Instant::now();
        let _ = crate::yuv::rgba_to_nv12_into(&rgba_reuse, w, h, 16, &mut nv12_reuse);
        let nv12_ms = t_nv12.elapsed().as_secs_f64() * 1000.0;
        let t_direct = std::time::Instant::now();
        let _ = crate::yuv::bgrx_to_nv12_into(&sample_bgrx, w, h, 16, &mut nv12_reuse);
        let direct_bgrx_nv12_ms = t_direct.elapsed().as_secs_f64() * 1000.0;
        println!(
            "BENCH YUV_1080P bgrx_to_rgba_ms={bgrx_ms:.2} rgba_to_nv12_ms={nv12_ms:.2} direct_bgrx_to_nv12_ms={direct_bgrx_nv12_ms:.2}"
        );

        #[cfg(target_os = "windows")]
        println!(
            "BENCH WIN_MFT_CAPS {:?}",
            crate::win_mft::probe_windows_mft_codecs()
        );

        for (codec, prefer_hw, prefer_hw_dec) in [
            (CodecFormat::H264, true, true),
            (CodecFormat::H264, false, true),
            (CodecFormat::H265, true, true),
            (CodecFormat::Av1, true, true),
            (CodecFormat::Av1, false, false),
            (CodecFormat::Vp9, false, false),
        ] {
            let mut enc = UnifiedVideoEncoder::new(codec, 2500).with_hardware_preference(prefer_hw);
            let mut dec = UnifiedVideoDecoder::new().with_hardware_preference(prefer_hw_dec);
            let mut enc_ms = Vec::new();
            let mut dec_ms = Vec::new();
            let mut bytes = Vec::new();
            let mut hw_enc = false;
            let mut hw_dec = false;
            let mut dec_i420 = false;
            for i in 0..6u32 {
                // Exercise dynamic QoS bitrate updates on frames #2 and #4!
                if i == 2 {
                    enc.reconfigure(codec, 1500);
                } else if i == 4 {
                    enc.reconfigure(codec, 3500);
                }
                let src = synthetic_test_rgba(w, h, i * 24);
                let t = std::time::Instant::now();
                let pkt = match enc.encode_bgrx(&src, w, h, i == 0) {
                    Ok(p) => p,
                    Err(e) => {
                        println!("{codec:?} encode #{i} FAILED: {e}");
                        break;
                    }
                };
                enc_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                hw_enc |= enc.is_hardware_active();
                bytes.push(pkt.bitstream.len());
                let t = std::time::Instant::now();
                match dec.decode_native(pkt.codec, w, h, pkt.keyframe, &pkt.bitstream) {
                    Ok(out) => {
                        dec_i420 |= matches!(
                            out,
                            DecodedVideoOutput::I420 { .. } | DecodedVideoOutput::Nv12 { .. }
                        );
                    }
                    Err(e) => println!("{codec:?} decode #{i} FAILED: {e}"),
                }
                hw_dec |= dec.is_hardware_active();
                dec_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            println!(
                "BENCH {codec:?} hw_enc={hw_enc} hw_dec={hw_dec} out_i420={dec_i420} enc_ms={:?} dec_ms={:?} bytes={:?}",
                enc_ms.iter().map(|v| format!("{v:.1}")).collect::<Vec<_>>(),
                dec_ms.iter().map(|v| format!("{v:.1}")).collect::<Vec<_>>(),
                bytes
            );
        }

        #[cfg(target_os = "windows")]
        if let Ok(mut win_src) = crate::win_capture::WindowsFrameSource::open() {
            use crate::FrameSource as _;
            for codec in [CodecFormat::H264, CodecFormat::H265, CodecFormat::Av1] {
                let mut enc = UnifiedVideoEncoder::new(codec, 3000);
                let mut dec = UnifiedVideoDecoder::new();
                let mut cap_enc_ms = Vec::new();
                let mut dec_ms = Vec::new();
                let mut zero_copy = false;
                let mut dims = (0, 0);
                for frame_idx in 0..4u32 {
                    let t = std::time::Instant::now();
                    match win_src.capture_and_encode_video(
                        0,
                        &mut enc,
                        ChromaSubsampling::Yuv420,
                        frame_idx == 0 || cap_enc_ms.is_empty(),
                    ) {
                        Ok((cw, ch, Some(pkt))) => {
                            cap_enc_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                            zero_copy |= enc.is_d3d11_zero_copy_active();
                            dims = (cw, ch);
                            let td = std::time::Instant::now();
                            let out = dec
                                .decode_native(pkt.codec, cw, ch, pkt.keyframe, &pkt.bitstream)
                                .expect("live D3D11 zero-copy packet must decode");
                            dec_ms.push(td.elapsed().as_secs_f64() * 1000.0);
                            assert_eq!(out.dimensions(), (cw, ch));
                        }
                        Ok((cw, ch, None)) => {
                            dims = (cw, ch);
                            cap_enc_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                        }
                        Err(e) => {
                            println!("BENCH D3D11_ZEROCOPY {codec:?} skipped/err: {e:?}");
                            break;
                        }
                    }
                }
                println!(
                    "BENCH LIVE_DXGI_{codec:?} dims={:?} d3d11_zero_copy={zero_copy} cap_plus_enc_ms={:?} hw_dec={} dec_ms={:?}",
                    dims,
                    cap_enc_ms
                        .iter()
                        .map(|v| format!("{v:.1}"))
                        .collect::<Vec<_>>(),
                    dec.is_hardware_active(),
                    dec_ms.iter().map(|v| format!("{v:.1}")).collect::<Vec<_>>(),
                );
            }
        }
    }

    fn verify_codec_roundtrip(codec: CodecFormat, width: u32, height: u32) {
        let mut encoder = UnifiedVideoEncoder::new(codec, 2500);
        let mut decoder = UnifiedVideoDecoder::new();

        for i in 0..3u32 {
            let src = synthetic_test_rgba(width, height, i * 16);
            let pkt = encoder
                .encode_rgba(&src, width, height, i == 0)
                .unwrap_or_else(|e| panic!("{codec:?} encode frame {i} failed: {e}"));
            assert!(
                !pkt.bitstream.is_empty(),
                "{codec:?} frame {i} produced empty bitstream"
            );
            assert_eq!(pkt.codec, codec);
            assert_eq!((pkt.width, pkt.height), (width, height));

            let dec = decoder
                .decode_to_rgba(codec, pkt.width, pkt.height, pkt.keyframe, &pkt.bitstream)
                .unwrap_or_else(|e| panic!("{codec:?} decode frame {i} failed: {e}"));
            assert_eq!((dec.width, dec.height), (width, height));
            assert_eq!(dec.rgba.len(), src.len());

            let mad = mean_abs_diff(&src, &dec.rgba);
            assert!(
                mad < 35.0,
                "{codec:?} frame {i} reconstruction error too high: MAD={mad:.2}"
            );
        }
    }

    #[test]
    fn h264_real_encode_decode_roundtrip() {
        verify_codec_roundtrip(CodecFormat::H264, 160, 120);
    }

    #[test]
    fn h265_real_encode_decode_roundtrip() {
        // Also tests non-multiple-of-16 height (120 % 16 == 8, just like 1080p!).
        verify_codec_roundtrip(CodecFormat::H265, 160, 120);
    }

    #[test]
    fn av1_real_encode_decode_roundtrip() {
        verify_codec_roundtrip(CodecFormat::Av1, 160, 120);
    }

    #[test]
    fn vp9_real_encode_decode_roundtrip() {
        verify_codec_roundtrip(CodecFormat::Vp9, 160, 120);
    }

    #[test]
    fn yuv444_roundtrip_emits_native_i444_across_all_codecs() {
        let (w, h) = (96u32, 64u32);
        // Fine 2px alternating magenta/green UI syntax-highlighting pattern
        let mut src = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                if (x / 2).is_multiple_of(2) {
                    src[idx] = 225;
                    src[idx + 1] = 35;
                    src[idx + 2] = 215;
                } else {
                    src[idx] = 30;
                    src[idx + 1] = 215;
                    src[idx + 2] = 50;
                }
                src[idx + 3] = 255;
            }
        }

        for codec in [
            CodecFormat::H264,
            CodecFormat::H265,
            CodecFormat::Av1,
            CodecFormat::Vp9,
        ] {
            let mut enc = UnifiedVideoEncoder::new(codec, 6000);
            let mut dec = UnifiedVideoDecoder::new();

            let pkt = enc
                .encode_rgba_with_chroma(&src, w, h, ChromaSubsampling::Yuv444, true)
                .unwrap_or_else(|e| panic!("{codec:?} Yuv444 encode failed: {e}"));
            assert!(
                pkt.bitstream.starts_with(OD44_MAGIC)
                    || pkt.bitstream.starts_with(OD42_MAGIC)
                    || (codec == CodecFormat::Av1 && is_av1_obu_keyframe(&pkt.bitstream))
            );

            let native = dec
                .decode_native(codec, pkt.width, pkt.height, pkt.keyframe, &pkt.bitstream)
                .unwrap_or_else(|e| panic!("{codec:?} Yuv444 decode_native failed: {e}"));
            assert!(
                matches!(native, DecodedVideoOutput::I444 { .. }),
                "{codec:?} did not decode to DecodedVideoOutput::I444"
            );

            let rgba = native.into_rgba();
            assert_eq!((rgba.width, rgba.height), (w, h));
            let mad = mean_abs_diff(&src, &rgba.rgba);
            assert!(
                mad < 42.0,
                "{codec:?} Yuv444 reconstruction error too high: MAD={mad:.2}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn videotoolbox_h264_encodes_and_decodes_nv12() {
        let (w, h) = (320u32, 180u32);
        let mut enc = UnifiedVideoEncoder::new(CodecFormat::H264, 4000)
            .with_hardware_preference(true)
            .with_target_fps(60);
        let mut dec = UnifiedVideoDecoder::new().with_hardware_preference(true);
        let src = synthetic_test_rgba(w, h, 0);
        let pkt = enc
            .encode_rgba(&src, w, h, true)
            .expect("VideoToolbox H.264 encode");
        assert!(
            enc.is_hardware_active(),
            "expected macOS VideoToolbox H.264 encoder active"
        );
        let out = dec
            .decode_native(CodecFormat::H264, w, h, pkt.keyframe, &pkt.bitstream)
            .expect("VideoToolbox H.264 decode_native");
        assert!(dec.is_hardware_active());
        assert!(
            matches!(out, DecodedVideoOutput::Nv12 { .. }),
            "expected VideoToolbox NV12 output"
        );
        let rgba = out.into_rgba();
        assert_eq!((rgba.width, rgba.height), (w, h));
        let mad = mean_abs_diff(&src, &rgba.rgba);
        assert!(mad < 35.0, "VideoToolbox H.264 MAD too high: {mad:.2}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn videotoolbox_h265_encodes_and_decodes_nv12() {
        let (w, h) = (320u32, 180u32);
        let mut enc = UnifiedVideoEncoder::new(CodecFormat::H265, 4000)
            .with_hardware_preference(true)
            .with_target_fps(120);
        let mut dec = UnifiedVideoDecoder::new().with_hardware_preference(true);
        let src = synthetic_test_rgba(w, h, 24);
        let pkt = enc
            .encode_rgba(&src, w, h, true)
            .expect("VideoToolbox H.265 encode");
        assert!(
            enc.is_hardware_active(),
            "expected macOS VideoToolbox H.265 encoder active"
        );
        let out = dec
            .decode_native(CodecFormat::H265, w, h, pkt.keyframe, &pkt.bitstream)
            .expect("VideoToolbox H.265 decode_native");
        assert!(dec.is_hardware_active());
        assert!(
            matches!(out, DecodedVideoOutput::Nv12 { .. }),
            "expected VideoToolbox NV12 output"
        );
        let rgba = out.into_rgba();
        assert_eq!((rgba.width, rgba.height), (w, h));
        let mad = mean_abs_diff(&src, &rgba.rgba);
        assert!(mad < 35.0, "VideoToolbox H.265 MAD too high: {mad:.2}");
    }

    #[test]
    fn yuv444_hd_and_2k_polyphase_and_native_av1_roundtrip() {
        // Tests both >256px hardware OD44 / native AV1 4:4:4 and >4096-stacked-height (2560x1438 -> 4314 > 4096)
        // `OD42` polyphase H.264 (which previously crashed OpenH264 with `DimensionTooLarge`!).
        for (w, h, codec) in [
            (640u32, 360u32, CodecFormat::H264),
            (640u32, 360u32, CodecFormat::Av1),
            (2560u32, 1438u32, CodecFormat::H264),
        ] {
            let mut bgrx = vec![0u8; (w * h * 4) as usize];
            let mut expected_rgba = vec![0u8; (w * h * 4) as usize];
            for y in 0..h {
                for x in 0..w {
                    let idx = ((y * w + x) * 4) as usize;
                    let (r, g, b) = if ((x / 4) ^ (y / 4)).is_multiple_of(2) {
                        (230u8, 45u8, 210u8)
                    } else {
                        (35u8, 210u8, 60u8)
                    };
                    bgrx[idx] = b;
                    bgrx[idx + 1] = g;
                    bgrx[idx + 2] = r;
                    bgrx[idx + 3] = 0;
                    expected_rgba[idx] = r;
                    expected_rgba[idx + 1] = g;
                    expected_rgba[idx + 2] = b;
                    expected_rgba[idx + 3] = 255;
                }
            }

            let mut enc = UnifiedVideoEncoder::new(codec, 12_000);
            let mut dec = UnifiedVideoDecoder::new();
            for i in 0..2u32 {
                let pkt = enc
                    .encode_bgrx_with_chroma(&bgrx, w, h, ChromaSubsampling::Yuv444, i == 0)
                    .unwrap_or_else(|e| panic!("{codec:?} {w}x{h} Yuv444 encode failed: {e}"));
                let out = dec
                    .decode_native(pkt.codec, w, h, pkt.keyframe, &pkt.bitstream)
                    .unwrap_or_else(|e| panic!("{codec:?} {w}x{h} Yuv444 decode failed: {e}"));
                assert!(matches!(out, DecodedVideoOutput::I444 { .. }));
                assert_eq!(out.dimensions(), (w, h));
                if i == 1 {
                    let rgba = out.into_rgba();
                    let mad = mean_abs_diff(&expected_rgba, &rgba.rgba);
                    assert!(
                        mad < 28.0,
                        "{codec:?} {w}x{h} Yuv444 MAD too high: {mad:.2}"
                    );
                }
            }
        }
    }

    #[test]
    #[ignore]
    fn yuv444_1080p_2k_4k_speed_bench() {
        for (w, h) in [(1920u32, 1080u32), (2560u32, 1440u32), (3840u32, 2160u32)] {
            let mut bgrx = vec![0u8; (w * h * 4) as usize];
            for i in 0..(w * h) as usize {
                bgrx[i * 4] = ((i * 13) % 256) as u8;
                bgrx[i * 4 + 1] = ((i / (w as usize)) % 256) as u8;
                bgrx[i * 4 + 2] = ((i * 7) % 256) as u8;
                bgrx[i * 4 + 3] = 255;
            }
            for codec in [CodecFormat::H264, CodecFormat::H265, CodecFormat::Av1] {
                let mut enc = UnifiedVideoEncoder::new(codec, 12_000);
                let mut dec = UnifiedVideoDecoder::new();
                let mut enc_ms = Vec::new();
                let mut dec_ms = Vec::new();
                let mut magic = String::new();
                for f in 0..5u32 {
                    let t0 = std::time::Instant::now();
                    let Ok(pkt) =
                        enc.encode_bgrx_with_chroma(&bgrx, w, h, ChromaSubsampling::Yuv444, f == 0)
                    else {
                        break;
                    };
                    enc_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                    if f == 0 {
                        magic = if pkt.bitstream.starts_with(OD44_MAGIC) {
                            "OD44".to_owned()
                        } else if pkt.bitstream.starts_with(OD42_MAGIC) {
                            "OD42".to_owned()
                        } else {
                            "NATIVE_AV1_444".to_owned()
                        };
                    }
                    let td = std::time::Instant::now();
                    let out = dec
                        .decode_native(pkt.codec, w, h, pkt.keyframe, &pkt.bitstream)
                        .expect("decode Yuv444 bench packet");
                    dec_ms.push(td.elapsed().as_secs_f64() * 1000.0);
                    assert_eq!(out.dimensions(), (w, h));
                }
                println!(
                    "BENCH YUV444 {w}x{h} {codec:?} ({magic}) hw_enc={} enc_ms={:?} hw_dec={} dec_ms={:?}",
                    enc.is_hardware_active(),
                    enc_ms.iter().map(|v| format!("{v:.2}")).collect::<Vec<_>>(),
                    dec.is_hardware_active(),
                    dec_ms.iter().map(|v| format!("{v:.2}")).collect::<Vec<_>>(),
                );
            }
        }
    }

    /// Dark marks on white, like a page of text moved up by `scroll` pixels.
    pub(crate) fn text_page(width: u32, height: u32, scroll: u32) -> Vec<u8> {
        let mut px = vec![255u8; (width * height * 4) as usize];
        for y in 0..height {
            let row = y + scroll;
            if row % 22 >= 14 {
                continue;
            }
            for x in (0..width).filter(|x| x % 9 < 7) {
                let letter = (row / 22 * 211 + x / 9).wrapping_mul(2_654_435_761);
                if (letter >> (row % 22 / 2 * 3 + x % 9 / 2)) & 1 == 0 {
                    let at = ((y * width + x) * 4) as usize;
                    px[at..at + 3].fill(30);
                }
            }
        }
        px
    }

    /// Scrolls text for 1.5 s at 60 fps and checks what an H.264 encoder given 600 kbps makes of
    /// it: `encode` takes a page and whether to make it a keyframe.
    fn check_scrolling_text(
        w: u32,
        h: u32,
        mut encode: impl FnMut(&[u8], bool) -> (Vec<u8>, bool),
    ) {
        let mut dec = UnifiedVideoDecoder::new().with_hardware_preference(false);
        let mut moving = 0;
        for i in 0..90 {
            let page = text_page(w, h, i * 8);
            let asked = i == 0 || i == 70;
            let (bitstream, keyframe) = encode(&page, asked);
            assert_eq!(keyframe, asked, "keyframe at frame {i}");
            if (10..70).contains(&i) {
                moving += bitstream.len();
            }
            let out = dec
                .decode_to_rgba(CodecFormat::H264, w, h, keyframe, &bitstream)
                .expect("decode");
            if i == 69 {
                let diff = mean_abs_diff(&out.rgba, &page);
                assert!(diff < 8.0, "scrolled text is off by {diff:.1}");
            }
        }
        // The frames counted last a second.
        let kbps = moving * 8 / 1000;
        assert!(kbps < 2_500, "scrolling text took {kbps} kbps");
    }

    #[test]
    fn openh264_keeps_scrolling_text_small_and_readable() {
        let (w, h) = (1280, 720);
        let mut enc = UnifiedVideoEncoder::new(CodecFormat::H264, 600)
            .with_hardware_preference(false)
            .with_target_fps(60);
        check_scrolling_text(w, h, |page, keyframe| {
            let pkt = enc.encode_rgba(page, w, h, keyframe).expect("encode");
            (pkt.bitstream, pkt.keyframe)
        });
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_software_h264_keeps_scrolling_text_small_and_readable() {
        use crate::win_mft::MftHardwareEncoder;
        // Large enough for a first keyframe that overfills a buffer sized for 600 kbps.
        let (w, h) = (1920, 1088);
        // Windows N and some servers come without Media Foundation.
        let Ok(enc) = MftHardwareEncoder::try_new_software_h264(w, h, 600, 60) else {
            return;
        };
        assert!(!enc.is_hardware());
        check_scrolling_text(w, h, |page, keyframe| {
            enc.encode_rgba(page, w, h, keyframe).expect("encode")
        });
    }

    #[test]
    fn settling_frames_use_the_bits_of_their_interval() {
        let mut enc = UnifiedVideoEncoder::new(CodecFormat::H264, 4_500).with_target_fps(60);
        assert_eq!(enc.hw_kbps(4_500), 4_500);
        enc.set_settling_boost(true);
        // 50 ms hold three frames at 60 fps.
        assert_eq!(enc.hw_kbps(4_500), 13_500);
        enc.set_framerate(15);
        assert_eq!(enc.hw_kbps(4_500), 4_500);
    }

    #[test]
    fn post_motion_settling_force_encode_emits_clean_non_keyframe_p_frame() {
        use crate::{FrameSource, SyntheticFrameSource};

        struct StaticOnceSource {
            inner: SyntheticFrameSource,
            cached: Option<(u32, u32, Vec<u8>)>,
        }
        impl FrameSource for StaticOnceSource {
            fn displays(&self) -> Vec<omnidesk_proto::DisplayInfoWire> {
                self.inner.displays()
            }
            fn capture_rgba(&mut self, display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
                if let Some((w, h, ref buf)) = self.cached {
                    return Ok((w, h, buf.clone()));
                }
                let frame = self.inner.capture_rgba(display_id)?;
                self.cached = Some(frame.clone());
                Ok(frame)
            }
            fn capture_rgba_if_changed(
                &mut self,
                display_id: u32,
                force_frame: bool,
            ) -> Result<crate::CapturedRgbaFrame<'_>, String> {
                if self.cached.is_some() && !force_frame {
                    let d = self.displays()[0].clone();
                    return Ok((d.width, d.height, None));
                }
                let (w, h, buf) = self.capture_rgba(display_id)?;
                Ok((w, h, Some(std::borrow::Cow::Owned(buf))))
            }
        }

        let mut src = StaticOnceSource {
            inner: SyntheticFrameSource::new(640, 360),
            cached: None,
        };
        let mut enc = UnifiedVideoEncoder::new(CodecFormat::H264, 2_000);
        let mut dec = UnifiedVideoDecoder::new();

        // 1. Initial keyframe populates cached desktop
        let (_, _, kf) = src
            .capture_and_encode_video_with_options(
                0,
                &mut enc,
                ChromaSubsampling::Yuv420,
                true,
                false,
            )
            .expect("keyframe capture");
        let kf = kf.expect("initial keyframe");
        assert!(kf.keyframe);
        let out_kf = dec
            .decode_to_rgba(kf.codec, 640, 360, kf.keyframe, &kf.bitstream)
            .expect("decode keyframe");

        // 2. Static idle (`force_encode = false`) emits None
        let (_, _, idle) = src
            .capture_and_encode_video_with_options(
                0,
                &mut enc,
                ChromaSubsampling::Yuv420,
                false,
                false,
            )
            .expect("static skip");
        assert!(idle.is_none());

        // 3. Settling pass (`force_keyframe = false, force_encode = true`) emits clean P-frame
        enc.set_settling_boost(true);
        let (_, _, settle) = src
            .capture_and_encode_video_with_options(
                0,
                &mut enc,
                ChromaSubsampling::Yuv420,
                false,
                true,
            )
            .expect("settling p-frame");
        enc.set_settling_boost(false);
        let settle = settle.expect("settling packet must be emitted");
        assert!(!settle.keyframe, "settling frame must be a delta P-frame");
        let out_settle = dec
            .decode_to_rgba(settle.codec, 640, 360, settle.keyframe, &settle.bitstream)
            .expect("decode settling P-frame");
        assert_eq!(
            (out_kf.width, out_kf.height),
            (out_settle.width, out_settle.height)
        );
    }
}
