//! Windows Media Foundation Transform (`IMFTransform`) GPU hardware video encoder & decoder
//! data-plane (NVENC / Intel Quick Sync / AMD AMF / DXVA2) with thread-isolated COM execution,
//! `MF_LOW_LATENCY` zero-buffering configuration, and proper Sync + Async MFT event handling.

use crate::yuv::{
    I420Frame, I444Frame, Nv12Frame, bgrx_to_nv12_into, bgrx_to_tri_nv12_into,
    extract_tri_luma_to_i444, nv12_to_i420, pack_nv12_surface, rgba_to_nv12_into,
    rgba_to_tri_nv12_into,
};
use omnidesk_proto::CodecFormat;
use std::sync::{Mutex, mpsc};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
    D3D11_DECODER_PROFILE_AV1_VLD_PROFILE0, D3D11_DECODER_PROFILE_H264_VLD_NOFGT,
    D3D11_DECODER_PROFILE_HEVC_VLD_MAIN, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE,
    D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING, D3D11CreateDevice, ID3D11Device,
    ID3D11DeviceContext, ID3D11Multithread, ID3D11Texture2D, ID3D11VideoDevice,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC};
use windows::Win32::Media::MediaFoundation::{
    IMF2DBuffer, IMFActivate, IMFDXGIBuffer, IMFDXGIDeviceManager, IMFMediaBuffer,
    IMFMediaEventGenerator, IMFMediaType, IMFSample, IMFTransform,
    MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS, METransformDrainComplete, METransformHaveOutput,
    METransformNeedInput, MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_EVENT_FLAG_NO_WAIT, MF_LOW_LATENCY, MF_MT_AVG_BITRATE,
    MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE,
    MF_MT_MPEG_SEQUENCE_HEADER, MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE, MF_SA_D3D11_AWARE,
    MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION, MFCreateDXGIDeviceManager,
    MFCreateDXGISurfaceBuffer, MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample,
    MFMediaType_Video, MFShutdown, MFStartup, MFT_CATEGORY_VIDEO_DECODER,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG, MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE,
    MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT, MFT_MESSAGE_COMMAND_DRAIN,
    MFT_MESSAGE_COMMAND_FLUSH, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER,
    MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MFT_REGISTER_TYPE_INFO, MFTEnumEx, MFVideoFormat_AV1, MFVideoFormat_H264, MFVideoFormat_HEVC,
    MFVideoFormat_NV12, MFVideoFormat_VP90,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::core::{GUID, Interface};

#[derive(Clone)]
struct SendD3D11Device(ID3D11Device);
// SAFETY: `ID3D11Device` is thread-safe (`SetMultithreadProtected(true)` is enabled before sharing).
unsafe impl Send for SendD3D11Device {}
unsafe impl Sync for SendD3D11Device {}

#[derive(Clone)]
struct SendD3D11Texture2D(ID3D11Texture2D);
// SAFETY: `ID3D11Texture2D` is backed by a multithread-protected `ID3D11Device` and flushed prior to handoff.
unsafe impl Send for SendD3D11Texture2D {}
unsafe impl Sync for SendD3D11Texture2D {}

/// Windows 10+ `IMFActivate` attribute storing the `LUID` (`UINT64`) of a hardware MFT's GPU adapter.
const MFT_ENUM_ADAPTER_LUID: GUID = GUID::from_u128(0x1d39518c_e220_4da8_a07f_ba172552d6b1);

/// Minimum coded dimensions for GPU hardware MFTs (NVENC/QSV/AMF reject tiny sub-256 surfaces).
pub const MIN_HW_MFT_DIM: u32 = 256;

/// Hardware MFT acceleration status discovered on the local Windows GPU/drivers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WindowsMftCapabilities {
    pub h265_hw_encoder: bool,
    pub h265_hw_decoder: bool,
    pub h264_hw_encoder: bool,
    pub h264_hw_decoder: bool,
    pub av1_hw_encoder: bool,
    pub av1_hw_decoder: bool,
    pub vp9_hw_encoder: bool,
    pub vp9_hw_decoder: bool,
}

/// Lists the Media Foundation transforms for `subtype` that match `flags`, preferred first.
unsafe fn enum_mfts(
    category: GUID,
    subtype: GUID,
    is_encoder: bool,
    flags: MFT_ENUM_FLAG,
) -> Result<Vec<IMFActivate>, String> {
    let type_info = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: subtype,
    };
    let (input, output) = if is_encoder {
        (None, Some(&raw const type_info))
    } else {
        (Some(&raw const type_info), None)
    };
    let mut activates: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count: u32 = 0;
    unsafe {
        MFTEnumEx(
            category,
            flags | MFT_ENUM_FLAG_SORTANDFILTER,
            input,
            output,
            &mut activates,
            &mut count,
        )
    }
    .map_err(|e| format!("MFTEnumEx failed: {e}"))?;
    if activates.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: on success `activates` points to `count` entries owned by the caller; each is
    // taken exactly once before the array itself is freed.
    unsafe {
        let found = std::slice::from_raw_parts_mut(activates, count as usize)
            .iter_mut()
            .filter_map(Option::take)
            .collect();
        CoTaskMemFree(Some(activates.cast()));
        Ok(found)
    }
}

/// Frames a trial encode may take before the encoder counts as not working: some drivers answer
/// the first frame or two with "no output yet".
const TRIAL_FRAMES: usize = 5;

/// Whether the GPU really encodes `codec`: a driver may register an encoder and then refuse to run
/// it, so this encodes a frame to find out.
fn hardware_encoder_works(codec: CodecFormat) -> bool {
    const W: u32 = 1280;
    const H: u32 = 720;
    let enc = match MftHardwareEncoder::try_new_internal(codec, W, H, 1_000, 30, None, true) {
        Ok(enc) => enc,
        Err(e) => {
            tracing::debug!(?codec, error = %e, "No hardware encoder");
            return false;
        }
    };
    let gray = vec![128u8; (W * H * 4) as usize];
    let mut last_err = String::new();
    for _ in 0..TRIAL_FRAMES {
        match enc.encode_bgrx(&gray, W, H, true) {
            Ok((bitstream, _)) if !bitstream.is_empty() => return true,
            Ok(_) => "empty output".clone_into(&mut last_err),
            Err(e) => last_err = e,
        }
    }
    tracing::warn!(?codec, error = %last_err, "Hardware encoder is present but its trial encode failed");
    false
}

/// Whether the GPU driver decodes `profile` into the NV12 surfaces the decoder path uses.
fn gpu_decodes(device: &ID3D11Device, profile: &GUID) -> bool {
    let Ok(video) = device.cast::<ID3D11VideoDevice>() else {
        return false;
    };
    // SAFETY: a plain capability query on a live device.
    unsafe { video.CheckVideoDecoderFormat(profile, DXGI_FORMAT_NV12) }.is_ok_and(|ok| ok.as_bool())
}

/// Probes which codecs the GPU encodes and decodes. Software transforms, which Windows registers
/// next to the hardware ones, do not count. VP9 has no hardware path in this crate.
/// Never fails — returns all-false on headless/Server Core environments without MF.
pub fn probe_windows_mft_codecs() -> WindowsMftCapabilities {
    let com_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let need_co_uninit = com_hr.is_ok();

    let mf_ok = unsafe { MFStartup(MF_VERSION, 0) }.is_ok();
    let caps = if mf_ok {
        let device = unsafe { create_decoder_d3d11_manager() }.map(|(device, _, _)| device);
        let decodes = |subtype: GUID, profile: &GUID| {
            let any = MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_ASYNCMFT;
            device.as_ref().is_some_and(|d| gpu_decodes(d, profile))
                && unsafe { enum_mfts(MFT_CATEGORY_VIDEO_DECODER, subtype, false, any) }
                    .is_ok_and(|found| !found.is_empty())
        };
        let c = WindowsMftCapabilities {
            h265_hw_encoder: hardware_encoder_works(CodecFormat::H265),
            h265_hw_decoder: decodes(MFVideoFormat_HEVC, &D3D11_DECODER_PROFILE_HEVC_VLD_MAIN),
            h264_hw_encoder: hardware_encoder_works(CodecFormat::H264),
            h264_hw_decoder: decodes(MFVideoFormat_H264, &D3D11_DECODER_PROFILE_H264_VLD_NOFGT),
            av1_hw_encoder: hardware_encoder_works(CodecFormat::Av1),
            av1_hw_decoder: decodes(MFVideoFormat_AV1, &D3D11_DECODER_PROFILE_AV1_VLD_PROFILE0),
            vp9_hw_encoder: false,
            vp9_hw_decoder: false,
        };
        drop(device);
        let _ = unsafe { MFShutdown() };
        c
    } else {
        WindowsMftCapabilities::default()
    };

    if need_co_uninit {
        unsafe { CoUninitialize() };
    }

    caps
}

fn pack_u32_pair(hi: u32, lo: u32) -> u64 {
    (u64::from(hi) << 32) | u64::from(lo)
}

fn codec_to_mf_subtype(codec: CodecFormat) -> Option<GUID> {
    match codec {
        CodecFormat::H264 => Some(MFVideoFormat_H264),
        CodecFormat::H265 => Some(MFVideoFormat_HEVC),
        CodecFormat::Av1 => Some(MFVideoFormat_AV1),
        CodecFormat::Vp9 => Some(MFVideoFormat_VP90),
        CodecFormat::TileLz4 => None,
    }
}

/// Holds an activated `IMFTransform` together with its owning `IMFActivate` so the activate
/// object stays alive for the full MFT lifetime and shuts down cleanly before `MFShutdown()`.
struct ActivatedMft {
    activate: IMFActivate,
    mft: IMFTransform,
    event_gen: Option<IMFMediaEventGenerator>,
    /// Runs on the GPU rather than being a software transform.
    hardware: bool,
}

impl ActivatedMft {
    unsafe fn shutdown(self) {
        drop(self.event_gen);
        drop(self.mft);
        let _ = unsafe { self.activate.ShutdownObject() };
        drop(self.activate);
    }
}

unsafe fn create_sample_from_slice(
    bytes: &[u8],
    pts_100ns: i64,
    dur_100ns: i64,
) -> Result<IMFSample, String> {
    let buf: IMFMediaBuffer = unsafe { MFCreateMemoryBuffer(bytes.len() as u32) }
        .map_err(|e| format!("MFCreateMemoryBuffer: {e}"))?;
    let mut dst_ptr: *mut u8 = std::ptr::null_mut();
    unsafe { buf.Lock(&mut dst_ptr, None, None) }.map_err(|e| format!("Lock buffer: {e}"))?;
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst_ptr, bytes.len());
        let _ = buf.Unlock();
        buf.SetCurrentLength(bytes.len() as u32)
            .map_err(|e| format!("SetCurrentLength: {e}"))?;
    }
    let sample: IMFSample =
        unsafe { MFCreateSample() }.map_err(|e| format!("MFCreateSample: {e}"))?;
    unsafe {
        sample
            .AddBuffer(&buf)
            .map_err(|e| format!("AddBuffer: {e}"))?;
        let _ = sample.SetSampleTime(pts_100ns);
        let _ = sample.SetSampleDuration(dur_100ns);
    }
    Ok(sample)
}

unsafe fn create_sample_from_dxgi_texture(
    tex: &ID3D11Texture2D,
    pts_100ns: i64,
    dur_100ns: i64,
) -> Result<IMFSample, String> {
    let buf: IMFMediaBuffer =
        unsafe { MFCreateDXGISurfaceBuffer(&ID3D11Texture2D::IID, tex, 0, false) }
            .map_err(|e| format!("MFCreateDXGISurfaceBuffer: {e}"))?;
    if let Ok(max_len) = unsafe { buf.GetMaxLength() }
        && max_len > 0
    {
        let _ = unsafe { buf.SetCurrentLength(max_len) };
    }
    let sample: IMFSample =
        unsafe { MFCreateSample() }.map_err(|e| format!("MFCreateSample: {e}"))?;
    unsafe {
        sample
            .AddBuffer(&buf)
            .map_err(|e| format!("AddBuffer(DXGI): {e}"))?;
        let _ = sample.SetSampleTime(pts_100ns);
        let _ = sample.SetSampleDuration(dur_100ns);
    }
    Ok(sample)
}

unsafe fn copy_sample_bytes(sample: &IMFSample) -> Result<Vec<u8>, String> {
    let buf = unsafe { sample.ConvertToContiguousBuffer() }
        .map_err(|e| format!("ConvertToContiguousBuffer: {e}"))?;
    let mut ptr: *mut u8 = std::ptr::null_mut();
    let mut cur_len: u32 = 0;
    unsafe { buf.Lock(&mut ptr, None, Some(&mut cur_len)) }
        .map_err(|e| format!("Lock contiguous: {e}"))?;
    let out = if ptr.is_null() || cur_len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(ptr, cur_len as usize).to_vec() }
    };
    let _ = unsafe { buf.Unlock() };
    Ok(out)
}

/// Locks the sample's contiguous buffer and hands the bytes to `f` without copying them first.
unsafe fn with_sample_bytes<R>(
    sample: &IMFSample,
    f: impl FnOnce(&[u8]) -> Result<R, String>,
) -> Result<R, String> {
    let buf = unsafe { sample.ConvertToContiguousBuffer() }
        .map_err(|e| format!("ConvertToContiguousBuffer: {e}"))?;
    let mut ptr: *mut u8 = std::ptr::null_mut();
    let mut cur_len: u32 = 0;
    unsafe { buf.Lock(&mut ptr, None, Some(&mut cur_len)) }
        .map_err(|e| format!("Lock contiguous: {e}"))?;
    let bytes: &[u8] = if ptr.is_null() || cur_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, cur_len as usize) }
    };
    let res = f(bytes);
    let _ = unsafe { buf.Unlock() };
    res
}

unsafe fn pull_one_output_sample(
    mft: &IMFTransform,
    fallback_alloc: u32,
) -> Result<Option<IMFSample>, windows::core::Error> {
    let out_info = unsafe { mft.GetOutputStreamInfo(0) }.unwrap_or_default();
    let provides = (out_info.dwFlags
        & ((MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0)
            as u32))
        != 0;
    let alloc = out_info.cbSize.max(fallback_alloc);
    let pre_sample = if provides {
        None
    } else {
        let s = unsafe { MFCreateSample() }?;
        let b = unsafe { MFCreateMemoryBuffer(alloc) }?;
        unsafe { s.AddBuffer(&b) }?;
        Some(s)
    };
    let mut out_buf = [MFT_OUTPUT_DATA_BUFFER {
        dwStreamID: 0,
        pSample: std::mem::ManuallyDrop::new(pre_sample),
        dwStatus: 0,
        pEvents: std::mem::ManuallyDrop::new(None),
    }];
    let mut status = 0u32;
    let hr = unsafe { mft.ProcessOutput(0, &mut out_buf, &mut status) };
    let sample_opt = unsafe { std::mem::ManuallyDrop::take(&mut out_buf[0].pSample) };
    let _ = unsafe { std::mem::ManuallyDrop::take(&mut out_buf[0].pEvents) };
    hr?;
    Ok(sample_opt)
}

unsafe fn pull_one_output(
    mft: &IMFTransform,
    fallback_alloc: u32,
) -> Result<Option<Vec<u8>>, windows::core::Error> {
    if let Some(s) = unsafe { pull_one_output_sample(mft, fallback_alloc)? } {
        let bytes = unsafe { copy_sample_bytes(&s) }.unwrap_or_default();
        return Ok(Some(bytes));
    }
    Ok(None)
}

/// Standard Windows `ICodecAPI` GUIDs applied via `IMFAttributes` for zero-B-frame low-latency GPU encoding.
const CODECAPI_AV_LOW_LATENCY_MODE: GUID = GUID::from_u128(0x9c27891a_ed7a_40e1_88e8_b22727a024ee);
const CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT: GUID =
    GUID::from_u128(0x8d390aac_dc5c_4200_b57f_814d04babab2);
const CODECAPI_AV_ENC_MPV_GOP_SIZE: GUID = GUID::from_u128(0x95f31b26_95a4_41aa_9303_246a7fc6eef1);
/// Frames between automatic keyframes: about a minute of continuous motion. Frames are only
/// encoded while the screen changes and the viewer requests a keyframe after a loss, so a short
/// GOP only spent bits on keyframes in the middle of motion.
const MFT_GOP_FRAMES: u32 = 3600;
const CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME: GUID =
    GUID::from_u128(0x398c1b98_8353_475a_9ef2_8f265d260345);
const CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE: GUID =
    GUID::from_u128(0xf7222374_2144_4815_b550_a37f8e12ee52);
const CODECAPI_AV_ENC_COMMON_RATE_CONTROL_MODE: GUID =
    GUID::from_u128(0x1c0608e9_370c_4710_8a58_cb6181c42423);
const CODECAPI_AV_ENC_COMMON_QUALITY_VS_SPEED: GUID =
    GUID::from_u128(0x98332df8_03cd_476b_89fa_3f9e442dec9f);
const CODECAPI_AV_ENC_H264_CABAC_ENABLE: GUID =
    GUID::from_u128(0xee6cad62_d305_4248_a50e_e1b255f7caf8);
const CODECAPI_AV_ENC_COMMON_BUFFER_SIZE: GUID =
    GUID::from_u128(0x0db96574_b6a4_4c8b_8106_3773de0310cd);
const CODECAPI_AV_ENC_VIDEO_MAX_QP: GUID = GUID::from_u128(0x3daf6f66_a6a7_45e0_a8e5_f2743f46a3a2);
/// Rate control buffer of the software H.264 encoder, in bits: room for a 4K keyframe full of text
/// (4 MB). Left alone, the encoder sizes it from the bitrate it starts with. One keyframe then
/// overfills it, and from there on every frame is encoded almost from scratch: scrolling text took
/// 68 Mbps at a target of 1 Mbps and did not recover when the target rose.
const SOFTWARE_H264_BUFFER_BITS: u32 = 100_000_000;
/// Coarsest quantizer of the software H.264 encoder: at its own limit of 51 text is unreadable.
const SOFTWARE_H264_MAX_QP: u32 = 36;
const IID_ICODEC_API: GUID = GUID::from_u128(0x901db4c7_31ce_41a2_85dc_8fa0bf41b8da);

#[repr(C)]
struct RawVariant {
    vt: u16,
    w_reserved1: u16,
    w_reserved2: u16,
    w_reserved3: u16,
    payload: [usize; 2],
}

#[repr(C)]
struct RawCodecApiVtbl {
    query_interface: unsafe extern "system" fn(
        *mut std::ffi::c_void,
        *const GUID,
        *mut *mut std::ffi::c_void,
    ) -> windows::core::HRESULT,
    add_ref: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
    release: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
    is_supported:
        unsafe extern "system" fn(*mut std::ffi::c_void, *const GUID) -> windows::core::HRESULT,
    is_modifiable:
        unsafe extern "system" fn(*mut std::ffi::c_void, *const GUID) -> windows::core::HRESULT,
    get_parameter_range: *const std::ffi::c_void,
    get_parameter_values: *const std::ffi::c_void,
    get_default_value: *const std::ffi::c_void,
    get_value: unsafe extern "system" fn(
        *mut std::ffi::c_void,
        *const GUID,
        *mut RawVariant,
    ) -> windows::core::HRESULT,
    set_value: unsafe extern "system" fn(
        *mut std::ffi::c_void,
        *const GUID,
        *const RawVariant,
    ) -> windows::core::HRESULT,
}

#[repr(C)]
struct RawCodecApiObj {
    vtbl: *const RawCodecApiVtbl,
}

unsafe fn codec_api_set_variant(mft: &IMFTransform, prop: &GUID, var: &RawVariant) -> bool {
    let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    if unsafe { mft.query(&IID_ICODEC_API, &mut ptr) }.is_err() || ptr.is_null() {
        return false;
    }
    let obj = ptr.cast::<RawCodecApiObj>();
    let hr = unsafe { ((*(*obj).vtbl).set_value)(ptr, prop, var) };
    unsafe { ((*(*obj).vtbl).release)(ptr) };
    hr.is_ok()
}

unsafe fn codec_api_set_u32(mft: &IMFTransform, prop: &GUID, val: u32) -> bool {
    let var = RawVariant {
        vt: 19, // VT_UI4
        w_reserved1: 0,
        w_reserved2: 0,
        w_reserved3: 0,
        payload: [val as usize, 0],
    };
    unsafe { codec_api_set_variant(mft, prop, &var) }
}

/// Sets up the software H.264 encoder of Windows. It reads these only before its output type is set,
/// and drops a longer keyframe interval without an error afterwards.
unsafe fn configure_software_h264(mft: &IMFTransform) {
    let values = [
        // eAVEncCommonRateControlMode_CBR
        (&CODECAPI_AV_ENC_COMMON_RATE_CONTROL_MODE, 0),
        (
            &CODECAPI_AV_ENC_COMMON_BUFFER_SIZE,
            SOFTWARE_H264_BUFFER_BITS,
        ),
        (&CODECAPI_AV_ENC_VIDEO_MAX_QP, SOFTWARE_H264_MAX_QP),
        (&CODECAPI_AV_ENC_MPV_GOP_SIZE, MFT_GOP_FRAMES),
    ];
    for (prop, value) in values {
        if !unsafe { codec_api_set_u32(mft, prop, value) } {
            tracing::warn!(?prop, value, "Software H.264 encoder refused a setting");
        }
    }
    if !unsafe { codec_api_set_bool(mft, &CODECAPI_AV_ENC_H264_CABAC_ENABLE, true) } {
        tracing::warn!("Software H.264 encoder refused CABAC");
    }
}

unsafe fn codec_api_set_bool(mft: &IMFTransform, prop: &GUID, val: bool) -> bool {
    let var = RawVariant {
        vt: 11, // VT_BOOL
        w_reserved1: 0,
        w_reserved2: 0,
        w_reserved3: 0,
        payload: [if val { 0xFFFFusize } else { 0 }, 0],
    };
    if unsafe { codec_api_set_variant(mft, prop, &var) } {
        true
    } else {
        unsafe { codec_api_set_u32(mft, prop, u32::from(val)) }
    }
}

fn has_encoded_keyframe(codec: CodecFormat, bitstream: &[u8]) -> bool {
    match codec {
        CodecFormat::H264 => crate::video_codec::scan_h264_annexb_nalus(bitstream)
            .iter()
            .any(|n| n.first().is_some_and(|h| (h & 0x1F) == 5)),
        CodecFormat::H265 => split_annexb_nalus(bitstream)
            .iter()
            .any(|n| n.len() >= 2 && (16..=21).contains(&((n[0] >> 1) & 0x3F))),
        CodecFormat::Av1 => crate::video_codec::is_av1_obu_keyframe(bitstream),
        _ => false,
    }
}

unsafe fn harvest_h264_seq_header_from_mft(
    mft: &IMFTransform,
    cached_sps: &mut Vec<u8>,
    cached_pps: &mut Vec<u8>,
) {
    let Ok(mt) = (unsafe { mft.GetOutputCurrentType(0) }) else {
        return;
    };
    let Ok(blob_len) = (unsafe { mt.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) }) else {
        return;
    };
    if blob_len == 0 || blob_len > 16_384 {
        return;
    }
    let mut blob = vec![0u8; blob_len as usize];
    if unsafe { mt.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut blob, None) }.is_ok() {
        let _ = crate::video_codec::normalize_h264_annexb_with_param_sets(
            &blob, false, cached_sps, cached_pps,
        );
    }
}

unsafe fn harvest_av1_seq_header_from_mft(mft: &IMFTransform, cached_seq_obu: &mut Vec<u8>) {
    let Ok(mt) = (unsafe { mft.GetOutputCurrentType(0) }) else {
        return;
    };
    let Ok(blob_len) = (unsafe { mt.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) }) else {
        return;
    };
    if blob_len == 0 || blob_len > 16_384 {
        return;
    }
    let mut blob = vec![0u8; blob_len as usize];
    if unsafe { mt.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut blob, None) }.is_ok() {
        // An AV1 MFT may expose raw OBUs or an ISOBMFF `av1C` record (4-byte header + configOBUs).
        let candidate = if blob.len() > 4 && (blob[0] & 0x81) == 0x81 {
            &blob[4..]
        } else {
            blob.as_slice()
        };
        let _ = crate::video_codec::normalize_av1_obus_with_seq_header(
            candidate,
            false,
            cached_seq_obu,
        );
    }
}

fn split_annexb_nalus(data: &[u8]) -> Vec<&[u8]> {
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

fn unescape_rbsp(nalu: &[u8], max_out: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(nalu.len().min(max_out));
    let mut i = 0;
    while i < nalu.len() && out.len() < max_out {
        if i + 2 < nalu.len() && nalu[i] == 0 && nalu[i + 1] == 0 && nalu[i + 2] == 3 {
            out.push(0);
            out.push(0);
            i += 3;
        } else {
            out.push(nalu[i]);
            i += 1;
        }
    }
    out
}

/// Converts Annex-B HEVC output from Windows Hardware MFT (`NVENC` / `AMF` / `QSV`) into OmniDesk's
/// cross-platform `ODHV` (`ISO/IEC 14496-15 hvcC` + 4-byte BE length-prefixed NALUs) container so
/// any peer decoder (`zvidlib-hevc-decoder` or hardware) can initialize and decode immediately.
fn annexb_hevc_to_odhv(
    annexb: &[u8],
    cached_vps: &mut Vec<u8>,
    cached_sps: &mut Vec<u8>,
    cached_pps: &mut Vec<u8>,
) -> Result<(Vec<u8>, bool), String> {
    let mut sample_payload = Vec::with_capacity(annexb.len());
    let mut is_idr = false;

    for nalu in split_annexb_nalus(annexb) {
        if nalu.len() < 2 {
            continue;
        }
        let nal_type = (nalu[0] >> 1) & 0x3F;
        match nal_type {
            32 => *cached_vps = nalu.to_vec(),
            33 => *cached_sps = nalu.to_vec(),
            34 => *cached_pps = nalu.to_vec(),
            35 => {} // Skip Access Unit Delimiter
            t => {
                if (16..=21).contains(&t) {
                    is_idr = true;
                }
                sample_payload.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
                sample_payload.extend_from_slice(nalu);
            }
        }
    }

    if cached_sps.is_empty() || cached_pps.is_empty() {
        return Err("hardware HEVC encoder did not emit SPS/PPS parameter sets".to_owned());
    }
    if sample_payload.is_empty() {
        return Err("hardware HEVC encoder emitted empty slice payload".to_owned());
    }

    // Extract 12-byte general profile_tier_level from SPS RBSP bytes [3..15]
    let sps_rbsp = unescape_rbsp(cached_sps, 32);
    let mut ptl = [0u8; 12];
    if sps_rbsp.len() >= 15 {
        ptl.copy_from_slice(&sps_rbsp[3..15]);
    } else {
        // Fallback Main Profile Level 4.1 header
        ptl[0] = 0x01;
        ptl[1] = 0x60;
        ptl[11] = 123;
    }

    let mut arrays: Vec<(u8, &[u8])> = Vec::with_capacity(3);
    if !cached_vps.is_empty() {
        arrays.push((32, cached_vps.as_slice()));
    }
    arrays.push((33, cached_sps.as_slice()));
    arrays.push((34, cached_pps.as_slice()));

    let mut hvcc = Vec::with_capacity(23 + arrays.len() * 64);
    hvcc.push(1); // configurationVersion = 1
    hvcc.extend_from_slice(&ptl);
    hvcc.extend_from_slice(&[0xF0, 0x00]); // min_spatial_segmentation_idc = 0
    hvcc.push(0xFC); // parallelismType = 0
    hvcc.push(0xFD); // chromaFormat = 1 (4:2:0)
    hvcc.push(0xF8); // bitDepthLumaMinus8 = 0
    hvcc.push(0xF8); // bitDepthChromaMinus8 = 0
    hvcc.extend_from_slice(&[0x00, 0x00]); // avgFrameRate = 0
    hvcc.push(0x0F); // numTemporalLayers=1, temporalIdNested=1, lengthSizeMinusOne=3 (4B)
    hvcc.push(arrays.len() as u8);
    for (nal_type, data) in arrays {
        hvcc.push(0x80 | nal_type);
        hvcc.extend_from_slice(&1u16.to_be_bytes());
        hvcc.extend_from_slice(&(data.len() as u16).to_be_bytes());
        hvcc.extend_from_slice(data);
    }

    let mut framed = Vec::with_capacity(8 + hvcc.len() + sample_payload.len());
    framed.extend_from_slice(b"ODHV");
    framed.extend_from_slice(&(hvcc.len() as u32).to_be_bytes());
    framed.extend_from_slice(&hvcc);
    framed.extend_from_slice(&sample_payload);
    Ok((framed, is_idr))
}

#[allow(clippy::too_many_arguments)]
unsafe fn activate_and_configure_hw_encoder(
    codec: CodecFormat,
    subtype: GUID,
    coded_w: u32,
    coded_h: u32,
    bitrate_kbps: u32,
    fps: u32,
    dxgi_mgr: Option<&IMFDXGIDeviceManager>,
    adapter_luid: Option<i64>,
    hardware: bool,
) -> Result<ActivatedMft, String> {
    let eff_fps = fps.clamp(15, 144);
    let flags = if hardware {
        MFT_ENUM_FLAG_HARDWARE
    } else {
        MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_ASYNCMFT
    };
    let candidates = unsafe { enum_mfts(MFT_CATEGORY_VIDEO_ENCODER, subtype, true, flags) }?;
    if candidates.is_empty() {
        return Err("no matching encoder MFT found".to_owned());
    }

    let mut chosen: Option<ActivatedMft> = None;
    let mut last_err = "failed to configure any encoder MFT".to_owned();

    let profiles: &[Option<u32>] = match codec {
        // Prefer H.264 High (100) + CABAC -> Main (77) -> Baseline (66) for cleaner P-frame text.
        CodecFormat::H264 => &[Some(100), Some(77), Some(66), None],
        // HEVC Main 4:2:0 8-bit (1)
        CodecFormat::H265 => &[Some(1), None],
        // AV1 Main 4:2:0 8-bit (0)
        CodecFormat::Av1 => &[Some(0), None],
        _ => &[None],
    };

    for act in candidates {
        if chosen.is_some() {
            drop(act);
            continue;
        }
        // On multi-GPU / hybrid Optimus hosts, filter to the exact adapter owning our D3D11 texture!
        if dxgi_mgr.is_some()
            && let Some(target_luid) = adapter_luid
            && let Ok(mft_luid) = unsafe { act.GetUINT64(&MFT_ENUM_ADAPTER_LUID) }
            && mft_luid != (target_luid as u64)
        {
            last_err =
                format!("adapter LUID mismatch (mft={mft_luid:#x}, capture={target_luid:#x})");
            drop(act);
            continue;
        }
        let mft = match unsafe { act.ActivateObject::<IMFTransform>() } {
            Ok(m) => m,
            Err(e) => {
                last_err = format!("ActivateObject: {e}");
                let _ = unsafe { act.ShutdownObject() };
                continue;
            }
        };

        let mut is_async = false;
        let mut d3d11_aware = false;
        if let Ok(attrs) = unsafe { mft.GetAttributes() } {
            if unsafe { attrs.GetUINT32(&MF_TRANSFORM_ASYNC) }.unwrap_or(0) != 0 {
                let _ = unsafe { attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1) };
                is_async = true;
            }
            d3d11_aware = unsafe { attrs.GetUINT32(&MF_SA_D3D11_AWARE) }.unwrap_or(0) != 0;
            let _ = unsafe { attrs.SetUINT32(&MF_LOW_LATENCY, 1) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_LOW_LATENCY_MODE, 1) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT, 0) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_ENC_MPV_GOP_SIZE, MFT_GOP_FRAMES) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_ENC_COMMON_QUALITY_VS_SPEED, 60) };
        }

        if let Some(mgr) = dxgi_mgr {
            if !d3d11_aware {
                last_err = "encoder MFT does not advertise MF_SA_D3D11_AWARE".to_owned();
                drop(mft);
                let _ = unsafe { act.ShutdownObject() };
                continue;
            }
            if let Err(e) =
                unsafe { mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.as_raw() as usize) }
            {
                last_err = format!("MFT_MESSAGE_SET_D3D_MANAGER: {e}");
                drop(mft);
                let _ = unsafe { act.ShutdownObject() };
                continue;
            }
        }

        if !hardware {
            unsafe { configure_software_h264(&mft) };
        } else if !unsafe { codec_api_set_u32(&mft, &CODECAPI_AV_ENC_MPV_GOP_SIZE, MFT_GOP_FRAMES) }
        {
            tracing::debug!(?codec, "GPU encoder refused the keyframe interval");
        }
        #[cfg(test)]
        unsafe {
            trial::apply(&mft);
        }

        let mut out_ok = false;
        for &prof in profiles {
            let Ok(out_mt) = (unsafe { MFCreateMediaType() }) else {
                break;
            };
            let _ = unsafe { out_mt.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video) };
            let _ = unsafe { out_mt.SetGUID(&MF_MT_SUBTYPE, &subtype) };
            let _ = unsafe {
                out_mt.SetUINT32(
                    &MF_MT_AVG_BITRATE,
                    bitrate_kbps.max(300).saturating_mul(1000),
                )
            };
            let _ = unsafe { out_mt.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(coded_w, coded_h)) };
            let _ = unsafe { out_mt.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(eff_fps, 1)) };
            let _ = unsafe { out_mt.SetUINT32(&MF_MT_INTERLACE_MODE, 2) };
            let _ = unsafe { out_mt.SetUINT32(&MF_LOW_LATENCY, 1) };
            if let Some(p) = prof {
                let _ = unsafe { out_mt.SetUINT32(&MF_MT_MPEG2_PROFILE, p) };
            }
            match unsafe { mft.SetOutputType(0, &out_mt, 0) } {
                Ok(()) => {
                    out_ok = true;
                    break;
                }
                Err(e) => {
                    last_err = format!("SetOutputType(profile={prof:?}): {e}");
                }
            }
        }
        if !out_ok {
            drop(mft);
            let _ = unsafe { act.ShutdownObject() };
            continue;
        }

        let mut input_set = false;
        for idx in 0..32u32 {
            let Ok(avail) = (unsafe { mft.GetInputAvailableType(0, idx) }) else {
                break;
            };
            if let Ok(sub) = unsafe { avail.GetGUID(&MF_MT_SUBTYPE) }
                && sub == MFVideoFormat_NV12
            {
                let _ =
                    unsafe { avail.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(coded_w, coded_h)) };
                let _ = unsafe { avail.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(eff_fps, 1)) };
                let _ = unsafe { avail.SetUINT32(&MF_MT_INTERLACE_MODE, 2) };
                if unsafe { mft.SetInputType(0, &avail, 0) }.is_ok() {
                    input_set = true;
                    break;
                }
            }
        }
        if !input_set && let Ok(in_mt) = unsafe { MFCreateMediaType() } {
            let _ = unsafe { in_mt.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video) };
            let _ = unsafe { in_mt.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12) };
            let _ = unsafe { in_mt.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(coded_w, coded_h)) };
            let _ = unsafe { in_mt.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(eff_fps, 1)) };
            let _ = unsafe { in_mt.SetUINT32(&MF_MT_INTERLACE_MODE, 2) };
            if let Err(e) = unsafe { mft.SetInputType(0, &in_mt, 0) } {
                last_err = format!("SetInputType: {e}");
            } else {
                input_set = true;
            }
        }
        if !input_set {
            drop(mft);
            let _ = unsafe { act.ShutdownObject() };
            continue;
        }

        // Re-apply zero-B-frame low-latency attributes & ICodecAPI properties after media types are negotiated
        if let Ok(attrs) = unsafe { mft.GetAttributes() } {
            let _ = unsafe { attrs.SetUINT32(&MF_LOW_LATENCY, 1) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_LOW_LATENCY_MODE, 1) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT, 0) };
        }
        unsafe {
            let _ = codec_api_set_bool(&mft, &CODECAPI_AV_LOW_LATENCY_MODE, true);
            let _ = codec_api_set_u32(&mft, &CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT, 0);
            let _ = codec_api_set_u32(&mft, &CODECAPI_AV_ENC_MPV_GOP_SIZE, MFT_GOP_FRAMES);
            // Balanced-toward-quality hardware preset (reduces blockiness with negligible latency cost)
            let _ = codec_api_set_u32(&mft, &CODECAPI_AV_ENC_COMMON_QUALITY_VS_SPEED, 60);
            // The keyframe interval set here is dropped without an error: NVIDIA encoders then made
            // a keyframe every second and sent 2-3 times their target bitrate below 2 Mbps. It is
            // set before the output type above. Their rate control mode is already CBR, and
            // setting it or a buffer size changed nothing (`tests::gpu_encoder_bitrate_bench`).
        }

        #[cfg(test)]
        unsafe {
            trial::describe(&act, &mft);
        }

        let _ = unsafe { mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0) };
        let _ = unsafe { mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0) };
        let _ = unsafe { mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0) };

        let event_gen = if is_async {
            mft.cast::<IMFMediaEventGenerator>().ok()
        } else {
            None
        };
        chosen = Some(ActivatedMft {
            activate: act,
            mft,
            event_gen,
            hardware,
        });
    }

    chosen.ok_or(last_err)
}

type MftEncReply = (Result<(Vec<u8>, bool), String>, Vec<u8>);
type MftDxgiEncReply = Result<(Vec<u8>, bool), String>;

enum MftEncInput<'a> {
    CpuSlice(&'a [u8]),
    DxgiSurface(&'a ID3D11Texture2D),
}

enum MftEncCmd {
    Encode {
        nv12: Vec<u8>,
        force_keyframe: bool,
        reply: mpsc::SyncSender<MftEncReply>,
    },
    EncodeDxgi {
        nv12_tex: SendD3D11Texture2D,
        force_keyframe: bool,
        reply: mpsc::SyncSender<MftDxgiEncReply>,
    },
    SetBitrate {
        bitrate_kbps: u32,
    },
    SetFramerate {
        fps: u32,
    },
    Shutdown,
}

#[allow(clippy::too_many_arguments)]
unsafe fn submit_mft_encoder_input(
    active: &mut ActivatedMft,
    codec: CodecFormat,
    subtype: GUID,
    coded_w: u32,
    coded_h: u32,
    current_bitrate_kbps: u32,
    current_fps: u32,
    dxgi_mgr: Option<&IMFDXGIDeviceManager>,
    adapter_luid: Option<i64>,
    fallback_alloc: u32,
    frame_idx: &mut i64,
    need_input_credits: &mut usize,
    encoder_requires_drain: &mut bool,
    hevc_vps: &mut Vec<u8>,
    hevc_sps: &mut Vec<u8>,
    hevc_pps: &mut Vec<u8>,
    h264_sps: &mut Vec<u8>,
    h264_pps: &mut Vec<u8>,
    av1_seq_obu: &mut Vec<u8>,
    input: MftEncInput<'_>,
    force_keyframe: bool,
) -> Result<(Vec<u8>, bool), String> {
    let dur = (10_000_000i64 / i64::from(current_fps.clamp(15, 144))).max(10_000);
    for attempt in 0..3u8 {
        let pts = *frame_idx * dur;
        *frame_idx += 1;
        if force_keyframe {
            unsafe {
                let _ = codec_api_set_u32(&active.mft, &CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME, 1);
            }
        }
        let in_sample = match input {
            MftEncInput::CpuSlice(nv12) => unsafe { create_sample_from_slice(nv12, pts, dur)? },
            MftEncInput::DxgiSurface(tex) => unsafe {
                create_sample_from_dxgi_texture(tex, pts, dur)?
            },
        };

        let raw_bytes = if let Some(ev_gen) = &active.event_gen {
            let mut collected = Vec::new();
            while *need_input_credits == 0 {
                let ev = unsafe { ev_gen.GetEvent(MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0)) }
                    .map_err(|e| format!("Async GetEvent(in): {e}"))?;
                let et = unsafe { ev.GetType() }.unwrap_or(0);
                if et == METransformNeedInput.0 as u32 {
                    *need_input_credits += 1;
                } else if et == METransformHaveOutput.0 as u32 {
                    match unsafe { pull_one_output(&active.mft, fallback_alloc) } {
                        Ok(Some(_)) => {}
                        Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                            if let Ok(new_mt) = unsafe { active.mft.GetOutputAvailableType(0, 0) } {
                                let _ = unsafe { active.mft.SetOutputType(0, &new_mt, 0) };
                                if codec == CodecFormat::H264 {
                                    unsafe {
                                        harvest_h264_seq_header_from_mft(
                                            &active.mft,
                                            h264_sps,
                                            h264_pps,
                                        );
                                    }
                                } else if codec == CodecFormat::Av1 {
                                    unsafe {
                                        harvest_av1_seq_header_from_mft(&active.mft, av1_seq_obu);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            unsafe { active.mft.ProcessInput(0, &in_sample, 0) }
                .map_err(|e| format!("Async ProcessInput: {e}"))?;
            *need_input_credits -= 1;

            let mut drain_requested = false;
            let mut drain_completed = false;
            let submit_started = std::time::Instant::now();
            if *encoder_requires_drain {
                let _ = unsafe { active.mft.ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0) };
                drain_requested = true;
            }
            loop {
                // Critical for AV1/HEVC Async MFTs: `METransformNeedInput` (next pipeline credit)
                // normally arrives ~20 us after `ProcessInput`, BEFORE the GPU finishes encoding
                // (~2-4 ms later -> `METransformHaveOutput`). Never fire `MFT_MESSAGE_COMMAND_DRAIN`
                // on `METransformNeedInput` unless the driver genuinely stalls > 45 ms without
                // `MF_LOW_LATENCY` output, otherwise every frame resets the AV1 reference DPB!
                let ev_res = if !collected.is_empty() && (!drain_requested || drain_completed) {
                    unsafe { ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT) }
                } else if !drain_requested && *need_input_credits > 0 {
                    let polled = unsafe { ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT) };
                    if let Err(ref e) = polled
                        && e.code() == MF_E_NO_EVENTS_AVAILABLE
                    {
                        if submit_started.elapsed() >= std::time::Duration::from_millis(45) {
                            *encoder_requires_drain = true;
                            #[cfg(test)]
                            trial::DRAIN_MODE.store(true, std::sync::atomic::Ordering::Relaxed);
                            let _ =
                                unsafe { active.mft.ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0) };
                            drain_requested = true;
                            continue;
                        }
                        std::thread::sleep(std::time::Duration::from_micros(350));
                        continue;
                    }
                    polled
                } else {
                    unsafe { ev_gen.GetEvent(MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0)) }
                };
                match ev_res {
                    Ok(ev) => {
                        let et = unsafe { ev.GetType() }.unwrap_or(0);
                        if et == METransformNeedInput.0 as u32 {
                            *need_input_credits += 1;
                        } else if et == METransformHaveOutput.0 as u32 {
                            match unsafe { pull_one_output(&active.mft, fallback_alloc) } {
                                Ok(Some(bytes)) => {
                                    collected.extend_from_slice(&bytes);
                                }
                                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                                    if let Ok(new_mt) =
                                        unsafe { active.mft.GetOutputAvailableType(0, 0) }
                                    {
                                        let _ = unsafe { active.mft.SetOutputType(0, &new_mt, 0) };
                                        if codec == CodecFormat::H264 {
                                            unsafe {
                                                harvest_h264_seq_header_from_mft(
                                                    &active.mft,
                                                    h264_sps,
                                                    h264_pps,
                                                );
                                            }
                                        } else if codec == CodecFormat::Av1 {
                                            unsafe {
                                                harvest_av1_seq_header_from_mft(
                                                    &active.mft,
                                                    av1_seq_obu,
                                                );
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        } else if et == METransformDrainComplete.0 as u32 {
                            drain_completed = true;
                            let _ = unsafe {
                                active
                                    .mft
                                    .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                            };
                        }
                    }
                    Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => {
                        break;
                    }
                    Err(e) => {
                        return Err(format!("Async GetEvent(out): {e}"));
                    }
                }
                if !collected.is_empty() && (!drain_requested || drain_completed) {
                    while let Ok(ev2) = unsafe { ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT) } {
                        let et2 = unsafe { ev2.GetType() }.unwrap_or(0);
                        if et2 == METransformNeedInput.0 as u32 {
                            *need_input_credits += 1;
                        }
                    }
                    break;
                }
            }
            if collected.is_empty() {
                return Err("async MFT produced no immediate output".to_owned());
            }
            collected
        } else {
            unsafe { active.mft.ProcessInput(0, &in_sample, 0) }
                .map_err(|e| format!("ProcessInput: {e}"))?;

            let mut collected = Vec::new();
            loop {
                match unsafe { pull_one_output(&active.mft, fallback_alloc) } {
                    Ok(Some(bytes)) => collected.extend_from_slice(&bytes),
                    Ok(None) => break,
                    Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                    Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                        if let Ok(new_mt) = unsafe { active.mft.GetOutputAvailableType(0, 0) } {
                            let _ = unsafe { active.mft.SetOutputType(0, &new_mt, 0) };
                            if codec == CodecFormat::H264 {
                                unsafe {
                                    harvest_h264_seq_header_from_mft(
                                        &active.mft,
                                        h264_sps,
                                        h264_pps,
                                    );
                                }
                            } else if codec == CodecFormat::Av1 {
                                unsafe {
                                    harvest_av1_seq_header_from_mft(&active.mft, av1_seq_obu);
                                }
                            }
                        }
                    }
                    Err(e) => return Err(format!("ProcessOutput: {e}")),
                }
            }
            if collected.is_empty() {
                return Err("hardware MFT buffered frame without immediate output".to_owned());
            }
            collected
        };

        let raw_idr = has_encoded_keyframe(codec, &raw_bytes);
        if force_keyframe && !raw_idr && attempt == 0 {
            continue;
        }
        if force_keyframe && !raw_idr && attempt == 1 {
            // Takes up to a second, but its first frame is a keyframe for certain.
            tracing::info!(
                ?codec,
                "Encoder ignored the keyframe request; restarting it"
            );
            let prev = std::mem::replace(active, unsafe {
                activate_and_configure_hw_encoder(
                    codec,
                    subtype,
                    coded_w,
                    coded_h,
                    current_bitrate_kbps,
                    current_fps,
                    dxgi_mgr,
                    adapter_luid,
                    active.hardware,
                )?
            });
            unsafe { prev.shutdown() };
            *frame_idx = 0;
            *need_input_credits = 0;
            *encoder_requires_drain = false;
            if codec == CodecFormat::H264 {
                unsafe {
                    harvest_h264_seq_header_from_mft(&active.mft, h264_sps, h264_pps);
                }
            } else if codec == CodecFormat::Av1 {
                unsafe {
                    harvest_av1_seq_header_from_mft(&active.mft, av1_seq_obu);
                }
            }
            continue;
        }

        return if codec == CodecFormat::H265 {
            let (odhv, hevc_idr) = annexb_hevc_to_odhv(&raw_bytes, hevc_vps, hevc_sps, hevc_pps)?;
            Ok((odhv, raw_idr || hevc_idr))
        } else if codec == CodecFormat::H264 {
            let (patched, _) = crate::video_codec::normalize_h264_annexb_with_param_sets(
                &raw_bytes, raw_idr, h264_sps, h264_pps,
            );
            Ok((patched, raw_idr))
        } else if codec == CodecFormat::Av1 {
            let (patched, av1_kf) = crate::video_codec::normalize_av1_obus_with_seq_header(
                &raw_bytes,
                raw_idr || force_keyframe,
                av1_seq_obu,
            );
            Ok((patched, raw_idr || av1_kf))
        } else {
            Ok((raw_bytes, raw_idr))
        };
    }
    Err("failed to force hardware MFT IDR keyframe".to_owned())
}

/// Thread-isolated Windows Media Foundation hardware video encoder (`NV12` CPU or D3D11 VRAM -> `H.264/HEVC`).
pub struct MftHardwareEncoder {
    pub codec: CodecFormat,
    pub coded_w: u32,
    pub coded_h: u32,
    pub bitrate_kbps: u32,
    pub fps: u32,
    d3d11_device_key: usize,
    hardware: bool,
    nv12_pool: Mutex<Vec<u8>>,
    tx: mpsc::SyncSender<MftEncCmd>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl MftHardwareEncoder {
    pub fn try_new(
        codec: CodecFormat,
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
    ) -> Result<Self, String> {
        Self::try_new_with_fps(codec, coded_w, coded_h, bitrate_kbps, 60)
    }

    pub fn try_new_with_fps(
        codec: CodecFormat,
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
        fps: u32,
    ) -> Result<Self, String> {
        Self::try_new_internal(codec, coded_w, coded_h, bitrate_kbps, fps, None, true)
    }

    /// The H.264 encoder Windows runs on the CPU. It is faster than OpenH264, gives sharper text at
    /// the same bitrate and takes larger pictures.
    pub fn try_new_software_h264(
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
        fps: u32,
    ) -> Result<Self, String> {
        Self::try_new_internal(
            CodecFormat::H264,
            coded_w,
            coded_h,
            bitrate_kbps,
            fps,
            None,
            false,
        )
    }

    pub fn try_new_with_d3d11(
        codec: CodecFormat,
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
        d3d_device: ID3D11Device,
        adapter_luid: Option<i64>,
    ) -> Result<Self, String> {
        Self::try_new_with_d3d11_and_fps(
            codec,
            coded_w,
            coded_h,
            bitrate_kbps,
            60,
            d3d_device,
            adapter_luid,
        )
    }

    pub fn try_new_with_d3d11_and_fps(
        codec: CodecFormat,
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
        fps: u32,
        d3d_device: ID3D11Device,
        adapter_luid: Option<i64>,
    ) -> Result<Self, String> {
        Self::try_new_internal(
            codec,
            coded_w,
            coded_h,
            bitrate_kbps,
            fps,
            Some((SendD3D11Device(d3d_device), adapter_luid)),
            true,
        )
    }

    pub fn d3d11_device_key(&self) -> usize {
        self.d3d11_device_key
    }

    pub fn is_d3d11_zero_copy(&self) -> bool {
        self.d3d11_device_key != 0
    }

    /// Whether the GPU encodes, rather than [`Self::try_new_software_h264`].
    pub fn is_hardware(&self) -> bool {
        self.hardware
    }

    fn try_new_internal(
        codec: CodecFormat,
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
        fps: u32,
        d3d_binding: Option<(SendD3D11Device, Option<i64>)>,
        hardware: bool,
    ) -> Result<Self, String> {
        let init_fps = fps.clamp(15, 144);
        if coded_w < MIN_HW_MFT_DIM || coded_h < MIN_HW_MFT_DIM {
            return Err(format!(
                "dimensions {coded_w}x{coded_h} below hardware MFT minimum {MIN_HW_MFT_DIM}"
            ));
        }
        let subtype =
            codec_to_mf_subtype(codec).ok_or_else(|| "unsupported MFT codec".to_owned())?;
        let d3d11_device_key = d3d_binding
            .as_ref()
            .map_or(0, |(dev, _)| dev.0.as_raw() as usize);
        let (tx, rx) = mpsc::sync_channel::<MftEncCmd>(2);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        let join = std::thread::Builder::new()
            .name("omnidesk-mft-hw-enc".to_owned())
            .spawn(move || {
                let com_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
                let need_co = com_hr.is_ok();
                if unsafe { MFStartup(MF_VERSION, 0) }.is_err() {
                    let _ = init_tx.send(Err("MFStartup failed".to_owned()));
                    if need_co {
                        unsafe { CoUninitialize() };
                    }
                    return;
                }

                let mut adapter_luid = None;
                let dxgi_mgr_guard: Option<(ID3D11Device, IMFDXGIDeviceManager)> =
                    if let Some((send_dev, luid)) = d3d_binding {
                        adapter_luid = luid;
                        let dev = send_dev.0;
                        unsafe {
                            if let Ok(mt) = dev.cast::<ID3D11Multithread>() {
                                let _ = mt.SetMultithreadProtected(true);
                            }
                            let mut reset_token = 0u32;
                            let mut mgr_opt = None;
                            match MFCreateDXGIDeviceManager(&mut reset_token, &mut mgr_opt)
                                .map_err(|e| format!("MFCreateDXGIDeviceManager: {e}"))
                                .and_then(|()| {
                                    mgr_opt.ok_or_else(|| {
                                        "MFCreateDXGIDeviceManager returned null".to_owned()
                                    })
                                })
                                .and_then(|mgr| {
                                    mgr.ResetDevice(&dev, reset_token).map_err(|e| {
                                        format!("DXGIDeviceManager ResetDevice: {e}")
                                    })?;
                                    Ok((dev, mgr))
                                }) {
                                Ok(pair) => Some(pair),
                                Err(err) => {
                                    let _ = init_tx.send(Err(err));
                                    let _ = MFShutdown();
                                    if need_co {
                                        CoUninitialize();
                                    }
                                    return;
                                }
                            }
                        }
                    } else {
                        None
                    };

                let dxgi_mgr_ref = dxgi_mgr_guard.as_ref().map(|(_, m)| m);
                let setup = unsafe {
                    activate_and_configure_hw_encoder(
                        codec,
                        subtype,
                        coded_w,
                        coded_h,
                        bitrate_kbps,
                        init_fps,
                        dxgi_mgr_ref,
                        adapter_luid,
                        hardware,
                    )
                };

                let mut active = match setup {
                    Ok(a) => {
                        let _ = init_tx.send(Ok(()));
                        a
                    }
                    Err(err) => {
                        drop(dxgi_mgr_guard);
                        let _ = init_tx.send(Err(err));
                        let _ = unsafe { MFShutdown() };
                        if need_co {
                            unsafe { CoUninitialize() };
                        }
                        return;
                    }
                };

                let fallback_alloc = coded_w.saturating_mul(coded_h);
                let mut current_bitrate_kbps = bitrate_kbps;
                let mut current_fps = init_fps;
                let mut frame_idx: i64 = 0;
                let mut need_input_credits: usize = 0;
                let mut encoder_requires_drain = false;
                let mut hevc_vps: Vec<u8> = Vec::new();
                let mut hevc_sps: Vec<u8> = Vec::new();
                let mut hevc_pps: Vec<u8> = Vec::new();
                let mut h264_sps: Vec<u8> = Vec::new();
                let mut h264_pps: Vec<u8> = Vec::new();
                let mut av1_seq_obu: Vec<u8> = Vec::new();
                if codec == CodecFormat::H264 {
                    unsafe {
                        harvest_h264_seq_header_from_mft(&active.mft, &mut h264_sps, &mut h264_pps);
                    }
                } else if codec == CodecFormat::Av1 {
                    unsafe {
                        harvest_av1_seq_header_from_mft(&active.mft, &mut av1_seq_obu);
                    }
                }

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        MftEncCmd::Shutdown => break,
                        MftEncCmd::SetBitrate {
                            bitrate_kbps: next_kbps,
                        } => {
                            current_bitrate_kbps = next_kbps.max(300);
                            let bps = current_bitrate_kbps.saturating_mul(1000);
                            unsafe {
                                let _ = codec_api_set_u32(
                                    &active.mft,
                                    &CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE,
                                    bps,
                                );
                            }
                        }
                        MftEncCmd::SetFramerate { fps: next_fps } => {
                            current_fps = next_fps.clamp(15, 144);
                        }
                        MftEncCmd::Encode {
                            nv12,
                            force_keyframe,
                            reply,
                        } => {
                            let res = unsafe {
                                submit_mft_encoder_input(
                                    &mut active,
                                    codec,
                                    subtype,
                                    coded_w,
                                    coded_h,
                                    current_bitrate_kbps,
                                    current_fps,
                                    dxgi_mgr_guard.as_ref().map(|(_, m)| m),
                                    adapter_luid,
                                    fallback_alloc,
                                    &mut frame_idx,
                                    &mut need_input_credits,
                                    &mut encoder_requires_drain,
                                    &mut hevc_vps,
                                    &mut hevc_sps,
                                    &mut hevc_pps,
                                    &mut h264_sps,
                                    &mut h264_pps,
                                    &mut av1_seq_obu,
                                    MftEncInput::CpuSlice(&nv12),
                                    force_keyframe,
                                )
                            };
                            let _ = reply.send((res, nv12));
                        }
                        MftEncCmd::EncodeDxgi {
                            nv12_tex,
                            force_keyframe,
                            reply,
                        } => {
                            let res = unsafe {
                                submit_mft_encoder_input(
                                    &mut active,
                                    codec,
                                    subtype,
                                    coded_w,
                                    coded_h,
                                    current_bitrate_kbps,
                                    current_fps,
                                    dxgi_mgr_guard.as_ref().map(|(_, m)| m),
                                    adapter_luid,
                                    fallback_alloc,
                                    &mut frame_idx,
                                    &mut need_input_credits,
                                    &mut encoder_requires_drain,
                                    &mut hevc_vps,
                                    &mut hevc_sps,
                                    &mut hevc_pps,
                                    &mut h264_sps,
                                    &mut h264_pps,
                                    &mut av1_seq_obu,
                                    MftEncInput::DxgiSurface(&nv12_tex.0),
                                    force_keyframe,
                                )
                            };
                            drop(nv12_tex);
                            let _ = reply.send(res);
                        }
                    }
                }

                // Crucial: release all COM MFT & DXGI manager interfaces BEFORE MFShutdown() and CoUninitialize()!
                unsafe {
                    active.shutdown();
                    drop(dxgi_mgr_guard);
                    let _ = MFShutdown();
                    if need_co {
                        CoUninitialize();
                    }
                }
            })
            .map_err(|e| format!("spawn MFT encoder thread: {e}"))?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                codec,
                coded_w,
                coded_h,
                bitrate_kbps,
                fps: init_fps,
                d3d11_device_key,
                hardware,
                nv12_pool: Mutex::new(Vec::new()),
                tx,
                join: Some(join),
            }),
            Ok(Err(e)) => {
                let _ = join.join();
                Err(e)
            }
            Err(e) => {
                let _ = join.join();
                Err(e.to_string())
            }
        }
    }

    /// Updates average target bitrate dynamically via `ICodecAPI` without tearing down or
    /// recreating the GPU hardware encoder (`<0.1 ms` vs `~1000 ms` full MFT rebuild).
    pub fn set_bitrate(&mut self, bitrate_kbps: u32) {
        let clamped = bitrate_kbps.clamp(250, 100_000);
        if self.bitrate_kbps != clamped {
            self.bitrate_kbps = clamped;
            let _ = self.tx.send(MftEncCmd::SetBitrate {
                bitrate_kbps: clamped,
            });
        }
    }

    /// Updates target framerate for PTS pacing without recreating the hardware MFT.
    pub fn set_framerate(&mut self, fps: u32) {
        let clamped = fps.clamp(15, 144);
        if self.fps != clamped {
            self.fps = clamped;
            let _ = self.tx.send(MftEncCmd::SetFramerate { fps: clamped });
        }
    }

    /// Zero-copy GPU VRAM encode: feeds an already-converted `DXGI_FORMAT_NV12` `ID3D11Texture2D`
    /// directly into the hardware MFT (`MFCreateDXGISurfaceBuffer`), touching 0 CPU pixel bytes!
    pub fn encode_d3d11_nv12(
        &self,
        nv12_tex: &ID3D11Texture2D,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        if self.d3d11_device_key == 0 {
            return Err("MFT encoder is not bound to an ID3D11Device".to_owned());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(MftEncCmd::EncodeDxgi {
                nv12_tex: SendD3D11Texture2D(nv12_tex.clone()),
                force_keyframe,
                reply: reply_tx,
            })
            .map_err(|_| "MFT encoder worker exited".to_owned())?;
        reply_rx
            .recv()
            .map_err(|_| "MFT encoder worker dropped reply".to_owned())?
    }

    /// Direct single-pass AVX2 `BGRX -> NV12` hardware MFT encode (skips `BGRX -> RGBA` pass).
    pub fn encode_bgrx(
        &self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        let mut nv12_buf = self
            .nv12_pool
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let (nw, nh) = bgrx_to_nv12_into(bgrx, width, height, 16, &mut nv12_buf)?;
        self.submit_pooled_nv12(nv12_buf, nw, nh, force_keyframe)
    }

    pub fn encode_rgba(
        &self,
        rgba: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        let mut nv12_buf = self
            .nv12_pool
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let (nw, nh) = rgba_to_nv12_into(rgba, width, height, 16, &mut nv12_buf)?;
        self.submit_pooled_nv12(nv12_buf, nw, nh, force_keyframe)
    }

    /// Single-pass AVX2 `BGRX -> Tri-Luma NV12` GPU hardware encode for `OD44` `YUV444`.
    pub fn encode_tri_nv12_bgrx(
        &self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        let mut nv12_buf = self
            .nv12_pool
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let (nw, nh, _) = bgrx_to_tri_nv12_into(bgrx, width, height, 16, &mut nv12_buf)?;
        self.submit_pooled_nv12(nv12_buf, nw, nh, force_keyframe)
    }

    /// Single-pass AVX2 `RGBA -> Tri-Luma NV12` GPU hardware encode for `OD44` `YUV444`.
    pub fn encode_tri_nv12_rgba(
        &self,
        rgba: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        let mut nv12_buf = self
            .nv12_pool
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let (nw, nh, _) = rgba_to_tri_nv12_into(rgba, width, height, 16, &mut nv12_buf)?;
        self.submit_pooled_nv12(nv12_buf, nw, nh, force_keyframe)
    }

    pub fn take_pooled_nv12(&self) -> Vec<u8> {
        self.nv12_pool
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    pub fn return_pooled_nv12(&self, buf: Vec<u8>) {
        if let Ok(mut g) = self.nv12_pool.lock() {
            *g = buf;
        }
    }

    /// Dispatches a pre-converted `NV12` buffer asynchronously to this hardware MFT's worker thread,
    /// allowing two MFT encoders (e.g. `OD42` polyphase 4:4:4 lanes) to execute concurrently on GPU.
    pub fn begin_encode_nv12(
        &self,
        nv12_buf: Vec<u8>,
        nw: u32,
        nh: u32,
        force_keyframe: bool,
    ) -> Result<mpsc::Receiver<MftEncReply>, String> {
        if nw != self.coded_w || nh != self.coded_h {
            self.return_pooled_nv12(nv12_buf);
            return Err("MFT coded dimensions changed".to_owned());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(MftEncCmd::Encode {
                nv12: nv12_buf,
                force_keyframe,
                reply: reply_tx,
            })
            .map_err(|_| "MFT encoder worker exited".to_owned())?;
        Ok(reply_rx)
    }

    fn submit_pooled_nv12(
        &self,
        nv12_buf: Vec<u8>,
        nw: u32,
        nh: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        if nw != self.coded_w || nh != self.coded_h {
            if let Ok(mut g) = self.nv12_pool.lock() {
                *g = nv12_buf;
            }
            return Err("MFT coded dimensions changed".to_owned());
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(MftEncCmd::Encode {
                nv12: nv12_buf,
                force_keyframe,
                reply: reply_tx,
            })
            .map_err(|_| "MFT encoder worker exited".to_owned())?;
        let (res, returned_buf) = reply_rx
            .recv()
            .map_err(|_| "MFT encoder worker dropped reply".to_owned())?;
        if let Ok(mut g) = self.nv12_pool.lock() {
            *g = returned_buf;
        }
        res
    }
}

impl Drop for MftHardwareEncoder {
    fn drop(&mut self) {
        let _ = self.tx.send(MftEncCmd::Shutdown);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[derive(Default)]
struct DecStagingCache {
    dev_raw: usize,
    width: u32,
    height: u32,
    tex: Option<ID3D11Texture2D>,
}

unsafe fn create_decoder_d3d11_manager()
-> Option<(ID3D11Device, ID3D11DeviceContext, IMFDXGIDeviceManager)> {
    let feature_levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
    let mut dev_opt: Option<ID3D11Device> = None;
    let mut ctx_opt: Option<ID3D11DeviceContext> = None;
    if unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            Default::default(),
            D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&feature_levels),
            D3D11_SDK_VERSION,
            Some(&mut dev_opt),
            None,
            Some(&mut ctx_opt),
        )
    }
    .is_err()
    {
        return None;
    }
    let dev = dev_opt?;
    let ctx = ctx_opt?;
    unsafe {
        if let Ok(mt) = dev.cast::<ID3D11Multithread>() {
            let _ = mt.SetMultithreadProtected(true);
        }
        let mut reset_token = 0u32;
        let mut mgr_opt = None;
        MFCreateDXGIDeviceManager(&mut reset_token, &mut mgr_opt).ok()?;
        let mgr = mgr_opt?;
        mgr.ResetDevice(&dev, reset_token).ok()?;
        Some((dev, ctx, mgr))
    }
}

unsafe fn activate_and_configure_hw_decoder(
    subtype: GUID,
    coded_w: u32,
    coded_h: u32,
    dxgi_mgr: Option<&IMFDXGIDeviceManager>,
) -> Result<ActivatedMft, String> {
    let type_info = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: subtype,
    };
    let flags = MFT_ENUM_FLAG_HARDWARE
        | MFT_ENUM_FLAG_SYNCMFT
        | MFT_ENUM_FLAG_ASYNCMFT
        | MFT_ENUM_FLAG_SORTANDFILTER;
    let mut activates: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count: u32 = 0;

    if let Err(e) = unsafe {
        MFTEnumEx(
            MFT_CATEGORY_VIDEO_DECODER,
            flags,
            Some(&type_info),
            None,
            &mut activates,
            &mut count,
        )
    } {
        return Err(format!("MFTEnumEx decoder failed: {e}"));
    }
    if count == 0 || activates.is_null() {
        return Err("no matching MFT video decoder found".to_owned());
    }

    let slice = unsafe { std::slice::from_raw_parts_mut(activates, count as usize) };
    let mut chosen: Option<ActivatedMft> = None;
    let mut last_err = "failed to configure any MFT video decoder".to_owned();

    for slot in slice.iter_mut() {
        let Some(act) = slot.take() else {
            continue;
        };
        if chosen.is_some() {
            drop(act);
            continue;
        }
        let mft = match unsafe { act.ActivateObject::<IMFTransform>() } {
            Ok(m) => m,
            Err(e) => {
                last_err = format!("ActivateObject dec: {e}");
                let _ = unsafe { act.ShutdownObject() };
                continue;
            }
        };

        let mut is_async = false;
        let mut d3d11_aware = false;
        if let Ok(attrs) = unsafe { mft.GetAttributes() } {
            if unsafe { attrs.GetUINT32(&MF_TRANSFORM_ASYNC) }.unwrap_or(0) != 0 {
                let _ = unsafe { attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1) };
                is_async = true;
            }
            d3d11_aware = unsafe { attrs.GetUINT32(&MF_SA_D3D11_AWARE) }.unwrap_or(0) != 0;
            let _ = unsafe { attrs.SetUINT32(&MF_LOW_LATENCY, 1) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_LOW_LATENCY_MODE, 1) };
        }
        unsafe {
            let _ = codec_api_set_bool(&mft, &CODECAPI_AV_LOW_LATENCY_MODE, true);
        }

        // Attach D3D11VA hardware device manager whenever supported by the decoder MFT!
        if d3d11_aware && let Some(mgr) = dxgi_mgr {
            let _ =
                unsafe { mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.as_raw() as usize) };
        }

        let Ok(in_mt): Result<IMFMediaType, _> = (unsafe { MFCreateMediaType() }) else {
            drop(mft);
            let _ = unsafe { act.ShutdownObject() };
            continue;
        };
        let _ = unsafe { in_mt.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video) };
        let _ = unsafe { in_mt.SetGUID(&MF_MT_SUBTYPE, &subtype) };
        let _ = unsafe { in_mt.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(coded_w, coded_h)) };
        let _ = unsafe { in_mt.SetUINT32(&MF_MT_INTERLACE_MODE, 2) };
        let _ = unsafe { in_mt.SetUINT32(&MF_LOW_LATENCY, 1) };
        if let Err(e) = unsafe { mft.SetInputType(0, &in_mt, 0) } {
            last_err = format!("SetInputType dec: {e}");
            drop(mft);
            let _ = unsafe { act.ShutdownObject() };
            continue;
        }

        // Select NV12 output media type
        let mut selected = false;
        for idx in 0..32u32 {
            let Ok(avail) = (unsafe { mft.GetOutputAvailableType(0, idx) }) else {
                break;
            };
            if let Ok(sub) = unsafe { avail.GetGUID(&MF_MT_SUBTYPE) }
                && sub == MFVideoFormat_NV12
                && unsafe { mft.SetOutputType(0, &avail, 0) }.is_ok()
            {
                selected = true;
                break;
            }
        }
        if !selected {
            last_err = "MFT decoder did not offer NV12 output".to_owned();
            drop(mft);
            let _ = unsafe { act.ShutdownObject() };
            continue;
        }

        unsafe {
            let _ = codec_api_set_bool(&mft, &CODECAPI_AV_LOW_LATENCY_MODE, true);
            let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
            let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        }
        let event_gen = if is_async {
            mft.cast::<IMFMediaEventGenerator>().ok()
        } else {
            None
        };
        chosen = Some(ActivatedMft {
            activate: act,
            mft,
            event_gen,
            hardware: dxgi_mgr.is_some() && d3d11_aware,
        });
    }

    unsafe { CoTaskMemFree(Some(activates.cast())) };
    chosen.ok_or(last_err)
}

unsafe fn negotiate_decoder_nv12_output(mft: &IMFTransform, cur_w: &mut u32, cur_h: &mut u32) {
    for idx in 0..32u32 {
        let Ok(avail) = (unsafe { mft.GetOutputAvailableType(0, idx) }) else {
            break;
        };
        if let Ok(sub) = unsafe { avail.GetGUID(&MF_MT_SUBTYPE) }
            && sub == MFVideoFormat_NV12
            && unsafe { mft.SetOutputType(0, &avail, 0) }.is_ok()
        {
            if let Ok(fs) = unsafe { avail.GetUINT64(&MF_MT_FRAME_SIZE) } {
                *cur_w = (fs >> 32) as u32;
                *cur_h = (fs & 0xFFFF_FFFF) as u32;
            }
            break;
        }
    }
}

#[derive(Clone, Copy)]
enum MftDecodeMode {
    I420,
    Nv12,
    TriLumaI444 { orig_eh: u32, orig_h: u32 },
}

enum MftDecodedPixels {
    I420(I420Frame),
    Nv12(Nv12Frame),
    I444(I444Frame),
}

unsafe fn extract_decoded_sample(
    sample: &IMFSample,
    staging: &mut DecStagingCache,
    cur_w: u32,
    cur_h: u32,
    dst_w: u32,
    dst_h: u32,
    mode: MftDecodeMode,
) -> Result<MftDecodedPixels, String> {
    let luma_only = matches!(mode, MftDecodeMode::TriLumaI444 { .. });
    let convert =
        |slice: &[u8], stride: usize, sw: u32, sh: u32| -> Result<MftDecodedPixels, String> {
            match mode {
                MftDecodeMode::Nv12 => pack_nv12_surface(slice, stride, sw, sh, dst_w, dst_h)
                    .map(MftDecodedPixels::Nv12),
                MftDecodeMode::I420 => {
                    nv12_to_i420(slice, stride, sw, sh, dst_w, dst_h).map(MftDecodedPixels::I420)
                }
                MftDecodeMode::TriLumaI444 { orig_eh, orig_h } => {
                    extract_tri_luma_to_i444(slice, stride, dst_w, orig_eh, orig_h)
                        .map(MftDecodedPixels::I444)
                }
            }
        };

    if let Ok(buf) = unsafe { sample.GetBufferByIndex(0) } {
        // 1. D3D11VA hardware surface (`IMFDXGIBuffer` -> `ID3D11Texture2D` array slice)
        if let Ok(dxgi_buf) = buf.cast::<IMFDXGIBuffer>() {
            let mut raw_tex: *mut core::ffi::c_void = std::ptr::null_mut();
            if unsafe { dxgi_buf.GetResource(&ID3D11Texture2D::IID, &mut raw_tex) }.is_ok()
                && !raw_tex.is_null()
            {
                let tex: ID3D11Texture2D = unsafe { ID3D11Texture2D::from_raw(raw_tex) };
                let subresource = unsafe { dxgi_buf.GetSubresourceIndex() }.unwrap_or(0);
                let mut desc = D3D11_TEXTURE2D_DESC::default();
                unsafe { tex.GetDesc(&mut desc) };
                if desc.Format == DXGI_FORMAT_NV12 && desc.Width > 0 && desc.Height > 0 {
                    let tex_dev =
                        unsafe { tex.GetDevice() }.map_err(|e| format!("tex.GetDevice: {e}"))?;
                    let tex_ctx = unsafe { tex_dev.GetImmediateContext() }
                        .map_err(|e| format!("GetImmediateContext: {e}"))?;
                    let dev_key = tex_dev.as_raw() as usize;
                    if staging.tex.is_none()
                        || staging.dev_raw != dev_key
                        || staging.width != desc.Width
                        || staging.height != desc.Height
                    {
                        let st_desc = D3D11_TEXTURE2D_DESC {
                            Width: desc.Width,
                            Height: desc.Height,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: DXGI_FORMAT_NV12,
                            SampleDesc: DXGI_SAMPLE_DESC {
                                Count: 1,
                                Quality: 0,
                            },
                            Usage: D3D11_USAGE_STAGING,
                            BindFlags: 0,
                            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                            MiscFlags: 0,
                        };
                        let mut st_opt = None;
                        unsafe { tex_dev.CreateTexture2D(&st_desc, None, Some(&mut st_opt)) }
                            .map_err(|e| format!("CreateTexture2D(dec NV12 staging): {e}"))?;
                        staging.dev_raw = dev_key;
                        staging.width = desc.Width;
                        staging.height = desc.Height;
                        staging.tex = st_opt;
                    }
                    if let Some(st) = &staging.tex {
                        unsafe {
                            tex_ctx.CopySubresourceRegion(st, 0, 0, 0, 0, &tex, subresource, None);
                        }
                        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                        unsafe { tex_ctx.Map(st, 0, D3D11_MAP_READ, 0, Some(&mut mapped)) }
                            .map_err(|e| format!("Map(dec NV12 staging): {e}"))?;
                        let stride = mapped.RowPitch as usize;
                        // Skip mapping/reading the unused UV half across uncached USWC staging RAM for OD44!
                        let needed = if luma_only {
                            stride.saturating_mul(desc.Height as usize)
                        } else {
                            stride.saturating_mul(desc.Height as usize)
                                + stride.saturating_mul((desc.Height as usize) / 2)
                        };
                        let slice = unsafe {
                            std::slice::from_raw_parts(mapped.pData as *const u8, needed)
                        };
                        let res = convert(slice, stride, desc.Width, desc.Height);
                        unsafe { tex_ctx.Unmap(st, 0) };
                        return res;
                    }
                }
            }
        }

        // 2. Pitched 2D system-memory buffer (`IMF2DBuffer`)
        if let Ok(buf2d) = buf.cast::<IMF2DBuffer>() {
            let mut scan0: *mut u8 = std::ptr::null_mut();
            let mut pitch: i32 = 0;
            if unsafe { buf2d.Lock2D(&mut scan0, &mut pitch) }.is_ok()
                && !scan0.is_null()
                && pitch > 0
            {
                let stride = pitch as usize;
                let needed = if luma_only {
                    stride.saturating_mul(cur_h as usize)
                } else {
                    stride.saturating_mul(cur_h as usize)
                        + stride.saturating_mul((cur_h as usize) / 2)
                };
                let slice = unsafe { std::slice::from_raw_parts(scan0, needed) };
                let res = convert(slice, stride, cur_w, cur_h);
                let _ = unsafe { buf2d.Unlock2D() };
                return res;
            }
        }
    }

    // 3. Contiguous 1D buffer fallback (system-memory output, e.g. no DXVA device): convert straight
    //    from the locked buffer instead of copying the whole frame into a `Vec` first.
    unsafe { with_sample_bytes(sample, |raw| convert(raw, cur_w as usize, cur_w, cur_h)) }
}

enum MftDecCmd {
    Decode {
        bitstream: Vec<u8>,
        dst_w: u32,
        dst_h: u32,
        mode: MftDecodeMode,
        reply: mpsc::SyncSender<Result<MftDecodedPixels, String>>,
    },
    Shutdown,
}

pub(crate) struct PendingNv12Decode(mpsc::Receiver<Result<MftDecodedPixels, String>>);

impl PendingNv12Decode {
    pub(crate) fn finish(self) -> Result<Nv12Frame, String> {
        match self
            .0
            .recv()
            .map_err(|_| "MFT decoder worker dropped reply".to_owned())??
        {
            MftDecodedPixels::Nv12(f) => Ok(f),
            _ => Err("unexpected frame format from decode_nv12".to_owned()),
        }
    }
}

/// Thread-isolated Windows Media Foundation D3D11VA H.264/HEVC video decoder (`Annex-B -> NV12 -> I420`).
pub struct MftHardwareDecoder {
    pub codec: CodecFormat,
    pub coded_w: u32,
    pub coded_h: u32,
    tx: mpsc::SyncSender<MftDecCmd>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl MftHardwareDecoder {
    pub fn try_new(codec: CodecFormat, coded_w: u32, coded_h: u32) -> Result<Self, String> {
        if coded_w < MIN_HW_MFT_DIM || coded_h < MIN_HW_MFT_DIM {
            return Err(format!(
                "dimensions {coded_w}x{coded_h} below MFT minimum {MIN_HW_MFT_DIM}"
            ));
        }
        let subtype =
            codec_to_mf_subtype(codec).ok_or_else(|| "unsupported MFT decoder codec".to_owned())?;
        let (tx, rx) = mpsc::sync_channel::<MftDecCmd>(2);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        let join = std::thread::Builder::new()
            .name("omnidesk-mft-hw-dec".to_owned())
            .spawn(move || {
                let com_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
                let need_co = com_hr.is_ok();
                if unsafe { MFStartup(MF_VERSION, 0) }.is_err() {
                    let _ = init_tx.send(Err("MFStartup failed".to_owned()));
                    if need_co {
                        unsafe { CoUninitialize() };
                    }
                    return;
                }

                let d3d_guard = unsafe { create_decoder_d3d11_manager() };
                let dxgi_mgr_ref = d3d_guard.as_ref().map(|(_, _, m)| m);
                let setup = unsafe {
                    activate_and_configure_hw_decoder(subtype, coded_w, coded_h, dxgi_mgr_ref)
                };

                let active = match setup {
                    Ok(a) => {
                        let _ = init_tx.send(Ok(()));
                        a
                    }
                    Err(err) => {
                        drop(d3d_guard);
                        let _ = init_tx.send(Err(err));
                        let _ = unsafe { MFShutdown() };
                        if need_co {
                            unsafe { CoUninitialize() };
                        }
                        return;
                    }
                };

                let mut cur_w = coded_w;
                let mut cur_h = coded_h;
                let mut frame_idx: i64 = 0;
                let mut need_input_credits: usize = 0;
                let mut staging_cache = DecStagingCache::default();

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        MftDecCmd::Shutdown => break,
                        MftDecCmd::Decode {
                            bitstream,
                            dst_w,
                            dst_h,
                            mode,
                            reply,
                        } => {
                            let res = unsafe {
                                (|| -> Result<MftDecodedPixels, String> {
                                    let sample = create_sample_from_slice(
                                        &bitstream,
                                        frame_idx * 166_666,
                                        166_666,
                                    )?;
                                    frame_idx += 1;
                                    let fallback_alloc = cur_w * cur_h * 3 / 2;

                                    if let Some(ev_gen) = &active.event_gen {
                                        while need_input_credits == 0 {
                                            let ev = ev_gen
                                                .GetEvent(MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0))
                                                .map_err(|e| format!("Async dec GetEvent(in): {e}"))?;
                                            let et = ev.GetType().unwrap_or(0);
                                            if et == METransformNeedInput.0 as u32 {
                                                need_input_credits += 1;
                                            } else if et == METransformHaveOutput.0 as u32 {
                                                match pull_one_output_sample(&active.mft, fallback_alloc) {
                                                    Ok(Some(s)) => drop(s),
                                                    Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                                                        negotiate_decoder_nv12_output(&active.mft, &mut cur_w, &mut cur_h);
                                                    }
                                                    _ => {}
                                                }
                                            }
                                        }
                                        active
                                            .mft
                                            .ProcessInput(0, &sample, 0)
                                            .map_err(|e| format!("Async ProcessInput dec: {e}"))?;
                                        need_input_credits -= 1;

                                        let mut latest_out: Option<MftDecodedPixels> = None;
                                        loop {
                                            let ev_res = if latest_out.is_none() {
                                                ev_gen.GetEvent(MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0))
                                            } else {
                                                ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT)
                                            };
                                            match ev_res {
                                                Ok(ev) => {
                                                    let et = ev.GetType().unwrap_or(0);
                                                    if et == METransformNeedInput.0 as u32 {
                                                        need_input_credits += 1;
                                                        if latest_out.is_some() {
                                                            break;
                                                        }
                                                    } else if et == METransformHaveOutput.0 as u32 {
                                                        match pull_one_output_sample(&active.mft, fallback_alloc) {
                                                            Ok(Some(out_sample)) => {
                                                                let f = extract_decoded_sample(
                                                                    &out_sample,
                                                                    &mut staging_cache,
                                                                    cur_w,
                                                                    cur_h,
                                                                    dst_w,
                                                                    dst_h,
                                                                    mode,
                                                                )?;
                                                                drop(out_sample);
                                                                latest_out = Some(f);
                                                            }
                                                            Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                                                                negotiate_decoder_nv12_output(&active.mft, &mut cur_w, &mut cur_h);
                                                            }
                                                            _ => {}
                                                        }
                                                    }
                                                }
                                                Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => break,
                                                Err(e) => return Err(format!("Async dec GetEvent(out): {e}")),
                                            }
                                        }
                                        latest_out.ok_or_else(|| "async MFT decoder buffered picture".to_owned())
                                    } else {
                                        active
                                            .mft
                                            .ProcessInput(0, &sample, 0)
                                            .map_err(|e| format!("ProcessInput dec: {e}"))?;

                                        let mut latest_out: Option<MftDecodedPixels> = None;
                                        loop {
                                            match pull_one_output_sample(&active.mft, fallback_alloc) {
                                                Ok(Some(out_sample)) => {
                                                    let f = extract_decoded_sample(
                                                        &out_sample,
                                                        &mut staging_cache,
                                                        cur_w,
                                                        cur_h,
                                                        dst_w,
                                                        dst_h,
                                                        mode,
                                                    )?;
                                                    // Immediately release D3D11VA surface back to MFT pool!
                                                    drop(out_sample);
                                                    latest_out = Some(f);
                                                }
                                                Ok(None) => break,
                                                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                                                    break;
                                                }
                                                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                                                    negotiate_decoder_nv12_output(
                                                        &active.mft,
                                                        &mut cur_w,
                                                        &mut cur_h,
                                                    );
                                                }
                                                Err(e) => {
                                                    return Err(format!("ProcessOutput dec: {e}"));
                                                }
                                            }
                                        }

                                        latest_out.ok_or_else(|| "MFT decoder buffered picture".to_owned())
                                    }
                                })()
                            };
                            let _ = reply.send(res);
                        }
                    }
                }

                // Release all COM MFT & D3D11 objects BEFORE MFShutdown() and CoUninitialize()!
                unsafe {
                    drop(staging_cache);
                    active.shutdown();
                    drop(d3d_guard);
                    let _ = MFShutdown();
                    if need_co {
                        CoUninitialize();
                    }
                }
            })
            .map_err(|e| format!("spawn MFT decoder thread: {e}"))?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                codec,
                coded_w,
                coded_h,
                tx,
                join: Some(join),
            }),
            Ok(Err(e)) => {
                let _ = join.join();
                Err(e)
            }
            Err(e) => {
                let _ = join.join();
                Err(e.to_string())
            }
        }
    }

    pub fn decode_i420(
        &self,
        bitstream: &[u8],
        dst_w: u32,
        dst_h: u32,
    ) -> Result<I420Frame, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(MftDecCmd::Decode {
                bitstream: bitstream.to_vec(),
                dst_w,
                dst_h,
                mode: MftDecodeMode::I420,
                reply: reply_tx,
            })
            .map_err(|_| "MFT decoder worker exited".to_owned())?;
        match reply_rx
            .recv()
            .map_err(|_| "MFT decoder worker dropped reply".to_owned())??
        {
            MftDecodedPixels::I420(f) => Ok(f),
            _ => Err("unexpected frame format from decode_i420".to_owned()),
        }
    }

    /// Direct D3D11VA `NV12` extraction (zero CPU UV deinterleaving, single sequential `memcpy`)
    /// for direct `wgpu` `R8Unorm` + `Rg8Unorm` GPU shader rendering.
    pub fn decode_nv12(
        &self,
        bitstream: &[u8],
        dst_w: u32,
        dst_h: u32,
    ) -> Result<Nv12Frame, String> {
        self.start_decode_nv12(bitstream, dst_w, dst_h)?.finish()
    }

    pub(crate) fn start_decode_nv12(
        &self,
        bitstream: &[u8],
        dst_w: u32,
        dst_h: u32,
    ) -> Result<PendingNv12Decode, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(MftDecCmd::Decode {
                bitstream: bitstream.to_vec(),
                dst_w,
                dst_h,
                mode: MftDecodeMode::Nv12,
                reply: reply_tx,
            })
            .map_err(|_| "MFT decoder worker exited".to_owned())?;
        Ok(PendingNv12Decode(reply_rx))
    }

    /// Direct luma-only D3D11VA extraction for `OD44` tri-luma 4:4:4 streams: copies only the
    /// `Y`, `U`, `V` sections out of the luma plane without reading the unused `NV12` chroma half
    /// across uncached USWC staging memory and without `nv12_to_i420` / `stacked_i420_to_i444` copies.
    pub fn decode_tri_luma_i444(
        &self,
        bitstream: &[u8],
        dst_w: u32,
        orig_eh: u32,
        orig_h: u32,
    ) -> Result<I444Frame, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(MftDecCmd::Decode {
                bitstream: bitstream.to_vec(),
                dst_w,
                dst_h: orig_eh.saturating_mul(3),
                mode: MftDecodeMode::TriLumaI444 { orig_eh, orig_h },
                reply: reply_tx,
            })
            .map_err(|_| "MFT decoder worker exited".to_owned())?;
        match reply_rx
            .recv()
            .map_err(|_| "MFT decoder worker dropped reply".to_owned())??
        {
            MftDecodedPixels::I444(f) => Ok(f),
            _ => Err("unexpected frame format from decode_tri_luma_i444".to_owned()),
        }
    }
}

impl Drop for MftHardwareDecoder {
    fn drop(&mut self) {
        let _ = self.tx.send(MftDecCmd::Shutdown);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Lets `tests::gpu_encoder_bitrate_bench` try rate control settings on the encoders it creates.
#[cfg(test)]
mod trial {
    use super::*;
    use windows::Win32::Media::MediaFoundation::MFT_FRIENDLY_NAME_Attribute;

    pub(super) type Setting = (&'static str, GUID, u32);

    pub(super) static SETTINGS: Mutex<Vec<Setting>> = Mutex::new(Vec::new());
    /// Set once an encoder stalled and is drained after every frame from then on.
    pub(super) static DRAIN_MODE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// What the encoder created last refused and how it describes itself.
    pub(super) static REPORT: Mutex<(String, String)> = Mutex::new((String::new(), String::new()));

    pub(super) unsafe fn apply(mft: &IMFTransform) {
        let refused: Vec<&str> = SETTINGS
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, prop, value)| !unsafe { codec_api_set_u32(mft, prop, *value) })
            .map(|(name, ..)| *name)
            .collect();
        REPORT.lock().unwrap().0 = refused.join(", ");
    }

    pub(super) unsafe fn describe(act: &IMFActivate, mft: &IMFTransform) {
        let mut name = [0u16; 128];
        let mut len = 0;
        let _ = unsafe { act.GetString(&MFT_FRIENDLY_NAME_Attribute, &mut name, Some(&mut len)) };
        let mut text = String::from_utf16_lossy(&name[..len as usize]);
        for (label, prop) in [
            ("rate mode", CODECAPI_AV_ENC_COMMON_RATE_CONTROL_MODE),
            ("buffer", CODECAPI_AV_ENC_COMMON_BUFFER_SIZE),
            ("bitrate", CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE),
            ("max QP", CODECAPI_AV_ENC_VIDEO_MAX_QP),
            ("GOP", CODECAPI_AV_ENC_MPV_GOP_SIZE),
            ("low latency", CODECAPI_AV_LOW_LATENCY_MODE),
        ] {
            let value = unsafe { get_u32(mft, &prop) };
            text += &format!(", {label} {}", value.map_or("?".into(), |v| v.to_string()));
        }
        REPORT.lock().unwrap().1 = text;
    }

    unsafe fn get_u32(mft: &IMFTransform, prop: &GUID) -> Option<u32> {
        let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        if unsafe { mft.query(&IID_ICODEC_API, &mut ptr) }.is_err() || ptr.is_null() {
            return None;
        }
        let mut var = RawVariant {
            vt: 0,
            w_reserved1: 0,
            w_reserved2: 0,
            w_reserved3: 0,
            payload: [0; 2],
        };
        let obj = ptr.cast::<RawCodecApiObj>();
        let hr = unsafe { ((*(*obj).vtbl).get_value)(ptr, prop, &mut var) };
        unsafe { ((*(*obj).vtbl).release)(ptr) };
        match var.vt {
            _ if hr.is_err() => None,
            11 => Some(u32::from(var.payload[0] as u16 != 0)),
            _ => Some(var.payload[0] as u32),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video_codec::{UnifiedVideoDecoder, UnifiedVideoEncoder};

    #[test]
    fn windows_mft_probe_and_hd_roundtrip_run_safely() {
        let caps = probe_windows_mft_codecs();
        let _ = format!("{caps:?}");

        // Exercise >= 256px resolution path so real Windows GPU MFT encoder/decoder is invoked!
        let (w, h) = (320u32, 256u32);
        let rgba = vec![140u8; (w * h * 4) as usize];
        let mut enc = UnifiedVideoEncoder::new(CodecFormat::H264, 3000);
        let mut dec = UnifiedVideoDecoder::new();
        let pkt = enc.encode_rgba(&rgba, w, h, true).expect("320x256 encode");
        assert!(!pkt.bitstream.is_empty());
        let out = dec
            .decode_to_rgba(CodecFormat::H264, w, h, pkt.keyframe, &pkt.bitstream)
            .expect("320x256 decode");
        assert_eq!((out.width, out.height), (w, h));
    }

    #[test]
    fn windows_mft_forced_second_keyframe_decodes_on_fresh_openh264_decoder() {
        let (w, h) = (640u32, 360u32);
        let rgba = vec![150u8; (w * h * 4) as usize];
        let mut enc = UnifiedVideoEncoder::new(CodecFormat::H264, 3_000);

        // Simulate Frame #0 being dropped in transit over UDP!
        let _dropped_kf0 = enc.encode_rgba(&rgba, w, h, true).expect("encode kf0");
        let _p_frame1 = enc.encode_rgba(&rgba, w, h, false).expect("encode p1");

        // Now force a fresh keyframe (Frame #2) and verify a brand-new software OpenH264 decoder
        // (Decoding State: 0, no prior SPS/PPS) decodes it without Native:16 (dsNoParamSets)!
        let kf2 = enc.encode_rgba(&rgba, w, h, true).expect("encode kf2");
        assert!(kf2.keyframe);

        let mut fresh_sw_dec = UnifiedVideoDecoder::new().with_hardware_preference(false);
        let out = fresh_sw_dec
            .decode_to_rgba(CodecFormat::H264, w, h, kf2.keyframe, &kf2.bitstream)
            .expect("fresh software OpenH264 must decode forced keyframe #2 without Native:16");
        assert_eq!((out.width, out.height), (w, h));
    }

    /// Needs a GPU encoder. An encoder that ignores the request is restarted, so its requested
    /// keyframes take many times longer than the other frames (run: cargo test --release
    /// -p omnidesk-media gpu_encoders_answer -- --ignored --nocapture).
    #[test]
    #[ignore]
    fn gpu_encoders_answer_keyframe_requests() {
        let (w, h) = (1920u32, 1088u32);
        for codec in [CodecFormat::H264, CodecFormat::H265, CodecFormat::Av1] {
            let enc = match MftHardwareEncoder::try_new_with_fps(codec, w, h, 6_000, 60) {
                Ok(enc) => enc,
                Err(e) => {
                    println!("{codec:?}: no GPU encoder ({e})");
                    continue;
                }
            };
            let mut frames_ms = Vec::new();
            let mut requested_ms = Vec::new();
            for i in 0..60u32 {
                let page: Vec<u8> = (0..w * h)
                    .flat_map(|p| [(((p / w + i * 8) / 16 * 37) ^ (p % w / 16 * 11)) as u8; 4])
                    .collect();
                let asked = i % 20 == 0;
                let started = std::time::Instant::now();
                let (bitstream, keyframe) = enc.encode_bgrx(&page, w, h, asked).expect("encode");
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                assert!(!bitstream.is_empty());
                assert_eq!(keyframe, asked, "{codec:?}: keyframe at frame {i}");
                if i > 0 {
                    if asked {
                        requested_ms.push(ms);
                    } else {
                        frames_ms.push(ms);
                    }
                }
            }
            let average = frames_ms.iter().sum::<f64>() / frames_ms.len() as f64;
            println!(
                "{codec:?}: {average:.1} ms a frame, requested keyframes {requested_ms:.1?} ms"
            );
        }
    }

    const BENCH_W: u32 = 1920;
    const BENCH_H: u32 = 1088;

    /// A picture three screens high to cut pages from: lines of text, or small coloured squares.
    fn bench_sheet(text: bool) -> Vec<u8> {
        let height = BENCH_H * 3;
        if text {
            return crate::video_codec::tests::text_page(BENCH_W, height, 0);
        }
        (0..BENCH_W * height)
            .flat_map(|p| {
                let square = (p / BENCH_W / 4 * 487 + p % BENCH_W / 4).wrapping_mul(2_654_435_761);
                let [r, g, b, pick] = (square ^ (square >> 15)).to_le_bytes();
                if pick % 8 < 5 {
                    [240, 240, 240, 255]
                } else {
                    [r, g, b, 255]
                }
            })
            .collect()
    }

    fn bench_page(sheet: &[u8], row: u32) -> &[u8] {
        let stride = BENCH_W as usize * 4;
        &sheet[row as usize * stride..(row + BENCH_H) as usize * stride]
    }

    fn psnr_db(a: &[u8], b: &[u8]) -> f64 {
        let sum: f64 = a
            .iter()
            .zip(b)
            .skip(1)
            .step_by(4)
            .map(|(x, y)| f64::from(x.abs_diff(*y)).powi(2))
            .sum();
        10.0 * (255.0 * 255.0 * (a.len() / 4) as f64 / sum.max(1.0)).log10()
    }

    struct Bench {
        enc: MftHardwareEncoder,
        dec: UnifiedVideoDecoder,
        lost: u32,
        /// Keyframes the encoder made on its own.
        own_keyframes: u32,
        ms: Vec<f64>,
        /// AV1 only: quality of each frame through the software decoder, and how many frames of
        /// each type (key, inter, intra-only, switch) arrived.
        av1_check: Option<(UnifiedVideoDecoder, Vec<f64>, [u32; 4])>,
    }

    /// Counts the frames of each AV1 type in `data`.
    fn count_av1_frame_types(data: &[u8], types: &mut [u32; 4]) {
        let mut pos = 0;
        while let Some(&first) = data.get(pos) {
            let obu_type = (first >> 3) & 0x0F;
            let header = 1 + usize::from(first & 0x04 != 0);
            let Some((len, used)) = data
                .get(pos + header..)
                .and_then(crate::video_codec::parse_av1_leb128)
            else {
                return;
            };
            let start = pos + header + used;
            if matches!(obu_type, 3 | 6)
                && let Some(&b0) = data.get(start)
                && b0 & 0x80 == 0
            {
                types[usize::from((b0 >> 5) & 3)] += 1;
            }
            pos = start + len;
        }
    }

    impl Bench {
        fn new(codec: CodecFormat, hardware: bool, kbps: u32) -> Result<Self, String> {
            trial::DRAIN_MODE.store(false, std::sync::atomic::Ordering::Relaxed);
            MftHardwareEncoder::try_new_internal(codec, BENCH_W, BENCH_H, kbps, 60, None, hardware)
                .map(|enc| Self {
                    enc,
                    dec: UnifiedVideoDecoder::new(),
                    lost: 0,
                    own_keyframes: 0,
                    ms: Vec::new(),
                    av1_check: (codec == CodecFormat::Av1).then(|| {
                        let dec = UnifiedVideoDecoder::new().with_hardware_preference(false);
                        (dec, Vec::new(), [0; 4])
                    }),
                })
        }

        /// Encodes and decodes a page. Returns its size in bytes and its quality.
        fn frame(&mut self, page: &[u8], asked: bool) -> (usize, f64) {
            let started = std::time::Instant::now();
            let res = self.enc.encode_bgrx(page, BENCH_W, BENCH_H, asked);
            self.ms.push(started.elapsed().as_secs_f64() * 1000.0);
            let Ok((bitstream, keyframe)) = res else {
                self.lost += 1;
                return (0, f64::NAN);
            };
            self.own_keyframes += u32::from(keyframe && !asked);
            if let Some((dec, qualities, types)) = &mut self.av1_check {
                count_av1_frame_types(&bitstream, types);
                qualities.push(
                    dec.decode_to_rgba(CodecFormat::Av1, BENCH_W, BENCH_H, keyframe, &bitstream)
                        .map_or(f64::NAN, |out| psnr_db(&out.rgba, page)),
                );
            }
            let quality = self
                .dec
                .decode_to_rgba(self.enc.codec, BENCH_W, BENCH_H, keyframe, &bitstream)
                .map_or(f64::NAN, |out| psnr_db(&out.rgba, page));
            (bitstream.len(), quality)
        }
    }

    #[test]
    fn counts_av1_frame_types() {
        let (w, h) = (640, 360);
        let mut enc = UnifiedVideoEncoder::new(CodecFormat::Av1, 1_000)
            .with_hardware_preference(false)
            .with_target_fps(30);
        let mut types = [0; 4];
        for i in 0..6u8 {
            let page = vec![i.wrapping_mul(40); (w * h * 4) as usize];
            let pkt = enc.encode_rgba(&page, w, h, i == 0).expect("encode");
            count_av1_frame_types(&pkt.bitstream, &mut types);
        }
        assert_eq!(types, [1, 5, 0, 0]);
    }

    /// What encoders make of a low bitrate. For a GPU;
    /// takes some minutes (run: cargo test --release -p omnidesk-media gpu_encoder_bitrate_bench
    /// -- --ignored --nocapture). The software encoder comes last, for comparison.
    #[test]
    #[ignore]
    fn gpu_encoder_bitrate_bench() {
        let sheets = [bench_sheet(true), bench_sheet(false)];
        println!("scroll: 60 fps; switch: a new page twice a second; still: refinement afterwards");
        for (codec, hardware) in [
            (CodecFormat::H264, true),
            (CodecFormat::H265, true),
            (CodecFormat::Av1, true),
            (CodecFormat::H264, false),
        ] {
            // Settings to try go here, with a name for each set.
            let mut trials: Vec<(&str, Vec<trial::Setting>)> = vec![("as set up", vec![])];
            if codec == CodecFormat::Av1 {
                // CODECAPI_AVScenarioInfo = eAVScenarioInfo_DisplayRemoting
                let scenario = GUID::from_u128(0xb28a6e64_3ff9_446a_8a4b_0d7a53413236);
                trials.push(("display remoting", vec![("scenario", scenario, 1)]));
            }
            for (rate_control, settings) in &trials {
                let start = |kbps: u32| {
                    trial::SETTINGS.lock().unwrap().clone_from(settings);
                    let bench = Bench::new(codec, hardware, kbps);
                    trial::SETTINGS.lock().unwrap().clear();
                    bench
                };
                if let Err(e) = start(2_000) {
                    println!("\n{codec:?}: no encoder ({e})");
                    break;
                }
                let (refused, encoder) = trial::REPORT.lock().unwrap().clone();
                println!("\n{codec:?} | {rate_control} | refused: [{refused}] | {encoder}");

                for kbps in [600, 2_000, 6_000] {
                    for (i, content) in ["text scroll", "detail scroll", "text switch"]
                        .into_iter()
                        .enumerate()
                    {
                        let mut bench = start(kbps).expect("encoder");
                        let sheet = &sheets[i % 2];
                        let row = |f: u32| if i == 2 { f / 30 * 701 } else { f * 8 };
                        let (key, _) = bench.frame(bench_page(sheet, 0), true);
                        let moving: Vec<(usize, f64)> = (1..90)
                            .map(|f| bench.frame(bench_page(sheet, row(f)), false))
                            .collect();
                        // The last second, without the keyframe and what it costs to make up for it.
                        let second: usize = moving[29..].iter().map(|f| f.0).sum();
                        let largest = moving.iter().map(|f| f.0).max().unwrap_or(0);

                        // As the host does it: see `Settle` there.
                        bench.enc.set_bitrate(kbps * 3);
                        let still: Vec<(usize, f64)> = (0..99)
                            .map(|_| bench.frame(bench_page(sheet, row(89)), false))
                            .collect();
                        let mut empty = 0;
                        let (mut frames, mut pause) = (still.len(), 0);
                        for (n, f) in still.iter().enumerate() {
                            if f.0 < 1024 {
                                empty += 1;
                                if empty == 12 {
                                    frames = frames.min(n + 1);
                                }
                            } else {
                                if f.0 > 8_000 {
                                    pause = pause.max(empty);
                                }
                                empty = 0;
                            }
                        }
                        let sent: usize = still[..frames].iter().map(|f| f.0).sum();
                        println!(
                            "{kbps:5} kbps, {content:13}: {:6} kbps, keyframe {:4} kB, largest \
                             {:4} kB, {:.0} dB | still {:.0} dB after {frames:2} frames, {:5} kB \
                             (all 99: {:.0} dB, longest pause {pause}) | {} own keyframes{} | \
                             {:.1} ms, {} lost",
                            second * 8 / 1000,
                            key / 1000,
                            largest / 1000,
                            moving[88].1,
                            still[frames - 1].1,
                            sent / 1000,
                            still[98].1,
                            bench.own_keyframes,
                            if trial::DRAIN_MODE.load(std::sync::atomic::Ordering::Relaxed) {
                                ", drained every frame"
                            } else {
                                ""
                            },
                            bench.ms.iter().sum::<f64>() / bench.ms.len() as f64,
                            bench.lost,
                        );
                        if let Some((_, qualities, types)) = &bench.av1_check {
                            println!(
                                "{:30}software decoder {:.0} dB moving, {:.0} dB still; frames \
                                 key/inter/intra-only/switch {types:?}",
                                "",
                                qualities.get(89).copied().unwrap_or(f64::NAN),
                                qualities.last().copied().unwrap_or(f64::NAN),
                            );
                        }
                    }
                }

                // Whether a running encoder follows a new bitrate, as when a relay grants less.
                let mut bench = start(6_000).expect("encoder");
                let mut f = 0;
                let seconds = [6_000, 600, 600, 6_000, 6_000].map(|kbps: u32| {
                    bench.enc.set_bitrate(kbps);
                    let bytes: usize = (0..60)
                        .map(|_| {
                            f += 1;
                            let row = (f * 8) % (BENCH_H * 2);
                            bench.frame(bench_page(&sheets[1], row), f == 1).0
                        })
                        .sum();
                    bytes * 8 / 1000
                });
                println!("6000, 600, 600, 6000, 6000 kbps, a second each: {seconds:?} kbps");
            }
        }
    }

    #[test]
    fn windows_mft_av1_forced_keyframe_and_software_cross_decode() {
        let caps = probe_windows_mft_codecs();
        let (w, h) = (1280u32, 720u32);
        let mut bgrx = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                bgrx[idx] = 175;
                bgrx[idx + 1] = ((y * 200) / h) as u8 + 25;
                bgrx[idx + 2] = ((x * 200) / w) as u8 + 25;
                bgrx[idx + 3] = 255;
            }
        }

        let mut enc = UnifiedVideoEncoder::new(CodecFormat::Av1, 2_500);
        let kf0 = enc.encode_bgrx(&bgrx, w, h, true).expect("AV1 encode kf0");
        assert!(kf0.keyframe);
        if caps.av1_hw_encoder {
            assert!(enc.is_hardware_active(), "expected hardware AV1 encoder");
        }
        let _p1 = enc.encode_bgrx(&bgrx, w, h, false).expect("AV1 encode p1");
        let kf2 = enc.encode_bgrx(&bgrx, w, h, true).expect("AV1 encode kf2");
        assert!(kf2.keyframe);

        let mut hw_dec = UnifiedVideoDecoder::new();
        let out_native = hw_dec
            .decode_native(CodecFormat::Av1, w, h, kf2.keyframe, &kf2.bitstream)
            .expect("AV1 native decode forced keyframe #2");
        assert_eq!(out_native.dimensions(), (w, h));
        if caps.av1_hw_decoder {
            assert!(
                matches!(
                    out_native,
                    crate::video_codec::DecodedVideoOutput::Nv12 { .. }
                        | crate::video_codec::DecodedVideoOutput::I420 { .. }
                ),
                "expected D3D11VA AV1 hardware decoder to emit semi-planar NV12 or planar I420"
            );
        }

        // Cross-verify that a pure-Rust software AV1 decoder (Linux/macOS peer joining mid-stream)
        // decodes forced keyframe #2 cleanly with inline OBU_SEQUENCE_HEADER!
        let mut fresh_sw_dec = UnifiedVideoDecoder::new().with_hardware_preference(false);
        let sw_rgba = fresh_sw_dec
            .decode_to_rgba(CodecFormat::Av1, w, h, kf2.keyframe, &kf2.bitstream)
            .expect("fresh software AV1 decoder must decode forced keyframe #2");
        assert_eq!((sw_rgba.width, sw_rgba.height), (w, h));
    }

    #[test]
    fn windows_live_capture_multiframe_h264_roundtrip() {
        use crate::FrameSource as _;
        let _caps = probe_windows_mft_codecs();

        let src = crate::win_capture::WindowsFrameSource::open().expect("WindowsFrameSource::open");
        assert!(!src.displays().is_empty());

        // Verify real Windows desktop resolutions (1080p, 1440p, 4K) encode/decode across multiple frames
        // into native planar I420 with accurate non-black luminance.
        for (w, h) in [(1920u32, 1080u32), (2560u32, 1440u32), (3840u32, 2160u32)] {
            let mut rgba = vec![0u8; (w * h * 4) as usize];
            for y in 0..h {
                for x in 0..w {
                    let idx = ((y * w + x) * 4) as usize;
                    rgba[idx] = ((x * 255) / w) as u8;
                    rgba[idx + 1] = ((y * 255) / h) as u8;
                    rgba[idx + 2] = 160;
                    rgba[idx + 3] = 255;
                }
            }
            let mut enc = UnifiedVideoEncoder::new(CodecFormat::H264, 4_000);
            let mut dec = UnifiedVideoDecoder::new();
            for i in 0..3u32 {
                let kf = i == 0;
                let pkt = enc
                    .encode_rgba(&rgba, w, h, kf)
                    .unwrap_or_else(|e| panic!("{w}x{h} frame #{i} encode failed: {e}"));
                assert!(!pkt.bitstream.is_empty());
                let out = dec
                    .decode_native(
                        pkt.codec,
                        pkt.width,
                        pkt.height,
                        pkt.keyframe,
                        &pkt.bitstream,
                    )
                    .unwrap_or_else(|e| panic!("{w}x{h} frame #{i} decode failed: {e}"));
                assert!(
                    matches!(
                        out,
                        crate::video_codec::DecodedVideoOutput::Nv12 { .. }
                            | crate::video_codec::DecodedVideoOutput::I420 { .. }
                    ),
                    "expected zero-copy NV12/I420 output for H.264"
                );
                let dec_rgba = out.into_rgba();
                assert_eq!((dec_rgba.width, dec_rgba.height), (w, h));
                let samples = dec_rgba.rgba.as_chunks::<4>().0.iter().step_by(97);
                let mut sum = 0.0f64;
                let mut count = 0usize;
                for p in samples {
                    sum += (f64::from(p[0]) + f64::from(p[1]) + f64::from(p[2])) / 3.0;
                    count += 1;
                }
                let avg_out = sum / (count.max(1) as f64);
                assert!(
                    (110.0..=165.0).contains(&avg_out),
                    "{w}x{h} frame #{i} decoded unexpectedly dark/bright: avg_out={avg_out:.1}"
                );
            }
        }
    }
}
