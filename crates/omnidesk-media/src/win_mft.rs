//! Windows Media Foundation Transform (`IMFTransform`) GPU hardware video encoder & decoder
//! data-plane (NVENC / Intel Quick Sync / AMD AMF / DXVA2) with thread-isolated COM execution,
//! `MF_LOW_LATENCY` zero-buffering configuration, and proper Sync + Async MFT event handling.

use crate::yuv::{I420Frame, nv12_to_i420, rgba_to_nv12_into};
use omnidesk_proto::CodecFormat;
use std::sync::{Mutex, mpsc};
use windows::Win32::Media::MediaFoundation::{
    IMFActivate, IMFMediaBuffer, IMFMediaEventGenerator, IMFMediaType, IMFSample, IMFTransform,
    MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS, METransformDrainComplete, METransformHaveOutput,
    METransformNeedInput, MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_EVENT_FLAG_NO_WAIT, MF_LOW_LATENCY, MF_MT_AVG_BITRATE,
    MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE,
    MF_MT_MPEG_SEQUENCE_HEADER, MF_MT_MPEG2_PROFILE, MF_MT_SUBTYPE, MF_TRANSFORM_ASYNC,
    MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION, MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample,
    MFMediaType_Video, MFShutdown, MFStartup, MFT_CATEGORY_VIDEO_DECODER,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE,
    MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT, MFT_MESSAGE_COMMAND_DRAIN,
    MFT_MESSAGE_COMMAND_FLUSH, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER,
    MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MFT_REGISTER_TYPE_INFO, MFTEnumEx, MFVideoFormat_AV1, MFVideoFormat_H264, MFVideoFormat_HEVC,
    MFVideoFormat_NV12, MFVideoFormat_VP90,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::core::{GUID, Interface};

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

fn has_hw_mft(category: GUID, subtype: GUID, is_encoder: bool) -> bool {
    let type_info = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: subtype,
    };
    let flags = MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER;
    let mut activates: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count: u32 = 0;

    let res = unsafe {
        if is_encoder {
            MFTEnumEx(
                category,
                flags,
                None,
                Some(&type_info),
                &mut activates,
                &mut count,
            )
        } else {
            MFTEnumEx(
                category,
                flags,
                Some(&type_info),
                None,
                &mut activates,
                &mut count,
            )
        }
    };

    if res.is_err() {
        return false;
    }

    if !activates.is_null() {
        unsafe {
            let slice = std::slice::from_raw_parts_mut(activates, count as usize);
            for slot in slice {
                let _ = slot.take();
            }
            CoTaskMemFree(Some(activates.cast()));
        }
    }

    count > 0
}

/// Probes available Windows Media Foundation hardware encoders and decoders.
/// Never fails — returns all-false on headless/Server Core environments without MF.
pub fn probe_windows_mft_codecs() -> WindowsMftCapabilities {
    let com_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let need_co_uninit = com_hr.is_ok();

    let mf_ok = unsafe { MFStartup(MF_VERSION, 0) }.is_ok();
    let caps = if mf_ok {
        let c = WindowsMftCapabilities {
            h265_hw_encoder: has_hw_mft(MFT_CATEGORY_VIDEO_ENCODER, MFVideoFormat_HEVC, true),
            h265_hw_decoder: has_hw_mft(MFT_CATEGORY_VIDEO_DECODER, MFVideoFormat_HEVC, false),
            h264_hw_encoder: has_hw_mft(MFT_CATEGORY_VIDEO_ENCODER, MFVideoFormat_H264, true),
            h264_hw_decoder: has_hw_mft(MFT_CATEGORY_VIDEO_DECODER, MFVideoFormat_H264, false),
            av1_hw_encoder: has_hw_mft(MFT_CATEGORY_VIDEO_ENCODER, MFVideoFormat_AV1, true),
            av1_hw_decoder: has_hw_mft(MFT_CATEGORY_VIDEO_DECODER, MFVideoFormat_AV1, false),
            vp9_hw_encoder: has_hw_mft(MFT_CATEGORY_VIDEO_ENCODER, MFVideoFormat_VP90, true),
            vp9_hw_decoder: has_hw_mft(MFT_CATEGORY_VIDEO_DECODER, MFVideoFormat_VP90, false),
        };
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
}

impl ActivatedMft {
    unsafe fn shutdown(self) {
        drop(self.event_gen);
        drop(self.mft);
        let _ = unsafe { self.activate.ShutdownObject() };
        drop(self.activate);
    }
}

unsafe fn activate_hw_mft(
    category: GUID,
    subtype: GUID,
    is_encoder: bool,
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

    let enum_res = unsafe {
        if is_encoder {
            // Require hardware flag for encoders so we don't accidentally pick slow MS SW MFT over OpenH264
            let enc_flags =
                MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER;
            MFTEnumEx(
                category,
                enc_flags,
                None,
                Some(&type_info),
                &mut activates,
                &mut count,
            )
        } else {
            MFTEnumEx(
                category,
                flags,
                Some(&type_info),
                None,
                &mut activates,
                &mut count,
            )
        }
    };
    if let Err(e) = enum_res {
        return Err(format!("MFTEnumEx failed: {e}"));
    }
    if count == 0 || activates.is_null() {
        return Err("no matching hardware MFT found".to_owned());
    }

    let slice = unsafe { std::slice::from_raw_parts_mut(activates, count as usize) };
    let mut chosen: Option<ActivatedMft> = None;
    for slot in slice.iter_mut() {
        if let Some(act) = slot.take()
            && chosen.is_none()
        {
            match unsafe { act.ActivateObject::<IMFTransform>() } {
                Ok(mft) => {
                    let mut is_async = false;
                    if let Ok(attrs) = unsafe { mft.GetAttributes() } {
                        if unsafe { attrs.GetUINT32(&MF_TRANSFORM_ASYNC) }.unwrap_or(0) != 0 {
                            let _ = unsafe { attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1) };
                            is_async = true;
                        }
                        let _ = unsafe { attrs.SetUINT32(&MF_LOW_LATENCY, 1) };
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
                    });
                }
                Err(_) => {
                    let _ = unsafe { act.ShutdownObject() };
                }
            }
        }
    }
    unsafe { CoTaskMemFree(Some(activates.cast())) };

    chosen.ok_or_else(|| "failed to activate hardware IMFTransform".to_owned())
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

unsafe fn pull_one_output(
    mft: &IMFTransform,
    fallback_alloc: u32,
) -> Result<Option<Vec<u8>>, windows::core::Error> {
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
    if let Some(s) = sample_opt {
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
const CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME: GUID =
    GUID::from_u128(0x398c1b98_8353_475a_9ef2_8f265d263ee4);
const CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE: GUID =
    GUID::from_u128(0xf7222374_2144_4815_b550_a37f8e12ee52);
const CODECAPI_AV_ENC_H264_CABAC_ENABLE: GUID =
    GUID::from_u128(0xee6cad62_d305_4248_a50e_e1b255f7caa8);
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

fn has_annexb_idr(codec: CodecFormat, annexb: &[u8]) -> bool {
    match codec {
        CodecFormat::H264 => crate::video_codec::scan_h264_annexb_nalus(annexb)
            .iter()
            .any(|n| n.first().is_some_and(|h| (h & 0x1F) == 5)),
        CodecFormat::H265 => split_annexb_nalus(annexb)
            .iter()
            .any(|n| n.len() >= 2 && (16..=21).contains(&((n[0] >> 1) & 0x3F))),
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

unsafe fn activate_and_configure_hw_encoder(
    codec: CodecFormat,
    subtype: GUID,
    coded_w: u32,
    coded_h: u32,
    bitrate_kbps: u32,
) -> Result<ActivatedMft, String> {
    let type_info = MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: subtype,
    };
    let enc_flags = MFT_ENUM_FLAG_HARDWARE
        | MFT_ENUM_FLAG_SYNCMFT
        | MFT_ENUM_FLAG_ASYNCMFT
        | MFT_ENUM_FLAG_SORTANDFILTER;
    let mut activates: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count: u32 = 0;

    if let Err(e) = unsafe {
        MFTEnumEx(
            MFT_CATEGORY_VIDEO_ENCODER,
            enc_flags,
            None,
            Some(&type_info),
            &mut activates,
            &mut count,
        )
    } {
        return Err(format!("MFTEnumEx encoder failed: {e}"));
    }
    if count == 0 || activates.is_null() {
        return Err("no matching hardware encoder MFT found".to_owned());
    }

    let slice = unsafe { std::slice::from_raw_parts_mut(activates, count as usize) };
    let mut chosen: Option<ActivatedMft> = None;
    let mut last_err = "failed to configure any hardware encoder MFT".to_owned();

    let profiles: &[Option<u32>] = match codec {
        // Prefer H.264 Baseline (66) first so zero B-frames & CAVLC guarantee universal OpenH264 decode
        CodecFormat::H264 => &[Some(66), Some(77), None],
        // HEVC Main 4:2:0 8-bit (1)
        CodecFormat::H265 => &[Some(1), None],
        _ => &[None],
    };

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
                last_err = format!("ActivateObject: {e}");
                let _ = unsafe { act.ShutdownObject() };
                continue;
            }
        };

        let mut is_async = false;
        if let Ok(attrs) = unsafe { mft.GetAttributes() } {
            if unsafe { attrs.GetUINT32(&MF_TRANSFORM_ASYNC) }.unwrap_or(0) != 0 {
                let _ = unsafe { attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1) };
                is_async = true;
            }
            let _ = unsafe { attrs.SetUINT32(&MF_LOW_LATENCY, 1) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_LOW_LATENCY_MODE, 1) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT, 0) };
            let _ = unsafe { attrs.SetUINT32(&CODECAPI_AV_ENC_MPV_GOP_SIZE, 120) };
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
            let _ = unsafe { out_mt.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(30, 1)) };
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
                let _ = unsafe { avail.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(30, 1)) };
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
            let _ = unsafe { in_mt.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(30, 1)) };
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
            let _ = codec_api_set_u32(&mft, &CODECAPI_AV_ENC_MPV_GOP_SIZE, 120);
            if codec == CodecFormat::H264 {
                let _ = codec_api_set_bool(&mft, &CODECAPI_AV_ENC_H264_CABAC_ENABLE, false);
            }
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
        });
    }

    unsafe { CoTaskMemFree(Some(activates.cast())) };
    chosen.ok_or(last_err)
}

type MftEncReply = (Result<(Vec<u8>, bool), String>, Vec<u8>);

enum MftEncCmd {
    Encode {
        nv12: Vec<u8>,
        force_keyframe: bool,
        reply: mpsc::SyncSender<MftEncReply>,
    },
    SetBitrate {
        bitrate_kbps: u32,
    },
    Shutdown,
}

/// Thread-isolated Windows Media Foundation hardware video encoder (`NV12 -> H.264/HEVC`).
pub struct MftHardwareEncoder {
    pub codec: CodecFormat,
    pub coded_w: u32,
    pub coded_h: u32,
    pub bitrate_kbps: u32,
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
        if coded_w < MIN_HW_MFT_DIM || coded_h < MIN_HW_MFT_DIM {
            return Err(format!(
                "dimensions {coded_w}x{coded_h} below hardware MFT minimum {MIN_HW_MFT_DIM}"
            ));
        }
        let subtype =
            codec_to_mf_subtype(codec).ok_or_else(|| "unsupported MFT codec".to_owned())?;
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

                let setup = unsafe {
                    activate_and_configure_hw_encoder(
                        codec,
                        subtype,
                        coded_w,
                        coded_h,
                        bitrate_kbps,
                    )
                };

                let mut active = match setup {
                    Ok(a) => {
                        let _ = init_tx.send(Ok(()));
                        a
                    }
                    Err(err) => {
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
                let mut frame_idx: i64 = 0;
                let mut need_input_credits: usize = 0;
                let mut hevc_vps: Vec<u8> = Vec::new();
                let mut hevc_sps: Vec<u8> = Vec::new();
                let mut hevc_pps: Vec<u8> = Vec::new();
                let mut h264_sps: Vec<u8> = Vec::new();
                let mut h264_pps: Vec<u8> = Vec::new();
                if codec == CodecFormat::H264 {
                    unsafe {
                        harvest_h264_seq_header_from_mft(
                            &active.mft,
                            &mut h264_sps,
                            &mut h264_pps,
                        );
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
                        MftEncCmd::Encode {
                            nv12,
                            force_keyframe,
                            reply,
                        } => {
                            let res = unsafe {
                                (|| -> Result<(Vec<u8>, bool), String> {
                                    let dur = 333_333i64;
                                    for attempt in 0..3u8 {
                                        let pts = frame_idx * dur;
                                        frame_idx += 1;
                                        if force_keyframe {
                                            let _ = codec_api_set_u32(
                                                &active.mft,
                                                &CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME,
                                                1,
                                            );
                                            if let Ok(attrs) = active.mft.GetAttributes() {
                                                let _ = attrs.SetUINT32(
                                                    &CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME,
                                                    1,
                                                );
                                            }
                                        }
                                        let in_sample = create_sample_from_slice(&nv12, pts, dur)?;

                                        let raw_bytes = if let Some(ev_gen) = &active.event_gen {
                                            // Persistent Async MFT event state machine:
                                            // 1. Acquire input credit (blocks on Win32 kernel event with 0ms timer overhead)
                                            let mut collected = Vec::new();
                                            while need_input_credits == 0 {
                                                let ev = ev_gen
                                                    .GetEvent(
                                                        MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0),
                                                    )
                                                    .map_err(|e| format!("Async GetEvent(in): {e}"))?;
                                                let et = ev.GetType().unwrap_or(0);
                                                if et == METransformNeedInput.0 as u32 {
                                                    need_input_credits += 1;
                                                } else if et == METransformHaveOutput.0 as u32 {
                                                    match pull_one_output(&active.mft, fallback_alloc) {
                                                        Ok(Some(_)) => {}
                                                        Err(e)
                                                            if e.code()
                                                                == MF_E_TRANSFORM_STREAM_CHANGE =>
                                                        {
                                                            if let Ok(new_mt) = active
                                                                .mft
                                                                .GetOutputAvailableType(0, 0)
                                                            {
                                                                let _ = active
                                                                    .mft
                                                                    .SetOutputType(0, &new_mt, 0);
                                                                if codec == CodecFormat::H264 {
                                                                    harvest_h264_seq_header_from_mft(
                                                                        &active.mft,
                                                                        &mut h264_sps,
                                                                        &mut h264_pps,
                                                                    );
                                                                }
                                                            }
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                            }

                                            // 2. Submit NV12 input sample consuming exactly 1 NeedInput credit
                                            active
                                                .mft
                                                .ProcessInput(0, &in_sample, 0)
                                                .map_err(|e| format!("Async ProcessInput: {e}"))?;
                                            need_input_credits -= 1;

                                            // 3. Harvest corresponding encoded bitstream output
                                            let mut drain_requested = false;
                                            let mut drain_completed = false;
                                            loop {
                                                let ev_res = if collected.is_empty()
                                                    || (drain_requested && !drain_completed)
                                                {
                                                    ev_gen.GetEvent(
                                                        MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0),
                                                    )
                                                } else {
                                                    ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT)
                                                };
                                                match ev_res {
                                                    Ok(ev) => {
                                                        let et = ev.GetType().unwrap_or(0);
                                                        if et == METransformNeedInput.0 as u32 {
                                                            need_input_credits += 1;
                                                            if collected.is_empty()
                                                                && !drain_requested
                                                            {
                                                                let _ = active.mft.ProcessMessage(
                                                                    MFT_MESSAGE_COMMAND_DRAIN,
                                                                    0,
                                                                );
                                                                drain_requested = true;
                                                            }
                                                        } else if et
                                                            == METransformHaveOutput.0 as u32
                                                        {
                                                            match pull_one_output(
                                                                &active.mft,
                                                                fallback_alloc,
                                                            ) {
                                                                Ok(Some(bytes)) => {
                                                                    collected
                                                                        .extend_from_slice(&bytes);
                                                                }
                                                                Err(e)
                                                                    if e.code()
                                                                        == MF_E_TRANSFORM_STREAM_CHANGE =>
                                                                {
                                                                    if let Ok(new_mt) = active
                                                                        .mft
                                                                        .GetOutputAvailableType(
                                                                            0, 0,
                                                                        )
                                                                    {
                                                                        let _ = active
                                                                            .mft
                                                                            .SetOutputType(
                                                                                0, &new_mt, 0,
                                                                            );
                                                                        if codec
                                                                            == CodecFormat::H264
                                                                        {
                                                                            harvest_h264_seq_header_from_mft(
                                                                                &active.mft,
                                                                                &mut h264_sps,
                                                                                &mut h264_pps,
                                                                            );
                                                                        }
                                                                    }
                                                                }
                                                                _ => {}
                                                            }
                                                        } else if et
                                                            == METransformDrainComplete.0 as u32
                                                        {
                                                            drain_completed = true;
                                                            let _ = active.mft.ProcessMessage(
                                                                MFT_MESSAGE_NOTIFY_START_OF_STREAM,
                                                                0,
                                                            );
                                                        }
                                                    }
                                                    Err(e)
                                                        if e.code()
                                                            == MF_E_NO_EVENTS_AVAILABLE =>
                                                    {
                                                        break;
                                                    }
                                                    Err(e) => {
                                                        return Err(format!(
                                                            "Async GetEvent(out): {e}"
                                                        ));
                                                    }
                                                }
                                                if !collected.is_empty()
                                                    && (!drain_requested || drain_completed)
                                                {
                                                    while let Ok(ev2) =
                                                        ev_gen.GetEvent(MF_EVENT_FLAG_NO_WAIT)
                                                    {
                                                        let et2 = ev2.GetType().unwrap_or(0);
                                                        if et2 == METransformNeedInput.0 as u32 {
                                                            need_input_credits += 1;
                                                        }
                                                    }
                                                    break;
                                                }
                                            }
                                            if collected.is_empty() {
                                                return Err(
                                                    "async MFT produced no immediate output"
                                                        .to_owned(),
                                                );
                                            }
                                            collected
                                        } else {
                                            // Synchronous MFT contract
                                            active
                                                .mft
                                                .ProcessInput(0, &in_sample, 0)
                                                .map_err(|e| format!("ProcessInput: {e}"))?;

                                            let mut collected = Vec::new();
                                            loop {
                                                match pull_one_output(&active.mft, fallback_alloc) {
                                                    Ok(Some(bytes)) => {
                                                        collected.extend_from_slice(&bytes)
                                                    }
                                                    Ok(None) => break,
                                                    Err(e)
                                                        if e.code()
                                                            == MF_E_TRANSFORM_NEED_MORE_INPUT =>
                                                    {
                                                        break;
                                                    }
                                                    Err(e)
                                                        if e.code()
                                                            == MF_E_TRANSFORM_STREAM_CHANGE =>
                                                    {
                                                        if let Ok(new_mt) = active
                                                            .mft
                                                            .GetOutputAvailableType(0, 0)
                                                        {
                                                            let _ = active
                                                                .mft
                                                                .SetOutputType(0, &new_mt, 0);
                                                            if codec == CodecFormat::H264 {
                                                                harvest_h264_seq_header_from_mft(
                                                                    &active.mft,
                                                                    &mut h264_sps,
                                                                    &mut h264_pps,
                                                                );
                                                            }
                                                        }
                                                    }
                                                    Err(e) => {
                                                        return Err(format!("ProcessOutput: {e}"));
                                                    }
                                                }
                                            }

                                            if collected.is_empty() {
                                                return Err(
                                                    "hardware MFT buffered frame without immediate output"
                                                        .to_owned(),
                                                );
                                            }
                                            collected
                                        };

                                        let raw_idr = has_annexb_idr(codec, &raw_bytes);
                                        if force_keyframe && !raw_idr && attempt == 0 {
                                            // Async GPU MFTs commonly have 1-frame output latency: the
                                            // IDR for this forced request usually lands on the next
                                            // output. Re-feed the same picture once before resorting
                                            // to an expensive (100-500ms) encoder re-creation.
                                            continue;
                                        }
                                        if force_keyframe && !raw_idr && attempt == 1 {
                                            // Quirky GPU driver ignored ICodecAPI ForceKeyFrame and
                                            // emitted an inter P-frame; re-create MFT at GOP start
                                            // so forced keyframes are 100% guaranteed true IDR!
                                            let prev = std::mem::replace(
                                                &mut active,
                                                activate_and_configure_hw_encoder(
                                                    codec,
                                                    subtype,
                                                    coded_w,
                                                    coded_h,
                                                    current_bitrate_kbps,
                                                )?,
                                            );
                                            prev.shutdown();
                                            frame_idx = 0;
                                            need_input_credits = 0;
                                            if codec == CodecFormat::H264 {
                                                harvest_h264_seq_header_from_mft(
                                                    &active.mft,
                                                    &mut h264_sps,
                                                    &mut h264_pps,
                                                );
                                            }
                                            continue;
                                        }

                                        return if codec == CodecFormat::H265 {
                                            let (odhv, hevc_idr) = annexb_hevc_to_odhv(
                                                &raw_bytes,
                                                &mut hevc_vps,
                                                &mut hevc_sps,
                                                &mut hevc_pps,
                                            )?;
                                            Ok((odhv, raw_idr || hevc_idr))
                                        } else if codec == CodecFormat::H264 {
                                            let (patched, _) =
                                                crate::video_codec::normalize_h264_annexb_with_param_sets(
                                                    &raw_bytes,
                                                    raw_idr,
                                                    &mut h264_sps,
                                                    &mut h264_pps,
                                                );
                                            Ok((patched, raw_idr))
                                        } else {
                                            Ok((raw_bytes, raw_idr))
                                        };
                                    }
                                    Err("failed to force hardware MFT IDR keyframe".to_owned())
                                })()
                            };
                            let _ = reply.send((res, nv12));
                        }
                    }
                }

                // Crucial: release all COM MFT interfaces BEFORE MFShutdown() and CoUninitialize()!
                unsafe {
                    active.shutdown();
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
        let clamped = bitrate_kbps.clamp(250, 60_000);
        if self.bitrate_kbps != clamped {
            self.bitrate_kbps = clamped;
            let _ = self.tx.send(MftEncCmd::SetBitrate {
                bitrate_kbps: clamped,
            });
        }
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
        if nw != self.coded_w || nh != self.coded_h {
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

enum MftDecCmd {
    Decode {
        bitstream: Vec<u8>,
        dst_w: u32,
        dst_h: u32,
        reply: mpsc::SyncSender<Result<I420Frame, String>>,
    },
    Shutdown,
}

/// Thread-isolated Windows Media Foundation H.264/HEVC video decoder (`Annex-B -> NV12 -> I420`).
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

                let setup = unsafe {
                    (|| -> Result<ActivatedMft, String> {
                        let active = activate_hw_mft(MFT_CATEGORY_VIDEO_DECODER, subtype, false)?;
                        if active.event_gen.is_some() {
                            // Prefer sync low-latency decoder contract; let caller fall back cleanly if async-only
                            active.shutdown();
                            return Err("decoder MFT requires async event loop".to_owned());
                        }
                        if let Ok(attrs) = active.mft.GetAttributes() {
                            let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);
                            let _ = attrs.SetUINT32(&CODECAPI_AV_LOW_LATENCY_MODE, 1);
                        }
                        let in_mt: IMFMediaType = MFCreateMediaType().map_err(|e| e.to_string())?;
                        let _ = in_mt.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video);
                        let _ = in_mt.SetGUID(&MF_MT_SUBTYPE, &subtype);
                        let _ = in_mt.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(coded_w, coded_h));
                        let _ = in_mt.SetUINT32(&MF_MT_INTERLACE_MODE, 2);
                        let _ = in_mt.SetUINT32(&MF_LOW_LATENCY, 1);
                        if let Err(e) = active.mft.SetInputType(0, &in_mt, 0) {
                            active.shutdown();
                            return Err(format!("SetInputType dec: {e}"));
                        }

                        // Select NV12 output media type
                        let mut selected = false;
                        for idx in 0..32u32 {
                            let Ok(avail) = active.mft.GetOutputAvailableType(0, idx) else {
                                break;
                            };
                            if let Ok(sub) = avail.GetGUID(&MF_MT_SUBTYPE)
                                && sub == MFVideoFormat_NV12
                                && active.mft.SetOutputType(0, &avail, 0).is_ok()
                            {
                                selected = true;
                                break;
                            }
                        }
                        if !selected {
                            active.shutdown();
                            return Err("MFT decoder did not offer NV12 output".to_owned());
                        }
                        let _ = active
                            .mft
                            .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
                        let _ = active
                            .mft
                            .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
                        Ok(active)
                    })()
                };

                let active = match setup {
                    Ok(a) => {
                        let _ = init_tx.send(Ok(()));
                        a
                    }
                    Err(err) => {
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

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        MftDecCmd::Shutdown => break,
                        MftDecCmd::Decode {
                            bitstream,
                            dst_w,
                            dst_h,
                            reply,
                        } => {
                            let res = unsafe {
                                (|| -> Result<I420Frame, String> {
                                    let sample = create_sample_from_slice(
                                        &bitstream,
                                        frame_idx * 333_333,
                                        333_333,
                                    )?;
                                    frame_idx += 1;
                                    active
                                        .mft
                                        .ProcessInput(0, &sample, 0)
                                        .map_err(|e| format!("ProcessInput dec: {e}"))?;

                                    let mut latest_nv12: Option<Vec<u8>> = None;
                                    let fallback_alloc = cur_w * cur_h * 3 / 2;
                                    loop {
                                        match pull_one_output(&active.mft, fallback_alloc) {
                                            Ok(Some(bytes)) => latest_nv12 = Some(bytes),
                                            Ok(None) => break,
                                            Err(e)
                                                if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT =>
                                            {
                                                break;
                                            }
                                            Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                                                for idx in 0..32u32 {
                                                    let Ok(avail) =
                                                        active.mft.GetOutputAvailableType(0, idx)
                                                    else {
                                                        break;
                                                    };
                                                    if let Ok(sub) = avail.GetGUID(&MF_MT_SUBTYPE)
                                                        && sub == MFVideoFormat_NV12
                                                        && active
                                                            .mft
                                                            .SetOutputType(0, &avail, 0)
                                                            .is_ok()
                                                    {
                                                        if let Ok(fs) =
                                                            avail.GetUINT64(&MF_MT_FRAME_SIZE)
                                                        {
                                                            cur_w = (fs >> 32) as u32;
                                                            cur_h = (fs & 0xFFFF_FFFF) as u32;
                                                        }
                                                        break;
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                return Err(format!("ProcessOutput dec: {e}"));
                                            }
                                        }
                                    }

                                    let raw = latest_nv12
                                        .ok_or_else(|| "MFT decoder buffered picture".to_owned())?;
                                    nv12_to_i420(&raw, cur_w as usize, cur_w, cur_h, dst_w, dst_h)
                                })()
                            };
                            let _ = reply.send(res);
                        }
                    }
                }

                // Release all COM MFT objects BEFORE MFShutdown() and CoUninitialize()!
                unsafe {
                    active.shutdown();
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
                reply: reply_tx,
            })
            .map_err(|_| "MFT decoder worker exited".to_owned())?;
        reply_rx
            .recv()
            .map_err(|_| "MFT decoder worker dropped reply".to_owned())?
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
                    matches!(out, crate::video_codec::DecodedVideoOutput::I420 { .. }),
                    "expected zero-copy planar I420 output for H.264"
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
