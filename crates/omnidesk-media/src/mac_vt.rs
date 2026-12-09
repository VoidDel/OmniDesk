//! macOS hardware-accelerated H.264 & H.265 (HEVC) encode/decode via Apple `VideoToolbox`.
//!
//! Uses direct FFI to Apple's system `VideoToolbox`, `CoreMedia`, `CoreVideo`, and
//! `CoreFoundation` frameworks (zero external crate dependencies) to provide real-time
//! low-latency Annex-B encoding and planar `NV12` (`420v`) decoding.

use std::ffi::c_void;
use std::ptr;
use std::sync::Mutex;

use omnidesk_proto::CodecFormat;

use crate::yuv::{
    Nv12Frame, bgrx_to_nv12_into, bgrx_to_tri_nv12_into, nv12_to_i420, rgba_to_nv12_into,
    rgba_to_tri_nv12_into,
};

// ---------------------------------------------------------------------------
// CoreFoundation / CoreVideo / CoreMedia / VideoToolbox FFI
// ---------------------------------------------------------------------------

type OSStatus = i32;
type CVReturn = i32;
type Boolean = u8;
type CMVideoCodecType = u32;
type VTEncodeInfoFlags = u32;
type VTDecodeFrameFlags = u32;
type VTDecodeInfoFlags = u32;
type CMItemCount = isize;
type CMBlockBufferFlags = u32;

type CFAllocatorRef = *const c_void;
type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;
type CFNumberRef = *const c_void;
type CFArrayRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;

type CVPixelBufferRef = *mut c_void;
type CVImageBufferRef = *mut c_void;
type CMBlockBufferRef = *mut c_void;
type CMFormatDescriptionRef = *const c_void;
type CMVideoFormatDescriptionRef = *const c_void;
type CMSampleBufferRef = *mut c_void;
type VTCompressionSessionRef = *mut c_void;
type VTDecompressionSessionRef = *mut c_void;

const K_CF_NUMBER_SINT32_TYPE: isize = 3;
const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;
const K_CM_BLOCK_BUFFER_ASSURE_MEMORY_NOW_FLAG: CMBlockBufferFlags = 1;

const K_CM_VIDEO_CODEC_TYPE_H264: CMVideoCodecType = u32::from_be_bytes(*b"avc1");
const K_CM_VIDEO_CODEC_TYPE_HEVC: CMVideoCodecType = u32::from_be_bytes(*b"hvc1");
const K_CM_VIDEO_CODEC_TYPE_AV1: CMVideoCodecType = u32::from_be_bytes(*b"av01");
const K_CV_PIXEL_FORMAT_420V: i32 = i32::from_be_bytes(*b"420v");

const K_CV_PIXEL_BUFFER_LOCK_READ_ONLY: u64 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CMSampleTimingInfo {
    duration: CMTime,
    presentation_time_stamp: CMTime,
    decode_time_stamp: CMTime,
}

type VTCompressionOutputCallback = extern "C" fn(
    output_callback_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: OSStatus,
    info_flags: VTEncodeInfoFlags,
    sample_buffer: CMSampleBufferRef,
);

type VTDecompressionOutputCallback = extern "C" fn(
    decompression_output_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: OSStatus,
    info_flags: VTDecodeInfoFlags,
    image_buffer: CVImageBufferRef,
    presentation_time_stamp: CMTime,
    presentation_duration: CMTime,
);

#[repr(C)]
struct VTDecompressionOutputCallbackRecord {
    decompression_output_callback: Option<VTDecompressionOutputCallback>,
    decompression_output_ref_con: *mut c_void,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: CFTypeRef;
    static kCFBooleanFalse: CFTypeRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFRelease(cf: CFTypeRef);
    fn CFDictionaryCreateMutable(
        allocator: CFAllocatorRef,
        capacity: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(dict: CFMutableDictionaryRef, key: *const c_void, value: *const c_void);
    fn CFDictionaryGetValue(dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        the_type: isize,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
    fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> Boolean;
    fn CFNumberGetTypeID() -> usize;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
    fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> *const c_void;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    static kCVPixelBufferPixelFormatTypeKey: CFStringRef;
    static kCVPixelBufferWidthKey: CFStringRef;
    static kCVPixelBufferHeightKey: CFStringRef;
    static kCVPixelBufferIOSurfacePropertiesKey: CFStringRef;

    fn CVPixelBufferCreate(
        allocator: CFAllocatorRef,
        width: usize,
        height: usize,
        pixel_format_type: u32,
        pixel_buffer_attributes: CFDictionaryRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> CVReturn;
    fn CVPixelBufferLockBaseAddress(pixel_buffer: CVPixelBufferRef, lock_flags: u64) -> CVReturn;
    fn CVPixelBufferUnlockBaseAddress(pixel_buffer: CVPixelBufferRef, lock_flags: u64) -> CVReturn;
    fn CVPixelBufferGetWidth(pixel_buffer: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetHeight(pixel_buffer: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetBaseAddressOfPlane(
        pixel_buffer: CVPixelBufferRef,
        plane_index: usize,
    ) -> *mut c_void;
    fn CVPixelBufferGetBytesPerRowOfPlane(
        pixel_buffer: CVPixelBufferRef,
        plane_index: usize,
    ) -> usize;
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    static kCMTimeInvalid: CMTime;
    static kCMSampleAttachmentKey_NotSync: CFStringRef;

    fn CMTimeMake(value: i64, timescale: i32) -> CMTime;
    fn CMBlockBufferCreateWithMemoryBlock(
        structure_allocator: CFAllocatorRef,
        memory_block: *mut c_void,
        block_length: usize,
        block_allocator: CFAllocatorRef,
        custom_block_source: *const c_void,
        offset_to_data: usize,
        data_length: usize,
        flags: CMBlockBufferFlags,
        block_buffer_out: *mut CMBlockBufferRef,
    ) -> OSStatus;
    fn CMBlockBufferReplaceDataBytes(
        source_bytes: *const c_void,
        destination_buffer: CMBlockBufferRef,
        offset_into_destination: usize,
        data_length: usize,
    ) -> OSStatus;
    fn CMBlockBufferGetDataLength(the_buffer: CMBlockBufferRef) -> usize;
    fn CMBlockBufferCopyDataBytes(
        the_source_buffer: CMBlockBufferRef,
        offset_to_data: usize,
        data_length: usize,
        destination: *mut c_void,
    ) -> OSStatus;
    fn CMSampleBufferCreateReady(
        allocator: CFAllocatorRef,
        data_buffer: CMBlockBufferRef,
        format_description: CMFormatDescriptionRef,
        num_samples: CMItemCount,
        num_sample_timing_entries: CMItemCount,
        sample_timing_array: *const CMSampleTimingInfo,
        num_sample_size_entries: CMItemCount,
        sample_size_array: *const usize,
        sample_buffer_out: *mut CMSampleBufferRef,
    ) -> OSStatus;
    fn CMSampleBufferGetFormatDescription(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef;
    fn CMSampleBufferGetDataBuffer(sbuf: CMSampleBufferRef) -> CMBlockBufferRef;
    fn CMSampleBufferGetSampleAttachmentsArray(
        sbuf: CMSampleBufferRef,
        create_if_necessary: Boolean,
    ) -> CFArrayRef;
    fn CMVideoFormatDescriptionCreateFromH264ParameterSets(
        allocator: CFAllocatorRef,
        parameter_set_count: usize,
        parameter_set_pointers: *const *const u8,
        parameter_set_sizes: *const usize,
        nal_unit_header_length: i32,
        format_description_out: *mut CMVideoFormatDescriptionRef,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
        video_desc: CMFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionCreateFromHEVCParameterSets(
        allocator: CFAllocatorRef,
        parameter_set_count: usize,
        parameter_set_pointers: *const *const u8,
        parameter_set_sizes: *const usize,
        nal_unit_header_length: i32,
        extensions: CFDictionaryRef,
        format_description_out: *mut CMVideoFormatDescriptionRef,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
        video_desc: CMFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;
}

#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    static kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: CFStringRef;
    static kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: CFStringRef;
    static kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: CFStringRef;
    static kVTVideoEncoderList_CodecType: CFStringRef;
    static kVTCompressionPropertyKey_RealTime: CFStringRef;
    static kVTCompressionPropertyKey_AverageBitRate: CFStringRef;
    static kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef;
    static kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef;
    static kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef;
    static kVTCompressionPropertyKey_ProfileLevel: CFStringRef;
    static kVTProfileLevel_H264_High_AutoLevel: CFStringRef;
    static kVTProfileLevel_HEVC_Main_AutoLevel: CFStringRef;
    static kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef;

    fn VTCopyVideoEncoderList(
        options: CFDictionaryRef,
        list_of_video_encoders_out: *mut CFArrayRef,
    ) -> OSStatus;
    fn VTSessionSetProperty(
        session: *mut c_void,
        property_key: CFStringRef,
        property_value: CFTypeRef,
    ) -> OSStatus;
    fn VTCompressionSessionCreate(
        allocator: CFAllocatorRef,
        width: i32,
        height: i32,
        codec_type: CMVideoCodecType,
        encoder_specification: CFDictionaryRef,
        source_image_buffer_attributes: CFDictionaryRef,
        compressed_data_allocator: CFAllocatorRef,
        output_callback: Option<VTCompressionOutputCallback>,
        output_callback_ref_con: *mut c_void,
        compression_session_out: *mut VTCompressionSessionRef,
    ) -> OSStatus;
    fn VTCompressionSessionPrepareToEncodeFrames(session: VTCompressionSessionRef) -> OSStatus;
    fn VTCompressionSessionEncodeFrame(
        session: VTCompressionSessionRef,
        image_buffer: CVImageBufferRef,
        presentation_time_stamp: CMTime,
        duration: CMTime,
        frame_properties: CFDictionaryRef,
        source_frame_refcon: *mut c_void,
        info_flags_out: *mut VTEncodeInfoFlags,
    ) -> OSStatus;
    fn VTCompressionSessionCompleteFrames(
        session: VTCompressionSessionRef,
        complete_until_presentation_time_stamp: CMTime,
    ) -> OSStatus;
    fn VTCompressionSessionInvalidate(session: VTCompressionSessionRef);
    fn VTDecompressionSessionCreate(
        allocator: CFAllocatorRef,
        video_format_description: CMVideoFormatDescriptionRef,
        video_decoder_specification: CFDictionaryRef,
        destination_image_buffer_attributes: CFDictionaryRef,
        output_callback: *const VTDecompressionOutputCallbackRecord,
        decompression_session_out: *mut VTDecompressionSessionRef,
    ) -> OSStatus;
    fn VTDecompressionSessionDecodeFrame(
        session: VTDecompressionSessionRef,
        sample_buffer: CMSampleBufferRef,
        decode_flags: VTDecodeFrameFlags,
        source_frame_ref_con: *mut c_void,
        info_flags_out: *mut VTDecodeInfoFlags,
    ) -> OSStatus;
    fn VTDecompressionSessionInvalidate(session: VTDecompressionSessionRef);
    fn VTIsHardwareDecodeSupported(codec_type: CMVideoCodecType) -> Boolean;
}

// ---------------------------------------------------------------------------
// RAII wrappers & CF helpers
// ---------------------------------------------------------------------------

struct CfRef(CFTypeRef);

impl CfRef {
    /// Wraps a CoreFoundation pointer created or copied with `+1` retain count.
    ///
    /// # Safety
    /// Caller must ensure `ptr` is either null or owns one CoreFoundation retain count.
    unsafe fn from_owned(ptr: CFTypeRef) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }

    fn as_ptr(&self) -> CFTypeRef {
        self.0
    }
}

impl Drop for CfRef {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` holds a +1 CoreFoundation retain count transferred at creation.
            unsafe { CFRelease(self.0) };
        }
    }
}

fn new_cf_dict(cap: isize) -> Option<CfRef> {
    // SAFETY: CoreFoundation dictionary creation with standard CF callbacks and default allocator.
    unsafe {
        CfRef::from_owned(CFDictionaryCreateMutable(
            ptr::null(),
            cap,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        ))
    }
}

fn cf_num_i32(val: i32) -> Option<CfRef> {
    // SAFETY: `val` is initialized on stack for the synchronous `CFNumberCreate` copy.
    unsafe {
        CfRef::from_owned(CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_SINT32_TYPE,
            (&raw const val).cast(),
        ))
    }
}

fn cf_num_f64(val: f64) -> Option<CfRef> {
    // SAFETY: `val` is initialized on stack for the synchronous `CFNumberCreate` copy.
    unsafe {
        CfRef::from_owned(CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_FLOAT64_TYPE,
            (&raw const val).cast(),
        ))
    }
}

fn dict_set(dict: &CfRef, key: *const c_void, value: *const c_void) {
    // SAFETY: `dict` is a valid CFMutableDictionaryRef created via `new_cf_dict`.
    unsafe { CFDictionarySetValue(dict.as_ptr().cast_mut(), key, value) };
}

fn cm_codec_type(codec: CodecFormat) -> Result<CMVideoCodecType, String> {
    match codec {
        CodecFormat::H264 => Ok(K_CM_VIDEO_CODEC_TYPE_H264),
        CodecFormat::H265 => Ok(K_CM_VIDEO_CODEC_TYPE_HEVC),
        other => Err(format!(
            "VideoToolbox does not support encode/decode for {other:?}"
        )),
    }
}

// ---------------------------------------------------------------------------
// Hardware capability probe
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct VtCapabilityReport {
    pub h264_encode: bool,
    pub h265_encode: bool,
    pub av1_encode: bool,
    pub h264_decode: bool,
    pub h265_decode: bool,
    pub av1_decode: bool,
    pub adapter: String,
}

fn has_hw_encoder_for(codec_type: CMVideoCodecType) -> bool {
    let Some(spec) = new_cf_dict(1) else {
        return false;
    };
    // SAFETY: CFBooleanTrue is a process-lifetime CoreFoundation singleton.
    unsafe {
        dict_set(
            &spec,
            kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder,
            kCFBooleanTrue,
        );
    }
    let mut session: VTCompressionSessionRef = ptr::null_mut();
    // SAFETY: All pointers are valid; session is invalidated & released immediately on success.
    let status = unsafe {
        VTCompressionSessionCreate(
            ptr::null(),
            640,
            360,
            codec_type,
            spec.as_ptr(),
            ptr::null(),
            ptr::null(),
            None,
            ptr::null_mut(),
            &raw mut session,
        )
    };
    if status == 0 && !session.is_null() {
        // SAFETY: Valid VTCompressionSessionRef created above.
        unsafe {
            VTCompressionSessionInvalidate(session);
            CFRelease(session);
        }
        return true;
    }
    false
}

fn list_has_encoder(codec_type: CMVideoCodecType) -> bool {
    let mut array: CFArrayRef = ptr::null();
    // SAFETY: Writes newly retained CFArrayRef into `array`.
    let status = unsafe { VTCopyVideoEncoderList(ptr::null(), &raw mut array) };
    if status != 0 || array.is_null() {
        return false;
    }
    // SAFETY: `array` owns +1 retain count from VTCopyVideoEncoderList.
    let Some(guard) = (unsafe { CfRef::from_owned(array) }) else {
        return false;
    };
    // SAFETY: Reading count and elements from valid CFArrayRef.
    unsafe {
        let num_tid = CFNumberGetTypeID();
        let count = CFArrayGetCount(guard.as_ptr());
        for idx in 0..count {
            let entry = CFArrayGetValueAtIndex(guard.as_ptr(), idx);
            if entry.is_null() {
                continue;
            }
            let val = CFDictionaryGetValue(entry, kVTVideoEncoderList_CodecType);
            if !val.is_null() && CFGetTypeID(val) == num_tid {
                let mut raw: i32 = 0;
                if CFNumberGetValue(val, K_CF_NUMBER_SINT32_TYPE, (&raw mut raw).cast()) != 0
                    && raw as u32 == codec_type
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn probe_videotoolbox_support() -> VtCapabilityReport {
    // SAFETY: `VTIsHardwareDecodeSupported` is stateless and thread-safe.
    let h264_decode = unsafe { VTIsHardwareDecodeSupported(K_CM_VIDEO_CODEC_TYPE_H264) } != 0;
    // SAFETY: `VTIsHardwareDecodeSupported` is stateless and thread-safe.
    let h265_decode = unsafe { VTIsHardwareDecodeSupported(K_CM_VIDEO_CODEC_TYPE_HEVC) } != 0;
    // SAFETY: `VTIsHardwareDecodeSupported` is stateless and thread-safe.
    let av1_decode = unsafe { VTIsHardwareDecodeSupported(K_CM_VIDEO_CODEC_TYPE_AV1) } != 0;

    let h264_encode = has_hw_encoder_for(K_CM_VIDEO_CODEC_TYPE_H264)
        || list_has_encoder(K_CM_VIDEO_CODEC_TYPE_H264);
    let h265_encode = has_hw_encoder_for(K_CM_VIDEO_CODEC_TYPE_HEVC)
        || list_has_encoder(K_CM_VIDEO_CODEC_TYPE_HEVC);
    let av1_encode = has_hw_encoder_for(K_CM_VIDEO_CODEC_TYPE_AV1);

    let arch = if std::env::consts::ARCH == "aarch64" {
        "Apple Silicon Media Engine"
    } else {
        "Apple VideoToolbox"
    };
    let mut caps = Vec::new();
    if h265_encode || h265_decode {
        caps.push("HEVC");
    }
    if h264_encode || h264_decode {
        caps.push("H.264");
    }
    if av1_decode || av1_encode {
        caps.push("AV1");
    }
    let adapter = if caps.is_empty() {
        format!("{arch} (VideoToolbox)")
    } else {
        format!("{arch} (VideoToolbox {})", caps.join("/"))
    };

    VtCapabilityReport {
        h264_encode,
        h265_encode,
        av1_encode,
        h264_decode,
        h265_decode,
        av1_decode,
        adapter,
    }
}

// ---------------------------------------------------------------------------
// VideoToolbox Encoder
// ---------------------------------------------------------------------------

struct VtEncodedOutput {
    codec: CodecFormat,
    result: Option<Result<(Vec<u8>, bool), String>>,
}

extern "C" fn vt_encode_output_callback(
    output_callback_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: OSStatus,
    _info_flags: VTEncodeInfoFlags,
    sample_buffer: CMSampleBufferRef,
) {
    if output_callback_ref_con.is_null() {
        return;
    }
    // SAFETY: `output_callback_ref_con` points to the heap-allocated `Mutex<VtEncodedOutput>`
    // owned by `MacVtEncoder`, kept alive until after `VTCompressionSessionInvalidate`.
    let state = unsafe { &*(output_callback_ref_con as *const Mutex<VtEncodedOutput>) };
    let Ok(mut guard) = state.lock() else {
        return;
    };
    if status != 0 {
        guard.result = Some(Err(format!(
            "VideoToolbox encode callback OSStatus {status}"
        )));
        return;
    }
    if sample_buffer.is_null() {
        guard.result = Some(Err(
            "VideoToolbox encode produced null CMSampleBuffer".to_owned()
        ));
        return;
    }
    guard.result = Some(extract_annexb_from_sample_buffer(
        sample_buffer,
        guard.codec,
    ));
}

fn extract_annexb_from_sample_buffer(
    sample_buffer: CMSampleBufferRef,
    codec: CodecFormat,
) -> Result<(Vec<u8>, bool), String> {
    // SAFETY: `sample_buffer` is valid for the duration of the VideoToolbox callback.
    unsafe {
        let mut is_keyframe = true;
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sample_buffer, 0);
        if !attachments.is_null() && CFArrayGetCount(attachments) > 0 {
            let dict = CFArrayGetValueAtIndex(attachments, 0);
            if !dict.is_null() {
                let not_sync = CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync);
                if !not_sync.is_null() && not_sync == kCFBooleanTrue {
                    is_keyframe = false;
                }
            }
        }

        let mut annexb = Vec::with_capacity(4096);
        if is_keyframe {
            let fmt = CMSampleBufferGetFormatDescription(sample_buffer);
            if !fmt.is_null() {
                let mut param_count: usize = 0;
                match codec {
                    CodecFormat::H264 => {
                        let st = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                            fmt,
                            0,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            &raw mut param_count,
                            ptr::null_mut(),
                        );
                        if st == 0 {
                            for idx in 0..param_count {
                                let mut p: *const u8 = ptr::null();
                                let mut sz: usize = 0;
                                if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                                    fmt,
                                    idx,
                                    &raw mut p,
                                    &raw mut sz,
                                    ptr::null_mut(),
                                    ptr::null_mut(),
                                ) == 0
                                    && !p.is_null()
                                    && sz > 0
                                {
                                    annexb.extend_from_slice(&[0, 0, 0, 1]);
                                    annexb.extend_from_slice(std::slice::from_raw_parts(p, sz));
                                }
                            }
                        }
                    }
                    CodecFormat::H265 => {
                        let st = CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                            fmt,
                            0,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            &raw mut param_count,
                            ptr::null_mut(),
                        );
                        if st == 0 {
                            for idx in 0..param_count {
                                let mut p: *const u8 = ptr::null();
                                let mut sz: usize = 0;
                                if CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                                    fmt,
                                    idx,
                                    &raw mut p,
                                    &raw mut sz,
                                    ptr::null_mut(),
                                    ptr::null_mut(),
                                ) == 0
                                    && !p.is_null()
                                    && sz > 0
                                {
                                    annexb.extend_from_slice(&[0, 0, 0, 1]);
                                    annexb.extend_from_slice(std::slice::from_raw_parts(p, sz));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let block_buf = CMSampleBufferGetDataBuffer(sample_buffer);
        if block_buf.is_null() {
            return Err("VideoToolbox CMSampleBuffer had null CMBlockBuffer".to_owned());
        }
        let total_len = CMBlockBufferGetDataLength(block_buf);
        if total_len == 0 {
            return Err("VideoToolbox produced empty CMBlockBuffer".to_owned());
        }
        let mut avcc = vec![0u8; total_len];
        let copy_st = CMBlockBufferCopyDataBytes(block_buf, 0, total_len, avcc.as_mut_ptr().cast());
        if copy_st != 0 {
            return Err(format!("CMBlockBufferCopyDataBytes failed: {copy_st}"));
        }

        let mut pos = 0usize;
        while pos + 4 <= avcc.len() {
            let nalu_len =
                u32::from_be_bytes([avcc[pos], avcc[pos + 1], avcc[pos + 2], avcc[pos + 3]])
                    as usize;
            pos += 4;
            if pos + nalu_len > avcc.len() {
                break;
            }
            if nalu_len > 0 {
                annexb.extend_from_slice(&[0, 0, 0, 1]);
                annexb.extend_from_slice(&avcc[pos..pos + nalu_len]);
            }
            pos += nalu_len;
        }
        if annexb.is_empty() {
            return Err("VideoToolbox sample buffer contained no NALUs".to_owned());
        }
        Ok((annexb, is_keyframe))
    }
}

pub struct MacVtEncoder {
    pub codec: CodecFormat,
    pub coded_w: u32,
    pub coded_h: u32,
    pub bitrate_kbps: u32,
    pub fps: u32,
    session: VTCompressionSessionRef,
    callback_state: *mut Mutex<VtEncodedOutput>,
    frame_index: i64,
    nv12_scratch: Vec<u8>,
}

// SAFETY: `VTCompressionSessionRef` is internally thread-safe for serialized `&mut self`
// calls from OmniDesk's single host capture/encode worker thread.
unsafe impl Send for MacVtEncoder {}

impl MacVtEncoder {
    pub fn try_new(
        codec: CodecFormat,
        coded_w: u32,
        coded_h: u32,
        bitrate_kbps: u32,
        fps: u32,
    ) -> Result<Self, String> {
        let cm_codec = cm_codec_type(codec)?;
        let fps = fps.clamp(15, 144);
        let bitrate_kbps = bitrate_kbps.clamp(250, 100_000);

        let enc_spec = new_cf_dict(1).ok_or("failed to allocate encoder specification dict")?;
        // SAFETY: Static CoreFoundation constant keys/booleans.
        unsafe {
            dict_set(
                &enc_spec,
                kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder,
                kCFBooleanTrue,
            );
        }

        let src_attrs = new_cf_dict(4).ok_or("failed to allocate source pixel attributes dict")?;
        let pix_fmt = cf_num_i32(K_CV_PIXEL_FORMAT_420V).ok_or("CFNumber pixel format")?;
        let w_num = cf_num_i32(coded_w as i32).ok_or("CFNumber width")?;
        let h_num = cf_num_i32(coded_h as i32).ok_or("CFNumber height")?;
        let io_props = new_cf_dict(0).ok_or("empty IOSurface properties dict")?;
        // SAFETY: Setting typed CoreVideo attributes into CFMutableDictionary.
        unsafe {
            dict_set(
                &src_attrs,
                kCVPixelBufferPixelFormatTypeKey,
                pix_fmt.as_ptr(),
            );
            dict_set(&src_attrs, kCVPixelBufferWidthKey, w_num.as_ptr());
            dict_set(&src_attrs, kCVPixelBufferHeightKey, h_num.as_ptr());
            dict_set(
                &src_attrs,
                kCVPixelBufferIOSurfacePropertiesKey,
                io_props.as_ptr(),
            );
        }

        let state = Box::into_raw(Box::new(Mutex::new(VtEncodedOutput {
            codec,
            result: None,
        })));
        let mut session: VTCompressionSessionRef = ptr::null_mut();
        // SAFETY: Creating VTCompressionSession with pinned callback state pointer.
        let status = unsafe {
            VTCompressionSessionCreate(
                ptr::null(),
                coded_w as i32,
                coded_h as i32,
                cm_codec,
                enc_spec.as_ptr(),
                src_attrs.as_ptr(),
                ptr::null(),
                Some(vt_encode_output_callback),
                state.cast(),
                &raw mut session,
            )
        };
        if status != 0 || session.is_null() {
            // SAFETY: Session creation failed so VideoToolbox holds no reference to `state`.
            unsafe { drop(Box::from_raw(state)) };
            return Err(format!(
                "VTCompressionSessionCreate({codec:?}) failed: {status}"
            ));
        }

        let enc = Self {
            codec,
            coded_w,
            coded_h,
            bitrate_kbps,
            fps,
            session,
            callback_state: state,
            frame_index: 0,
            nv12_scratch: Vec::new(),
        };

        enc.configure_session(codec, bitrate_kbps, fps)?;
        // SAFETY: Prepare encoder pipeline right after setting properties.
        let prep_st = unsafe { VTCompressionSessionPrepareToEncodeFrames(enc.session) };
        if prep_st != 0 {
            return Err(format!(
                "VTCompressionSessionPrepareToEncodeFrames failed: {prep_st}"
            ));
        }

        Ok(enc)
    }

    fn configure_session(
        &self,
        codec: CodecFormat,
        bitrate_kbps: u32,
        fps: u32,
    ) -> Result<(), String> {
        let bps = (bitrate_kbps as i32).saturating_mul(1000);
        let avg_bps = cf_num_i32(bps).ok_or("CFNumber avg bitrate")?;
        let fps_f64 = cf_num_f64(f64::from(fps)).ok_or("CFNumber fps")?;
        let kf_interval = cf_num_i32((fps * 2) as i32).ok_or("CFNumber kf interval")?;
        // SAFETY: Setting documented VideoToolbox real-time properties.
        unsafe {
            let st = VTSessionSetProperty(
                self.session,
                kVTCompressionPropertyKey_RealTime,
                kCFBooleanTrue,
            );
            if st != 0 {
                return Err(format!("VTSessionSetProperty(RealTime) failed: {st}"));
            }
            VTSessionSetProperty(
                self.session,
                kVTCompressionPropertyKey_AllowFrameReordering,
                kCFBooleanFalse,
            );
            VTSessionSetProperty(
                self.session,
                kVTCompressionPropertyKey_ExpectedFrameRate,
                fps_f64.as_ptr(),
            );
            VTSessionSetProperty(
                self.session,
                kVTCompressionPropertyKey_AverageBitRate,
                avg_bps.as_ptr(),
            );
            VTSessionSetProperty(
                self.session,
                kVTCompressionPropertyKey_MaxKeyFrameInterval,
                kf_interval.as_ptr(),
            );
            let profile = match codec {
                CodecFormat::H264 => kVTProfileLevel_H264_High_AutoLevel,
                CodecFormat::H265 => kVTProfileLevel_HEVC_Main_AutoLevel,
                _ => ptr::null(),
            };
            if !profile.is_null() {
                VTSessionSetProperty(
                    self.session,
                    kVTCompressionPropertyKey_ProfileLevel,
                    profile,
                );
            }
        }
        Ok(())
    }

    pub fn set_bitrate_and_fps(&mut self, bitrate_kbps: u32, fps: u32) -> Result<(), String> {
        let bitrate_kbps = bitrate_kbps.clamp(250, 100_000);
        let fps = fps.clamp(15, 144);
        if self.bitrate_kbps == bitrate_kbps && self.fps == fps {
            return Ok(());
        }
        self.bitrate_kbps = bitrate_kbps;
        self.fps = fps;
        self.configure_session(self.codec, bitrate_kbps, fps)
    }

    pub fn encode_rgba(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        rgba_to_nv12_into(rgba, width, height, 16, &mut self.nv12_scratch)?;
        self.encode_nv12_scratch(force_keyframe)
    }

    pub fn encode_bgrx(
        &mut self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        bgrx_to_nv12_into(bgrx, width, height, 16, &mut self.nv12_scratch)?;
        self.encode_nv12_scratch(force_keyframe)
    }

    pub fn encode_tri_nv12_rgba(
        &mut self,
        rgba: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        rgba_to_tri_nv12_into(rgba, width, height, 16, &mut self.nv12_scratch)?;
        self.encode_nv12_scratch(force_keyframe)
    }

    pub fn encode_tri_nv12_bgrx(
        &mut self,
        bgrx: &[u8],
        width: u32,
        height: u32,
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        bgrx_to_tri_nv12_into(bgrx, width, height, 16, &mut self.nv12_scratch)?;
        self.encode_nv12_scratch(force_keyframe)
    }

    pub fn encode_raw_nv12(
        &mut self,
        nv12: &[u8],
        force_keyframe: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        self.nv12_scratch.clear();
        self.nv12_scratch.extend_from_slice(nv12);
        self.encode_nv12_scratch(force_keyframe)
    }

    fn encode_nv12_scratch(&mut self, force_keyframe: bool) -> Result<(Vec<u8>, bool), String> {
        let w = self.coded_w as usize;
        let h = self.coded_h as usize;
        let y_bytes = w * h;
        let uv_rows = h / 2;
        if self.nv12_scratch.len() < y_bytes + w * uv_rows {
            return Err("NV12 scratch buffer shorter than coded dimensions".to_owned());
        }

        let mut px_buf: CVPixelBufferRef = ptr::null_mut();
        // SAFETY: Allocates an NV12 pixel buffer of exact `coded_w x coded_h`.
        let cv_ret = unsafe {
            CVPixelBufferCreate(
                ptr::null(),
                w,
                h,
                K_CV_PIXEL_FORMAT_420V as u32,
                ptr::null(),
                &raw mut px_buf,
            )
        };
        if cv_ret != 0 || px_buf.is_null() {
            return Err(format!("CVPixelBufferCreate(420v) failed: {cv_ret}"));
        }
        // SAFETY: `px_buf` owns +1 retain count from `CVPixelBufferCreate`.
        let _px_guard = unsafe { CfRef::from_owned(px_buf) };

        // SAFETY: Locking pixel buffer CPU memory for synchronous planar copy.
        let lock_ret = unsafe { CVPixelBufferLockBaseAddress(px_buf, 0) };
        if lock_ret != 0 {
            return Err(format!("CVPixelBufferLockBaseAddress failed: {lock_ret}"));
        }
        // SAFETY: Writing exact Y and UV plane row spans inside locked pixel buffer.
        unsafe {
            let y_dst = CVPixelBufferGetBaseAddressOfPlane(px_buf, 0) as *mut u8;
            let y_stride = CVPixelBufferGetBytesPerRowOfPlane(px_buf, 0);
            if !y_dst.is_null() && y_stride >= w {
                for row in 0..h {
                    ptr::copy_nonoverlapping(
                        self.nv12_scratch.as_ptr().add(row * w),
                        y_dst.add(row * y_stride),
                        w,
                    );
                }
            }
            let uv_dst = CVPixelBufferGetBaseAddressOfPlane(px_buf, 1) as *mut u8;
            let uv_stride = CVPixelBufferGetBytesPerRowOfPlane(px_buf, 1);
            if !uv_dst.is_null() && uv_stride >= w {
                for row in 0..uv_rows {
                    ptr::copy_nonoverlapping(
                        self.nv12_scratch.as_ptr().add(y_bytes + row * w),
                        uv_dst.add(row * uv_stride),
                        w,
                    );
                }
            }
            CVPixelBufferUnlockBaseAddress(px_buf, 0);
        }

        let frame_props = if force_keyframe {
            let dict = new_cf_dict(1).ok_or("failed to allocate frame properties dict")?;
            // SAFETY: Static CoreFoundation key/value.
            unsafe { dict_set(&dict, kVTEncodeFrameOptionKey_ForceKeyFrame, kCFBooleanTrue) };
            Some(dict)
        } else {
            None
        };

        // Reset previous callback output.
        {
            // SAFETY: `callback_state` remains valid until `Drop` post-invalidation.
            let state = unsafe { &*self.callback_state };
            if let Ok(mut g) = state.lock() {
                g.result = None;
            }
        }

        let pts = unsafe { CMTimeMake(self.frame_index, self.fps as i32) };
        let dur = unsafe { CMTimeMake(1, self.fps as i32) };
        self.frame_index = self.frame_index.wrapping_add(1);

        let mut flags_out: VTEncodeInfoFlags = 0;
        // SAFETY: Encodes frame and flushes synchronously via `VTCompressionSessionCompleteFrames`.
        let status = unsafe {
            VTCompressionSessionEncodeFrame(
                self.session,
                px_buf,
                pts,
                dur,
                frame_props.as_ref().map_or(ptr::null(), CfRef::as_ptr),
                ptr::null_mut(),
                &raw mut flags_out,
            )
        };
        if status != 0 {
            return Err(format!("VTCompressionSessionEncodeFrame failed: {status}"));
        }
        // SAFETY: Ensures output callback finishes synchronously before reading `callback_state`.
        let flush_st = unsafe { VTCompressionSessionCompleteFrames(self.session, kCMTimeInvalid) };
        if flush_st != 0 {
            return Err(format!(
                "VTCompressionSessionCompleteFrames failed: {flush_st}"
            ));
        }

        // SAFETY: `callback_state` is valid and `CompleteFrames` guarantees callback completion.
        let state = unsafe { &*self.callback_state };
        let mut guard = state
            .lock()
            .map_err(|_| "VideoToolbox encode state mutex poisoned".to_owned())?;
        guard
            .result
            .take()
            .ok_or_else(|| "VideoToolbox encoder produced no compressed frame".to_owned())?
    }
}

impl Drop for MacVtEncoder {
    fn drop(&mut self) {
        if !self.session.is_null() {
            // SAFETY: Invalidating before releasing guarantees no further output callbacks run.
            unsafe {
                VTCompressionSessionInvalidate(self.session);
                CFRelease(self.session);
            }
            self.session = ptr::null_mut();
        }
        if !self.callback_state.is_null() {
            // SAFETY: Owned raw Box allocated in `try_new`, freed only after session invalidation.
            unsafe {
                drop(Box::from_raw(self.callback_state));
            }
            self.callback_state = ptr::null_mut();
        }
    }
}

// ---------------------------------------------------------------------------
// VideoToolbox Decoder (outputs tight NV12 frames)
// ---------------------------------------------------------------------------

struct VtDecodedOutput {
    result: Option<Result<Nv12Frame, String>>,
}

extern "C" fn vt_decode_output_callback(
    decompression_output_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: OSStatus,
    _info_flags: VTDecodeInfoFlags,
    image_buffer: CVImageBufferRef,
    _pts: CMTime,
    _dur: CMTime,
) {
    if decompression_output_ref_con.is_null() {
        return;
    }
    // SAFETY: `decompression_output_ref_con` points to heap `Mutex<VtDecodedOutput>` freed
    // only after `VTDecompressionSessionInvalidate` in `MacVtDecoder::drop`.
    let state = unsafe { &*(decompression_output_ref_con as *const Mutex<VtDecodedOutput>) };
    let Ok(mut guard) = state.lock() else {
        return;
    };
    if status != 0 {
        guard.result = Some(Err(format!(
            "VideoToolbox decode callback OSStatus {status}"
        )));
        return;
    }
    if image_buffer.is_null() {
        guard.result = Some(Err(
            "VideoToolbox decode produced null CVImageBuffer".to_owned()
        ));
        return;
    }
    guard.result = Some(copy_cvpixelbuffer_nv12(image_buffer));
}

fn copy_cvpixelbuffer_nv12(px: CVPixelBufferRef) -> Result<Nv12Frame, String> {
    // SAFETY: `px` is valid during the synchronous `VTDecompressionSessionDecodeFrame` callback.
    unsafe {
        let lock_ret = CVPixelBufferLockBaseAddress(px, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
        if lock_ret != 0 {
            return Err(format!("CVPixelBufferLockBaseAddress failed: {lock_ret}"));
        }
        let w = CVPixelBufferGetWidth(px);
        let h = CVPixelBufferGetHeight(px);
        let y_src = CVPixelBufferGetBaseAddressOfPlane(px, 0) as *const u8;
        let y_stride = CVPixelBufferGetBytesPerRowOfPlane(px, 0);
        let uv_src = CVPixelBufferGetBaseAddressOfPlane(px, 1) as *const u8;
        let uv_stride = CVPixelBufferGetBytesPerRowOfPlane(px, 1);

        if w == 0 || h == 0 || y_src.is_null() || uv_src.is_null() || y_stride < w || uv_stride < w
        {
            CVPixelBufferUnlockBaseAddress(px, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
            return Err(format!(
                "unexpected CVPixelBuffer layout ({w}x{h}, y_stride={y_stride}, uv_stride={uv_stride})"
            ));
        }

        let uv_rows = h / 2;
        let mut data = vec![0u8; w * h + w * uv_rows];
        for row in 0..h {
            ptr::copy_nonoverlapping(y_src.add(row * y_stride), data.as_mut_ptr().add(row * w), w);
        }
        let uv_base = w * h;
        for row in 0..uv_rows {
            ptr::copy_nonoverlapping(
                uv_src.add(row * uv_stride),
                data.as_mut_ptr().add(uv_base + row * w),
                w,
            );
        }
        CVPixelBufferUnlockBaseAddress(px, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);

        Ok(Nv12Frame {
            width: w as u32,
            height: h as u32,
            data,
            stride: w,
        })
    }
}

pub struct MacVtDecoder {
    pub codec: CodecFormat,
    fmt_desc: CMVideoFormatDescriptionRef,
    session: VTDecompressionSessionRef,
    callback_state: *mut Mutex<VtDecodedOutput>,
    param_sets: Vec<Vec<u8>>,
    frame_index: i64,
}

// SAFETY: `VTDecompressionSessionRef` is confined to `&mut self` calls on OmniDesk's single
// client decode worker thread.
unsafe impl Send for MacVtDecoder {}

impl MacVtDecoder {
    pub fn try_new(codec: CodecFormat) -> Result<Self, String> {
        let _ = cm_codec_type(codec)?;
        let state = Box::into_raw(Box::new(Mutex::new(VtDecodedOutput { result: None })));
        Ok(Self {
            codec,
            fmt_desc: ptr::null(),
            session: ptr::null_mut(),
            callback_state: state,
            param_sets: Vec::new(),
            frame_index: 0,
        })
    }

    fn tear_down_session(&mut self) {
        if !self.session.is_null() {
            // SAFETY: Invalidates active session synchronously before releasing references.
            unsafe {
                VTDecompressionSessionInvalidate(self.session);
                CFRelease(self.session);
            }
            self.session = ptr::null_mut();
        }
        if !self.fmt_desc.is_null() {
            // SAFETY: Owns +1 retain count from `CMVideoFormatDescriptionCreate*`.
            unsafe { CFRelease(self.fmt_desc) };
            self.fmt_desc = ptr::null();
        }
    }

    fn rebuild_session(&mut self, params: Vec<Vec<u8>>) -> Result<(), String> {
        if params.is_empty() {
            return Err("cannot initialize VideoToolbox decoder without parameter sets".to_owned());
        }
        self.tear_down_session();

        let ptrs: Vec<*const u8> = params.iter().map(|p| p.as_ptr()).collect();
        let sizes: Vec<usize> = params.iter().map(Vec::len).collect();
        let mut fmt: CMVideoFormatDescriptionRef = ptr::null();
        let st = match self.codec {
            CodecFormat::H264 => {
                // SAFETY: `ptrs` and `sizes` have matching lengths equal to `params.len()`.
                unsafe {
                    CMVideoFormatDescriptionCreateFromH264ParameterSets(
                        ptr::null(),
                        params.len(),
                        ptrs.as_ptr(),
                        sizes.as_ptr(),
                        4,
                        &raw mut fmt,
                    )
                }
            }
            CodecFormat::H265 => {
                // SAFETY: `ptrs` and `sizes` have matching lengths equal to `params.len()`.
                unsafe {
                    CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                        ptr::null(),
                        params.len(),
                        ptrs.as_ptr(),
                        sizes.as_ptr(),
                        4,
                        ptr::null(),
                        &raw mut fmt,
                    )
                }
            }
            other => return Err(format!("unsupported VideoToolbox decode codec: {other:?}")),
        };
        if st != 0 || fmt.is_null() {
            return Err(format!(
                "CMVideoFormatDescriptionCreateFromParameterSets({:?}) failed: {st}",
                self.codec
            ));
        }

        let dec_spec = new_cf_dict(1).ok_or("failed to allocate decoder specification dict")?;
        // SAFETY: Enable hardware decoder preference when available.
        unsafe {
            dict_set(
                &dec_spec,
                kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder,
                kCFBooleanTrue,
            );
        }
        let dst_attrs = new_cf_dict(2).ok_or("failed to allocate dest pixel attributes dict")?;
        let pix_fmt = cf_num_i32(K_CV_PIXEL_FORMAT_420V).ok_or("CFNumber 420v")?;
        let io_props = new_cf_dict(0).ok_or("empty IOSurface properties dict")?;
        // SAFETY: Request native NV12 (`420v`) output buffers.
        unsafe {
            dict_set(
                &dst_attrs,
                kCVPixelBufferPixelFormatTypeKey,
                pix_fmt.as_ptr(),
            );
            dict_set(
                &dst_attrs,
                kCVPixelBufferIOSurfacePropertiesKey,
                io_props.as_ptr(),
            );
        }

        let cb_rec = VTDecompressionOutputCallbackRecord {
            decompression_output_callback: Some(vt_decode_output_callback),
            decompression_output_ref_con: self.callback_state.cast(),
        };
        let mut session: VTDecompressionSessionRef = ptr::null_mut();
        // SAFETY: `fmt` and `cb_rec` remain valid; `self.fmt_desc` retains `fmt` until dropped.
        let dec_st = unsafe {
            VTDecompressionSessionCreate(
                ptr::null(),
                fmt,
                dec_spec.as_ptr(),
                dst_attrs.as_ptr(),
                &raw const cb_rec,
                &raw mut session,
            )
        };
        if dec_st != 0 || session.is_null() {
            // SAFETY: `fmt` was retained (+1) on creation and must be released on failure.
            unsafe { CFRelease(fmt) };
            return Err(format!(
                "VTDecompressionSessionCreate({:?}) failed: {dec_st}",
                self.codec
            ));
        }

        self.fmt_desc = fmt;
        self.session = session;
        self.param_sets = params;
        Ok(())
    }

    pub fn decode_nv12(&mut self, annexb: &[u8]) -> Result<Nv12Frame, String> {
        let nalus = crate::video_codec::scan_h264_annexb_nalus(annexb);
        if nalus.is_empty() {
            return Err("VideoToolbox Annex-B input contained no NAL units".to_owned());
        }

        let mut incoming_params: Vec<Vec<u8>> = Vec::new();
        let mut slices: Vec<&[u8]> = Vec::new();
        match self.codec {
            CodecFormat::H264 => {
                for nalu in nalus {
                    let nalu_type = nalu[0] & 0x1F;
                    if matches!(nalu_type, 7 | 8) {
                        incoming_params.push(nalu.to_vec());
                    } else if nalu_type != 6 && nalu_type != 9 {
                        slices.push(nalu);
                    }
                }
            }
            CodecFormat::H265 => {
                for nalu in nalus {
                    let nalu_type = (nalu[0] >> 1) & 0x3F;
                    if matches!(nalu_type, 32..=34) {
                        incoming_params.push(nalu.to_vec());
                    } else if nalu_type < 32 {
                        slices.push(nalu);
                    }
                }
            }
            other => return Err(format!("unsupported VideoToolbox decode codec: {other:?}")),
        }

        if slices.is_empty() {
            return Err("VideoToolbox Annex-B input contained no slice NALUs".to_owned());
        }

        let need_rebuild = if !incoming_params.is_empty() {
            self.session.is_null() || incoming_params != self.param_sets
        } else {
            self.session.is_null()
        };

        if need_rebuild {
            let params = if !incoming_params.is_empty() {
                incoming_params
            } else {
                self.param_sets.clone()
            };
            self.rebuild_session(params)?;
        }

        let total_len: usize = slices.iter().map(|s| 4 + s.len()).sum();
        let mut avcc = Vec::with_capacity(total_len);
        for slice in &slices {
            avcc.extend_from_slice(&(slice.len() as u32).to_be_bytes());
            avcc.extend_from_slice(slice);
        }

        let mut block_buf: CMBlockBufferRef = ptr::null_mut();
        // SAFETY: Allocates contiguous CMBlockBuffer and copies length-prefixed AVCC/HVCC slices.
        let bb_st = unsafe {
            CMBlockBufferCreateWithMemoryBlock(
                ptr::null(),
                ptr::null_mut(),
                avcc.len(),
                ptr::null(),
                ptr::null(),
                0,
                avcc.len(),
                K_CM_BLOCK_BUFFER_ASSURE_MEMORY_NOW_FLAG,
                &raw mut block_buf,
            )
        };
        if bb_st != 0 || block_buf.is_null() {
            return Err(format!(
                "CMBlockBufferCreateWithMemoryBlock failed: {bb_st}"
            ));
        }
        // SAFETY: Owns +1 retain count on `block_buf`.
        let _bb_guard = unsafe { CfRef::from_owned(block_buf) };

        // SAFETY: Replaces full block memory with initialized `avcc` byte slice.
        let rep_st = unsafe {
            CMBlockBufferReplaceDataBytes(avcc.as_ptr().cast(), block_buf, 0, avcc.len())
        };
        if rep_st != 0 {
            return Err(format!("CMBlockBufferReplaceDataBytes failed: {rep_st}"));
        }

        let pts = unsafe { CMTimeMake(self.frame_index, 60) };
        self.frame_index = self.frame_index.wrapping_add(1);
        let timing = CMSampleTimingInfo {
            duration: unsafe { kCMTimeInvalid },
            presentation_time_stamp: pts,
            decode_time_stamp: unsafe { kCMTimeInvalid },
        };
        let sample_size = avcc.len();
        let mut sample_buf: CMSampleBufferRef = ptr::null_mut();
        // SAFETY: Creates synchronous ready sample buffer from block buffer + format description.
        let sb_st = unsafe {
            CMSampleBufferCreateReady(
                ptr::null(),
                block_buf,
                self.fmt_desc,
                1,
                1,
                &raw const timing,
                1,
                &raw const sample_size,
                &raw mut sample_buf,
            )
        };
        if sb_st != 0 || sample_buf.is_null() {
            return Err(format!("CMSampleBufferCreateReady failed: {sb_st}"));
        }
        // SAFETY: Owns +1 retain count on `sample_buf`.
        let _sb_guard = unsafe { CfRef::from_owned(sample_buf) };

        {
            // SAFETY: `callback_state` stays live until `Drop`.
            let state = unsafe { &*self.callback_state };
            if let Ok(mut g) = state.lock() {
                g.result = None;
            }
        }

        let mut flags_out: VTDecodeInfoFlags = 0;
        // SAFETY: `decode_flags = 0` runs synchronously so `vt_decode_output_callback` completes
        // before `VTDecompressionSessionDecodeFrame` returns.
        let dec_st = unsafe {
            VTDecompressionSessionDecodeFrame(
                self.session,
                sample_buf,
                0,
                ptr::null_mut(),
                &raw mut flags_out,
            )
        };
        if dec_st != 0 {
            return Err(format!(
                "VTDecompressionSessionDecodeFrame failed: {dec_st}"
            ));
        }

        // SAFETY: Callback completed synchronously above.
        let state = unsafe { &*self.callback_state };
        let mut guard = state
            .lock()
            .map_err(|_| "VideoToolbox decode state mutex poisoned".to_owned())?;
        guard
            .result
            .take()
            .ok_or_else(|| "VideoToolbox decoder produced no output frame".to_owned())?
    }

    #[allow(dead_code)]
    pub fn decode_i420(
        &mut self,
        annexb: &[u8],
        display_width: u32,
        display_height: u32,
    ) -> Result<crate::yuv::I420Frame, String> {
        let nv12 = self.decode_nv12(annexb)?;
        nv12_to_i420(
            &nv12.data,
            nv12.stride,
            nv12.width,
            nv12.height,
            display_width,
            display_height,
        )
    }
}

impl Drop for MacVtDecoder {
    fn drop(&mut self) {
        self.tear_down_session();
        if !self.callback_state.is_null() {
            // SAFETY: Freed after `tear_down_session` invalidated the VTDecompressionSession.
            unsafe {
                drop(Box::from_raw(self.callback_state));
            }
            self.callback_state = ptr::null_mut();
        }
    }
}
