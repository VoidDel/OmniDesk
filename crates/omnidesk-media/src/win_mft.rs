//! Windows Media Foundation Transform (MFT) hardware video codec discovery.
//!
//! Queries `MFTEnumEx` for GPU/hardware-accelerated H.265 (HEVC), H.264, AV1, and VP9
//! encoders/decoders (NVENC, Intel Quick Sync, AMD AMF / DXVA).

use windows::Win32::Media::MediaFoundation::{
    IMFActivate, MF_VERSION, MFMediaType_Video, MFShutdown, MFStartup, MFT_CATEGORY_VIDEO_DECODER,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_ASYNCMFT, MFT_ENUM_FLAG_HARDWARE,
    MFT_ENUM_FLAG_SORTANDFILTER, MFT_REGISTER_TYPE_INFO, MFTEnumEx, MFVideoFormat_AV1,
    MFVideoFormat_H264, MFVideoFormat_HEVC, MFVideoFormat_VP90,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::core::GUID;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_mft_probe_runs_safely() {
        let caps = probe_windows_mft_codecs();
        // Should cleanly execute without crashing regardless of host GPU.
        let _ = format!("{caps:?}");
    }
}
