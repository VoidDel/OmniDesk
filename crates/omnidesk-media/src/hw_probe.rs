//! Cross-platform GPU hardware codec capability probing:
//! - **Windows**: Media Foundation Transform (`IMFTransform`) NVENC / Quick Sync / AMF / DXVA2
//! - **Linux**: DRM render-node (`/dev/dri/renderD*`) VA-API / NVENC device discovery
//! - **macOS**: Apple VideoToolbox hardware encoder/decoder availability

use serde::{Deserialize, Serialize};

/// Cross-platform summary of hardware video encode/decode acceleration on the local host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareAccelReport {
    pub backend: String,
    pub hw_encode_h264: bool,
    pub hw_decode_h264: bool,
    pub hw_encode_h265: bool,
    pub hw_decode_h265: bool,
    pub hw_encode_av1: bool,
    pub hw_decode_av1: bool,
    pub hw_encode_vp9: bool,
    pub hw_decode_vp9: bool,
}

impl HardwareAccelReport {
    pub fn any_hardware_available(&self) -> bool {
        self.hw_encode_h264
            || self.hw_decode_h264
            || self.hw_encode_h265
            || self.hw_decode_h265
            || self.hw_encode_av1
            || self.hw_decode_av1
            || self.hw_encode_vp9
            || self.hw_decode_vp9
    }
}

/// Probes local GPU hardware video codec capabilities across Windows, Linux, and macOS.
pub fn probe_hardware_acceleration() -> HardwareAccelReport {
    #[cfg(target_os = "windows")]
    {
        let caps = crate::win_mft::probe_windows_mft_codecs();
        HardwareAccelReport {
            backend: "windows-media-foundation".to_owned(),
            hw_encode_h264: caps.h264_hw_encoder,
            hw_decode_h264: caps.h264_hw_decoder,
            hw_encode_h265: caps.h265_hw_encoder,
            hw_decode_h265: caps.h265_hw_decoder,
            hw_encode_av1: caps.av1_hw_encoder,
            hw_decode_av1: caps.av1_hw_decoder,
            hw_encode_vp9: caps.vp9_hw_encoder,
            hw_decode_vp9: caps.vp9_hw_decoder,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let has_render_node = std::fs::read_dir("/dev/dri").ok().is_some_and(|entries| {
            entries
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("renderD"))
        });
        let has_nvenc_lib = std::path::Path::new("/usr/lib/x86_64-linux-gnu/libnvidia-encode.so.1")
            .exists()
            || std::path::Path::new("/usr/lib64/libnvidia-encode.so.1").exists();
        let backend = if has_nvenc_lib {
            "linux-nvenc-vaapi"
        } else if has_render_node {
            "linux-vaapi-drm"
        } else {
            "linux-software"
        };
        HardwareAccelReport {
            backend: backend.to_owned(),
            hw_encode_h264: has_render_node || has_nvenc_lib,
            hw_decode_h264: has_render_node,
            hw_encode_h265: has_render_node || has_nvenc_lib,
            hw_decode_h265: has_render_node,
            hw_encode_av1: false,
            hw_decode_av1: has_render_node,
            hw_encode_vp9: false,
            hw_decode_vp9: has_render_node,
        }
    }

    #[cfg(target_os = "macos")]
    {
        let report = crate::mac_vt::probe_videotoolbox_support();
        HardwareAccelReport {
            backend: report.adapter,
            hw_encode_h264: report.h264_encode,
            hw_decode_h264: report.h264_decode,
            hw_encode_h265: report.h265_encode,
            hw_decode_h265: report.h265_decode,
            hw_encode_av1: report.av1_encode,
            hw_decode_av1: report.av1_decode,
            hw_encode_vp9: false,
            hw_decode_vp9: std::env::consts::ARCH == "aarch64",
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        HardwareAccelReport {
            backend: "software".to_owned(),
            ..HardwareAccelReport::default()
        }
    }
}

/// Cached hardware acceleration report so repeated session setups avoid reprobing drivers.
pub fn probe_hardware_acceleration_cached() -> HardwareAccelReport {
    static CACHE: std::sync::OnceLock<HardwareAccelReport> = std::sync::OnceLock::new();
    CACHE.get_or_init(probe_hardware_acceleration).clone()
}

/// Maps hardware acceleration availability to the preferred default wire video codec.
pub fn report_to_preferred_codec(report: &HardwareAccelReport) -> omnidesk_proto::CodecFormat {
    if report.hw_encode_av1 && report.hw_decode_av1 {
        omnidesk_proto::CodecFormat::Av1
    } else if report.hw_encode_h265 {
        omnidesk_proto::CodecFormat::H265
    } else {
        omnidesk_proto::CodecFormat::H264
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_accel_probe_returns_non_empty_backend() {
        let report = probe_hardware_acceleration_cached();
        assert!(!report.backend.is_empty());
        let preferred = report_to_preferred_codec(&report);
        assert!(matches!(
            preferred,
            omnidesk_proto::CodecFormat::H264
                | omnidesk_proto::CodecFormat::H265
                | omnidesk_proto::CodecFormat::Av1
        ));
    }
}
