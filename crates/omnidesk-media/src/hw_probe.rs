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
    hardware_encoders(report)
        .first()
        .copied()
        .unwrap_or(omnidesk_proto::CodecFormat::TileLz4)
}

/// Video codecs in order of preference. Each is used only where the host encodes it and the
/// viewer decodes it in hardware: software video codecs cannot keep up with a live desktop
/// (software AV1 also lags four frames). `TileLz4` is the fallback that needs no GPU at all.
pub const HW_CODEC_PREFERENCE: [omnidesk_proto::CodecFormat; 4] = [
    omnidesk_proto::CodecFormat::H265,
    omnidesk_proto::CodecFormat::Av1,
    omnidesk_proto::CodecFormat::H264,
    omnidesk_proto::CodecFormat::Vp9,
];

/// Codecs this machine encodes in hardware, in [`HW_CODEC_PREFERENCE`] order.
pub fn hardware_encoders(report: &HardwareAccelReport) -> Vec<omnidesk_proto::CodecFormat> {
    use omnidesk_proto::CodecFormat as C;
    HW_CODEC_PREFERENCE
        .into_iter()
        .filter(|c| match c {
            C::H265 => report.hw_encode_h265,
            C::Av1 => report.hw_encode_av1,
            C::H264 => report.hw_encode_h264,
            C::Vp9 => report.hw_encode_vp9,
            C::TileLz4 => false,
        })
        .collect()
}

/// Codecs this machine decodes in hardware, in [`HW_CODEC_PREFERENCE`] order.
pub fn hardware_decoders(report: &HardwareAccelReport) -> Vec<omnidesk_proto::CodecFormat> {
    use omnidesk_proto::CodecFormat as C;
    HW_CODEC_PREFERENCE
        .into_iter()
        .filter(|c| match c {
            C::H265 => report.hw_decode_h265,
            C::Av1 => report.hw_decode_av1,
            C::H264 => report.hw_decode_h264,
            C::Vp9 => report.hw_decode_vp9,
            C::TileLz4 => false,
        })
        .collect()
}

/// Codecs a session may use: those the host encodes (`None` when an older host did not say,
/// then any) and this viewer decodes in hardware, in preference order, then `TileLz4`.
pub fn session_codec_options(
    host_encoders: Option<&[omnidesk_proto::CodecFormat]>,
    local_decoders: &[omnidesk_proto::CodecFormat],
) -> Vec<omnidesk_proto::CodecFormat> {
    HW_CODEC_PREFERENCE
        .into_iter()
        .filter(|c| local_decoders.contains(c) && host_encoders.is_none_or(|h| h.contains(c)))
        .chain(std::iter::once(omnidesk_proto::CodecFormat::TileLz4))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_accel_probe_returns_non_empty_backend() {
        let report = probe_hardware_acceleration_cached();
        assert!(!report.backend.is_empty());
        let preferred = report_to_preferred_codec(&report);
        let encoders = hardware_encoders(&report);
        assert_eq!(
            preferred,
            encoders
                .first()
                .copied()
                .unwrap_or(omnidesk_proto::CodecFormat::TileLz4)
        );
    }

    #[test]
    fn session_codecs_need_hardware_on_both_sides() {
        use omnidesk_proto::CodecFormat as C;
        let local = [C::H264, C::Av1];
        assert_eq!(
            session_codec_options(Some(&[C::H265, C::H264]), &local),
            vec![C::H264, C::TileLz4]
        );
        // An older host that did not report: whatever this viewer decodes in hardware.
        assert_eq!(
            session_codec_options(None, &local),
            vec![C::Av1, C::H264, C::TileLz4]
        );
        // No hardware anywhere: only the tile codec.
        assert_eq!(session_codec_options(Some(&[]), &local), vec![C::TileLz4]);
        assert_eq!(
            session_codec_options(Some(&[C::H264]), &[]),
            vec![C::TileLz4]
        );
    }
}
