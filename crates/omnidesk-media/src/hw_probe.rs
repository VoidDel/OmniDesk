//! Cross-platform GPU hardware codec capability probing:
//! - **Windows**: a trial encode on the hardware Media Foundation transforms (NVENC / Quick Sync /
//!   AMF), and the decoder profiles the GPU driver reports
//! - **Linux**: none; video runs in software there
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

    #[cfg(target_os = "macos")]
    {
        let report = crate::mac_vt::probe_videotoolbox_support();
        HardwareAccelReport {
            backend: report.adapter,
            hw_encode_h264: report.h264_encode,
            hw_decode_h264: report.h264_decode,
            hw_encode_h265: report.h265_encode,
            hw_decode_h265: report.h265_decode,
            // VideoToolbox is wired up for H.264 and HEVC only. Some Macs decode AV1 and VP9 in
            // hardware, but this crate would decode them in software there.
            hw_encode_av1: false,
            hw_decode_av1: false,
            hw_encode_vp9: false,
            hw_decode_vp9: false,
        }
    }

    // No hardware path exists on Linux, so a GPU there does not count.
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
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

/// Maps hardware acceleration availability to the preferred default wire video codec: the best
/// one the GPU encodes, else H.264 in software.
pub fn report_to_preferred_codec(report: &HardwareAccelReport) -> omnidesk_proto::CodecFormat {
    hardware_encoders(report)
        .first()
        .copied()
        .unwrap_or(omnidesk_proto::CodecFormat::H264)
}

/// Video codecs in order of preference. Each is used only where the host encodes it and the
/// viewer decodes it in hardware, except H.264: its software encoder and decoder keep up with a
/// live desktop, while software H.265, AV1 and VP9 do not.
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
/// then any) and this viewer decodes in hardware, plus H.264, which needs no GPU, in preference
/// order, then `TileLz4`.
pub fn session_codec_options(
    host_encoders: Option<&[omnidesk_proto::CodecFormat]>,
    local_decoders: &[omnidesk_proto::CodecFormat],
) -> Vec<omnidesk_proto::CodecFormat> {
    HW_CODEC_PREFERENCE
        .into_iter()
        .filter(|c| {
            *c == omnidesk_proto::CodecFormat::H264
                || local_decoders.contains(c) && host_encoders.is_none_or(|h| h.contains(c))
        })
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
                .unwrap_or(omnidesk_proto::CodecFormat::H264)
        );
    }

    #[test]
    fn session_codecs_need_hardware_on_both_sides_except_h264() {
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
        // No hardware on one side or the other: H.264 in software.
        assert_eq!(
            session_codec_options(Some(&[]), &local),
            vec![C::H264, C::TileLz4]
        );
        assert_eq!(
            session_codec_options(Some(&[C::H265, C::Av1]), &[]),
            vec![C::H264, C::TileLz4]
        );
    }
}
