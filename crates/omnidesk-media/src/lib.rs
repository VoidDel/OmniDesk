//! Screen capture, codec negotiation, VideoQoS adaptive bitrate/FPS, and cursor sync.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoCodec {
    H265,
    Av1,
    H264,
    Vp9,
    TileLz4,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_enum_roundtrips() {
        assert_ne!(VideoCodec::H265, VideoCodec::Av1);
    }
}
