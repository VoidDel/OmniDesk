//! Wire protocol definitions, NetMap schema, and binary framing for OmniDesk.

use serde::{Deserialize, Serialize};

/// Protocol magic byte (`'O'`) and wire version.
pub const WIRE_MAGIC: [u8; 2] = [0x4F, 0x44];
pub const WIRE_VERSION: u8 = 1;

/// High-level connection strategy selectable by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    /// Prefer 5-stage UDP hole punching, falling back to PeerRelay UDP mesh if needed.
    #[default]
    Auto,
    /// Strictly direct UDP hole punching only (zero relay).
    ForceDirect,
    /// Route over PeerRelay mesh (or pluggable relay provider).
    PeerRelay,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_connection_mode_is_auto() {
        assert_eq!(ConnectionMode::default(), ConnectionMode::Auto);
        assert_eq!(WIRE_MAGIC, *b"OD");
    }
}
