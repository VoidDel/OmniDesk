//! Core host runtime, session orchestrator, audit log, collaboration, and LAN discovery/WoL.

pub mod audit;
pub mod bulk_link;
pub mod collaboration;
pub mod controller;
pub mod lan_discovery;
pub mod session_loopback;
pub mod vault;

use serde::{Deserialize, Serialize};

pub use audit::{AuditEvent, AuditKind, AuditLogRing};
pub use collaboration::{
    ChatMessage, RecordedChunk, RecordingError, RecordingMetadata, SessionRecorder,
    WhiteboardStroke, read_recording,
};
pub use lan_discovery::{
    LAN_DISCOVERY_PORT, LAN_DISCOVERY_V6_GROUP, LAN_PEER_TTL_MS, LanBeacon, LanDiscovery,
    LanDiscoveryStatus, LanError, LanIdentity, LanInterface, LanPeerRecord, build_wol_magic_packet,
    lan_interfaces, parse_mac_address, send_wol_magic_packet,
};
pub use session_loopback::{EncryptedSessionPipeline, SessionTelemetry};
pub use vault::{AddressBookVault, VaultEntry, VaultProtocol};

/// Generates a formatted 9-digit human-readable device ID from a public key digest.
pub fn derive_device_id(pubkey_bytes: &[u8]) -> String {
    let mut acc: u64 = 14695981039346656037;
    for &b in pubkey_bytes {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(1099511628211);
    }
    let nine = 100_000_000 + (acc % 900_000_000);
    format!("{:09}", nine)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostIdentitySummary {
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_device_id_has_nine_digits() {
        let id = derive_device_id(b"omnidesk-test-pk");
        assert_eq!(id.len(), 9);
        assert!(id.chars().all(|c| c.is_ascii_digit()));
    }
}
