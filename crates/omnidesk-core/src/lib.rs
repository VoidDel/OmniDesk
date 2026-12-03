//! Core host runtime, session orchestrator, audit log, collaboration, and LAN discovery/WoL.

pub mod audit;
pub mod collaboration;
pub mod lan_discovery;
pub mod remote_session;
pub mod session_loopback;
pub mod vault;

use serde::{Deserialize, Serialize};

pub use audit::{AuditEvent, AuditKind, AuditLogRing};
pub use collaboration::{
    ChatMessage, RecordedChunk, RecordingError, RecordingMetadata, SessionRecorder,
    WhiteboardStroke, read_recording,
};
pub use lan_discovery::{
    LanBeacon, LanDiscoveryNode, LanError, LanPeerRecord, build_wol_magic_packet,
    parse_mac_address, send_wol_magic_packet,
};
pub use omnidesk_crypto::derive_device_id;
pub use remote_session::{
    ClientConnectConfig, DEFAULT_SESSION_PORT, HostAccessPolicy, HostRuntimeDeps,
    HostSessionServer, RemoteClientSession,
};
pub use session_loopback::{EncryptedSessionPipeline, SessionTelemetry};
pub use vault::{AddressBookVault, VaultEntry, VaultProtocol};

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
