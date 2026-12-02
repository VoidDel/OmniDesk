//! SSHv2 connection profile, Trust-On-First-Use (TOFU) host key pinning, and SFTP models.

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SshClientError {
    #[error("SSH host key mismatch for {host} (expected {expected}, got {actual})")]
    HostKeyMismatch {
        host: String,
        expected: String,
        actual: String,
    },
    #[error("unknown SSH host key for {0} under strict policy")]
    UnknownHostKey(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshAuthMethod {
    Password,
    Ed25519PrivateKey { key_label: String },
    SshAgent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConnectionProfile {
    pub profile_id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuthMethod,
    /// Optional OmniDesk peer ID to tunnel SSH over E2EE P2P when target has no public IP.
    pub via_omnidesk_peer: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyPolicy {
    TrustOnFirstUse,
    StrictKnownHosts,
}

#[derive(Default)]
pub struct KnownHostsStore {
    fingerprints: RwLock<HashMap<String, String>>,
}

impl KnownHostsStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify_or_pin(
        &self,
        host_port: &str,
        presented_sha256_fp: &str,
        policy: HostKeyPolicy,
    ) -> Result<(), SshClientError> {
        if let Some(existing) = self.fingerprints.read().get(host_port) {
            if existing == presented_sha256_fp {
                return Ok(());
            }
            return Err(SshClientError::HostKeyMismatch {
                host: host_port.to_owned(),
                expected: existing.clone(),
                actual: presented_sha256_fp.to_owned(),
            });
        }

        match policy {
            HostKeyPolicy::TrustOnFirstUse => {
                self.fingerprints
                    .write()
                    .insert(host_port.to_owned(), presented_sha256_fp.to_owned());
                Ok(())
            }
            HostKeyPolicy::StrictKnownHosts => {
                Err(SshClientError::UnknownHostKey(host_port.to_owned()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tofu_pins_first_fingerprint_and_rejects_mitm_change() {
        let store = KnownHostsStore::new();
        store
            .verify_or_pin(
                "prod.example.com:22",
                "SHA256:abc123",
                HostKeyPolicy::TrustOnFirstUse,
            )
            .expect("first tofu");
        store
            .verify_or_pin(
                "prod.example.com:22",
                "SHA256:abc123",
                HostKeyPolicy::StrictKnownHosts,
            )
            .expect("subsequent strict match");
        assert!(matches!(
            store.verify_or_pin(
                "prod.example.com:22",
                "SHA256:evil999",
                HostKeyPolicy::TrustOnFirstUse
            ),
            Err(SshClientError::HostKeyMismatch { .. })
        ));
    }
}
