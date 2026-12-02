//! Core host runtime, session orchestrator, zero-knowledge address book vault, and LAN discovery.

pub mod session_loopback;

use serde::{Deserialize, Serialize};

pub use session_loopback::{EncryptedSessionPipeline, SessionTelemetry};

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
