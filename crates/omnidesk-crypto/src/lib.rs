//! End-to-end cryptographic primitives for OmniDesk.

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;

/// Generates a fresh Ed25519 identity keypair.
pub fn generate_identity_keypair() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    (sk, vk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, Verifier};

    #[test]
    fn ed25519_roundtrip_signs_and_verifies() {
        let (sk, vk) = generate_identity_keypair();
        let sig = sk.sign(b"omnidesk-m0");
        assert!(vk.verify(b"omnidesk-m0", &sig).is_ok());
    }
}
