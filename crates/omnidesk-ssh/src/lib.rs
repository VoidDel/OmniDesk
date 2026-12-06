//! SSHv2/SFTP client manager and persistent host PTY terminal service.

pub mod pty_service;
pub mod ssh_client;

/// Default ring buffer capacity (in bytes) for persistent host PTY sessions.
pub const DEFAULT_PTY_RING_BYTES: usize = 1024 * 1024;

pub use pty_service::{PersistentPtyManager, PtyError, RingScrollback};
pub use ssh_client::{
    HostKeyPolicy, KnownHostsStore, SftpDirEntry, SshAuthMethod, SshClientError,
    SshConnectionProfile, SshCredentials, SshSessionManager, generate_ed25519_private_key_pem,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_ring_buffer_is_one_mib() {
        assert_eq!(DEFAULT_PTY_RING_BYTES, 1_048_576);
    }
}
