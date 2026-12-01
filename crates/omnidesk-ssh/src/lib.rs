//! SSHv2/SFTP client manager and persistent host PTY terminal service.

/// Default ring buffer capacity (in bytes) for persistent host PTY sessions.
pub const DEFAULT_PTY_RING_BYTES: usize = 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_ring_buffer_is_one_mib() {
        assert_eq!(DEFAULT_PTY_RING_BYTES, 1_048_576);
    }
}
