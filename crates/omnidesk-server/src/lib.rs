//! Multi-node signaling, dual-port RFC 5780 STUN, NetMap coordinator, and PeerRelay broker server.

pub const DEFAULT_SIGNAL_PORT: u16 = 21116;
pub const DEFAULT_STUN_ALT_PORT: u16 = 21115;
pub const DEFAULT_HTTP_WS_PORT: u16 = 21118;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ports_are_distinct() {
        assert_ne!(DEFAULT_SIGNAL_PORT, DEFAULT_STUN_ALT_PORT);
        assert_ne!(DEFAULT_SIGNAL_PORT, DEFAULT_HTTP_WS_PORT);
    }
}
