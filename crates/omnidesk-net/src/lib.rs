//! Multi-server NetMap sync, 4D node scheduler, 5-stage UDP punch, PeerRelay, and DualPlane transport.

use omnidesk_proto::ConnectionMode;

/// Network engine configuration.
#[derive(Debug, Clone)]
pub struct NetConfig {
    pub preferred_mode: ConnectionMode,
    pub enable_ipv6: bool,
    pub enable_peer_relay_assist: bool,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            preferred_mode: ConnectionMode::Auto,
            enable_ipv6: true,
            enable_peer_relay_assist: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_net_config_enables_ipv6_and_auto_mode() {
        let cfg = NetConfig::default();
        assert_eq!(cfg.preferred_mode, ConnectionMode::Auto);
        assert!(cfg.enable_ipv6);
    }
}
