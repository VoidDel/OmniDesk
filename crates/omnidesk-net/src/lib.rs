//! Multi-server NetMap sync, 4D node scheduler, 5-stage UDP hole punching,
//! Syncthing-style blind PeerRelay mesh, and DualPlane transport.

pub mod daemon_ipc;
pub mod dual_plane;
pub mod netmap;
pub mod p2p_session;
pub mod peer_relay;
pub mod punch;
pub mod scheduler;

use omnidesk_proto::ConnectionMode;

pub use daemon_ipc::{
    DEFAULT_UNIX_IPC_SOCKET, DEFAULT_WINDOWS_IPC_ADDR, DaemonControllerInfo, DaemonIpcRequest,
    DaemonIpcResponse, DaemonStatusSnapshot, DaemonTransferInfo, FALLBACK_UNIX_IPC_SOCKET,
    candidate_unix_socket_paths, send_daemon_ipc_request,
};
pub use dual_plane::{BulkUdpRouteKind, DualPlaneRoutes, RtRouteKind, plan_dual_plane_routes};
pub use netmap::{DnsBootstrapHint, NetMapError, NetMapStore, parse_dns_bootstrap_txt};
pub use p2p_session::{
    CLIENT_USER_AGENT, ConsoleAuthSession, ConsoleNetClient, DEFAULT_CONSOLE_URL,
    DIRECT_E2EE_MAGIC, DiscoveredSignalNode, EncryptedUdpPeerSession, HostAuthPolicy,
    P2pTransportPath, accept_incoming_p2p_session, authenticate_client_session,
    authenticate_host_session, connect_to_remote_host, load_or_generate_access_code,
    load_or_generate_device_identity, register_with_signal_server,
};
pub use peer_relay::{BlindPeerRelayNode, RelayProvider};
pub use punch::{
    birthday_collision_probability, build_punch_candidates, classify_nat_mapping,
    gather_lan_candidates, punch_udp_pair,
};
pub use scheduler::{
    ClientProbeSample, NodeScheduler, NodeSelection, estimate_packet_pair_mbps, evaluate_node_cost,
};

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
            enable_peer_relay_assist: true,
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
