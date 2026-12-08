//! Multi-server NetMap sync, 4D node scheduler, 5-stage UDP hole punching,
//! Syncthing-style blind PeerRelay mesh, and DualPlane transport.

pub mod daemon_ipc;
pub mod dual_plane;
pub mod netmap;
pub mod p2p_session;
pub mod peer_relay;
pub mod punch;
pub mod quic_transport;
pub mod scheduler;

use omnidesk_proto::ConnectionMode;

pub use daemon_ipc::{
    DEFAULT_UNIX_IPC_SOCKET, DEFAULT_WINDOWS_IPC_ADDR, DaemonControllerInfo, DaemonIpcEnvelope,
    DaemonIpcRequest, DaemonIpcResponse, DaemonPendingConsent, DaemonStatusSnapshot,
    DaemonTransferInfo, FALLBACK_UNIX_IPC_SOCKET, candidate_unix_socket_paths,
    default_ipc_token_path, load_or_generate_ipc_token, read_ipc_token, send_daemon_ipc_request,
    verify_ipc_token,
};
pub use dual_plane::{
    BULK_UDP_MAGIC, BulkBurstPacer, BulkUdpLane, BulkUdpRouteKind, DualPlaneRoutes, RtRouteKind,
    local_ip_facing_peer, plan_dual_plane_routes, resolve_peer_bulk_addr,
};
pub use netmap::{DnsBootstrapHint, NetMapError, NetMapStore, parse_dns_bootstrap_txt};
pub use p2p_session::{
    CLIENT_USER_AGENT, ConsoleAuthSession, ConsoleNetClient, DEFAULT_CONSOLE_URL,
    DIRECT_E2EE_MAGIC, DiscoveredSignalNode, EncryptedUdpPeerSession, HostAuthPolicy,
    LocalWsUdpBridge, P2pTransportPath, accept_incoming_p2p_session,
    accept_incoming_p2p_session_multi_node, accept_incoming_p2p_session_with_keepalive,
    accept_incoming_p2p_session_with_relay, authenticate_client_session, authenticate_host_session,
    bind_tuned_udp_socket, connect_to_remote_host, connect_to_remote_host_across_nodes,
    connect_to_remote_host_via_tcp_ws, connect_to_remote_host_with_mode, is_lan_peer,
    is_routed_via_tun_proxy, load_or_generate_access_code, load_or_generate_device_identity,
    probe_nat_profile, probe_stun_echo, register_with_signal_server,
    register_with_signal_server_with_options, should_failover_signal_node,
};
pub use peer_relay::{BlindPeerRelayNode, RelayProvider};
pub use punch::{
    BIRTHDAY_HARD_SOCKETS, BIRTHDAY_TARGET_PROBABILITY, HardSideGuard, bind_hard_sockets,
    birthday_collision_probability, build_punch_candidates, classify_nat_mapping,
    gather_lan_candidates, probe_budget_for_mapping, probes_for_birthday_target, punch_udp_pair,
    serve_hard_sockets,
};
pub use quic_transport::{QuicDualPlaneEndpoint, QuicPeerSession};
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
