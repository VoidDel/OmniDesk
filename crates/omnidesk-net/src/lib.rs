//! Multi-server NetMap sync, 4D node scheduler, 5-stage UDP hole punching,
//! Syncthing-style blind PeerRelay mesh, and DualPlane transport.

pub mod daemon_ipc;
pub mod dual_plane;
pub mod host_features;
pub mod lan_targets;
pub mod netmap;
pub mod p2p_session;
pub mod peer_relay;
pub mod port_map;
pub mod punch;
pub mod quic_transport;
pub mod scheduler;
pub mod secret_store;
pub mod timer_resolution;

use omnidesk_proto::ConnectionMode;

#[cfg(unix)]
pub use daemon_ipc::unix_ipc_socket_path;
pub use daemon_ipc::{
    DEFAULT_WINDOWS_IPC_ADDR, DaemonCaptureAccess, DaemonChatMessage, DaemonControllerInfo,
    DaemonIpcEnvelope, DaemonIpcRequest, DaemonIpcResponse, DaemonLanPeer, DaemonLanStatus,
    DaemonPendingConsent, DaemonServiceInfo, DaemonServicePolicy, DaemonStatusSnapshot,
    DaemonTransferInfo, HostAccount, HostStateBundle, IPC_ELEVATION_REQUIRED,
    default_ipc_token_path, load_or_generate_ipc_token, read_ipc_token, send_daemon_ipc_request,
    verify_ipc_token,
};
#[cfg(windows)]
pub use daemon_ipc::{WINDOWS_AGENT_PIPE, send_agent_ipc_request};
pub use dual_plane::{
    BULK_UDP_MAGIC, BulkBurstPacer, BulkUdpLane, BulkUdpRouteKind, DualPlaneRoutes, RtRouteKind,
    local_ip_facing_peer, plan_dual_plane_routes, resolve_peer_bulk_addr,
};
pub use host_features::{FeatureAccess, HOST_DENIED, HostFeatures};
pub use lan_targets::LanTarget;
pub use netmap::{
    DnsBootstrapHint, NetMapError, NetMapStore, parse_dns_bootstrap_txt, query_dns_bootstrap_txt,
    sign_dns_bootstrap_hint, verify_dns_bootstrap_hint,
};
pub use p2p_session::{
    AUTO_RACE_BUDGET, CLIENT_USER_AGENT, ConsoleAuthSession, ConsoleNetClient, DEFAULT_CONSOLE_URL,
    DIRECT_E2EE_MAGIC, DirectUpgradeConfig, DiscoveredSignalNode, EncryptedUdpPeerSession,
    FixedPassword, HostAuthPolicy, LAN_DIRECT_PORT, LanDirectListener, LocalWsUdpBridge,
    P2pNetworkOptions, P2pTransportPath, SessionLinkSummary, accept_incoming_p2p_session,
    accept_incoming_p2p_session_multi_node, accept_incoming_p2p_session_multi_node_with_options,
    accept_incoming_p2p_session_with_keepalive, accept_incoming_p2p_session_with_relay,
    authenticate_client_session, authenticate_host_session, bind_tuned_udp_socket,
    connect_lan_direct, connect_to_remote_host, connect_to_remote_host_across_nodes,
    connect_to_remote_host_across_nodes_with_options, connect_to_remote_host_via_tcp_ws,
    connect_to_remote_host_with_mode, connect_to_remote_host_with_options, is_lan_peer,
    is_routed_via_tun_proxy, load_or_generate_access_code, load_or_generate_device_identity,
    probe_nat_profile, probe_nat_profile_with_options, probe_stun_echo,
    probe_stun_echo_with_telemetry, register_with_signal_server,
    register_with_signal_server_with_options, should_failover_signal_node,
    sync_netmap_from_signal_node,
};
pub use peer_relay::{
    BlindPeerRelayNode, PeerRelayWatchdogConfig, PeerRelayWatchdogState, RelayProvider,
    punch_reverse_candidates,
};
pub use port_map::{
    PortMapLeaseGuard, PortMapProtocol, PortMappingLease, discover_gateway_candidates,
    map_udp_port_with_renewal, primary_local_ipv4, request_natpmp_mapping, request_pcp_mapping,
    request_upnp_igd_mapping, try_map_udp_port,
};
pub use punch::{
    BIRTHDAY_HARD_SOCKETS, BIRTHDAY_TARGET_PROBABILITY, HardSideGuard, HardSidePunchHit,
    MAX_PUNCH_PACKETS_PER_SEC, PUNCH_BURST_PACKETS, PunchTokenBucket, bind_dual_stack_udp_socket,
    bind_hard_sockets, bind_hard_sockets_with_options, birthday_collision_probability,
    build_l0_to_l3_candidates, build_punch_candidates, build_punch_candidates_for_pair,
    classify_nat_mapping, gather_global_ipv6_candidate, gather_lan_candidates,
    normalize_socket_addr, probe_budget_for_mapping, probes_for_birthday_target,
    punch_hard_side_birthday, punch_on_hard_sockets, punch_udp_pair, punch_udp_pair_tiered,
    punch_udp_pair_with_rate, recv_from_compat, run_punch_sender, send_to_compat,
    serve_hard_sockets, should_activate_easy_spray, should_activate_hard_side,
    target_addr_for_socket, try_into_std_udp_socket,
};
pub use quic_transport::{
    CLOSE_REASON_HOST_DISCONNECTED, CLOSE_REASON_HOST_RESTARTING, OMNIDESK_QUIC_ALPN,
    OmniQuicDirectHit, OmniQuicSocket, QUIC_DIRECT_MAGIC, QUIC_HEARTBEAT_INTERVAL,
    QUIC_PEER_TIMEOUT, QUIC_STREAM_TAG_FILE, QuicDualPlaneEndpoint, QuicDualPlaneRuntime,
    QuicEphemeralCert, QuicPeerSession, encode_quic_stream_msg, is_rt_datagram_message,
    read_quic_stream_msg, write_quic_stream_msg,
};
pub use scheduler::{
    ClientProbeSample, NodeScheduler, NodeSelection, SchedulerRole, estimate_packet_pair_mbps,
    evaluate_node_cost, evaluate_node_cost_for_role, select_pair_relay,
};
pub use timer_resolution::enable_high_resolution_timer;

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
        assert!(!cfg.enable_peer_relay_assist);
    }
}
