//! Dual-Plane Split-Path Router (`DualPlaneTransport`):
//! Separates `RT-Plane` (real-time screen/input) from `Bulk-UDP-Plane` (non-real-time file transfer over UDP).

use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtRouteKind {
    CleanDirectUdp(SocketAddr),
    PeerRelayUdp { relay: SocketAddr, tag: [u8; 16] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkUdpRouteKind {
    /// Even if direct UDP has 2%-8% packet loss (unsuitable for 60fps video), reuse it for free bulk file transfer!
    OpportunisticDirectUdp(SocketAddr),
    /// Offload bulk file transfer onto an independent UDP PeerRelay path.
    PeerRelayBulkUdp { relay: SocketAddr, tag: [u8; 16] },
    /// Dedicated separate UDP socket/port so bulk chunks never queue behind or ahead of RT-Plane frames.
    DedicatedBulkUdpSocket(SocketAddr),
}

#[derive(Debug, Clone)]
pub struct DualPlaneRoutes {
    pub rt_plane: RtRouteKind,
    pub bulk_udp_plane: BulkUdpRouteKind,
    pub bulk_channel_token: [u8; 16],
}

/// Selects decoupled paths for `RT-Plane` vs `Bulk-UDP-Plane`.
pub fn plan_dual_plane_routes(
    direct_udp: Option<(SocketAddr, f64)>, // (addr, observed_loss_ratio)
    peer_relay_rt: Option<(SocketAddr, [u8; 16])>,
    peer_relay_bulk: Option<(SocketAddr, [u8; 16])>,
    fallback_bulk_udp: Option<SocketAddr>,
    bulk_channel_token: [u8; 16],
) -> Option<DualPlaneRoutes> {
    // RT-Plane prioritizes clean low-loss direct UDP (< 2% loss), otherwise low-jitter relay
    let rt_plane = match (direct_udp, peer_relay_rt) {
        (Some((addr, loss)), _) if loss <= 0.02 => RtRouteKind::CleanDirectUdp(addr),
        (_, Some((relay, tag))) => RtRouteKind::PeerRelayUdp { relay, tag },
        (Some((addr, _)), None) => RtRouteKind::CleanDirectUdp(addr),
        (None, None) => return None,
    };

    // Bulk-UDP-Plane ALWAYS prefers an independent UDP path:
    // 1. Direct UDP even if loss is up to 12% (zero relay cost, completely decoupled from RT relay!)
    // 2. Separate PeerRelay UDP slot
    // 3. Dedicated Bulk UDP endpoint
    let bulk_udp_plane = if let Some((addr, loss)) = direct_udp
        && loss <= 0.12
    {
        BulkUdpRouteKind::OpportunisticDirectUdp(addr)
    } else if let Some((relay, tag)) = peer_relay_bulk.or(peer_relay_rt) {
        BulkUdpRouteKind::PeerRelayBulkUdp { relay, tag }
    } else if let Some(bulk_sock) = fallback_bulk_udp {
        BulkUdpRouteKind::DedicatedBulkUdpSocket(bulk_sock)
    } else {
        match rt_plane {
            RtRouteKind::CleanDirectUdp(a) => BulkUdpRouteKind::OpportunisticDirectUdp(a),
            RtRouteKind::PeerRelayUdp { relay, tag } => {
                BulkUdpRouteKind::PeerRelayBulkUdp { relay, tag }
            }
        }
    };

    Some(DualPlaneRoutes {
        rt_plane,
        bulk_udp_plane,
        bulk_channel_token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lossy_direct_udp_is_bypassed_for_screen_but_reused_for_bulk_file_transfer() {
        let direct: SocketAddr = "198.51.100.10:45000".parse().unwrap();
        let relay: SocketAddr = "203.0.113.99:36580".parse().unwrap();
        let rt_tag = [1u8; 16];
        let token = [9u8; 16];

        // 5% loss on direct UDP -> RT-Plane uses clean relay, Bulk-UDP-Plane reuses direct UDP!
        let plan = plan_dual_plane_routes(
            Some((direct, 0.05)),
            Some((relay, rt_tag)),
            None,
            None,
            token,
        )
        .unwrap();

        assert_eq!(
            plan.rt_plane,
            RtRouteKind::PeerRelayUdp { relay, tag: rt_tag }
        );
        assert_eq!(
            plan.bulk_udp_plane,
            BulkUdpRouteKind::OpportunisticDirectUdp(direct)
        );
    }
}
