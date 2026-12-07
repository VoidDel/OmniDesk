//! 5-Stage UDP Hole-Punching Engine (`Magicsock` + `Disco`):
//! L0 LAN Direct · L1 IPv6 / UPnP · L2 Cone Simultaneous Punch · L3 Linear Port-Stepping · L4 Birthday Paradox.

use omnidesk_proto::{DiscoPacket, NatMappingKind, NatProfile, decode_frame, encode_frame};
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use uuid::Uuid;

/// Classifies NAT mapping behavior using RFC 5780 multi-endpoint STUN observations:
/// - `obs_node1_port1`: observed public addr on SignalNode 1 primary port
/// - `obs_node1_port2`: observed public addr on SignalNode 1 alt port
/// - `obs_node2_port1`: observed public addr on SignalNode 2 (distinct public IP)
pub fn classify_nat_mapping(
    obs_node1_port1: SocketAddr,
    obs_node1_port2: SocketAddr,
    obs_node2_port1: Option<SocketAddr>,
) -> NatMappingKind {
    let p1 = obs_node1_port1.port();
    let p2 = obs_node1_port2.port();
    let Some(obs3) = obs_node2_port1 else {
        return if p1 == p2 {
            NatMappingKind::EndpointIndependent
        } else {
            let diff = i32::from(p2) - i32::from(p1);
            if (1..=8).contains(&diff) {
                NatMappingKind::AddressDependentLinear { delta: diff as i16 }
            } else {
                NatMappingKind::RandomSymmetric
            }
        };
    };

    let p3 = obs3.port();
    if p1 == p2 && p2 == p3 {
        NatMappingKind::EndpointIndependent
    } else {
        let d1 = i32::from(p2) - i32::from(p1);
        let d2 = i32::from(p3) - i32::from(p2);
        if (1..=16).contains(&d1) && (d1 - d2).abs() <= 2 {
            NatMappingKind::AddressDependentLinear {
                delta: ((d1 + d2) / 2) as i16,
            }
        } else {
            NatMappingKind::RandomSymmetric
        }
    }
}

fn is_usable_lan_candidate_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() {
                return false;
            }
            // Exclude RFC 2544 benchmark / Clash-Mihomo-Surge fake-IP TUN adapters (198.18.0.0/15)
            if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            // Exclude IPv6 link-local fe80::/10 without zone scope
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return false;
            }
            true
        }
    }
}

/// Enumerates non-loopback, non-TUN local LAN interface socket candidates for Stage L0 direct discovery.
pub fn gather_lan_candidates(local_port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(ifs) = if_addrs::get_if_addrs() {
        for iface in ifs {
            if iface.is_loopback() || !is_usable_lan_candidate_ip(iface.ip()) {
                continue;
            }
            out.push(SocketAddr::new(iface.ip(), local_port));
        }
    }
    out
}

/// Builds ordered UDP target candidates across Stages L0..L4 given a remote peer's `NatProfile`.
pub fn build_punch_candidates(
    peer: &NatProfile,
    birthday_sample_count: usize,
    seed: u64,
) -> Vec<SocketAddr> {
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |addr: SocketAddr| {
        if seen.insert(addr) {
            ordered.push(addr);
        }
    };

    // Stage L0: LAN direct
    for &lan in &peer.lan_addrs {
        push_unique(lan);
    }
    // Stage L1: Global IPv6 & explicit UPnP/PCP port mapping
    if let Some(v6) = peer.public_v6 {
        push_unique(v6);
    }
    if let Some(upnp) = peer.upnp_mapped_v4 {
        push_unique(upnp);
    }

    // Stages L2, L3, L4 on public IPv4
    if let Some(pub_v4) = peer.public_v4 {
        push_unique(pub_v4);
        let ip: IpAddr = pub_v4.ip();
        let base_port = pub_v4.port();

        match peer.mapping {
            NatMappingKind::EndpointIndependent | NatMappingKind::Unknown => {}
            NatMappingKind::AddressDependentLinear { delta } => {
                // Stage L3: ZeroTier linear port-stepping window
                let center = i32::from(base_port) + i32::from(delta);
                for offset in -4..=16 {
                    let cand_port = center + offset;
                    if (1024..=65535).contains(&cand_port) {
                        push_unique(SocketAddr::new(ip, cand_port as u16));
                    }
                }
            }
            NatMappingKind::RandomSymmetric => {
                // Stage L4: Tailscale Birthday Paradox pseudo-random high-port spray
                let mut rng = StdRng::seed_from_u64(seed);
                for _ in 0..birthday_sample_count.min(512) {
                    let p = rng.gen_range(1024u16..=65535u16);
                    push_unique(SocketAddr::new(ip, p));
                }
            }
        }
    }

    ordered
}

/// Theoretical collision probability for Birthday Paradox hole punching (`m` sockets × `n` probes over `64512` ports).
pub fn birthday_collision_probability(sockets_hard_side: u32, probes_easy_side: u32) -> f64 {
    let port_space = 64_512.0_f64;
    let miss_one = (1.0 - f64::from(sockets_hard_side) / port_space).clamp(0.0, 1.0);
    1.0 - miss_one.powf(f64::from(probes_easy_side))
}

/// Executes simultaneous bidirectional `Disco` UDP hole punching and returns the first verified `SocketAddr`.
pub async fn punch_udp_pair(
    socket: Arc<UdpSocket>,
    session_id: Uuid,
    my_device_id: String,
    candidates: Vec<SocketAddr>,
    timeout_budget: Duration,
) -> Result<SocketAddr, String> {
    let tx_id = [0x3Au8; 12];
    let ping = DiscoPacket::Ping {
        tx_id,
        session_id,
        sender_device_id: my_device_id,
        sent_at_us: 1_000,
    };
    let encoded_ping = encode_frame(&ping).map_err(|e| e.to_string())?;

    let send_sock = Arc::clone(&socket);
    let probe_task = tokio::spawn(async move {
        for _round in 0..8 {
            for &cand in &candidates {
                let _ = send_sock.send_to(&encoded_ping, cand).await;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    });

    let mut buf = [0u8; 2048];
    let res = tokio::time::timeout(timeout_budget, async {
        loop {
            let (n, peer_addr) = socket
                .recv_from(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            if let Ok((pkt, _)) = decode_frame::<DiscoPacket>(&buf[..n]) {
                match pkt {
                    DiscoPacket::Ping {
                        tx_id: peer_tx,
                        session_id: sid,
                        sent_at_us,
                        ..
                    } if sid == session_id => {
                        let pong = DiscoPacket::Pong {
                            tx_id: peer_tx,
                            session_id: sid,
                            observed_sender_addr: peer_addr,
                            sent_at_us,
                        };
                        if let Ok(bytes) = encode_frame(&pong) {
                            let _ = socket.send_to(&bytes, peer_addr).await;
                        }
                    }
                    DiscoPacket::Pong {
                        tx_id: peer_tx,
                        session_id: sid,
                        sent_at_us,
                        ..
                    } if sid == session_id => {
                        // Echo a symmetric Pong back before exiting so the peer completes its punch loop in 1 RTT
                        let echo_pong = DiscoPacket::Pong {
                            tx_id: peer_tx,
                            session_id: sid,
                            observed_sender_addr: peer_addr,
                            sent_at_us,
                        };
                        if let Ok(bytes) = encode_frame(&echo_pong) {
                            let _ = socket.send_to(&bytes, peer_addr).await;
                        }
                        return Ok(peer_addr);
                    }
                    _ => {}
                }
            }
        }
    })
    .await;

    probe_task.abort();
    match res {
        Ok(inner) => inner,
        Err(_) => Err("UDP hole-punching timed out across all candidates".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5780_classifier_distinguishes_eim_linear_and_random_symmetric() {
        let a1: SocketAddr = "203.0.113.5:40000".parse().unwrap();
        let a2: SocketAddr = "203.0.113.5:40000".parse().unwrap();
        let a3: SocketAddr = "203.0.113.5:40000".parse().unwrap();
        assert_eq!(
            classify_nat_mapping(a1, a2, Some(a3)),
            NatMappingKind::EndpointIndependent
        );

        let l2: SocketAddr = "203.0.113.5:40002".parse().unwrap();
        let l3: SocketAddr = "203.0.113.5:40004".parse().unwrap();
        assert_eq!(
            classify_nat_mapping(a1, l2, Some(l3)),
            NatMappingKind::AddressDependentLinear { delta: 2 }
        );

        let r2: SocketAddr = "203.0.113.5:51923".parse().unwrap();
        let r3: SocketAddr = "203.0.113.5:19204".parse().unwrap();
        assert_eq!(
            classify_nat_mapping(a1, r2, Some(r3)),
            NatMappingKind::RandomSymmetric
        );
    }

    #[test]
    fn birthday_paradox_256x256_exceeds_60_percent_single_round() {
        let prob = birthday_collision_probability(256, 256);
        assert!(prob > 0.63 && prob < 0.65);
    }

    #[tokio::test]
    async fn real_simultaneous_disco_udp_punch_succeeds() {
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let sid = Uuid::new_v4();

        let fut_a = punch_udp_pair(
            sock_a,
            sid,
            "111222333".into(),
            vec![addr_b],
            Duration::from_secs(2),
        );
        let fut_b = punch_udp_pair(
            sock_b,
            sid,
            "444555666".into(),
            vec![addr_a],
            Duration::from_secs(2),
        );
        let (res_a, res_b) = tokio::join!(fut_a, fut_b);
        assert_eq!(res_a.unwrap(), addr_b);
        assert_eq!(res_b.unwrap(), addr_a);
    }
}
