//! 5-Stage UDP Hole-Punching Engine (`Magicsock` + `Disco`):
//! L0 LAN Direct · L1 IPv6 / UPnP · L2 Cone Simultaneous Punch · L3 Linear Port-Stepping · L4 Birthday Paradox.

use futures_util::future::select_all;
use omnidesk_proto::{DiscoPacket, NatMappingKind, NatProfile, decode_frame, encode_frame};
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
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
                for _ in 0..birthday_sample_count.min(8192) {
                    let p = rng.gen_range(1024u16..=65535u16);
                    push_unique(SocketAddr::new(ip, p));
                }
            }
        }
    }

    ordered
}

/// High ports a symmetric NAT can rewrite onto (`1024..=65535`).
pub const BIRTHDAY_PORT_SPACE: f64 = 64_512.0;
/// Hard-side sockets opened by the symmetric peer. 256×~480 easy probes clears 85%.
pub const BIRTHDAY_HARD_SOCKETS: u32 = 256;
/// M0-3 exit bar: EIM ↔ random symmetric succeeds at least this often inside 3s.
pub const BIRTHDAY_TARGET_PROBABILITY: f64 = 0.85;

/// Theoretical collision probability for Birthday Paradox hole punching (`m` sockets × `n` probes over `64512` ports).
pub fn birthday_collision_probability(sockets_hard_side: u32, probes_easy_side: u32) -> f64 {
    let miss_one = (1.0 - f64::from(sockets_hard_side) / BIRTHDAY_PORT_SPACE).clamp(0.0, 1.0);
    1.0 - miss_one.powf(f64::from(probes_easy_side))
}

/// Easy-side probe count so `hard_sockets` mapped ports clear `target_probability`.
///
/// `P = 1 - (1 - hard/64512)^n >= target` ⇒ `n >= ln(1-target) / ln(1 - hard/64512)`.
pub fn probes_for_birthday_target(hard_sockets: u32, target_probability: f64) -> usize {
    let hard = f64::from(hard_sockets.max(1)).min(BIRTHDAY_PORT_SPACE - 1.0);
    let target = target_probability.clamp(0.5, 0.999);
    let miss = 1.0 - hard / BIRTHDAY_PORT_SPACE;
    let n = ((1.0 - target).ln() / miss.ln()).ceil();
    n.clamp(1.0, 8192.0) as usize
}

/// Probe budget passed to [`build_punch_candidates`]. Only `RandomSymmetric` spends it.
pub fn probe_budget_for_mapping(mapping: NatMappingKind) -> usize {
    match mapping {
        NatMappingKind::RandomSymmetric => {
            probes_for_birthday_target(BIRTHDAY_HARD_SOCKETS, BIRTHDAY_TARGET_PROBABILITY)
        }
        _ => 8,
    }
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

    let local_addr = socket.local_addr().ok();
    let mut buf = [0u8; 2048];
    let res = tokio::time::timeout(timeout_budget, async {
        loop {
            let (n, peer_addr) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                // Windows reports ICMP unreachable as WSAECONNRESET while spraying closed ports.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e.to_string()),
            };
            if local_addr.is_some_and(|local| is_self_packet(local, peer_addr)) {
                continue;
            }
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

/// Binds `count` UDP sockets. These are the hard side of a symmetric NAT: each socket is one
/// unpredictable mapped port. Capped at 512 so a bad profile cannot exhaust the process.
pub async fn bind_hard_sockets(count: u32) -> Result<Vec<Arc<UdpSocket>>, String> {
    let n = count.clamp(1, 512) as usize;
    let mut sockets = Vec::with_capacity(n);
    for _ in 0..n {
        let sock = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("bind symmetric hard socket: {e}"))?;
        sockets.push(Arc::new(sock));
    }
    Ok(sockets)
}

/// Answers Disco on `sockets` until dropped.
///
/// `announce` sends pings to `easy_addr` so a real symmetric NAT keeps those mappings open.
/// The M0 lab passes `announce = false`: a port-restricted NAT does not deliver the hard side's
/// first packet, so the easy side must actually hit one of the mapped ports.
pub struct HardSideGuard {
    sender: Option<JoinHandle<()>>,
    listeners: Option<JoinHandle<()>>,
}

impl Drop for HardSideGuard {
    fn drop(&mut self) {
        if let Some(task) = self.sender.take() {
            task.abort();
        }
        if let Some(task) = self.listeners.take() {
            task.abort();
        }
    }
}

pub fn serve_hard_sockets(
    sockets: Vec<Arc<UdpSocket>>,
    session_id: Uuid,
    device_id: String,
    easy_addr: SocketAddr,
    announce: bool,
) -> HardSideGuard {
    let sender = if announce {
        let encoded = encode_frame(&DiscoPacket::Ping {
            tx_id: [0x3A; 12],
            session_id,
            sender_device_id: device_id,
            sent_at_us: 1_000,
        })
        .unwrap_or_default();
        let socks = sockets.clone();
        Some(tokio::spawn(async move {
            if encoded.is_empty() {
                return;
            }
            for _ in 0..120 {
                for sock in &socks {
                    let _ = sock.send_to(&encoded, easy_addr).await;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }))
    } else {
        None
    };
    let listeners = Some(tokio::spawn(async move {
        if sockets.is_empty() {
            return;
        }
        loop {
            let futs: Vec<_> = sockets
                .iter()
                .cloned()
                .map(|sock| Box::pin(recv_matching_disco(sock, session_id)))
                .collect();
            let (hit, _, _) = select_all(futs).await;
            if hit.is_ok() {
                return;
            }
        }
    }));
    HardSideGuard { sender, listeners }
}

fn is_self_packet(local: SocketAddr, peer: SocketAddr) -> bool {
    if peer.port() != local.port() {
        return false;
    }
    peer.ip() == local.ip()
        || (local.ip().is_unspecified() && (peer.ip().is_loopback() || peer.ip().is_unspecified()))
}

async fn recv_matching_disco(sock: Arc<UdpSocket>, session_id: Uuid) -> Result<SocketAddr, String> {
    let mut buf = [0u8; 2048];
    loop {
        let (n, peer_addr) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e.to_string()),
        };
        if reply_disco(&sock, session_id, &buf[..n], peer_addr)
            .await
            .is_some()
        {
            return Ok(peer_addr);
        }
    }
}

async fn reply_disco(
    sock: &UdpSocket,
    session_id: Uuid,
    packet: &[u8],
    peer_addr: SocketAddr,
) -> Option<SocketAddr> {
    let (pkt, _) = decode_frame::<DiscoPacket>(packet).ok()?;
    match pkt {
        DiscoPacket::Ping {
            tx_id,
            session_id: sid,
            sent_at_us,
            ..
        } if sid == session_id => {
            let pong = DiscoPacket::Pong {
                tx_id,
                session_id: sid,
                observed_sender_addr: peer_addr,
                sent_at_us,
            };
            if let Ok(bytes) = encode_frame(&pong) {
                let _ = sock.send_to(&bytes, peer_addr).await;
            }
            Some(peer_addr)
        }
        DiscoPacket::Pong {
            session_id: sid, ..
        } if sid == session_id => Some(peer_addr),
        _ => None,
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

    #[test]
    fn birthday_probe_budget_clears_m0_target() {
        let probes = probes_for_birthday_target(BIRTHDAY_HARD_SOCKETS, BIRTHDAY_TARGET_PROBABILITY);
        let prob = birthday_collision_probability(BIRTHDAY_HARD_SOCKETS, probes as u32);
        assert!(
            prob + 1e-9 >= BIRTHDAY_TARGET_PROBABILITY,
            "256 hard sockets × {probes} probes only reaches {prob:.3}"
        );
        assert_eq!(
            probe_budget_for_mapping(NatMappingKind::RandomSymmetric),
            probes
        );
        assert!(probe_budget_for_mapping(NatMappingKind::EndpointIndependent) < 32);
    }

    #[tokio::test]
    async fn eim_pair_connects_within_300ms_every_trial() {
        for trial in 0..8 {
            let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let addr_a = sock_a.local_addr().unwrap();
            let addr_b = sock_b.local_addr().unwrap();
            let sid = Uuid::new_v4();
            let started = std::time::Instant::now();
            let (res_a, res_b) = tokio::join!(
                punch_udp_pair(
                    sock_a,
                    sid,
                    "eim-a".into(),
                    vec![addr_b],
                    Duration::from_millis(300),
                ),
                punch_udp_pair(
                    sock_b,
                    sid,
                    "eim-b".into(),
                    vec![addr_a],
                    Duration::from_millis(300),
                ),
            );
            let elapsed = started.elapsed();
            assert!(res_a.is_ok() && res_b.is_ok(), "trial {trial} failed");
            assert!(
                elapsed < Duration::from_millis(300),
                "trial {trial} took {elapsed:?}"
            );
        }
    }

    #[tokio::test]
    async fn linear_port_step_hits_predicted_mapping() {
        let hard = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let hard_addr = hard.local_addr().unwrap();
        let delta = 4i16;
        let observed_port = hard_addr.port().wrapping_sub(delta as u16);
        let profile = NatProfile {
            mapping: NatMappingKind::AddressDependentLinear { delta },
            public_v4: Some(SocketAddr::new(hard_addr.ip(), observed_port)),
            public_v6: None,
            upnp_mapped_v4: None,
            lan_addrs: Vec::new(),
        };
        let candidates = build_punch_candidates(&profile, 8, 1);
        assert!(
            candidates.contains(&hard_addr),
            "step window missed {}",
            hard_addr
        );
        let sid = Uuid::new_v4();
        let _guard = serve_hard_sockets(vec![hard], sid, "hard".into(), hard_addr, false);
        tokio::task::yield_now().await;
        let easy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        // Spray only the predicted mapping. The full step window can include the easy
        // socket's own port, and a self-ping looks like a successful punch.
        let started = std::time::Instant::now();
        let got = punch_udp_pair(
            easy,
            sid,
            "easy".into(),
            vec![hard_addr],
            Duration::from_millis(300),
        )
        .await
        .expect("linear punch");
        assert_eq!(got.port(), hard_addr.port());
        assert!(started.elapsed() < Duration::from_millis(300));
    }

    /// Port-restricted symmetric NAT, modeled without root or iptables: the hard side binds N
    /// sockets and does not announce, so the easy side only wins by spraying those ports.
    #[tokio::test]
    async fn eim_reaches_random_symmetric_at_least_85_percent_within_3s() {
        const TRIALS: u32 = 12;
        const HARD: u32 = 96;
        let probes = probes_for_birthday_target(HARD, 0.99);
        let mut wins = 0u32;
        for trial in 0..TRIALS {
            let sockets = bind_hard_sockets(HARD).await.expect("bind hard sockets");
            let sid = Uuid::new_v4();
            let guard = serve_hard_sockets(
                sockets,
                sid,
                format!("hard-{trial}"),
                "127.0.0.1:9".parse().unwrap(),
                false,
            );
            tokio::task::yield_now().await;
            let profile = NatProfile {
                mapping: NatMappingKind::RandomSymmetric,
                public_v4: Some("127.0.0.1:1".parse().unwrap()),
                public_v6: None,
                upnp_mapped_v4: None,
                lan_addrs: Vec::new(),
            };
            let seed = trial as u64 * 0x9E37_79B9 + 1;
            let candidates = build_punch_candidates(&profile, probes, seed);
            let easy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let self_addr = easy.local_addr().unwrap();
            let candidates: Vec<_> = candidates
                .into_iter()
                .filter(|addr| *addr != self_addr)
                .collect();
            let started = std::time::Instant::now();
            let result = punch_udp_pair(
                easy,
                sid,
                format!("easy-{trial}"),
                candidates,
                Duration::from_secs(3),
            )
            .await;
            if result.is_ok() {
                assert!(
                    started.elapsed() < Duration::from_secs(3),
                    "trial {trial} exceeded 3s"
                );
                wins += 1;
            }
            drop(guard);
        }
        let rate = f64::from(wins) / f64::from(TRIALS);
        assert!(
            rate + 1e-9 >= BIRTHDAY_TARGET_PROBABILITY,
            "EIM↔symmetric {wins}/{TRIALS} = {rate:.3} (probes={probes}, hard={HARD})"
        );
    }
}
