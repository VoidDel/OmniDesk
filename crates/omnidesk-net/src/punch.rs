//! 5-Stage UDP Hole-Punching Engine (`Magicsock` + `Disco`):
//! L0 LAN Direct · L1 IPv6 / UPnP · L2 Cone Simultaneous Punch · L3 Linear Port-Stepping · L4 Birthday Paradox.

use futures_util::future::select_all;
use omnidesk_proto::{DiscoPacket, NatMappingKind, NatProfile, decode_frame, encode_frame};
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Hard packet-rate ceiling for NAT hole-punching sprays (prevents home ONT / router UDP flood trips).
pub const MAX_PUNCH_PACKETS_PER_SEC: f64 = 120.0;
/// Small initial burst so L0 LAN & L1/L2 Cone candidates punch in < 20ms with zero pacing delay.
pub const PUNCH_BURST_PACKETS: f64 = 16.0;

/// Normalizes an IPv4-mapped IPv6 socket address (`::ffff:a.b.c.d:port`) back to `SocketAddr::V4`.
pub fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Adapts a target `SocketAddr` for `socket`: when `socket` is dual-stack IPv6 (`[::]:port`) and
/// `dst` is IPv4, maps `dst` to `::ffff:a.b.c.d:port` so `send_to` succeeds across macOS/Linux/Windows.
pub fn target_addr_for_socket(socket: &UdpSocket, dst: SocketAddr) -> SocketAddr {
    match (socket.local_addr().ok(), dst) {
        (Some(SocketAddr::V6(_)), SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => dst,
    }
}

/// Sends a UDP datagram to `dst` transparently across IPv4-only and dual-stack IPv6 sockets.
pub async fn send_to_compat(
    socket: &UdpSocket,
    buf: &[u8],
    dst: SocketAddr,
) -> std::io::Result<usize> {
    let target = target_addr_for_socket(socket, dst);
    socket.send_to(buf, target).await
}

/// Receives a UDP datagram and normalizes any IPv4-mapped IPv6 peer address back to `SocketAddr::V4`.
pub async fn recv_from_compat(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    let (n, src) = socket.recv_from(buf).await?;
    Ok((n, normalize_socket_addr(src)))
}

fn apply_udp_tuning(sock: &socket2::Socket) -> Result<(), String> {
    let _ = sock
        .set_recv_buffer_size(4 * 1024 * 1024)
        .or_else(|_| sock.set_recv_buffer_size(1024 * 1024));
    let _ = sock
        .set_send_buffer_size(4 * 1024 * 1024)
        .or_else(|_| sock.set_send_buffer_size(1024 * 1024));
    sock.set_nonblocking(true)
        .map_err(|e| format!("set UDP nonblocking: {e}"))
}

#[cfg(target_os = "windows")]
fn disable_windows_udp_connreset(std_sock: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    unsafe extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const core::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut core::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
            lp_completion_routine: *const core::ffi::c_void,
        ) -> i32;
    }
    let mut enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    let raw = std_sock.as_raw_socket() as usize;
    unsafe {
        let _ = WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&raw mut enable).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &raw mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }
}

/// Binds a tuned dual-stack UDP socket (`[::]:port` with `IPV6_V6ONLY = false`) when `enable_ipv6`
/// is true, gracefully falling back to IPv4 `0.0.0.0:port` on hosts without dual-stack IPv6 support.
pub fn bind_dual_stack_udp_socket(enable_ipv6: bool, port: u16) -> Result<UdpSocket, String> {
    if enable_ipv6
        && let Ok(sock) = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        && sock.set_only_v6(false).is_ok()
        && apply_udp_tuning(&sock).is_ok()
        && sock
            .bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())
            .is_ok()
    {
        let std_sock: std::net::UdpSocket = sock.into();
        #[cfg(target_os = "windows")]
        disable_windows_udp_connreset(&std_sock);
        if let Ok(tokio_sock) = UdpSocket::from_std(std_sock) {
            return Ok(tokio_sock);
        }
    }

    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .map_err(|e| format!("create IPv4 UDP socket: {e}"))?;
    apply_udp_tuning(&sock)?;
    let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    sock.bind(&addr.into())
        .map_err(|e| format!("bind IPv4 UDP socket {addr}: {e}"))?;
    let std_sock: std::net::UdpSocket = sock.into();
    #[cfg(target_os = "windows")]
    disable_windows_udp_connreset(&std_sock);
    UdpSocket::from_std(std_sock).map_err(|e| format!("tokio UdpSocket::from_std: {e}"))
}

/// Unwraps a uniquely owned `Arc<UdpSocket>` into a `std::net::UdpSocket` so it can be handed off
/// directly to `QuicDualPlaneEndpoint::bind_host_with_socket` / `bind_client_with_socket` / `migrate_to_socket`.
pub fn try_into_std_udp_socket(socket: Arc<UdpSocket>) -> Result<std::net::UdpSocket, String> {
    let owned = Arc::try_unwrap(socket).map_err(|_| {
        "cannot unwrap UdpSocket for QUIC handoff while other Arc references exist".to_owned()
    })?;
    owned
        .into_std()
        .map_err(|e| format!("tokio UdpSocket::into_std failed: {e}"))
}

/// Returns `true` when this peer should activate Birthday-Paradox Hard-side 256-socket punching
/// (local NAT is `RandomSymmetric` while remote peer is `EndpointIndependent`).
pub fn should_activate_hard_side(my_mapping: NatMappingKind, peer_mapping: NatMappingKind) -> bool {
    my_mapping == NatMappingKind::RandomSymmetric
        && peer_mapping == NatMappingKind::EndpointIndependent
}

/// Returns `true` when this peer should activate Birthday-Paradox Easy-side high-port spray
/// (local NAT is `EndpointIndependent` while remote peer is `RandomSymmetric`).
pub fn should_activate_easy_spray(
    my_mapping: NatMappingKind,
    peer_mapping: NatMappingKind,
) -> bool {
    my_mapping == NatMappingKind::EndpointIndependent
        && peer_mapping == NatMappingKind::RandomSymmetric
}

/// Discovers a globally routable IPv6 address on local interfaces (for Stage-L1 direct IPv6).
pub fn gather_global_ipv6_candidate(local_port: u16) -> Option<SocketAddr> {
    let ifs = if_addrs::get_if_addrs().ok()?;
    for iface in ifs {
        if iface.is_loopback() {
            continue;
        }
        if let IpAddr::V6(v6) = iface.ip() {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            if !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_link_local
                && !is_ula
                && v6.to_ipv4_mapped().is_none()
            {
                return Some(SocketAddr::new(IpAddr::V6(v6), local_port));
            }
        }
    }
    None
}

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

/// Builds Stage L0–L3 ordered UDP targets (LAN, global IPv6, UPnP/PCP, public IPv4, linear step)
/// without Stage-L4 Birthday-Paradox random port spray. Ideal for the initial 800ms race window.
pub fn build_l0_to_l3_candidates(peer: &NatProfile, enable_ipv6: bool) -> Vec<SocketAddr> {
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |addr: SocketAddr| {
        if !enable_ipv6 && addr.is_ipv6() {
            return;
        }
        if seen.insert(addr) {
            ordered.push(addr);
        }
    };

    for &lan in &peer.lan_addrs {
        push_unique(lan);
    }
    if enable_ipv6 && let Some(v6) = peer.public_v6 {
        push_unique(v6);
    }
    if let Some(upnp) = peer.upnp_mapped_v4 {
        push_unique(upnp);
    }
    if let Some(pub_v4) = peer.public_v4 {
        push_unique(pub_v4);
        if let NatMappingKind::AddressDependentLinear { delta } = peer.mapping {
            let ip = pub_v4.ip();
            let center = i32::from(pub_v4.port()) + i32::from(delta);
            for offset in -4..=16 {
                let cand_port = center + offset;
                if (1024..=65535).contains(&cand_port) {
                    push_unique(SocketAddr::new(ip, cand_port as u16));
                }
            }
        }
    }
    ordered
}

/// Builds ordered UDP target candidates across Stages L0..L4 given a remote peer's `NatProfile`.
/// Only appends Stage-L4 random spray when `birthday_sample_count > 0` and `peer.mapping == RandomSymmetric`.
pub fn build_punch_candidates(
    peer: &NatProfile,
    birthday_sample_count: usize,
    seed: u64,
) -> Vec<SocketAddr> {
    build_punch_candidates_for_pair(
        NatMappingKind::EndpointIndependent,
        peer,
        birthday_sample_count,
        seed,
        true,
    )
}

/// Pair-aware Stage L0..L4 candidate builder: activates Stage-L4 Birthday-Paradox spray ONLY when
/// `should_activate_easy_spray(my_mapping, peer.mapping)` is true.
pub fn build_punch_candidates_for_pair(
    my_mapping: NatMappingKind,
    peer: &NatProfile,
    birthday_sample_count: usize,
    seed: u64,
    enable_ipv6: bool,
) -> Vec<SocketAddr> {
    let mut ordered = build_l0_to_l3_candidates(peer, enable_ipv6);
    let mut seen: HashSet<SocketAddr> = ordered.iter().copied().collect();
    if let Some(pub_v4) = peer.public_v4
        && should_activate_easy_spray(my_mapping, peer.mapping)
        && birthday_sample_count > 0
    {
        let ip: IpAddr = pub_v4.ip();
        let mut rng = StdRng::seed_from_u64(seed);
        for _ in 0..birthday_sample_count.min(8192) {
            let p = rng.gen_range(1024u16..=65535u16);
            let addr = SocketAddr::new(ip, p);
            if seen.insert(addr) {
                ordered.push(addr);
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

/// Lightweight token-bucket packet pacer keeping hole-punching sprays strictly within `max_pps`.
pub struct PunchTokenBucket {
    max_pps: f64,
    burst: f64,
    tokens: f64,
    last_refill: Instant,
}

impl PunchTokenBucket {
    pub fn new(max_pps: f64, burst: f64) -> Self {
        let rate = max_pps.max(1.0);
        let cap = burst.max(1.0);
        Self {
            max_pps: rate,
            burst: cap,
            tokens: cap,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.max_pps).min(self.burst);
        self.last_refill = now;
    }

    /// Consumes 1 packet token, sleeping just long enough when the bucket is empty.
    ///
    /// Time overslept is credited back: Windows timers fire 1–15.6ms late, and discarding that
    /// refill capped sprays at one packet per timer tick (~64 pkt/s instead of 120).
    pub async fn acquire_one(&mut self) {
        loop {
            self.refill();
            if self.tokens >= 1.0 {
                self.tokens -= 1.0;
                return;
            }
            let wait = Duration::from_secs_f64((1.0 - self.tokens) / self.max_pps);
            tokio::time::sleep(wait).await;
        }
    }
}

/// First re-send interval of priority (L0–L3) targets; doubles every round.
const PRIORITY_RESEND_START: Duration = Duration::from_millis(25);
/// Re-send interval cap for priority targets inside a foreground punch budget.
pub const PRIORITY_RESEND_MAX: Duration = Duration::from_millis(200);

/// Paced `Disco` punch sender running until `deadline`.
///
/// `priority` targets (LAN, IPv6, UPnP, public, linear step) are re-sent on a 25ms-doubling
/// schedule capped at `max_resend_interval`, so a peer that starts late or whose NAT drops the
/// first packets is still hit quickly. `spray` (Stage-L4 birthday ports) fills the gaps; after one
/// pass it continues on fresh random ports of the same hosts instead of repeating known misses.
pub async fn run_punch_sender(
    socket: Arc<UdpSocket>,
    packet: bytes::Bytes,
    priority: Vec<SocketAddr>,
    spray: Vec<SocketAddr>,
    max_pps: f64,
    max_resend_interval: Duration,
    deadline: Instant,
) {
    let mut pacer = PunchTokenBucket::new(max_pps, PUNCH_BURST_PACKETS);
    let mut interval = PRIORITY_RESEND_START;
    let mut next_priority = Instant::now();
    let mut spray_idx = 0usize;
    let mut rng = StdRng::from_entropy();
    while Instant::now() < deadline {
        if !priority.is_empty() && Instant::now() >= next_priority {
            for &cand in &priority {
                pacer.acquire_one().await;
                let _ = send_to_compat(&socket, &packet, cand).await;
            }
            next_priority = Instant::now() + interval;
            interval = (interval * 2).min(max_resend_interval.max(PRIORITY_RESEND_START));
        } else if !spray.is_empty() {
            let target = match spray.get(spray_idx) {
                Some(&addr) => addr,
                None => SocketAddr::new(
                    spray[spray_idx % spray.len()].ip(),
                    rng.gen_range(1024u16..=65535u16),
                ),
            };
            spray_idx += 1;
            pacer.acquire_one().await;
            let _ = send_to_compat(&socket, &packet, target).await;
        } else if priority.is_empty() {
            return;
        } else {
            tokio::time::sleep_until(next_priority.min(deadline).into()).await;
        }
    }
}

/// Executes simultaneous bidirectional `Disco` UDP hole punching with the default
/// `<= 120 pkt/s` token-bucket guardrail and returns the first verified `SocketAddr`.
pub async fn punch_udp_pair(
    socket: Arc<UdpSocket>,
    session_id: Uuid,
    my_device_id: String,
    candidates: Vec<SocketAddr>,
    timeout_budget: Duration,
) -> Result<SocketAddr, String> {
    punch_udp_pair_with_rate(
        socket,
        session_id,
        my_device_id,
        candidates,
        timeout_budget,
        MAX_PUNCH_PACKETS_PER_SEC,
    )
    .await
}

/// Same as [`punch_udp_pair`] with an explicit packet-per-second rate cap.
pub async fn punch_udp_pair_with_rate(
    socket: Arc<UdpSocket>,
    session_id: Uuid,
    my_device_id: String,
    candidates: Vec<SocketAddr>,
    timeout_budget: Duration,
    max_pps: f64,
) -> Result<SocketAddr, String> {
    punch_udp_pair_tiered(
        socket,
        session_id,
        my_device_id,
        candidates,
        Vec::new(),
        timeout_budget,
        max_pps,
    )
    .await
}

/// [`punch_udp_pair_with_rate`] with targets split into `priority` (L0–L3, re-sent on a backoff
/// schedule) and `spray` (Stage-L4 birthday ports, sent in the gaps). See [`run_punch_sender`].
pub async fn punch_udp_pair_tiered(
    socket: Arc<UdpSocket>,
    session_id: Uuid,
    my_device_id: String,
    priority: Vec<SocketAddr>,
    spray: Vec<SocketAddr>,
    timeout_budget: Duration,
    max_pps: f64,
) -> Result<SocketAddr, String> {
    let tx_id = [0x3Au8; 12];
    let ping = DiscoPacket::Ping {
        tx_id,
        session_id,
        sender_device_id: my_device_id,
        sent_at_us: 1_000,
    };
    let encoded_ping = encode_frame(&ping).map_err(|e| e.to_string())?;

    let probe_task = tokio::spawn(run_punch_sender(
        Arc::clone(&socket),
        encoded_ping,
        priority,
        spray,
        max_pps,
        PRIORITY_RESEND_MAX,
        Instant::now() + timeout_budget,
    ));

    let local_addr = socket.local_addr().ok().map(normalize_socket_addr);
    let mut buf = [0u8; 2048];
    let res = tokio::time::timeout(timeout_budget, async {
        loop {
            let (n, peer_addr) = match recv_from_compat(&socket, &mut buf).await {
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
                            let _ = send_to_compat(&socket, &bytes, peer_addr).await;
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
                            let _ = send_to_compat(&socket, &bytes, peer_addr).await;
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

/// Winning socket and verified remote endpoint produced by Stage-L4 Hard-side 256-socket punching.
/// Once other clones are dropped, `try_into_std_udp_socket(hit.socket)` hands this exact mapped
/// UDP socket straight to `QuicDualPlaneEndpoint::bind_host_with_socket` / `migrate_to_socket`.
pub struct HardSidePunchHit {
    pub socket: Arc<UdpSocket>,
    pub peer_addr: SocketAddr,
}

/// Binds `count` UDP sockets. These are the hard side of a symmetric NAT: each socket is one
/// unpredictable mapped port. Capped at 512 so a bad profile cannot exhaust the process.
pub async fn bind_hard_sockets(count: u32) -> Result<Vec<Arc<UdpSocket>>, String> {
    bind_hard_sockets_with_options(count, false).await
}

/// Binds `count` tuned UDP sockets (dual-stack when `enable_ipv6` is true), capped at 512.
pub async fn bind_hard_sockets_with_options(
    count: u32,
    enable_ipv6: bool,
) -> Result<Vec<Arc<UdpSocket>>, String> {
    let n = count.clamp(1, 512) as usize;
    let mut sockets = Vec::with_capacity(n);
    for _ in 0..n {
        let sock = bind_dual_stack_udp_socket(enable_ipv6, 0)
            .map_err(|e| format!("bind symmetric hard socket: {e}"))?;
        sockets.push(Arc::new(sock));
    }
    Ok(sockets)
}

/// Runs Stage-L4 Birthday-Paradox Hard-side punching across `count` ephemeral UDP sockets
/// (default `BIRTHDAY_HARD_SOCKETS = 256`), pacing outbound `DiscoPacket::Ping` announcements
/// to `easy_targets` at `<= MAX_PUNCH_PACKETS_PER_SEC` (120 pkt/s), and returns the exact
/// winning socket + verified remote peer address for immediate session or QUIC handoff.
pub async fn punch_hard_side_birthday(
    count: u32,
    enable_ipv6: bool,
    session_id: Uuid,
    device_id: String,
    easy_targets: Vec<SocketAddr>,
    timeout_budget: Duration,
) -> Result<HardSidePunchHit, String> {
    if easy_targets.is_empty() {
        return Err("no easy-side targets for hard-side birthday punch".to_owned());
    }
    let sockets = bind_hard_sockets_with_options(count, enable_ipv6).await?;
    punch_on_hard_sockets(
        sockets,
        session_id,
        device_id,
        easy_targets,
        timeout_budget,
        true,
        MAX_PUNCH_PACKETS_PER_SEC,
    )
    .await
}

/// Same as [`punch_hard_side_birthday`] on a caller-supplied hard socket pool (also used in tests).
pub async fn punch_on_hard_sockets(
    sockets: Vec<Arc<UdpSocket>>,
    session_id: Uuid,
    device_id: String,
    easy_targets: Vec<SocketAddr>,
    timeout_budget: Duration,
    announce: bool,
    max_pps: f64,
) -> Result<HardSidePunchHit, String> {
    if sockets.is_empty() {
        return Err("empty hard socket pool".to_owned());
    }
    let sender = if announce && !easy_targets.is_empty() {
        let encoded = encode_frame(&DiscoPacket::Ping {
            tx_id: [0x3A; 12],
            session_id,
            sender_device_id: device_id,
            sent_at_us: 1_000,
        })
        .map_err(|e| e.to_string())?;
        let socks_for_send = sockets.clone();
        Some(tokio::spawn(async move {
            let mut pacer = PunchTokenBucket::new(max_pps, PUNCH_BURST_PACKETS);
            for _round in 0..6 {
                for sock in &socks_for_send {
                    for &target in &easy_targets {
                        pacer.acquire_one().await;
                        let _ = send_to_compat(sock, &encoded, target).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }))
    } else {
        None
    };

    let res = tokio::time::timeout(timeout_budget, async {
        let mut futs: Vec<_> = sockets
            .into_iter()
            .map(|sock| Box::pin(recv_matching_disco_with_socket(sock, session_id)))
            .collect();
        while !futs.is_empty() {
            let (outcome, _idx, remaining) = select_all(futs).await;
            match outcome {
                Ok(hit) => return Ok(hit),
                Err(_) => futs = remaining,
            }
        }
        Err("all hard-side sockets failed".to_owned())
    })
    .await;

    if let Some(handle) = sender {
        handle.abort();
        let _ = handle.await;
    }

    match res {
        Ok(inner) => inner,
        Err(_) => Err("Hard-side Birthday-Paradox punching timed out".to_owned()),
    }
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
    recv_matching_disco_with_socket(sock, session_id)
        .await
        .map(|hit| hit.peer_addr)
}

async fn recv_matching_disco_with_socket(
    sock: Arc<UdpSocket>,
    session_id: Uuid,
) -> Result<HardSidePunchHit, String> {
    let mut buf = [0u8; 2048];
    loop {
        let (n, peer_addr) = match recv_from_compat(&sock, &mut buf).await {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e.to_string()),
        };
        if reply_disco(&sock, session_id, &buf[..n], peer_addr)
            .await
            .is_some()
        {
            return Ok(HardSidePunchHit {
                socket: sock,
                peer_addr,
            });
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
                let _ = send_to_compat(sock, &bytes, peer_addr).await;
            }
            Some(peer_addr)
        }
        DiscoPacket::Pong {
            tx_id,
            session_id: sid,
            sent_at_us,
            ..
        } if sid == session_id => {
            let echo = DiscoPacket::Pong {
                tx_id,
                session_id: sid,
                observed_sender_addr: peer_addr,
                sent_at_us,
            };
            if let Ok(bytes) = encode_frame(&echo) {
                let _ = send_to_compat(sock, &bytes, peer_addr).await;
            }
            Some(peer_addr)
        }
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
            let result = punch_udp_pair_with_rate(
                easy,
                sid,
                format!("easy-{trial}"),
                candidates,
                Duration::from_secs(3),
                4000.0,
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

    #[tokio::test]
    async fn dual_stack_socket_handles_ipv4_and_unmaps_addresses() {
        let dual = Arc::new(bind_dual_stack_udp_socket(true, 0).expect("dual-stack bind"));
        let v4_peer = Arc::new(bind_dual_stack_udp_socket(false, 0).expect("v4 bind"));
        let v4_port = v4_peer.local_addr().unwrap().port();
        let dual_port = dual.local_addr().unwrap().port();
        let v4_target: SocketAddr = format!("127.0.0.1:{v4_port}").parse().unwrap();
        let dual_target: SocketAddr = format!("127.0.0.1:{dual_port}").parse().unwrap();

        send_to_compat(&dual, b"ping-v4", v4_target).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, src_from_dual) = recv_from_compat(&v4_peer, &mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping-v4");
        assert!(src_from_dual.is_ipv4());

        send_to_compat(&v4_peer, b"pong-dual", dual_target)
            .await
            .unwrap();
        let (n2, src_from_v4) = recv_from_compat(&dual, &mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"pong-dual");
        assert!(
            src_from_v4.is_ipv4(),
            "IPv4-mapped IPv6 source must normalize to IPv4, got {src_from_v4}"
        );
        assert_eq!(src_from_v4.port(), v4_port);
    }

    #[tokio::test]
    async fn punch_udp_pair_enforces_120_pps_token_bucket_guardrail() {
        let sink = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sink_addr = sink.local_addr().unwrap();
        let sender = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sid = Uuid::new_v4();

        let counter_sock = Arc::clone(&sink);
        let counter = tokio::spawn(async move {
            let mut rx = 0usize;
            let mut buf = [0u8; 512];
            let deadline = Instant::now() + Duration::from_millis(550);
            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                match tokio::time::timeout(rem, counter_sock.recv_from(&mut buf)).await {
                    Ok(Ok(_)) => rx += 1,
                    _ => break,
                }
            }
            rx
        });

        let candidates = vec![sink_addr; 200];
        let _ = punch_udp_pair(
            sender,
            sid,
            "paced-sender".into(),
            candidates,
            Duration::from_millis(500),
        )
        .await;
        let received = counter.await.unwrap();
        // Over 500ms at 120 pkt/s + burst 16 -> theoretical max ~76 packets (allow jitter margin up to 90).
        assert!(
            received <= 90,
            "punch_udp_pair exceeded 120 pkt/s guardrail: sent {received} packets in 500ms"
        );
        assert!(
            received >= 20,
            "punch_udp_pair sent too few packets ({received}) in 500ms"
        );
    }

    #[tokio::test]
    async fn hard_side_256_socket_birthday_punch_hands_off_winning_socket_to_quic() {
        let easy_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let easy_addr = easy_sock.local_addr().unwrap();
        let sid = Uuid::new_v4();

        let hard_sockets = bind_hard_sockets(32).await.expect("bind hard sockets");
        let chosen_hard_port = hard_sockets[17].local_addr().unwrap().port();
        let chosen_hard_addr = SocketAddr::from(([127, 0, 0, 1], chosen_hard_port));
        let hard_task = tokio::spawn(punch_on_hard_sockets(
            hard_sockets,
            sid,
            "hard-sym".into(),
            vec![easy_addr],
            Duration::from_secs(2),
            false,
            MAX_PUNCH_PACKETS_PER_SEC,
        ));
        tokio::task::yield_now().await;

        let easy_hit = punch_udp_pair(
            Arc::clone(&easy_sock),
            sid,
            "easy-eim".into(),
            vec![chosen_hard_addr],
            Duration::from_secs(2),
        )
        .await
        .expect("easy punch hit");
        assert_eq!(easy_hit.port(), chosen_hard_addr.port());

        let hard_hit = hard_task
            .await
            .unwrap()
            .expect("hard side must return winning socket");
        assert_eq!(hard_hit.peer_addr.port(), easy_addr.port());
        assert_eq!(
            hard_hit.socket.local_addr().unwrap().port(),
            chosen_hard_addr.port()
        );

        // Seamlessly hand off the exact winning Hard UDP socket to `QuicDualPlaneEndpoint`!
        let winning_std =
            try_into_std_udp_socket(hard_hit.socket).expect("unwrap winning hard socket");
        let winning_port = winning_std.local_addr().unwrap().port();
        let quic_host =
            crate::quic_transport::QuicDualPlaneEndpoint::bind_host_with_socket(winning_std)
                .expect("QUIC host adopts winning hard socket");
        assert_eq!(quic_host.local_addr().unwrap().port(), winning_port);

        let quic_client = crate::quic_transport::QuicDualPlaneEndpoint::bind_client(
            "127.0.0.1:0".parse().unwrap(),
            Some(quic_host.cert_fingerprint()),
        )
        .expect("QUIC client");
        let host_accept = tokio::spawn(async move { quic_host.accept().await });
        let quic_target: SocketAddr = format!("127.0.0.1:{winning_port}").parse().unwrap();
        let client_conn = quic_client
            .connect(quic_target)
            .await
            .expect("QUIC connects over winning hard socket port");
        let host_conn = host_accept.await.unwrap().expect("QUIC accept");
        client_conn
            .send_rt_message(&omnidesk_proto::SessionMessage::SessionClose)
            .unwrap();
        let rx = host_conn.recv_rt_message().await.unwrap();
        assert!(matches!(rx, omnidesk_proto::SessionMessage::SessionClose));
    }
}
