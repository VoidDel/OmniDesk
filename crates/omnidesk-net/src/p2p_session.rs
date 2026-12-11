//! End-to-end Console NetMap discovery, signed Server signaling, 5-stage UDP hole punching
//! (with automatic Blind Relay fallback), and X25519 + ChaCha20-Poly1305 E2EE UDP peer session.

use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use omnidesk_crypto::{
    AeadSessionCipher, HostHandshake, client_complete_handshake,
    client_complete_handshake_with_identity, compute_auth_proof, derive_device_id,
    derive_password_verifier, generate_identity_keypair, generate_one_time_code,
    issue_host_certificate, sign_connect_intent, sign_register_pop,
};
use omnidesk_proto::{
    CodecFormat, ConnectionMode, DiscoPacket, DisplayInfoWire, HostCertificateWire, NatMappingKind,
    NatProfile, NodeLifecycle, NodeTelemetry, PEER_RELAY_MAGIC, SessionMessage, SignalEnvelope,
    SignedNetMap, SignedPeerRelayGrant, SignedRelayTicket, decode_blind_relay_packet, decode_frame,
    encode_blind_relay_packet, encode_frame,
};
use parking_lot::RwLock;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

mod lan_direct;
pub use lan_direct::{LAN_DIRECT_PORT, LanDirectListener, connect_lan_direct};

use crate::netmap::NetMapStore;
use crate::peer_relay::{BlindPeerRelayNode, punch_reverse_candidates};
use crate::port_map::{PortMapLeaseGuard, map_udp_port_with_renewal, try_map_udp_port};
use crate::punch::{
    BIRTHDAY_HARD_SOCKETS, HardSidePunchHit, MAX_PUNCH_PACKETS_PER_SEC, PRIORITY_RESEND_MAX,
    bind_dual_stack_udp_socket, build_l0_to_l3_candidates, build_punch_candidates_for_pair,
    classify_nat_mapping, gather_global_ipv6_candidate, gather_lan_candidates,
    normalize_socket_addr, probe_budget_for_mapping, punch_hard_side_birthday,
    punch_udp_pair_tiered, recv_from_compat, run_punch_sender, send_to_compat,
    should_activate_hard_side, try_into_std_udp_socket,
};
use crate::quic_transport::{
    OmniQuicSocket, QuicDualPlaneRuntime, QuicEphemeralCert, QuicPeerSession,
    is_rt_datagram_message,
};
use crate::scheduler::{
    ClientProbeSample, NodeScheduler, estimate_packet_pair_mbps, evaluate_node_cost,
};

/// Network feature flags and optional VIP ticket passed into NAT probing, dual-stack binding,
/// and 5-stage UDP hole punching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pNetworkOptions {
    pub enable_ipv6: bool,
    pub enable_upnp: bool,
    pub vip_relay_ticket: Option<SignedRelayTicket>,
}

impl Default for P2pNetworkOptions {
    fn default() -> Self {
        Self {
            enable_ipv6: true,
            enable_upnp: true,
            vip_relay_ticket: None,
        }
    }
}

/// Fast initial L0–L3 race budget in `ConnectionMode::Auto` before immediately launching relay
/// while continuing L3/L4 punching in the background for seamless `< 50ms` P2P switchback.
pub const AUTO_RACE_BUDGET: Duration = Duration::from_millis(800);
/// How long the background relay→direct upgrade keeps probing (the old 10-round loop ran ~1.5s for
/// cone peers and ~40s with a birthday spray).
const BACKGROUND_UPGRADE_DURATION: Duration = Duration::from_secs(40);
/// Background upgrade re-send cap for L0–L3 targets: cheap enough to run for the whole window.
const BACKGROUND_PRIORITY_RESEND_MAX: Duration = Duration::from_secs(1);
/// Grace window after switching from `BlindRelay` to `DirectUdp` during which stray in-flight
/// relay packets are still accepted so zero frames are dropped.
const RELAY_DRAIN_GRACE: Duration = Duration::from_millis(250);

/// Built-in default Console control-plane URL (clients embed only the Console domain;
/// Server topology is dynamically distributed via `SignedNetMap`).
pub const DEFAULT_CONSOLE_URL: &str = "https://omnidesk.omnikoi.com";
/// Standard User-Agent so Cloudflare/WAF never blocks native client HTTP requests.
pub const CLIENT_USER_AGENT: &str = concat!("OmniDesk-Client/", env!("CARGO_PKG_VERSION"));
/// Magic byte (`'E'`) for direct P2P AEAD-encrypted session datagrams on the shared UDP socket.
pub const DIRECT_E2EE_MAGIC: u8 = 0x45;
/// Safe per-datagram chunk payload size to avoid IPv4/IPv6 UDP fragmentation across the internet.
const MAX_UDP_CHUNK_PAYLOAD: usize = 1100;
/// `LocalWsUdpBridge` only hops across loopback UDP into one WebSocket binary frame.
/// MTU-sized chunks there multiply syscalls and overflow a small bridge socket.
const WS_BRIDGE_CHUNK_PAYLOAD: usize = 32 * 1024;

/// Binds a non-blocking UDP socket with enlarged OS socket buffers (4 MiB -> 1 MiB fallback)
/// so multi-chunk 1080p/4K video keyframes never overflow Windows' 64 KiB default `SO_RCVBUF`.
pub fn bind_tuned_udp_socket(bind_addr: &str) -> Result<UdpSocket, String> {
    let addr: SocketAddr = bind_addr
        .parse()
        .map_err(|e| format!("invalid UDP bind address '{bind_addr}': {e}"))?;
    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|e| format!("create UDP socket: {e}"))?;
    let _ = sock
        .set_recv_buffer_size(4 * 1024 * 1024)
        .or_else(|_| sock.set_recv_buffer_size(1024 * 1024));
    let _ = sock
        .set_send_buffer_size(4 * 1024 * 1024)
        .or_else(|_| sock.set_send_buffer_size(1024 * 1024));
    sock.set_nonblocking(true)
        .map_err(|e| format!("set UDP nonblocking: {e}"))?;
    sock.bind(&addr.into())
        .map_err(|e| format!("bind UDP socket {addr}: {e}"))?;
    let std_sock: std::net::UdpSocket = sock.into();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        // SIO_UDP_CONNRESET (IOC_IN | IOC_VENDOR | 12): prevent Winsock from turning
        // ICMP Port Unreachable responses to hole-punch probes into fatal WSAECONNRESET (10054)
        // errors on subsequent `recv_from` calls.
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
        // SAFETY: valid bound Winsock UDP socket handle with properly sized BOOL (u32) input buffer.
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
    UdpSocket::from_std(std_sock).map_err(|e| format!("tokio UdpSocket::from_std: {e}"))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())?;
        out.push(byte);
    }
    Ok(out)
}

/// Loads or generates a persistent Ed25519 identity keypair in `data_dir` so the device keeps a stable 9-digit ID.
pub fn load_or_generate_device_identity(
    data_dir: &Path,
) -> Result<(SigningKey, VerifyingKey, String), String> {
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let key_path = data_dir.join("device_ed25519");
    let stored = match crate::secret_store::read_secret(&key_path) {
        Ok(stored) => stored,
        Err(crate::secret_store::SecretError::Unreadable(err)) => {
            // The profile was copied from another PC or account: this key can never be used here.
            let aside = data_dir.join("device_ed25519.unreadable");
            fs::rename(&key_path, &aside).map_err(|e| e.to_string())?;
            tracing::error!(error = %err, kept_as = %aside.display(), "Device key belongs to another account; this device gets a new ID");
            None
        }
        Err(err) => return Err(err.to_string()),
    };
    if let Some(raw) = stored {
        let bytes = hex_decode(&String::from_utf8_lossy(&raw))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "expected 32-byte Ed25519 seed".to_owned())?;
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        let id = derive_device_id(vk.as_bytes());
        return Ok((sk, vk, id));
    }
    let (sk, vk) = generate_identity_keypair();
    crate::secret_store::write_secret(&key_path, hex_encode(&sk.to_bytes()).as_bytes())
        .map_err(|e| e.to_string())?;
    let id = derive_device_id(vk.as_bytes());
    Ok((sk, vk, id))
}

/// Loads or generates a persistent unattended access password in `data_dir/access_code`.
pub fn load_or_generate_access_code(data_dir: &Path) -> Result<String, String> {
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let code_path = data_dir.join("access_code");
    if code_path.exists() {
        let raw = fs::read_to_string(&code_path).map_err(|e| e.to_string())?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    let code = generate_one_time_code();
    fs::write(&code_path, format!("{code}\n")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&code_path, fs::Permissions::from_mode(0o600));
    }
    Ok(code)
}

/// A fixed access password as stored on the host: the Argon2id verifier and its salt, never the
/// password. The host sends this salt in `AuthChallenge`, so the controller derives the same
/// verifier and the wire format stays as it was.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedPassword {
    salt: [u8; 16],
    verifier: [u8; 32],
}

impl std::fmt::Debug for FixedPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FixedPassword(..)")
    }
}

impl FixedPassword {
    const FILE: &'static str = "fixed_password";
    /// Written by versions up to 0.3.0, with the password in the clear.
    const LEGACY_FILE: &'static str = "unattended_password";

    pub fn new(password: &str) -> Result<Self, String> {
        let password = password.trim();
        if password.is_empty() {
            return Err("empty password".to_owned());
        }
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let verifier = derive_password_verifier(password, &salt).map_err(|e| e.to_string())?;
        Ok(Self { salt, verifier })
    }

    /// Loads the stored password, converting a clear-text file from an older version.
    pub fn load(data_dir: &Path) -> Result<Option<Self>, String> {
        let legacy = data_dir.join(Self::LEGACY_FILE);
        if let Some(raw) = crate::secret_store::read_secret(&data_dir.join(Self::FILE))
            .map_err(|e| e.to_string())?
        {
            let _ = crate::secret_store::remove_secret(&legacy);
            return serde_json::from_slice(&raw)
                .map(Some)
                .map_err(|e| e.to_string());
        }
        match fs::read_to_string(&legacy) {
            Ok(text) if !text.trim().is_empty() => {
                let fixed = Self::new(&text)?;
                Self::save(data_dir, Some(&fixed))?;
                tracing::info!("Replaced the clear-text fixed password file with a verifier");
                Ok(Some(fixed))
            }
            _ => Ok(None),
        }
    }

    /// Stores (`Some`) or clears (`None`) the fixed password.
    pub fn save(data_dir: &Path, fixed: Option<&Self>) -> Result<(), String> {
        let path = data_dir.join(Self::FILE);
        match fixed {
            Some(fixed) => {
                let raw = serde_json::to_vec(fixed).map_err(|e| e.to_string())?;
                crate::secret_store::write_secret(&path, &raw)
            }
            None => crate::secret_store::remove_secret(&path),
        }
        .and_then(|()| crate::secret_store::remove_secret(&data_dir.join(Self::LEGACY_FILE)))
        .map_err(|e| e.to_string())
    }
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleUserInfo {
    pub id: String,
    pub customer_uid: String,
    pub username: String,
    pub group_hash_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginResponseBody {
    pub status: String,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub user: Option<ConsoleUserInfo>,
}

#[derive(Debug, Clone)]
pub struct ConsoleAuthSession {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub user: ConsoleUserInfo,
    pub group_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredSignalNode {
    pub node_id: String,
    pub addr: SocketAddr,
    pub stun_alt_port: u16,
    pub ws_port: u16,
    pub node_pubkey: [u8; 32],
}

impl DiscoveredSignalNode {
    pub fn stun_alt_addr(&self) -> Option<SocketAddr> {
        if self.stun_alt_port == 0 || self.stun_alt_port == self.addr.port() {
            None
        } else {
            Some(SocketAddr::new(self.addr.ip(), self.stun_alt_port))
        }
    }

    /// WebSocket session bridge URL (`ws://<ip>:<ws_port>/ws/session`) used as an automatic
    /// TCP fallback whenever direct UDP signaling/relay is blocked by a proxy or firewall.
    pub fn ws_session_url(&self) -> String {
        let port = if self.ws_port > 0 {
            self.ws_port
        } else {
            self.addr.port()
        };
        match self.addr.ip() {
            std::net::IpAddr::V4(v4) => format!("ws://{v4}:{port}/ws/session"),
            std::net::IpAddr::V6(v6) => format!("ws://[{v6}]:{port}/ws/session"),
        }
    }
}

/// Local loopback UDP <-> remote WebSocket (`/ws/session`) bridge so clients and hosts behind
/// UDP-blocking proxies (e.g. TCP-only TUN/Clash/Surge) or strict firewalls transparently
/// complete `RegisterPeer`, signaling, and zero-knowledge `0x52` E2EE blind-relay over TCP.
pub struct LocalWsUdpBridge {
    pub local_server_addr: SocketAddr,
    pub ws_url: String,
    task: tokio::task::JoinHandle<()>,
}

impl LocalWsUdpBridge {
    pub async fn connect(ws_url: String) -> Result<Arc<Self>, String> {
        let ws_stream = tokio::time::timeout(Duration::from_secs(5), async {
            let parsed = url::Url::parse(&ws_url)
                .map_err(|e| format!("WebSocket fallback bad url ({ws_url}): {e}"))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| format!("WebSocket fallback url has no host ({ws_url})"))?;
            let port = parsed
                .port_or_known_default()
                .ok_or_else(|| format!("WebSocket fallback url has no port ({ws_url})"))?;
            let stream = tokio::net::TcpStream::connect((host, port))
                .await
                .map_err(|e| format!("WebSocket fallback connect failed ({ws_url}): {e}"))?;
            // Mouse and keyboard frames are far below the MSS. Nagle plus delayed ACK
            // otherwise holds them for tens of milliseconds whenever video is idle.
            stream
                .set_nodelay(true)
                .map_err(|e| format!("WebSocket fallback TCP_NODELAY failed: {e}"))?;
            let (ws_stream, _) = tokio_tungstenite::client_async(&ws_url, stream)
                .await
                .map_err(|e| format!("WebSocket fallback handshake failed ({ws_url}): {e}"))?;
            Ok::<_, String>(ws_stream)
        })
        .await
        .map_err(|_| format!("WebSocket fallback timed out connecting to {ws_url}"))??;

        let bridge_udp = bind_tuned_udp_socket("127.0.0.1:0")?;
        let local_server_addr = bridge_udp
            .local_addr()
            .map_err(|e| format!("LocalWsUdpBridge local_addr failed: {e}"))?;

        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        let task = tokio::spawn(async move {
            let mut udp_buf = vec![0u8; 65_536];
            let mut client_addr: Option<SocketAddr> = None;
            let mut ping_tick = tokio::time::interval(Duration::from_secs(25));
            ping_tick.tick().await;
            loop {
                tokio::select! {
                    udp_res = bridge_udp.recv_from(&mut udp_buf) => {
                        match udp_res {
                            Ok((n, src)) if n > 0 => {
                                if let Some(bound) = client_addr {
                                    if src != bound {
                                        continue;
                                    }
                                } else {
                                    client_addr = Some(src);
                                }
                                if ws_tx
                                    .send(WsMessage::Binary(udp_buf[..n].to_vec().into()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                    ws_item = ws_rx.next() => {
                        match ws_item {
                            Some(Ok(WsMessage::Binary(bin))) => {
                                if let Some(dst) = client_addr {
                                    // Rewrite PeerRelayReady's outer relay_addr to our local bridge
                                    // socket so subsequent `0x52` blind-relay frames also traverse WS.
                                    let outbound = if let Ok((
                                        SignalEnvelope::PeerRelayReady {
                                            session_id,
                                            relay_addr: _,
                                            session_tag,
                                            grant,
                                        },
                                        _,
                                    )) = decode_frame::<SignalEnvelope>(&bin)
                                    {
                                        encode_frame(&SignalEnvelope::PeerRelayReady {
                                            session_id,
                                            relay_addr: local_server_addr,
                                            session_tag,
                                            grant,
                                        })
                                        .map(|b| b.to_vec())
                                        .unwrap_or_else(|_| bin.to_vec())
                                    } else {
                                        bin.to_vec()
                                    };
                                    let _ = bridge_udp.send_to(&outbound, dst).await;
                                }
                            }
                            Some(Ok(WsMessage::Ping(p))) => {
                                let _ = ws_tx.send(WsMessage::Pong(p)).await;
                            }
                            Some(Ok(WsMessage::Pong(_))) | Some(Ok(WsMessage::Text(_))) => {}
                            _ => break,
                        }
                    }
                    _ = ping_tick.tick() => {
                        if ws_tx.send(WsMessage::Ping(Vec::new().into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            local_server_addr,
            ws_url,
            task,
        }))
    }

    pub fn is_alive(&self) -> bool {
        !self.task.is_finished()
    }
}

impl Drop for LocalWsUdpBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Returns `true` when the OS routes traffic toward `peer` through a local Fake-IP / TUN proxy
/// virtual adapter in `198.18.0.0/15` (such as Mihomo / Clash / Surge / Sing-box TUN `198.18.0.1`).
///
/// Raw UDP over user-space TUN UDP-Associate proxies passes tiny 64-byte STUN probes yet chokes
/// under multi-port hole-punching bursts and drops multi-fragment keyframes, so signaling and
/// relay to TUN-routed endpoints should prefer lossless TCP WebSocket (`/ws/session`).
pub fn is_routed_via_tun_proxy(peer: SocketAddr) -> bool {
    if peer.ip().is_loopback() {
        return false;
    }
    match crate::dual_plane::local_ip_facing_peer(peer) {
        Some(std::net::IpAddr::V4(v4)) => {
            let oct = v4.octets();
            oct[0] == 198 && (oct[1] & 0xFE) == 18
        }
        _ => false,
    }
}

/// LAN, loopback, link-local, CGNAT/overlay (`100.64.0.0/10`, Tailscale) or IPv6 ULA address.
pub fn is_lan_peer(addr: SocketAddr) -> bool {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xFE00) == 0xFC00 || (seg0 & 0xFFC0) == 0xFE80
        }
    }
}

fn filter_direct_punch_candidates(candidates: Vec<SocketAddr>) -> Vec<SocketAddr> {
    candidates
        .into_iter()
        .filter(|&cand| {
            let ip = cand.ip();
            // A WebSocket `/ws/session` registration is observed as 127.0.0.1 on the
            // server. Punching that address hits the *local* machine, not the peer.
            !ip.is_loopback() && !ip.is_unspecified() && !is_routed_via_tun_proxy(cand)
        })
        .collect()
}

/// Both ends must use this for the fast L0–L3 race window (`AUTO_RACE_BUDGET = 800ms`).
/// If no direct hit lands within 800ms, `Auto` immediately opens relay so video starts fast,
/// while background L3/L4 punching continues and upgrades back to `DirectUdp` in `< 50ms`.
fn auto_punch_budget(peer: &NatProfile) -> Duration {
    let routable = |addr: SocketAddr| {
        let ip = addr.ip();
        !ip.is_loopback() && !ip.is_unspecified()
    };
    let has_target = peer.public_v4.is_some_and(routable)
        || peer.public_v6.is_some_and(routable)
        || peer.upnp_mapped_v4.is_some_and(routable)
        || peer.lan_addrs.iter().any(|addr| routable(*addr));
    if has_target {
        AUTO_RACE_BUDGET
    } else {
        Duration::from_millis(400)
    }
}

fn direct_l0_to_l3_candidates(peer: &NatProfile, enable_ipv6: bool) -> Vec<SocketAddr> {
    filter_direct_punch_candidates(build_l0_to_l3_candidates(peer, enable_ipv6))
}

/// Direct punch targets split into `(priority, spray)`: Stage L0–L3 addresses that get re-sent on a
/// backoff schedule, and Stage-L4 birthday ports (non-empty only for EIM → random symmetric).
fn direct_candidates_for_pair(
    my_mapping: NatMappingKind,
    peer: &NatProfile,
    enable_ipv6: bool,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let mut seed_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut seed_bytes);
    let l0_to_l3 = build_l0_to_l3_candidates(peer, enable_ipv6);
    // `build_punch_candidates_for_pair` emits the L0–L3 list first, then the deduplicated spray.
    let spray = build_punch_candidates_for_pair(
        my_mapping,
        peer,
        probe_budget_for_mapping(peer.mapping),
        u64::from_le_bytes(seed_bytes),
        enable_ipv6,
    )
    .split_off(l0_to_l3.len());
    (
        filter_direct_punch_candidates(l0_to_l3),
        filter_direct_punch_candidates(spray),
    )
}

/// Outcome of a successful direct UDP hole punch, carrying the winning socket (which may be a
/// freshly hit Hard-side Birthday-Paradox socket ready for immediate session or QUIC handoff).
struct DirectPunchOutcome {
    socket: Arc<UdpSocket>,
    peer_addr: SocketAddr,
}

/// Runs Stage L0–L4 hole punching for `(my_mapping, peer)`:
/// - When `allow_l4_birthday && should_activate_hard_side(my_mapping, peer.mapping)`:
///   races L0–L3 on the primary socket concurrently against Hard-side 256-socket Birthday Paradox,
///   returning the exact winning Hard socket when hit.
/// - Otherwise paces candidates with `punch_udp_pair` (`<= 120 pkt/s` token-bucket guardrail).
#[allow(clippy::too_many_arguments)]
async fn punch_direct_for_pair(
    socket: Arc<UdpSocket>,
    session_id: Uuid,
    device_id: String,
    my_mapping: NatMappingKind,
    peer: &NatProfile,
    budget: Duration,
    allow_l4_birthday: bool,
    options: P2pNetworkOptions,
) -> Result<DirectPunchOutcome, String> {
    let (priority, spray) = if allow_l4_birthday {
        direct_candidates_for_pair(my_mapping, peer, options.enable_ipv6)
    } else {
        (
            direct_l0_to_l3_candidates(peer, options.enable_ipv6),
            Vec::new(),
        )
    };
    if priority.is_empty() && spray.is_empty() {
        return Err("no direct punch candidates".to_owned());
    }

    if allow_l4_birthday && should_activate_hard_side(my_mapping, peer.mapping) {
        let easy_targets = priority.clone();
        let main_sock = Arc::clone(&socket);
        let main_dev = device_id.clone();
        let hard_fut = punch_hard_side_birthday(
            BIRTHDAY_HARD_SOCKETS,
            options.enable_ipv6,
            session_id,
            device_id,
            easy_targets,
            budget,
        );
        tokio::pin!(hard_fut);
        tokio::select! {
            main_res = punch_udp_pair_tiered(
                main_sock,
                session_id,
                main_dev,
                priority,
                spray,
                budget,
                MAX_PUNCH_PACKETS_PER_SEC,
            ) => {
                match main_res {
                    Ok(peer_addr) => Ok(DirectPunchOutcome { socket, peer_addr }),
                    Err(_) => {
                        let hit = hard_fut.await?;
                        Ok(DirectPunchOutcome {
                            socket: hit.socket,
                            peer_addr: hit.peer_addr,
                        })
                    }
                }
            }
            hard_res = &mut hard_fut => {
                let hit = hard_res?;
                Ok(DirectPunchOutcome {
                    socket: hit.socket,
                    peer_addr: hit.peer_addr,
                })
            }
        }
    } else {
        let peer_addr = punch_udp_pair_tiered(
            Arc::clone(&socket),
            session_id,
            device_id,
            priority,
            spray,
            budget,
            MAX_PUNCH_PACKETS_PER_SEC,
        )
        .await?;
        Ok(DirectPunchOutcome { socket, peer_addr })
    }
}

/// Probes one signal node via 5-packet UDP micro-burst (3 RTT/loss echoes + 2x1200B back-to-back
/// packet-pair dispersion probe for `estimate_packet_pair_mbps`), falling back to WebSocket
/// `/ws/session` echo when UDP is blocked or routed via a local TUN proxy.
async fn probe_single_signal_node(
    addr: SocketAddr,
    ws_port_hint: u16,
) -> (ClientProbeSample, Option<NodeTelemetry>) {
    let tun_routed = is_routed_via_tun_proxy(addr);
    let Ok(sock) = bind_dual_stack_udp_socket(true, 0) else {
        return (ClientProbeSample::default(), None);
    };
    let mut rtts = Vec::with_capacity(3);
    let mut live_telemetry: Option<NodeTelemetry> = None;
    if !tun_routed {
        for _ in 0..3 {
            if let Some((_, rtt, tel)) =
                probe_stun_echo_with_telemetry(&sock, addr, Duration::from_millis(320)).await
            {
                rtts.push(rtt);
                live_telemetry = Some(tel);
            }
        }
    }
    if !rtts.is_empty() {
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        let jitter = if rtts.len() >= 2 {
            let mut sum_diff = 0.0;
            for w in rtts.windows(2) {
                sum_diff += (w[1] - w[0]).abs();
            }
            sum_diff / ((rtts.len() - 1) as f64)
        } else {
            1.0
        };
        let loss = (3 - rtts.len()) as f64 / 3.0;
        let est_mbps = probe_packet_pair_downlink_mbps(&sock, addr).await;
        return (
            ClientProbeSample {
                rtt_ewma_ms: avg,
                jitter_ewma_ms: jitter,
                loss_ratio: loss,
                estimated_downlink_mbps: est_mbps,
            },
            live_telemetry,
        );
    }
    // WebSocket `/ws/session` echo fallback (UDP blocked by firewall or local TUN proxy). Measures
    // real end-to-end application RTT so TUN SYN-ACK spoofing (`<1ms` fake TCP connect) never
    // misroutes domestic users to distant overseas nodes.
    let ws_port = if ws_port_hint > 0 {
        ws_port_hint
    } else {
        addr.port()
    };
    let ws_url = match addr.ip() {
        std::net::IpAddr::V4(v4) => format!("ws://{v4}:{ws_port}/ws/session"),
        std::net::IpAddr::V6(v6) => format!("ws://[{v6}]:{ws_port}/ws/session"),
    };
    if let Ok(Ok(bridge)) = tokio::time::timeout(
        Duration::from_millis(1500),
        LocalWsUdpBridge::connect(ws_url),
    )
    .await
        && let Some((_, ws_rtt, tel)) = probe_stun_echo_with_telemetry(
            &sock,
            bridge.local_server_addr,
            Duration::from_millis(900),
        )
        .await
    {
        // Prefer direct physical nodes over TUN-proxied ones; WebSocket/TCP is lossless.
        let penalty_ms = if tun_routed { 20.0 } else { 8.0 };
        (
            ClientProbeSample {
                rtt_ewma_ms: ws_rtt + penalty_ms,
                jitter_ewma_ms: 2.0,
                loss_ratio: 0.0,
                estimated_downlink_mbps: 80.0,
            },
            Some(tel),
        )
    } else {
        (
            ClientProbeSample {
                rtt_ewma_ms: 999.0,
                jitter_ewma_ms: 50.0,
                loss_ratio: 1.0,
                estimated_downlink_mbps: 1.0,
            },
            None,
        )
    }
}

async fn probe_packet_pair_downlink_mbps(socket: &UdpSocket, server_addr: SocketAddr) -> f64 {
    let mut tx_id = [0u8; 12];
    OsRng.fill_bytes(&mut tx_id);
    let sent_at_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64);
    for seq in [0u8, 1u8] {
        let probe = SignalEnvelope::StunPacketPairProbe {
            tx_id,
            seq,
            sent_at_us,
            padding: vec![0xA5; 1140],
        };
        let Ok(wire) = encode_frame(&probe) else {
            return 100.0;
        };
        if send_to_compat(socket, &wire, server_addr).await.is_err() {
            return 100.0;
        }
    }
    let normalized_server = normalize_socket_addr(server_addr);
    let deadline = Instant::now() + Duration::from_millis(300);
    let mut buf = [0u8; 2048];
    let mut recv_times: [Option<(u64, Instant)>; 2] = [None, None];
    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        let Ok(Ok((n, src))) = tokio::time::timeout(rem, recv_from_compat(socket, &mut buf)).await
        else {
            break;
        };
        if src != normalized_server {
            continue;
        }
        if let Ok((
            SignalEnvelope::StunPacketPairReply {
                tx_id: rx_id,
                seq,
                server_recv_us,
                ..
            },
            _,
        )) = decode_frame::<SignalEnvelope>(&buf[..n])
            && rx_id == tx_id
            && let Some(slot) = recv_times.get_mut(seq as usize)
        {
            *slot = Some((server_recv_us, Instant::now()));
            if recv_times[0].is_some() && recv_times[1].is_some() {
                break;
            }
        }
    }
    match (recv_times[0], recv_times[1]) {
        (Some((srv0, cli0)), Some((srv1, cli1))) => {
            let srv_disp = srv1.saturating_sub(srv0);
            let cli_disp = cli1.saturating_duration_since(cli0).as_micros() as u64;
            let disp_us = if srv_disp > 0 { srv_disp } else { cli_disp };
            estimate_packet_pair_mbps(1200, disp_us)
        }
        _ => 100.0,
    }
}

/// Sends a single `SignalEnvelope::StunEchoRequest` and returns `(observed_public_addr, rtt_ms, telemetry)`.
pub async fn probe_stun_echo_with_telemetry(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    timeout: Duration,
) -> Option<(SocketAddr, f64, NodeTelemetry)> {
    let mut tx_id = [0u8; 12];
    OsRng.fill_bytes(&mut tx_id);
    let sent_at_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64);
    let req = SignalEnvelope::StunEchoRequest { tx_id, sent_at_us };
    let wire = encode_frame(&req).ok()?;
    let started = Instant::now();
    send_to_compat(socket, &wire, server_addr).await.ok()?;

    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + timeout;
    let normalized_server = normalize_socket_addr(server_addr);
    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        let Ok(Ok((n, src))) = tokio::time::timeout(rem, recv_from_compat(socket, &mut buf)).await
        else {
            break;
        };
        if src != normalized_server {
            continue;
        }
        if let Ok((
            SignalEnvelope::StunEchoResponse {
                tx_id: rx_tx_id,
                observed_addr,
                telemetry,
                ..
            },
            _,
        )) = decode_frame::<SignalEnvelope>(&buf[..n])
            && rx_tx_id == tx_id
        {
            let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
            return Some((normalize_socket_addr(observed_addr), rtt_ms, telemetry));
        }
    }
    None
}

/// Sends a single `SignalEnvelope::StunEchoRequest` and returns `(observed_public_addr, rtt_ms)`.
pub async fn probe_stun_echo(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    timeout: Duration,
) -> Option<(SocketAddr, f64)> {
    let (addr, rtt, _) = probe_stun_echo_with_telemetry(socket, server_addr, timeout).await?;
    Some((addr, rtt))
}

/// L3 topology self-bootstrap from any reachable signaling node (`SignalEnvelope::NetMapSyncRequest`)
/// when `RegisterAck.netmap_revision` indicates the local topology cache is stale.
pub async fn sync_netmap_from_signal_node(
    signal_addr: SocketAddr,
    current_revision: u64,
    root_vk: Option<&VerifyingKey>,
) -> Result<Option<SignedNetMap>, String> {
    let sock = bind_dual_stack_udp_socket(true, 0)?;
    let req = encode_frame(&SignalEnvelope::NetMapSyncRequest { current_revision })
        .map_err(|e| e.to_string())?;
    send_to_compat(&sock, &req, signal_addr)
        .await
        .map_err(|e| e.to_string())?;

    let normalized_server = normalize_socket_addr(signal_addr);
    let mut buf = vec![0u8; 65_535];
    let deadline = Instant::now() + Duration::from_millis(1500);
    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        let Ok(Ok((n, src))) = tokio::time::timeout(rem, recv_from_compat(&sock, &mut buf)).await
        else {
            break;
        };
        if src != normalized_server {
            continue;
        }
        if let Ok((SignalEnvelope::NetMapPush { netmap }, _)) =
            decode_frame::<SignalEnvelope>(&buf[..n])
        {
            if let Some(vk) = root_vk {
                let store = NetMapStore::new(*vk);
                store
                    .apply_update(netmap.clone(), now_unix())
                    .map_err(|e| format!("L3 NetMap verification failed: {e}"))?;
            }
            return Ok(Some(netmap));
        }
    }
    Ok(None)
}

/// Runs RFC 5780 3-endpoint UDP STUN probing (primary port, server alt port, and optional
/// secondary signal node) plus optional Stage-L1 global IPv6 and UPnP/PCP/NAT-PMP mapping.
pub async fn probe_nat_profile_with_options(
    socket: &UdpSocket,
    primary_addr: SocketAddr,
    primary_alt_addr: Option<SocketAddr>,
    secondary_node_addr: Option<SocketAddr>,
    local_port: u16,
    options: P2pNetworkOptions,
    pre_mapped_upnp: Option<SocketAddr>,
) -> (NatProfile, Option<f64>) {
    let lan_addrs: Vec<SocketAddr> = gather_lan_candidates(local_port)
        .into_iter()
        .filter(|a| options.enable_ipv6 || a.is_ipv4())
        .collect();
    let local_v6 = if options.enable_ipv6 {
        gather_global_ipv6_candidate(local_port)
    } else {
        None
    };

    let upnp_fut = async {
        if let Some(existing) = pre_mapped_upnp {
            Some(existing)
        } else if options.enable_upnp {
            try_map_udp_port(local_port, 3600, Duration::from_millis(450))
                .await
                .map(|lease| lease.external_addr)
        } else {
            None
        }
    };

    let stun_fut = async {
        let (obs1, rtt1) =
            probe_stun_echo(socket, primary_addr, Duration::from_millis(600)).await?;
        let alt = primary_alt_addr.filter(|&a| a != primary_addr);
        let third = secondary_node_addr.filter(|&a| a != primary_addr && Some(a) != alt);

        // Probe alt and third endpoints sequentially on the shared UDP socket so concurrent
        // `recv_from` tasks never steal each other's StunEchoResponse datagrams.
        let obs2 = match alt {
            Some(a2) => probe_stun_echo(socket, a2, Duration::from_millis(450))
                .await
                .map(|(a, _)| a),
            None => None,
        };
        let obs3 = match third {
            Some(a3) => probe_stun_echo(socket, a3, Duration::from_millis(450))
                .await
                .map(|(a, _)| a),
            None => None,
        };
        Some((obs1, obs2, obs3, rtt1))
    };

    let (stun_res, upnp_mapped_v4) = tokio::join!(stun_fut, upnp_fut);
    let Some((obs1, obs2, obs3, rtt1)) = stun_res else {
        return (
            NatProfile {
                mapping: NatMappingKind::Unknown,
                public_v4: None,
                public_v6: local_v6,
                upnp_mapped_v4,
                lan_addrs,
            },
            None,
        );
    };

    // Strict RFC 5780 classification: only classify as EIM/Linear/RandomSymmetric when at least
    // 2 distinct STUN endpoints responded; single-port observations stay `Unknown` instead of
    // falsely assuming `EndpointIndependent`.
    let mapping = match (obs2, obs3) {
        (Some(a2), Some(a3)) => classify_nat_mapping(obs1, a2, Some(a3)),
        (Some(a2), None) => classify_nat_mapping(obs1, a2, None),
        (None, Some(a3)) => classify_nat_mapping(obs1, a3, None),
        (None, None) => NatMappingKind::Unknown,
    };

    (
        NatProfile {
            mapping,
            public_v4: obs1.is_ipv4().then_some(obs1),
            public_v6: obs1.is_ipv6().then_some(obs1).or(local_v6),
            upnp_mapped_v4,
            lan_addrs,
        },
        Some(rtt1),
    )
}

/// Runs RFC 5780 multi-endpoint UDP STUN probing (backwards-compatible wrapper).
pub async fn probe_nat_profile(
    socket: &UdpSocket,
    primary_addr: SocketAddr,
    alt_addr: Option<SocketAddr>,
    local_port: u16,
) -> (NatProfile, Option<f64>) {
    probe_nat_profile_with_options(
        socket,
        primary_addr,
        alt_addr,
        None,
        local_port,
        P2pNetworkOptions {
            enable_ipv6: true,
            enable_upnp: false,
            vip_relay_ticket: None,
        },
        None,
    )
    .await
}

/// HTTP client talking to `OmniDesk-Console` for authentication, `SignedNetMap` discovery, and telemetry.
#[derive(Debug, Clone)]
pub struct ConsoleNetClient {
    base_url: String,
    http: reqwest::Client,
}

impl ConsoleNetClient {
    pub fn new(console_url: impl Into<String>) -> Result<Self, String> {
        let base_url = console_url.into().trim_end_matches('/').to_owned();
        let http = reqwest::Client::builder()
            .user_agent(CLIENT_USER_AGENT)
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { base_url, http })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn login(
        &self,
        identifier: &str,
        password: &str,
        device_name: &str,
    ) -> Result<ConsoleAuthSession, String> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/login", self.base_url))
            .json(&serde_json::json!({
                "identifier": identifier,
                "password": password,
                "clientKind": "desktop_client",
                "deviceName": device_name,
            }))
            .send()
            .await
            .map_err(|e| format!("console login request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("console login rejected ({status}): {text}"));
        }
        let body: LoginResponseBody = resp
            .json()
            .await
            .map_err(|e| format!("invalid login response: {e}"))?;
        if body.status != "authenticated" {
            return Err(format!(
                "console login requires additional step: {}",
                body.status
            ));
        }
        let access_token = body
            .access_token
            .ok_or_else(|| "missing accessToken in login response".to_owned())?;
        let user = body
            .user
            .ok_or_else(|| "missing user in login response".to_owned())?;
        let group_hash = hex_decode(&user.group_hash_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        Ok(ConsoleAuthSession {
            access_token,
            refresh_token: body.refresh_token,
            user,
            group_hash,
        })
    }

    pub async fn refresh_session(&self, refresh_token: &str) -> Result<ConsoleAuthSession, String> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/refresh", self.base_url))
            .json(&serde_json::json!({ "refreshToken": refresh_token }))
            .send()
            .await
            .map_err(|e| format!("console refresh request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("console refresh HTTP {}", resp.status()));
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RefreshBody {
            access_token: String,
            refresh_token: Option<String>,
            user: ConsoleUserInfo,
        }
        let body: RefreshBody = resp
            .json()
            .await
            .map_err(|e| format!("invalid refresh response: {e}"))?;
        let group_hash = hex_decode(&body.user.group_hash_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        Ok(ConsoleAuthSession {
            access_token: body.access_token,
            refresh_token: body.refresh_token,
            user: body.user,
            group_hash,
        })
    }

    /// Fetches Console's Ed25519 root public key on first connect and TOFU-pins it to
    /// `<data_dir>/console_root_vk.bin` so every `SignedNetMap` is cryptographically verified.
    pub async fn fetch_or_pin_root_vk(&self, data_dir: &Path) -> Option<VerifyingKey> {
        let pin_path = data_dir.join("console_root_vk.bin");
        if let Ok(raw) = fs::read(&pin_path)
            && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
            && let Ok(vk) = VerifyingKey::from_bytes(&arr)
        {
            return Some(vk);
        }
        let resp = self
            .http
            .get(format!("{}/api/v1/auth/bootstrap-status", self.base_url))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: serde_json::Value = resp.json().await.ok()?;
        let hex_str = val.get("rootPubkeyHex").and_then(|v| v.as_str())?;
        let bytes = hex_decode(hex_str).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        let vk = VerifyingKey::from_bytes(&arr).ok()?;
        if let Some(parent) = pin_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&pin_path, arr);
        Some(vk)
    }

    /// Loads an L3 offline cached `SignedNetMap` from `netmap.cache.bin` (verifying Ed25519
    /// signature when `root_vk` is supplied).
    pub fn load_cached_netmap(
        cache_path: &Path,
        root_vk: Option<&VerifyingKey>,
    ) -> Option<SignedNetMap> {
        let now = now_unix();
        if let Some(vk) = root_vk {
            let store = NetMapStore::new(*vk);
            if store.load_cache(cache_path, now).is_ok() {
                return store.current();
            }
            return None;
        }
        let raw = fs::read(cache_path).ok()?;
        let signed: SignedNetMap = bincode::deserialize(&raw).ok()?;
        if signed.payload.expires_at_unix > 0 && now > signed.payload.expires_at_unix {
            return None;
        }
        Some(signed)
    }

    pub async fn register_device(
        &self,
        access_token: &str,
        payload: &serde_json::Value,
    ) -> Result<(), String> {
        let resp = self
            .http
            .post(format!("{}/api/v1/devices/register", self.base_url))
            .bearer_auth(access_token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("register device failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("register device HTTP {status}: {text}"));
        }
        Ok(())
    }

    /// Sends a 30s device telemetry heartbeat and returns Console's `sameAccountOnly` directive.
    pub async fn send_device_heartbeat(
        &self,
        access_token: &str,
        payload: &serde_json::Value,
    ) -> Result<Option<bool>, String> {
        let resp = self
            .http
            .post(format!("{}/api/v1/devices/heartbeat", self.base_url))
            .bearer_auth(access_token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("device heartbeat failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("device heartbeat HTTP {}", resp.status()));
        }
        let val: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        Ok(val.get("sameAccountOnly").and_then(|v| v.as_bool()))
    }

    pub async fn report_session_event(
        &self,
        access_token: &str,
        target_device_id: &str,
        event_kind: &str,
        transport_mode: Option<&str>,
        summary: &str,
    ) -> Result<(), String> {
        let resp = self
            .http
            .post(format!("{}/api/v1/sessions/report", self.base_url))
            .bearer_auth(access_token)
            .json(&serde_json::json!({
                "targetDeviceId": target_device_id,
                "eventKind": event_kind,
                "transportMode": transport_mode,
                "summary": summary,
            }))
            .send()
            .await
            .map_err(|e| format!("session audit report failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("session audit report HTTP {}", resp.status()));
        }
        Ok(())
    }

    pub async fn request_device_pair(
        &self,
        device_id: &str,
        identity_pubkey_hex: &str,
        hostname: &str,
        platform: &str,
        arch: &str,
        device_proof: &str,
    ) -> Result<String, String> {
        let resp = self
            .http
            .post(format!("{}/api/v1/devices/pair/request", self.base_url))
            .json(&serde_json::json!({
                "deviceId": device_id,
                "identityPubkeyHex": identity_pubkey_hex,
                "hostname": hostname,
                "platform": platform,
                "arch": arch,
                "clientVersion": env!("CARGO_PKG_VERSION"),
                "deviceProof": device_proof,
            }))
            .send()
            .await
            .map_err(|e| format!("pair request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("pair request HTTP {status}: {text}"));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid pair response: {e}"))?;
        val.get("code")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing code in pair response".to_owned())
    }

    pub async fn poll_device_pair(&self, pair_code: &str) -> Result<Option<String>, String> {
        let resp = self
            .http
            .get(format!(
                "{}/api/v1/devices/pair/poll/{}",
                self.base_url, pair_code
            ))
            .send()
            .await
            .map_err(|e| format!("pair poll failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("pair poll HTTP {}", resp.status()));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid pair poll json: {e}"))?;
        if val.get("approved").and_then(|v| v.as_bool()) == Some(true) {
            return Ok(val
                .get("groupHashHex")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned));
        }
        Ok(None)
    }

    pub async fn fetch_account_netmap(&self, access_token: &str) -> Result<SignedNetMap, String> {
        let resp = self
            .http
            .get(format!("{}/api/v1/account/netmap", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| format!("fetch account netmap failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("fetch account netmap HTTP {}", resp.status()));
        }
        resp.json::<SignedNetMap>()
            .await
            .map_err(|e| format!("decode SignedNetMap failed: {e}"))
    }

    /// Conditional L2 account NetMap fetch with `ETag` / `If-None-Match` and `?rev=` (`304 Not Modified` -> `Ok(None)`).
    pub async fn fetch_account_netmap_conditional(
        &self,
        access_token: &str,
        cached_rev: u64,
    ) -> Result<Option<SignedNetMap>, String> {
        let mut req = self
            .http
            .get(format!(
                "{}/api/v1/account/netmap?rev={cached_rev}",
                self.base_url
            ))
            .bearer_auth(access_token);
        if cached_rev > 0 {
            req = req.header(
                reqwest::header::IF_NONE_MATCH,
                format!("\"rev-{cached_rev}\""),
            );
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("fetch account netmap conditional failed: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(format!("fetch account netmap HTTP {}", resp.status()));
        }
        resp.json::<SignedNetMap>()
            .await
            .map(Some)
            .map_err(|e| format!("decode SignedNetMap failed: {e}"))
    }

    pub async fn fetch_public_netmap(&self) -> Result<SignedNetMap, String> {
        let resp = self
            .http
            .get(format!("{}/api/v1/netmap", self.base_url))
            .send()
            .await
            .map_err(|e| format!("fetch public netmap failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("fetch public netmap HTTP {}", resp.status()));
        }
        resp.json::<SignedNetMap>()
            .await
            .map_err(|e| format!("decode public SignedNetMap failed: {e}"))
    }

    /// Conditional L2 public NetMap fetch with `ETag` / `If-None-Match` and `?rev=` (`304 Not Modified` -> `Ok(None)`).
    pub async fn fetch_public_netmap_conditional(
        &self,
        cached_rev: u64,
    ) -> Result<Option<SignedNetMap>, String> {
        let mut req = self
            .http
            .get(format!("{}/api/v1/netmap?rev={cached_rev}", self.base_url));
        if cached_rev > 0 {
            req = req.header(
                reqwest::header::IF_NONE_MATCH,
                format!("\"rev-{cached_rev}\""),
            );
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("fetch public netmap conditional failed: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(format!("fetch public netmap HTTP {}", resp.status()));
        }
        resp.json::<SignedNetMap>()
            .await
            .map(Some)
            .map_err(|e| format!("decode public SignedNetMap failed: {e}"))
    }

    /// Requests a short-lived Ed25519-signed VIP relay ticket (`POST /api/v1/relay/ticket`).
    pub async fn request_vip_relay_ticket(
        &self,
        access_token: &str,
    ) -> Result<SignedRelayTicket, String> {
        let resp = self
            .http
            .post(format!("{}/api/v1/relay/ticket", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| format!("request VIP relay ticket failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("request VIP relay ticket HTTP {status}: {text}"));
        }
        resp.json::<SignedRelayTicket>()
            .await
            .map_err(|e| format!("decode SignedRelayTicket failed: {e}"))
    }

    pub fn select_online_node(netmap: &SignedNetMap) -> Result<DiscoveredSignalNode, String> {
        let default_probe = ClientProbeSample::default();
        let node = netmap
            .payload
            .signal_nodes
            .iter()
            .filter(|n| {
                n.status == NodeLifecycle::Online
                    && (!n.ipv4_addrs.is_empty() || !n.ipv6_addrs.is_empty())
            })
            .min_by(|a, b| {
                evaluate_node_cost(a, &default_probe)
                    .total_cmp(&evaluate_node_cost(b, &default_probe))
            })
            .or_else(|| {
                netmap
                    .payload
                    .signal_nodes
                    .iter()
                    .find(|n| !n.ipv4_addrs.is_empty() || !n.ipv6_addrs.is_empty())
            })
            .ok_or_else(|| "SignedNetMap contains no reachable signal nodes".to_owned())?;
        let addr = node
            .ipv4_addrs
            .first()
            .or_else(|| node.ipv6_addrs.first())
            .copied()
            .ok_or_else(|| "selected node has no socket address".to_owned())?;
        Ok(DiscoveredSignalNode {
            node_id: node.node_id.clone(),
            addr,
            stun_alt_port: node.stun_alt_port,
            ws_port: node.ws_port,
            node_pubkey: node.node_pubkey,
        })
    }

    /// Verifies (when `root_vk` is supplied) and caches a `SignedNetMap`, actively probes reachable
    /// nodes via UDP STUN echo (with TCP fallback), and uses `NodeScheduler` to pick the optimal
    /// `(home_node, backup_node, probe_samples)`.
    pub async fn probe_and_select_nodes(
        netmap: &SignedNetMap,
        root_vk: Option<&VerifyingKey>,
        cache_path: Option<&Path>,
        scheduler: &mut NodeScheduler,
    ) -> Result<
        (
            DiscoveredSignalNode,
            Option<DiscoveredSignalNode>,
            HashMap<String, ClientProbeSample>,
        ),
        String,
    > {
        let now = now_unix();
        if netmap.payload.expires_at_unix > 0 && now > netmap.payload.expires_at_unix {
            return Err("SignedNetMap has expired".to_owned());
        }
        if let Some(vk) = root_vk {
            let store = NetMapStore::new(*vk);
            if let Some(cp) = cache_path {
                let _ = store.load_cache(cp, now);
            }
            store
                .apply_update(netmap.clone(), now)
                .map_err(|e| format!("SignedNetMap verification failed: {e}"))?;
            if let Some(cp) = cache_path {
                let _ = store.save_cache(cp);
            }
        } else if let Some(cp) = cache_path
            && let Ok(bytes) = bincode::serialize(netmap)
        {
            if let Some(parent) = cp.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(cp, bytes);
        }

        // Probe every signal node concurrently (5-pkt burst + live server telemetry overlay).
        let probe_futs = netmap.payload.signal_nodes.iter().filter_map(|n| {
            let addr = n
                .ipv4_addrs
                .first()
                .or_else(|| n.ipv6_addrs.first())
                .copied()?;
            let node_id = n.node_id.clone();
            let ws_port = n.ws_port;
            Some(async move { (node_id, probe_single_signal_node(addr, ws_port).await) })
        });
        let results: Vec<(String, (ClientProbeSample, Option<NodeTelemetry>))> =
            futures_util::future::join_all(probe_futs).await;
        let mut probes: HashMap<String, ClientProbeSample> = HashMap::with_capacity(results.len());
        let mut live_telemetry_map: HashMap<String, NodeTelemetry> =
            HashMap::with_capacity(results.len());
        for (node_id, (sample, tel_opt)) in results {
            probes.insert(node_id.clone(), sample);
            if let Some(tel) = tel_opt {
                live_telemetry_map.insert(node_id, tel);
            }
        }
        let nodes_with_live_tel: Vec<omnidesk_proto::SignalNodeInfo> = netmap
            .payload
            .signal_nodes
            .iter()
            .cloned()
            .map(|mut n| {
                if let Some(tel) = live_telemetry_map.get(&n.node_id) {
                    n.telemetry = tel.clone();
                }
                n
            })
            .collect();

        let to_discovered = |node_id: &str| -> Option<DiscoveredSignalNode> {
            let n = netmap
                .payload
                .signal_nodes
                .iter()
                .find(|s| s.node_id == node_id)?;
            let addr = n
                .ipv4_addrs
                .first()
                .or_else(|| n.ipv6_addrs.first())
                .copied()?;
            Some(DiscoveredSignalNode {
                node_id: n.node_id.clone(),
                addr,
                stun_alt_port: n.stun_alt_port,
                ws_port: n.ws_port,
                node_pubkey: n.node_pubkey,
            })
        };

        if let Some(sel) = scheduler.select(&nodes_with_live_tel, &probes)
            && let Some(home) = to_discovered(&sel.home_node_id)
        {
            let backup = sel.backup_node_id.as_deref().and_then(to_discovered);
            return Ok((home, backup, probes));
        }

        let fallback = Self::select_online_node(netmap)?;
        Ok((fallback, None, probes))
    }

    /// Orders all reachable signal nodes from `SignedNetMap` for outgoing `ConnectIntent` attempts:
    /// 1. `preferred_node_id` (e.g. `targetDevice.connectedNodeId` from Console presence), if reachable;
    /// 2. `primary` (`NodeScheduler` home node);
    /// 3. `backup` (`NodeScheduler` backup node);
    /// 4. Any remaining non-offline nodes in `SignedNetMap` ordered by ascending probed RTT.
    pub fn rank_candidate_nodes(
        netmap: &SignedNetMap,
        primary: &DiscoveredSignalNode,
        backup: Option<&DiscoveredSignalNode>,
        probes: &HashMap<String, ClientProbeSample>,
        preferred_node_id: Option<&str>,
    ) -> Vec<DiscoveredSignalNode> {
        let to_discovered = |node_id: &str| -> Option<DiscoveredSignalNode> {
            let n = netmap
                .payload
                .signal_nodes
                .iter()
                .find(|s| s.node_id == node_id && s.status != NodeLifecycle::Offline)?;
            let addr = n
                .ipv4_addrs
                .first()
                .or_else(|| n.ipv6_addrs.first())
                .copied()?;
            Some(DiscoveredSignalNode {
                node_id: n.node_id.clone(),
                addr,
                stun_alt_port: n.stun_alt_port,
                ws_port: n.ws_port,
                node_pubkey: n.node_pubkey,
            })
        };

        let mut out: Vec<DiscoveredSignalNode> = Vec::new();
        let mut push_unique = |cand: DiscoveredSignalNode| {
            if !out.iter().any(|x| x.node_id == cand.node_id) {
                out.push(cand);
            }
        };

        if let Some(pref_id) = preferred_node_id.map(str::trim).filter(|s| !s.is_empty())
            && let Some(pref_node) = to_discovered(pref_id)
            && probes
                .get(pref_id)
                .is_none_or(|p| p.rtt_ewma_ms < 990.0 || p.loss_ratio < 1.0)
        {
            push_unique(pref_node);
        }

        push_unique(primary.clone());
        if let Some(b) = backup {
            push_unique(b.clone());
        }

        let mut extras: Vec<(f64, DiscoveredSignalNode)> = netmap
            .payload
            .signal_nodes
            .iter()
            .filter(|n| n.status != NodeLifecycle::Offline)
            .filter_map(|n| {
                let d = to_discovered(&n.node_id)?;
                let rtt = probes.get(&n.node_id).map_or(500.0, |p| p.rtt_ewma_ms);
                Some((rtt, d))
            })
            .collect();
        extras.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (_, d) in extras {
            push_unique(d);
        }
        out
    }

    /// Selects up to `max_nodes` healthy signal nodes (`rtt_ewma_ms < 900 ms`) so an unattended
    /// host can stay registered simultaneously across multi-region signal servers (eliminating
    /// cross-node `PEER_OFFLINE` even when older single-node controllers connect).
    pub fn healthy_host_nodes(
        netmap: &SignedNetMap,
        primary: &DiscoveredSignalNode,
        backup: Option<&DiscoveredSignalNode>,
        probes: &HashMap<String, ClientProbeSample>,
        max_nodes: usize,
    ) -> Vec<DiscoveredSignalNode> {
        let ranked = Self::rank_candidate_nodes(netmap, primary, backup, probes, None);
        let mut healthy: Vec<DiscoveredSignalNode> = ranked
            .into_iter()
            .filter(|n| {
                n.node_id == primary.node_id
                    || probes
                        .get(&n.node_id)
                        .is_some_and(|p| p.rtt_ewma_ms < 900.0 && p.loss_ratio < 1.0)
            })
            .take(max_nodes.max(1))
            .collect();
        if healthy.is_empty() {
            healthy.push(primary.clone());
        }
        healthy
    }
}

/// How a session reaches its peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionLinkSummary {
    /// `lan` (direct to a LAN / overlay address), `direct` (direct over the Internet), `relay`
    /// (through the relay server); the desktop app adds `rdp` and `loopback`.
    pub kind: String,
    /// `QUIC`, `UDP`, `TCP`, or `QUIC/TCP` (QUIC carried over the relay's WebSocket).
    pub transport: String,
    /// The peer's address on direct paths, the relay server's on relayed ones.
    pub endpoint: Option<String>,
}

/// Active transport path for an established E2EE UDP peer session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P2pTransportPath {
    DirectUdp(SocketAddr),
    BlindRelay {
        relay_addr: SocketAddr,
        session_tag: [u8; 16],
        /// `max_kbps` of the relay's grant, both directions together. The server puts its whole
        /// capacity here when it relays without a ticket, so a very large value is no promise.
        granted_kbps: Option<u32>,
    },
}

impl P2pTransportPath {
    /// The path described by a `PeerRelayReady`.
    fn granted_relay(
        relay_addr: SocketAddr,
        session_tag: [u8; 16],
        grant: &SignedPeerRelayGrant,
    ) -> Self {
        Self::BlindRelay {
            relay_addr: normalize_socket_addr(relay_addr),
            session_tag,
            granted_kbps: Some(grant.payload.max_kbps),
        }
    }
}

/// Parameters for background L3/L4 direct UDP upgrade after an `Auto` 800ms race falls back to relay.
#[derive(Debug, Clone)]
pub struct DirectUpgradeConfig {
    pub server_addr: SocketAddr,
    pub my_nat_mapping: NatMappingKind,
    pub peer_profile: NatProfile,
    pub options: P2pNetworkOptions,
    pub relay_session_tag: [u8; 16],
}

/// Live end-to-end encrypted (`X25519 + ChaCha20-Poly1305`) UDP peer session
/// with transparent MTU-safe chunking, reassembly, and `< 50ms` seamless BlindRelay -> DirectUdp upgrade.
pub struct EncryptedUdpPeerSession {
    pub session_id: Uuid,
    pub local_device_id: String,
    pub peer_device_id: String,
    pub path: P2pTransportPath,
    pub handshake_rtt_ms: u64,
    pub transcript_hash: [u8; 32],
    pub bulk_channel_token: [u8; 16],
    socket: Arc<UdpSocket>,
    cipher: AeadSessionCipher,
    bulk_cipher: Option<AeadSessionCipher>,
    next_msg_id: u32,
    reassembly: FragmentReassemblyMap,
    sent_cache: SentChunkRing,
    pending_kx_reply: Option<SessionMessage>,
    _ws_bridge: Option<Arc<LocalWsUdpBridge>>,
    _port_map_guard: Option<PortMapLeaseGuard>,
    upgrade_ping_task: Option<tokio::task::JoinHandle<()>>,
    hard_upgrade_rx: Option<tokio::sync::oneshot::Receiver<HardSidePunchHit>>,
    relay_release_ctx: Option<(SocketAddr, [u8; 16])>,
    draining_relay: Option<(Arc<UdpSocket>, [u8; 16], Instant)>,
    upgraded_to_direct: bool,
    last_upgrade_duration_ms: Option<u64>,
    pending_direct_upgrade: Option<DirectUpgradeConfig>,
    quic: Option<QuicDualPlaneRuntime>,
}

impl Drop for EncryptedUdpPeerSession {
    fn drop(&mut self) {
        if let Some(task) = self.upgrade_ping_task.take() {
            task.abort();
        }
    }
}

type FragmentReassemblyMap = HashMap<u32, FragmentEntry>;

/// One message being reassembled: data chunks, optional XOR parity chunks, and selective NACK tracking.
struct FragmentEntry {
    got: u16,
    slots: Vec<Option<Vec<u8>>>,
    parity: Vec<Option<Vec<u8>>>,
    highest_wire_idx: usize,
    last_rx_at: Instant,
    last_nack_at: Option<Instant>,
    nack_rounds: u8,
}

impl FragmentEntry {
    fn new(total_chunks: usize, groups: usize) -> Self {
        Self {
            got: 0,
            slots: vec![None; total_chunks],
            parity: vec![None; groups],
            highest_wire_idx: 0,
            last_rx_at: Instant::now(),
            last_nack_at: None,
            nack_rounds: 0,
        }
    }
}

struct SentCacheEntry {
    msg_id: u32,
    total_chunks: u16,
    byte_len: usize,
    chunks: Vec<Vec<u8>>,
}

/// Bounded ring of recently sent multi-chunk UDP messages so selective NACKs (`chunk_idx = 0xFFFF`)
/// retransmit only missing chunks instead of dropping an entire 100–400 chunk keyframe.
#[derive(Default)]
struct SentChunkRing {
    entries: std::collections::VecDeque<SentCacheEntry>,
    total_bytes: usize,
    retransmitted_chunks: u64,
}

impl SentChunkRing {
    fn record(&mut self, msg_id: u32, total_chunks: u16, chunks: &[&[u8]], byte_len: usize) {
        while self.entries.len() >= SENT_CACHE_MAX_MSGS
            || (self.total_bytes + byte_len > SENT_CACHE_MAX_BYTES && !self.entries.is_empty())
        {
            if let Some(old) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.byte_len);
            }
        }
        self.total_bytes += byte_len;
        self.entries.push_back(SentCacheEntry {
            msg_id,
            total_chunks,
            byte_len,
            chunks: chunks.iter().map(|c| c.to_vec()).collect(),
        });
    }

    fn find(&self, msg_id: u32) -> Option<&SentCacheEntry> {
        self.entries.iter().rev().find(|e| e.msg_id == msg_id)
    }
}

/// Sentinel `chunk_idx` (`0xFFFF`) encoding a selective NACK inside an E2EE frame (`total_chunks >= 2`).
/// Backwards-compatible: v0.2.0 and v0.2.1 peers treat `chunk_idx >= total_chunks + groups` as an
/// out-of-range parity index and silently `continue` without error.
const NACK_CHUNK_IDX: u16 = u16::MAX;
const SENT_CACHE_MAX_MSGS: usize = 16;
const SENT_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024;
const NACK_MIN_INTERVAL: Duration = Duration::from_millis(18);
const NACK_TAIL_STALL: Duration = Duration::from_millis(20);
const NACK_REORDER_WINDOW: usize = 4;
const NACK_MAX_ROUNDS_PER_MSG: u8 = 3;
const NACK_MAX_INDICES_PER_PKT: usize = 64;

/// Data chunks per XOR parity chunk (~10% redundancy).
const FEC_GROUP_SIZE: usize = 10;
/// Messages with fewer chunks are sent without parity.
const FEC_MIN_CHUNKS: usize = 4;
/// Token-bucket pacing for multi-chunk frames (chunks per millisecond, burst size).
const PACE_DIRECT_CHUNKS_PER_MS: f64 = 40.0;
const PACE_RELAY_CHUNKS_PER_MS: f64 = 16.0;
const PACE_BURST_CHUNKS: f64 = 16.0;
/// Shortest pacing sleep worth taking: timers round up to at least 1 ms (15.6 ms on Windows
/// without [`crate::enable_high_resolution_timer`]), so shorter debts are carried by the bucket
/// and paid in one sleep instead of a tick per chunk.
const PACE_MIN_SLEEP_MS: f64 = 1.0;

fn fec_group_count(total_chunks: usize) -> usize {
    if total_chunks < FEC_MIN_CHUNKS {
        0
    } else {
        total_chunks.div_ceil(FEC_GROUP_SIZE)
    }
}

/// Builds one XOR parity chunk per interleaved group (data chunk `i` belongs to group `i % G`),
/// so a burst of consecutive losses lands in different groups. Each parity payload is
/// `[framed_len: u32 BE][xor of the group's chunks zero-padded to max_chunk]`.
fn fec_build_parity(chunks: &[&[u8]], framed_len: usize, max_chunk: usize) -> Vec<Vec<u8>> {
    let groups = fec_group_count(chunks.len());
    if groups == 0 {
        return Vec::new();
    }
    let mut template = Vec::with_capacity(4 + max_chunk);
    template.extend_from_slice(&(framed_len as u32).to_be_bytes());
    template.resize(4 + max_chunk, 0);
    let mut out = vec![template; groups];
    for (i, chunk) in chunks.iter().enumerate() {
        let par = &mut out[i % groups][4..];
        for (dst, src) in par.iter_mut().zip(chunk.iter()) {
            *dst ^= *src;
        }
    }
    out
}

/// Rebuilds the single missing data chunk of `group` from its parity, if exactly one is missing.
/// Returns the recovered chunk index. AEAD already authenticated every input, so the XOR result
/// is trustworthy.
fn fec_try_recover(
    slots: &mut [Option<Vec<u8>>],
    parity: &[Option<Vec<u8>>],
    group: usize,
) -> Option<usize> {
    let total = slots.len();
    let groups = parity.len();
    if groups == 0 || group >= groups {
        return None;
    }
    let par = parity[group].as_ref()?;
    if par.len() < 5 {
        return None;
    }
    let framed_len = u32::from_be_bytes([par[0], par[1], par[2], par[3]]) as usize;
    let max_chunk = par.len() - 4;
    let mut missing = None;
    for i in (group..total).step_by(groups) {
        if slots[i].is_none() {
            if missing.is_some() {
                return None;
            }
            missing = Some(i);
        }
    }
    let lost = missing?;
    let mut buf = par[4..].to_vec();
    for i in (group..total).step_by(groups) {
        if i == lost {
            continue;
        }
        let chunk = slots[i].as_ref()?;
        for (dst, src) in buf.iter_mut().zip(chunk.iter()) {
            *dst ^= *src;
        }
    }
    let len = if lost == total - 1 {
        framed_len.checked_sub((total - 1) * max_chunk)?
    } else {
        max_chunk
    };
    if len > max_chunk {
        return None;
    }
    buf.truncate(len);
    slots[lost] = Some(buf);
    Some(lost)
}

impl EncryptedUdpPeerSession {
    /// Host and client on `127.0.0.1` after the real X25519 + ChaCha20-Poly1305 handshake.
    /// Used by the M1 loopback gate; the sockets are the same type the live session sends on.
    pub async fn establish_loopback_pair() -> Result<(Self, Self), String> {
        let (root_sk, root_vk) = generate_identity_keypair();
        let (host_sk, host_vk) = generate_identity_keypair();
        let (client_sk, _client_vk) = generate_identity_keypair();
        let host_id = derive_device_id(host_vk.as_bytes());
        let client_id = derive_device_id(_client_vk.as_bytes());
        let cert = issue_host_certificate(&root_sk, &host_id, host_vk.to_bytes(), 1_750_000_000);
        let (responder, hello) = HostHandshake::begin(&host_sk, cert, None);
        let (client_keys, kx_reply) =
            client_complete_handshake(&root_vk, &host_id, &client_sk, &hello, None)
                .map_err(|e| e.to_string())?;
        let (host_keys, verified_client) =
            responder.finish(&kx_reply).map_err(|e| e.to_string())?;
        let peer_id = if verified_client.is_empty() {
            client_id
        } else {
            verified_client
        };

        let host_sock = Arc::new(bind_tuned_udp_socket("127.0.0.1:0")?);
        let client_sock = Arc::new(bind_tuned_udp_socket("127.0.0.1:0")?);
        let host_addr = host_sock.local_addr().map_err(|e| e.to_string())?;
        let client_addr = client_sock.local_addr().map_err(|e| e.to_string())?;
        let session_id = Uuid::new_v4();

        let host = Self {
            session_id,
            local_device_id: host_id.clone(),
            peer_device_id: peer_id.clone(),
            path: P2pTransportPath::DirectUdp(client_addr),
            handshake_rtt_ms: 0,
            transcript_hash: host_keys.transcript_hash,
            bulk_channel_token: host_keys.bulk_channel_token,
            socket: host_sock,
            cipher: AeadSessionCipher::new(&host_keys.tx_rt_key, &host_keys.rx_rt_key),
            bulk_cipher: Some(AeadSessionCipher::new(
                &host_keys.tx_bulk_key,
                &host_keys.rx_bulk_key,
            )),
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: None,
        };
        let client = Self {
            session_id,
            local_device_id: peer_id,
            peer_device_id: host_id,
            path: P2pTransportPath::DirectUdp(host_addr),
            handshake_rtt_ms: 0,
            transcript_hash: client_keys.transcript_hash,
            bulk_channel_token: client_keys.bulk_channel_token,
            socket: client_sock,
            cipher: AeadSessionCipher::new(&client_keys.tx_rt_key, &client_keys.rx_rt_key),
            bulk_cipher: Some(AeadSessionCipher::new(
                &client_keys.tx_bulk_key,
                &client_keys.rx_bulk_key,
            )),
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: None,
        };
        Ok((host, client))
    }

    /// Establishes a full native `quinn` QUIC TLS 1.3 Dual-Plane loopback pair (`OmniQuicSocket`
    /// + pinned BLAKE3 `SignedHello.dtls_fingerprint` + BBR + 0-RTT + RT Datagrams + Bulk Bi-Streams).
    pub async fn establish_quic_loopback_pair() -> Result<(Self, Self), String> {
        let (root_sk, root_vk) = generate_identity_keypair();
        let (host_sk, host_vk) = generate_identity_keypair();
        let (client_sk, client_vk) = generate_identity_keypair();
        let host_id = derive_device_id(host_vk.as_bytes());
        let client_id = derive_device_id(client_vk.as_bytes());
        let quic_cert = QuicEphemeralCert::generate()?;
        let fp = quic_cert.fingerprint();

        let cert = issue_host_certificate(&root_sk, &host_id, host_vk.to_bytes(), 1_750_000_000);
        let (responder, hello) = HostHandshake::begin(&host_sk, cert, Some(fp));
        let (client_keys, kx_reply) =
            client_complete_handshake(&root_vk, &host_id, &client_sk, &hello, Some(fp))
                .map_err(|e| e.to_string())?;
        let (host_keys, verified_client) =
            responder.finish(&kx_reply).map_err(|e| e.to_string())?;
        let peer_id = if verified_client.is_empty() {
            client_id
        } else {
            verified_client
        };

        let host_sock = Arc::new(bind_dual_stack_udp_socket(true, 0)?);
        let client_sock = Arc::new(bind_dual_stack_udp_socket(true, 0)?);
        let host_addr = SocketAddr::from((
            [127, 0, 0, 1],
            host_sock.local_addr().map_err(|e| e.to_string())?.port(),
        ));
        let client_addr = SocketAddr::from((
            [127, 0, 0, 1],
            client_sock.local_addr().map_err(|e| e.to_string())?.port(),
        ));
        let session_id = Uuid::new_v4();

        let host_omni = OmniQuicSocket::new(
            Arc::clone(&host_sock),
            P2pTransportPath::DirectUdp(client_addr),
        );
        let client_omni = OmniQuicSocket::new(
            Arc::clone(&client_sock),
            P2pTransportPath::DirectUdp(host_addr),
        );
        let (host_quic, client_quic) = tokio::try_join!(
            QuicDualPlaneRuntime::establish_host(host_omni, &quic_cert, Duration::from_secs(5)),
            QuicDualPlaneRuntime::establish_client(client_omni, fp, Duration::from_secs(5)),
        )?;

        let host = Self {
            session_id,
            local_device_id: host_id.clone(),
            peer_device_id: peer_id.clone(),
            path: P2pTransportPath::DirectUdp(client_addr),
            handshake_rtt_ms: 0,
            transcript_hash: host_keys.transcript_hash,
            bulk_channel_token: host_keys.bulk_channel_token,
            socket: host_sock,
            cipher: AeadSessionCipher::new(&host_keys.tx_rt_key, &host_keys.rx_rt_key),
            bulk_cipher: Some(AeadSessionCipher::new(
                &host_keys.tx_bulk_key,
                &host_keys.rx_bulk_key,
            )),
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: Some(host_quic),
        };
        let client = Self {
            session_id,
            local_device_id: peer_id,
            peer_device_id: host_id,
            path: P2pTransportPath::DirectUdp(host_addr),
            handshake_rtt_ms: 0,
            transcript_hash: client_keys.transcript_hash,
            bulk_channel_token: client_keys.bulk_channel_token,
            socket: client_sock,
            cipher: AeadSessionCipher::new(&client_keys.tx_rt_key, &client_keys.rx_rt_key),
            bulk_cipher: Some(AeadSessionCipher::new(
                &client_keys.tx_bulk_key,
                &client_keys.rx_bulk_key,
            )),
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: Some(client_quic),
        };
        Ok((host, client))
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_established_quic(
        session_id: Uuid,
        local_device_id: String,
        peer_device_id: String,
        socket: Arc<UdpSocket>,
        path: P2pTransportPath,
        cipher: AeadSessionCipher,
        handshake_rtt_ms: u64,
        quic: QuicDualPlaneRuntime,
    ) -> Self {
        Self {
            session_id,
            local_device_id,
            peer_device_id,
            path,
            handshake_rtt_ms,
            transcript_hash: [0u8; 32],
            bulk_channel_token: [0u8; 16],
            socket,
            cipher,
            bulk_cipher: None,
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: Some(quic),
        }
    }

    /// Returns `true` when this session is running on native `quinn` QUIC Dual-Plane transport.
    pub fn is_quic(&self) -> bool {
        self.quic.is_some()
    }

    /// Returns native QUIC smoothed RTT in milliseconds when QUIC transport is active.
    pub fn quic_rtt_ms(&self) -> Option<f64> {
        self.quic
            .as_ref()
            .map(|q| q.peer.rtt().as_secs_f64() * 1000.0)
    }

    /// Returns a lock-free cloneable [`QuicPeerSession`] handle for concurrent multi-stream Bulk-Plane
    /// transfers or zero-lock RT datagram dispatch.
    pub fn quic_peer(&self) -> Option<QuicPeerSession> {
        self.quic.as_ref().map(|q| q.peer.clone())
    }

    /// Why the peer connection is gone (closed by the peer, heartbeat timeout), or `None` while it
    /// is alive. Only QUIC sessions can tell; others report `None`.
    pub fn closed_reason(&self) -> Option<String> {
        self.quic
            .as_ref()
            .and_then(|q| q.peer.close_reason_detail())
    }

    /// Opens an independent flow-controlled QUIC bidirectional stream (Bulk-Plane) if QUIC is active.
    pub async fn open_quic_bulk_stream(
        &self,
    ) -> Option<Result<(quinn::SendStream, quinn::RecvStream), String>> {
        match self.quic.as_ref() {
            Some(q) => Some(q.open_bulk_stream().await),
            None => None,
        }
    }

    /// Accepts an incoming independent QUIC bidirectional stream (Bulk-Plane) if QUIC is active.
    pub async fn accept_quic_bulk_stream(
        &self,
    ) -> Option<Result<(quinn::SendStream, quinn::RecvStream), String>> {
        match self.quic.as_ref() {
            Some(q) => Some(q.accept_bulk_stream().await),
            None => None,
        }
    }

    /// Performs zero-drop QUIC network roaming onto a fresh OS UDP socket (e.g., Wi-Fi -> 5G)
    /// using `rebind_abstract` while keeping the active QUIC session alive.
    pub fn migrate_quic_network_socket(&mut self, enable_ipv6: bool) -> Result<SocketAddr, String> {
        let Some(ref mut quic) = self.quic else {
            return Err("session is not running over QUIC".to_owned());
        };
        let new_udp = Arc::new(bind_dual_stack_udp_socket(enable_ipv6, 0)?);
        let bound = new_udp.local_addr().map_err(|e| e.to_string())?;
        let new_omni = OmniQuicSocket::new(Arc::clone(&new_udp), self.path.clone());
        quic.endpoint.migrate_abstract_socket(new_omni.clone())?;
        quic.omni_socket = new_omni;
        self.socket = new_udp;
        Ok(bound)
    }

    /// Attaches an optional `LocalWsUdpBridge` so the TCP/WS tunnel stays alive for the session's lifetime.
    pub fn attach_ws_bridge(&mut self, bridge: Option<Arc<LocalWsUdpBridge>>) {
        self._ws_bridge = bridge;
    }

    /// Returns `true` if this session started on relay and seamlessly upgraded to direct P2P.
    pub fn is_upgraded_to_direct(&self) -> bool {
        self.upgraded_to_direct
    }

    /// Duration in milliseconds of the BlindRelay -> DirectUdp switchover, if an upgrade occurred.
    pub fn last_upgrade_duration_ms(&self) -> Option<u64> {
        self.last_upgrade_duration_ms
    }

    /// Performs Make-Before-Break QUIC blind-relay migration onto a healthy backup relay node
    /// (`new_relay_addr`, `new_session_tag`) within `< 50ms` while retaining a 250ms drain grace
    /// window for in-flight packets on the old relay leg and sending `PeerRelayRelease` for the old slot.
    pub async fn migrate_relay_make_before_break(
        &mut self,
        new_relay_addr: SocketAddr,
        new_session_tag: [u8; 16],
        old_signal_addr: Option<SocketAddr>,
    ) -> Result<u64, String> {
        let started = Instant::now();
        let target_relay = normalize_socket_addr(new_relay_addr);
        // 1. Prime the new relay leg BEFORE shifting the outbound transport path (Make-Before-Break).
        let prime = encode_blind_relay_packet(&new_session_tag, &[]);
        let _ = send_to_compat(&self.socket, &prime, target_relay).await;

        let old_tag = match self.path {
            P2pTransportPath::BlindRelay { session_tag, .. } => Some(session_tag),
            P2pTransportPath::DirectUdp(_) => None,
        };
        let new_path = P2pTransportPath::BlindRelay {
            relay_addr: target_relay,
            session_tag: new_session_tag,
            granted_kbps: None,
        };
        if let Some(ref mut quic) = self.quic {
            quic.omni_socket.swap_route(None, new_path.clone());
        }
        self.path = new_path;
        self.relay_release_ctx = Some((target_relay, new_session_tag));

        if let Some(tag) = old_tag {
            self.draining_relay = Some((Arc::clone(&self.socket), tag, Instant::now()));
            if let Some(sig_addr) = old_signal_addr {
                let rel = SignalEnvelope::PeerRelayRelease {
                    session_id: self.session_id,
                    session_tag: tag,
                };
                if let Ok(bytes) = encode_frame(&rel) {
                    let _ = send_to_compat(&self.socket, &bytes, sig_addr).await;
                }
            }
        }
        let elapsed_ms = started.elapsed().as_millis() as u64;
        tracing::info!(
            session_id = %self.session_id,
            new_relay = %target_relay,
            switchover_ms = elapsed_ms,
            "Executed Make-Before-Break QUIC relay migration"
        );
        Ok(elapsed_ms)
    }

    /// Extracts the underlying UDP socket as `std::net::UdpSocket` (after canceling any background
    /// upgrade task) for zero-port-change handoff to `QuicDualPlaneEndpoint::bind_*_with_socket` / `rebind`.
    pub fn into_std_socket_for_quic(
        mut self,
    ) -> Result<(std::net::UdpSocket, P2pTransportPath), String> {
        if let Some(task) = self.upgrade_ping_task.take() {
            task.abort();
        }
        self.draining_relay = None;
        let path = self.path.clone();
        let sock = Arc::clone(&self.socket);
        // Drop `self` fields holding any extra socket clones by replacing `self.socket` with dummy?
        // Instead move out via `try_into_std_udp_socket` after ensuring no other clone exists.
        drop(self);
        let std_sock = try_into_std_udp_socket(sock)?;
        Ok((std_sock, path))
    }

    /// Launches background L3/L4 direct UDP punching on an active `BlindRelay` session so that
    /// once direct connectivity succeeds, the session switches to `DirectUdp` in `< 50ms` and
    /// releases the server relay slot without dropping video frames.
    pub fn start_background_direct_upgrade(&mut self, cfg: DirectUpgradeConfig) {
        if self.is_ws_bridged() || !matches!(self.path, P2pTransportPath::BlindRelay { .. }) {
            return;
        }
        if let Some(prev) = self.upgrade_ping_task.take() {
            prev.abort();
        }
        self.relay_release_ctx = Some((cfg.server_addr, cfg.relay_session_tag));

        if let Some(ref mut quic) = self.quic {
            quic.direct_hit_rx = Some(quic.omni_socket.arm_direct_upgrade_watcher(self.session_id));
        }

        if should_activate_hard_side(cfg.my_nat_mapping, cfg.peer_profile.mapping) {
            let easy_targets =
                direct_l0_to_l3_candidates(&cfg.peer_profile, cfg.options.enable_ipv6);
            if easy_targets.is_empty() {
                return;
            }
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.hard_upgrade_rx = Some(rx);
            let sid = self.session_id;
            let dev_id = self.local_device_id.clone();
            let enable_v6 = cfg.options.enable_ipv6;
            self.upgrade_ping_task = Some(tokio::spawn(async move {
                if let Ok(hit) = punch_hard_side_birthday(
                    BIRTHDAY_HARD_SOCKETS,
                    enable_v6,
                    sid,
                    dev_id,
                    easy_targets,
                    Duration::from_secs(6),
                )
                .await
                {
                    let _ = tx.send(hit);
                }
            }));
            return;
        }

        // Easy / Cone / Linear side: sender-only paced `Disco::Ping` task sharing `self.socket`
        // for sends (zero `recv_from` contention — `recv_message` owns all reads!).
        let (priority, spray) = direct_candidates_for_pair(
            cfg.my_nat_mapping,
            &cfg.peer_profile,
            cfg.options.enable_ipv6,
        );
        if priority.is_empty() && spray.is_empty() {
            return;
        }
        let ping = DiscoPacket::Ping {
            tx_id: [0x3Bu8; 12],
            session_id: self.session_id,
            sender_device_id: self.local_device_id.clone(),
            sent_at_us: 2_000,
        };
        let Ok(encoded_ping) = encode_frame(&ping) else {
            return;
        };
        self.upgrade_ping_task = Some(tokio::spawn(run_punch_sender(
            Arc::clone(&self.socket),
            encoded_ping,
            priority,
            spray,
            MAX_PUNCH_PACKETS_PER_SEC,
            BACKGROUND_PRIORITY_RESEND_MAX,
            Instant::now() + BACKGROUND_UPGRADE_DURATION,
        )));
    }

    /// Starts deferred background `BlindRelay -> DirectUdp` hole-punching once session authentication
    /// has completed, preventing mid-auth route swaps or premature relay teardown.
    pub fn activate_pending_direct_upgrade(&mut self) {
        if let Some(cfg) = self.pending_direct_upgrade.take() {
            self.start_background_direct_upgrade(cfg);
        }
    }

    async fn complete_direct_upgrade(
        &mut self,
        new_socket: Option<Arc<UdpSocket>>,
        direct_peer: SocketAddr,
    ) {
        if matches!(self.path, P2pTransportPath::DirectUdp(_)) {
            return;
        }
        let started = Instant::now();
        let direct_peer = normalize_socket_addr(direct_peer);
        if let Some(task) = self.upgrade_ping_task.take() {
            task.abort();
        }
        self.hard_upgrade_rx = None;

        let old_socket = Arc::clone(&self.socket);
        let old_tag = match self.path {
            P2pTransportPath::BlindRelay { session_tag, .. } => Some(session_tag),
            P2pTransportPath::DirectUdp(_) => None,
        };
        if let Some(ref mut quic) = self.quic {
            quic.direct_hit_rx = None;
            quic.omni_socket
                .swap_route(new_socket.clone(), P2pTransportPath::DirectUdp(direct_peer));
        }
        if let Some(sock) = new_socket {
            self.socket = sock;
        }
        self.path = P2pTransportPath::DirectUdp(direct_peer);
        self._ws_bridge = None;

        if let Some(tag) = old_tag {
            self.draining_relay = Some((Arc::clone(&old_socket), tag, Instant::now()));
        }
        if let Some((server_addr, tag)) = self.relay_release_ctx.take() {
            let rel = SignalEnvelope::PeerRelayRelease {
                session_id: self.session_id,
                session_tag: tag,
            };
            if let Ok(bytes) = encode_frame(&rel) {
                let release_sock = Arc::clone(&old_socket);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = send_to_compat(&release_sock, &bytes, server_addr).await;
                });
            }
        }
        self.upgraded_to_direct = true;
        self.last_upgrade_duration_ms = Some(started.elapsed().as_millis() as u64);
        tracing::info!(
            session_id = %self.session_id,
            direct_peer = %direct_peer,
            switchover_ms = self.last_upgrade_duration_ms.unwrap_or(0),
            "Seamlessly upgraded active session from BlindRelay to DirectUdp and released relay slot"
        );
    }

    async fn poll_pending_hard_upgrade(&mut self) {
        let ready = if let Some(ref mut rx) = self.hard_upgrade_rx {
            match rx.try_recv() {
                Ok(hit) => Some(hit),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    self.hard_upgrade_rx = None;
                    None
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => None,
            }
        } else {
            None
        };
        if let Some(hit) = ready {
            self.complete_direct_upgrade(Some(hit.socket), hit.peer_addr)
                .await;
        }
        let quic_direct_hit = if let Some(ref mut quic) = self.quic
            && let Some(ref mut rx) = quic.direct_hit_rx
        {
            rx.try_recv().ok()
        } else {
            None
        };
        if let Some(hit) = quic_direct_hit {
            self.complete_direct_upgrade(None, hit.peer_addr).await;
        }
        if let Some((_, _, since)) = &self.draining_relay
            && since.elapsed() >= RELAY_DRAIN_GRACE
        {
            self.draining_relay = None;
        }
    }

    /// Returns `true` if this session is tunneled through a local UDP <-> WebSocket `/ws/session` bridge.
    pub fn is_ws_bridged(&self) -> bool {
        self._ws_bridge.is_some()
    }

    /// How this session currently reaches its peer, for status displays on both ends.
    pub fn link_summary(&self) -> SessionLinkSummary {
        let (kind, endpoint) = match &self.path {
            P2pTransportPath::DirectUdp(addr) if self.is_lan_path() => ("lan", *addr),
            P2pTransportPath::DirectUdp(addr) => ("direct", *addr),
            P2pTransportPath::BlindRelay { relay_addr, .. } => ("relay", *relay_addr),
        };
        let transport = match (self.is_quic(), self.is_ws_bridged()) {
            (true, true) => "QUIC/TCP",
            (false, true) => "TCP",
            (true, false) => "QUIC",
            (false, false) => "UDP",
        };
        SessionLinkSummary {
            kind: kind.to_owned(),
            transport: transport.to_owned(),
            endpoint: Some(endpoint.to_string()),
        }
    }

    /// Direct UDP to a LAN / loopback / overlay (Tailscale, ZeroTier) peer, where bandwidth is
    /// plentiful and loss is rare. Relayed and public-Internet paths return `false`.
    pub fn is_lan_path(&self) -> bool {
        matches!(self.path, P2pTransportPath::DirectUdp(addr) if is_lan_peer(addr))
    }

    /// Takes the HKDF-derived `Bulk-UDP-Plane` `(bulk_channel_token, AeadSessionCipher)`
    /// so a dedicated `BulkUdpLane` socket can run zero-HoL file transfers concurrently.
    /// Returns `None` when tunneled over WebSocket so bulk data stays on the primary E2EE tunnel.
    pub fn take_bulk_cipher(&mut self) -> Option<([u8; 16], AeadSessionCipher)> {
        if self._ws_bridge.is_some() && matches!(self.path, P2pTransportPath::BlindRelay { .. }) {
            return None;
        }
        self.bulk_cipher
            .take()
            .map(|c| (self.bulk_channel_token, c))
    }

    pub fn local_socket_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }

    /// Returns the most-complete partial multi-chunk message currently stuck in `reassembly`
    /// as `(msg_id, received_chunks, total_chunks)` and clears stale incomplete entries.
    pub fn take_partial_reassembly_diagnostic(&mut self) -> Option<(u32, u16, usize)> {
        let best = self
            .reassembly
            .iter()
            .map(|(&id, e)| (id, e.got, e.slots.len()))
            .max_by_key(|&(_, got, _)| got);
        self.reassembly.clear();
        best
    }

    /// Returns total chunks retransmitted in response to peer selective NACK packets.
    pub fn nack_retransmitted_chunks(&self) -> u64 {
        self.sent_cache.retransmitted_chunks
    }

    async fn send_encrypted_plain_packet(&mut self, plain: &[u8]) -> Result<usize, String> {
        self.poll_pending_hard_upgrade().await;
        if let Some(ref quic) = self.quic {
            quic.peer
                .send_raw_datagram(bytes::Bytes::copy_from_slice(plain))?;
            return Ok(plain.len());
        }
        let sealed = self.cipher.seal_packet(plain).map_err(|e| e.to_string())?;
        match self.path {
            P2pTransportPath::DirectUdp(peer_addr) => {
                let mut pkt = Vec::with_capacity(1 + sealed.len());
                pkt.push(DIRECT_E2EE_MAGIC);
                pkt.extend_from_slice(&sealed);
                send_to_compat(&self.socket, &pkt, peer_addr)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(pkt.len())
            }
            P2pTransportPath::BlindRelay {
                relay_addr,
                session_tag,
                ..
            } => {
                let wire = encode_blind_relay_packet(&session_tag, &sealed);
                send_to_compat(&self.socket, &wire, relay_addr)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(wire.len())
            }
        }
    }

    async fn send_selective_nack(
        &mut self,
        msg_id: u32,
        total_chunks: u16,
        missing: &[u16],
    ) -> Result<(), String> {
        if missing.is_empty() || total_chunks < 2 || self.is_ws_bridged() {
            return Ok(());
        }
        let count = missing.len().min(NACK_MAX_INDICES_PER_PKT);
        let mut plain = Vec::with_capacity(8 + count * 2);
        plain.extend_from_slice(&msg_id.to_be_bytes());
        plain.extend_from_slice(&NACK_CHUNK_IDX.to_be_bytes());
        plain.extend_from_slice(&total_chunks.to_be_bytes());
        for &idx in &missing[..count] {
            plain.extend_from_slice(&idx.to_be_bytes());
        }
        let _ = self.send_encrypted_plain_packet(&plain).await?;
        Ok(())
    }

    async fn handle_incoming_nack(&mut self, msg_id: u32, payload: &[u8]) {
        if payload.len() < 2 || self.is_ws_bridged() {
            return;
        }
        let requested: Vec<u16> = payload
            .as_chunks::<2>()
            .0
            .iter()
            .take(NACK_MAX_INDICES_PER_PKT)
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        let Some((total_chunks, chunks_to_resend)) = self.sent_cache.find(msg_id).map(|entry| {
            let mut out = Vec::with_capacity(requested.len());
            for idx in requested {
                if let Some(c) = entry.chunks.get(usize::from(idx)) {
                    out.push((idx, c.clone()));
                }
            }
            (entry.total_chunks, out)
        }) else {
            return;
        };

        for (idx, chunk) in chunks_to_resend {
            let mut plain = Vec::with_capacity(8 + chunk.len());
            plain.extend_from_slice(&msg_id.to_be_bytes());
            plain.extend_from_slice(&idx.to_be_bytes());
            plain.extend_from_slice(&total_chunks.to_be_bytes());
            plain.extend_from_slice(&chunk);
            if self.send_encrypted_plain_packet(&plain).await.is_ok() {
                self.sent_cache.retransmitted_chunks += 1;
            }
        }
    }

    fn collect_gap_nack_candidates(entry: &FragmentEntry, total_chunks: u16) -> Vec<u16> {
        let total = usize::from(total_chunks);
        let groups = entry.parity.len();
        if entry.got >= total_chunks || entry.highest_wire_idx < NACK_REORDER_WINDOW {
            return Vec::new();
        }
        let safe_limit = entry
            .highest_wire_idx
            .saturating_sub(NACK_REORDER_WINDOW)
            .min(total);
        let mut out = Vec::new();
        if groups == 0 {
            for (i, slot) in entry.slots.iter().enumerate().take(safe_limit) {
                if slot.is_none() {
                    out.push(i as u16);
                    if out.len() >= NACK_MAX_INDICES_PER_PKT {
                        break;
                    }
                }
            }
            return out;
        }

        // With 10% interleaved XOR FEC, single-chunk loss in a group is recovered by parity;
        // only NACK early when >=2 chunks in a group were skipped OR wire progress already passed that group's parity!
        for g in 0..groups {
            let parity_passed = entry.highest_wire_idx > total + g;
            let mut group_missing = Vec::new();
            for i in (g..total).step_by(groups) {
                if entry.slots[i].is_none() && (parity_passed || i < safe_limit) {
                    group_missing.push(i as u16);
                }
            }
            if parity_passed || group_missing.len() >= 2 {
                for idx in group_missing {
                    out.push(idx);
                    if out.len() >= NACK_MAX_INDICES_PER_PKT {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// Sends a terminal control/auth message (`AuthResult` rejection or `SessionClose`), waits for
    /// QUIC stream delivery (`FIN` / `STOP_SENDING`) before closing the QUIC connection, and embeds
    /// `close_reason` inside `APPLICATION_CLOSE` so `CONNECTION_CLOSE` never masks the error prompt.
    pub async fn send_final_and_close(&mut self, msg: &SessionMessage, close_reason: &str) {
        if let Some(ref quic) = self.quic {
            let _ = quic.send_final_and_close(msg, 1, close_reason).await;
        } else {
            let _ = self.send_message(msg).await;
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = self.send_message(msg).await;
        }
    }

    pub async fn send_message(&mut self, msg: &SessionMessage) -> Result<usize, String> {
        self.poll_pending_hard_upgrade().await;
        if let Some(ref quic) = self.quic
            && !is_rt_datagram_message(msg)
        {
            // Bulk-Plane / Control / Auth / File / PTY / RDP Tunnel -> reliable ordered QUIC stream!
            return quic.send_reliable_message(msg).await;
        }

        let framed = encode_frame(msg).map_err(|e| e.to_string())?;
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1);

        let max_chunk = if let Some(ref quic) = self.quic {
            quic.peer
                .max_datagram_size()
                .saturating_sub(8)
                .clamp(512, MAX_UDP_CHUNK_PAYLOAD)
        } else if self.is_ws_bridged() {
            WS_BRIDGE_CHUNK_PAYLOAD
        } else {
            MAX_UDP_CHUNK_PAYLOAD
        };
        let chunks: Vec<&[u8]> = if framed.is_empty() {
            vec![&[][..]]
        } else {
            framed.chunks(max_chunk).collect()
        };
        // Lossless TCP WebSocket bridges never need parity or NACK caching.
        let parity = if self.is_ws_bridged() {
            Vec::new()
        } else {
            fec_build_parity(&chunks, framed.len(), max_chunk)
        };
        let total_chunks = u16::try_from(chunks.len())
            .ok()
            .filter(|&t| usize::from(t) + parity.len() < usize::from(NACK_CHUNK_IDX))
            .ok_or_else(|| "message too large for UDP chunking".to_owned())?;
        if total_chunks > 1 && !self.is_ws_bridged() {
            self.sent_cache
                .record(msg_id, total_chunks, &chunks, framed.len());
        }

        // Token-bucket pacing on raw UDP multi-chunk frames (>12 chunks) so WAN routers do not
        // drop 100-400 packet I-frame micro-bursts.
        let pace_rate = if total_chunks > 12 && !self.is_ws_bridged() {
            match self.path {
                P2pTransportPath::DirectUdp(_) => Some(PACE_DIRECT_CHUNKS_PER_MS),
                P2pTransportPath::BlindRelay { .. } => Some(PACE_RELAY_CHUNKS_PER_MS),
            }
        } else {
            None
        };
        let pace_start = Instant::now();

        let mut total_wire_bytes = 0usize;
        let indexed = chunks
            .iter()
            .copied()
            .chain(parity.iter().map(Vec::as_slice))
            .enumerate();
        for (idx, chunk) in indexed {
            let mut plain = Vec::with_capacity(8 + chunk.len());
            plain.extend_from_slice(&msg_id.to_be_bytes());
            plain.extend_from_slice(&(idx as u16).to_be_bytes());
            plain.extend_from_slice(&total_chunks.to_be_bytes());
            plain.extend_from_slice(chunk);

            total_wire_bytes += self.send_encrypted_plain_packet(&plain).await?;
            if let Some(rate) = pace_rate {
                let sent = (idx + 1) as f64;
                let elapsed_ms = pace_start.elapsed().as_secs_f64() * 1000.0;
                if sent > PACE_BURST_CHUNKS + elapsed_ms * rate {
                    let wait_ms = (sent - PACE_BURST_CHUNKS) / rate - elapsed_ms;
                    if wait_ms >= PACE_MIN_SLEEP_MS {
                        tokio::time::sleep(Duration::from_secs_f64(wait_ms / 1000.0)).await;
                    }
                }
            }
        }
        Ok(total_wire_bytes)
    }

    async fn process_rt_plain_datagram(
        &mut self,
        plain: &[u8],
    ) -> Result<Option<SessionMessage>, String> {
        if plain.len() < 8 {
            return Ok(None);
        }
        let msg_id = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
        let raw_chunk_u16 = u16::from_be_bytes([plain[4], plain[5]]);
        let chunk_idx = usize::from(raw_chunk_u16);
        let total_chunks = u16::from_be_bytes([plain[6], plain[7]]);
        let chunk_data = &plain[8..];

        if total_chunks <= 1 {
            let (msg, _) = decode_frame::<SessionMessage>(chunk_data).map_err(|e| e.to_string())?;
            return Ok(Some(msg));
        }
        if raw_chunk_u16 == NACK_CHUNK_IDX {
            self.handle_incoming_nack(msg_id, chunk_data).await;
            return Ok(None);
        }
        let is_ws = self.is_ws_bridged();
        let mut immediate_nack: Option<Vec<u16>> = None;
        if chunk_idx >= usize::from(total_chunks) {
            let groups = fec_group_count(usize::from(total_chunks));
            let group = chunk_idx - usize::from(total_chunks);
            if group >= groups {
                return Ok(None);
            }
            if self.reassembly.len() > 256 {
                self.reassembly
                    .retain(|&id, _| msg_id.wrapping_sub(id) < 128);
            }
            let entry = self
                .reassembly
                .entry(msg_id)
                .or_insert_with(|| FragmentEntry::new(usize::from(total_chunks), groups));
            entry.highest_wire_idx = entry.highest_wire_idx.max(chunk_idx);
            entry.last_rx_at = Instant::now();
            if entry.parity.len() != groups || entry.parity[group].is_some() {
                return Ok(None);
            }
            entry.parity[group] = Some(chunk_data.to_vec());
            if fec_try_recover(&mut entry.slots, &entry.parity, group).is_some() {
                entry.got += 1;
            }
            if !is_ws
                && entry.got < total_chunks
                && entry.nack_rounds < NACK_MAX_ROUNDS_PER_MSG
                && entry
                    .last_nack_at
                    .is_none_or(|t| t.elapsed() >= NACK_MIN_INTERVAL)
            {
                let cands = Self::collect_gap_nack_candidates(entry, total_chunks);
                if !cands.is_empty() {
                    entry.last_nack_at = Some(Instant::now());
                    entry.nack_rounds += 1;
                    immediate_nack = Some(cands);
                }
            }
        } else {
            if self.reassembly.len() > 256 {
                self.reassembly
                    .retain(|&id, _| msg_id.wrapping_sub(id) < 128);
            }
            let groups = fec_group_count(usize::from(total_chunks));
            let entry = self
                .reassembly
                .entry(msg_id)
                .or_insert_with(|| FragmentEntry::new(usize::from(total_chunks), groups));
            entry.highest_wire_idx = entry.highest_wire_idx.max(chunk_idx);
            entry.last_rx_at = Instant::now();
            if entry.slots.len() != usize::from(total_chunks) || entry.slots[chunk_idx].is_some() {
                return Ok(None);
            }
            entry.slots[chunk_idx] = Some(chunk_data.to_vec());
            entry.got += 1;
            if groups > 0
                && fec_try_recover(&mut entry.slots, &entry.parity, chunk_idx % groups).is_some()
            {
                entry.got += 1;
            }
            if !is_ws
                && entry.got < total_chunks
                && entry.nack_rounds < NACK_MAX_ROUNDS_PER_MSG
                && entry
                    .last_nack_at
                    .is_none_or(|t| t.elapsed() >= NACK_MIN_INTERVAL)
            {
                let cands = Self::collect_gap_nack_candidates(entry, total_chunks);
                if !cands.is_empty() {
                    entry.last_nack_at = Some(Instant::now());
                    entry.nack_rounds += 1;
                    immediate_nack = Some(cands);
                }
            }
        }
        if let Some(missing) = immediate_nack {
            let _ = self
                .send_selective_nack(msg_id, total_chunks, &missing)
                .await;
        }
        if self
            .reassembly
            .get(&msg_id)
            .is_some_and(|e| e.got == total_chunks)
            && let Some(entry) = self.reassembly.remove(&msg_id)
        {
            let mut assembled = Vec::new();
            for part in entry.slots.into_iter().flatten() {
                assembled.extend_from_slice(&part);
            }
            let (msg, _) = decode_frame::<SessionMessage>(&assembled).map_err(|e| e.to_string())?;
            return Ok(Some(msg));
        }
        Ok(None)
    }

    async fn sweep_tail_stall_nacks(&mut self) {
        if self.is_ws_bridged() {
            return;
        }
        let now = Instant::now();
        let mut pending_nacks: Vec<(u32, u16, Vec<u16>)> = Vec::new();
        for (&mid, entry) in &mut self.reassembly {
            let total = entry.slots.len() as u16;
            if total >= 2
                && entry.got < total
                && entry.nack_rounds < NACK_MAX_ROUNDS_PER_MSG
                && now.saturating_duration_since(entry.last_rx_at) >= NACK_TAIL_STALL
                && entry
                    .last_nack_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= NACK_MIN_INTERVAL)
            {
                let missing: Vec<u16> = entry
                    .slots
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| s.is_none().then_some(i as u16))
                    .take(NACK_MAX_INDICES_PER_PKT)
                    .collect();
                if !missing.is_empty() {
                    entry.last_nack_at = Some(now);
                    entry.nack_rounds += 1;
                    pending_nacks.push((mid, total, missing));
                }
            }
        }
        for (mid, total, missing) in pending_nacks {
            let _ = self.send_selective_nack(mid, total, &missing).await;
        }
    }

    async fn recv_message_quic(&mut self, timeout: Duration) -> Result<SessionMessage, String> {
        let deadline = Instant::now() + timeout;
        loop {
            self.poll_pending_hard_upgrade().await;
            // Always drain ready reliable control messages (`AuthChallenge` / `AuthResult` / `SessionClose`)
            // before checking datagrams so a subsequent `CONNECTION_CLOSE` never drops buffered auth results!
            if let Some(ref mut quic) = self.quic
                && let Ok(ctrl_res) = quic.control_rx.try_recv()
            {
                return ctrl_res;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("timed out waiting for encrypted peer message".into());
            }
            let wait_slice = if !self.is_ws_bridged() && !self.reassembly.is_empty() {
                rem.min(NACK_TAIL_STALL)
            } else {
                rem
            };

            enum QuicEvent {
                HardHit(Option<HardSidePunchHit>),
                DirectHit(Option<crate::quic_transport::OmniQuicDirectHit>),
                Datagram(Result<bytes::Bytes, String>),
                Control(Result<SessionMessage, String>),
                TimeoutSlice,
            }

            let ev = {
                let quic = self.quic.as_mut().expect("quic runtime present");
                let peer = quic.peer.clone();
                let peer_for_ctrl = peer.clone();
                let direct_hit_rx = &mut quic.direct_hit_rx;
                let control_rx = &mut quic.control_rx;
                let sleep_fut = tokio::time::sleep(wait_slice);
                tokio::pin!(sleep_fut);
                let hard_rx = &mut self.hard_upgrade_rx;
                tokio::select! {
                    biased;
                    hard_res = async {
                        match hard_rx {
                            Some(rx) => rx.await.ok(),
                            None => std::future::pending().await,
                        }
                    } => QuicEvent::HardHit(hard_res),
                    direct_res = async {
                        match direct_hit_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => QuicEvent::DirectHit(direct_res),
                    ctrl_res = async {
                        match control_rx.recv().await {
                            Some(res) => res,
                            None => Err(peer_for_ctrl.close_reason_detail().map_or_else(
                                || "QUIC control stream closed".to_owned(),
                                |d| format!("QUIC control stream closed [{d}]"),
                            )),
                        }
                    } => QuicEvent::Control(ctrl_res),
                    dgram_res = peer.recv_raw_datagram() => QuicEvent::Datagram(dgram_res),
                    _ = &mut sleep_fut => QuicEvent::TimeoutSlice,
                }
            };

            match ev {
                QuicEvent::HardHit(hit_opt) => {
                    self.hard_upgrade_rx = None;
                    if let Some(hit) = hit_opt {
                        self.complete_direct_upgrade(Some(hit.socket), hit.peer_addr)
                            .await;
                    }
                }
                QuicEvent::DirectHit(hit_opt) => {
                    if let Some(hit) = hit_opt {
                        self.complete_direct_upgrade(None, hit.peer_addr).await;
                    } else if let Some(ref mut quic) = self.quic {
                        quic.direct_hit_rx = None;
                    }
                }
                QuicEvent::Datagram(Ok(raw)) => {
                    if let Some(msg) = self.process_rt_plain_datagram(&raw).await? {
                        return Ok(msg);
                    }
                }
                QuicEvent::Datagram(Err(err)) => {
                    // Let `control_rx_task` finish decoding any final control frame delivered in the
                    // same UDP flight as `CONNECTION_CLOSE` before surfacing datagram termination!
                    tokio::task::yield_now().await;
                    if let Some(ref mut quic) = self.quic {
                        if let Ok(Ok(final_ctrl)) = quic.control_rx.try_recv() {
                            return Ok(final_ctrl);
                        }
                        return Err(quic.peer.enrich_error("QUIC datagram channel closed", err));
                    }
                    return Err(err);
                }
                QuicEvent::Control(res) => return res,
                QuicEvent::TimeoutSlice => {
                    if Instant::now() >= deadline {
                        return Err("timed out waiting for encrypted peer message".to_owned());
                    }
                    self.sweep_tail_stall_nacks().await;
                }
            }
        }
    }

    pub async fn recv_message(&mut self, timeout: Duration) -> Result<SessionMessage, String> {
        if self.quic.is_some() {
            return self.recv_message_quic(timeout).await;
        }
        let mut buf = vec![0u8; 65_536];
        let deadline = Instant::now() + timeout;
        loop {
            self.poll_pending_hard_upgrade().await;
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("timed out waiting for encrypted peer message".into());
            }
            let wait_slice = if !self.is_ws_bridged() && !self.reassembly.is_empty() {
                rem.min(NACK_TAIL_STALL)
            } else {
                rem
            };
            let (n, src) = if let Some(ref mut hard_rx) = self.hard_upgrade_rx {
                tokio::select! {
                    biased;
                    hard_res = hard_rx => {
                        self.hard_upgrade_rx = None;
                        if let Ok(hit) = hard_res {
                            self.complete_direct_upgrade(Some(hit.socket), hit.peer_addr).await;
                        }
                        continue;
                    }
                    rx_res = tokio::time::timeout(wait_slice, recv_from_compat(&self.socket, &mut buf)) => {
                        match rx_res {
                            Ok(Ok(v)) => v,
                            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                            Ok(Err(e)) => return Err(e.to_string()),
                            Err(_) => {
                                if Instant::now() >= deadline {
                                    return Err("timed out waiting for encrypted peer message".to_owned());
                                }
                                if !self.is_ws_bridged() {
                                    let now = Instant::now();
                                    let mut pending_nacks: Vec<(u32, u16, Vec<u16>)> = Vec::new();
                                    for (&mid, entry) in &mut self.reassembly {
                                        let total = entry.slots.len() as u16;
                                        if total >= 2
                                            && entry.got < total
                                            && entry.nack_rounds < NACK_MAX_ROUNDS_PER_MSG
                                            && now.saturating_duration_since(entry.last_rx_at) >= NACK_TAIL_STALL
                                            && entry.last_nack_at.is_none_or(|t| {
                                                now.saturating_duration_since(t) >= NACK_MIN_INTERVAL
                                            })
                                        {
                                            let missing: Vec<u16> = entry
                                                .slots
                                                .iter()
                                                .enumerate()
                                                .filter_map(|(i, s)| s.is_none().then_some(i as u16))
                                                .take(NACK_MAX_INDICES_PER_PKT)
                                                .collect();
                                            if !missing.is_empty() {
                                                entry.last_nack_at = Some(now);
                                                entry.nack_rounds += 1;
                                                pending_nacks.push((mid, total, missing));
                                            }
                                        }
                                    }
                                    for (mid, total, missing) in pending_nacks {
                                        let _ = self.send_selective_nack(mid, total, &missing).await;
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }
            } else {
                match tokio::time::timeout(wait_slice, recv_from_compat(&self.socket, &mut buf))
                    .await
                {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Ok(Err(e)) => return Err(e.to_string()),
                    Err(_) => {
                        if Instant::now() >= deadline {
                            return Err("timed out waiting for encrypted peer message".to_owned());
                        }
                        // Tail-stall NACK sweep: if the end of a multi-chunk frame was dropped in transit,
                        // request all remaining missing chunks after 20ms of silence instead of timing out!
                        if !self.is_ws_bridged() {
                            let now = Instant::now();
                            let mut pending_nacks: Vec<(u32, u16, Vec<u16>)> = Vec::new();
                            for (&mid, entry) in &mut self.reassembly {
                                let total = entry.slots.len() as u16;
                                if total >= 2
                                    && entry.got < total
                                    && entry.nack_rounds < NACK_MAX_ROUNDS_PER_MSG
                                    && now.saturating_duration_since(entry.last_rx_at)
                                        >= NACK_TAIL_STALL
                                    && entry.last_nack_at.is_none_or(|t| {
                                        now.saturating_duration_since(t) >= NACK_MIN_INTERVAL
                                    })
                                {
                                    let missing: Vec<u16> = entry
                                        .slots
                                        .iter()
                                        .enumerate()
                                        .filter_map(|(i, s)| s.is_none().then_some(i as u16))
                                        .take(NACK_MAX_INDICES_PER_PKT)
                                        .collect();
                                    if !missing.is_empty() {
                                        entry.last_nack_at = Some(now);
                                        entry.nack_rounds += 1;
                                        pending_nacks.push((mid, total, missing));
                                    }
                                }
                            }
                            for (mid, total, missing) in pending_nacks {
                                let _ = self.send_selective_nack(mid, total, &missing).await;
                            }
                        }
                        continue;
                    }
                }
            };
            let pkt = &buf[..n];
            let mut upgraded_via_aead = false;
            let ciphertext = match self.path {
                P2pTransportPath::DirectUdp(_) => {
                    if pkt.first() == Some(&DIRECT_E2EE_MAGIC) {
                        &pkt[1..]
                    } else if let Some((_, old_tag, since)) = &self.draining_relay
                        && since.elapsed() < RELAY_DRAIN_GRACE
                        && pkt.first() == Some(&PEER_RELAY_MAGIC)
                        && let Ok((tag, body)) = decode_blind_relay_packet(pkt)
                        && tag == *old_tag
                    {
                        // Accept stray in-flight relay packets during the 250ms cutover grace window!
                        body
                    } else {
                        if let Some(ref kx) = self.pending_kx_reply
                            && matches!(
                                decode_frame::<SessionMessage>(pkt),
                                Ok((SessionMessage::SignedHello { .. }, _))
                            )
                        {
                            let _ = send_framed_on_path(&self.socket, &self.path, kx).await;
                        }
                        continue;
                    }
                }
                P2pTransportPath::BlindRelay { session_tag, .. } => {
                    if pkt.first() == Some(&PEER_RELAY_MAGIC)
                        && let Ok((tag, body)) = decode_blind_relay_packet(pkt)
                        && tag == session_tag
                    {
                        body
                    } else if pkt.first() == Some(&DIRECT_E2EE_MAGIC) {
                        // Peer already switched to DirectUdp — authenticate with AEAD below and switch immediately!
                        upgraded_via_aead = true;
                        &pkt[1..]
                    } else if pkt.len() <= 160
                        && let Ok((disco, _)) = decode_frame::<DiscoPacket>(pkt)
                    {
                        match disco {
                            DiscoPacket::Ping {
                                tx_id,
                                session_id: sid,
                                sent_at_us,
                                ..
                            } if sid == self.session_id => {
                                let pong = DiscoPacket::Pong {
                                    tx_id,
                                    session_id: sid,
                                    observed_sender_addr: src,
                                    sent_at_us,
                                };
                                if let Ok(bytes) = encode_frame(&pong) {
                                    let _ = send_to_compat(&self.socket, &bytes, src).await;
                                }
                            }
                            DiscoPacket::Pong {
                                tx_id,
                                session_id: sid,
                                sent_at_us,
                                ..
                            } if sid == self.session_id => {
                                let echo = DiscoPacket::Pong {
                                    tx_id,
                                    session_id: sid,
                                    observed_sender_addr: src,
                                    sent_at_us,
                                };
                                if let Ok(bytes) = encode_frame(&echo) {
                                    let _ = send_to_compat(&self.socket, &bytes, src).await;
                                }
                                self.complete_direct_upgrade(None, src).await;
                            }
                            _ => {}
                        }
                        continue;
                    } else {
                        continue;
                    }
                }
            };
            let Ok(plain) = self.cipher.open_packet(ciphertext) else {
                if let Some(ref kx) = self.pending_kx_reply
                    && matches!(
                        decode_frame::<SessionMessage>(ciphertext),
                        Ok((SessionMessage::SignedHello { .. }, _))
                    )
                {
                    let _ = send_framed_on_path(&self.socket, &self.path, kx).await;
                }
                continue;
            };
            if upgraded_via_aead {
                self.complete_direct_upgrade(None, src).await;
            }
            self.pending_kx_reply = None;
            if plain.len() < 8 {
                continue;
            }
            let msg_id = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
            let raw_chunk_u16 = u16::from_be_bytes([plain[4], plain[5]]);
            let chunk_idx = usize::from(raw_chunk_u16);
            let total_chunks = u16::from_be_bytes([plain[6], plain[7]]);
            let chunk_data = &plain[8..];

            if total_chunks <= 1 {
                let (msg, _) =
                    decode_frame::<SessionMessage>(chunk_data).map_err(|e| e.to_string())?;
                return Ok(msg);
            }
            if raw_chunk_u16 == NACK_CHUNK_IDX {
                self.handle_incoming_nack(msg_id, chunk_data).await;
                continue;
            }
            let is_ws = self.is_ws_bridged();
            let mut immediate_nack: Option<Vec<u16>> = None;
            if chunk_idx >= usize::from(total_chunks) {
                // XOR parity chunk (older peers skip these).
                let groups = fec_group_count(usize::from(total_chunks));
                let group = chunk_idx - usize::from(total_chunks);
                if group >= groups {
                    continue;
                }
                if self.reassembly.len() > 256 {
                    self.reassembly
                        .retain(|&id, _| msg_id.wrapping_sub(id) < 128);
                }
                let entry = self
                    .reassembly
                    .entry(msg_id)
                    .or_insert_with(|| FragmentEntry::new(usize::from(total_chunks), groups));
                entry.highest_wire_idx = entry.highest_wire_idx.max(chunk_idx);
                entry.last_rx_at = Instant::now();
                if entry.parity.len() != groups || entry.parity[group].is_some() {
                    continue;
                }
                entry.parity[group] = Some(chunk_data.to_vec());
                if fec_try_recover(&mut entry.slots, &entry.parity, group).is_some() {
                    entry.got += 1;
                }
                if !is_ws
                    && entry.got < total_chunks
                    && entry.nack_rounds < NACK_MAX_ROUNDS_PER_MSG
                    && entry
                        .last_nack_at
                        .is_none_or(|t| t.elapsed() >= NACK_MIN_INTERVAL)
                {
                    let cands = Self::collect_gap_nack_candidates(entry, total_chunks);
                    if !cands.is_empty() {
                        entry.last_nack_at = Some(Instant::now());
                        entry.nack_rounds += 1;
                        immediate_nack = Some(cands);
                    }
                }
            } else {
                if self.reassembly.len() > 256 {
                    self.reassembly
                        .retain(|&id, _| msg_id.wrapping_sub(id) < 128);
                }
                let groups = fec_group_count(usize::from(total_chunks));
                let entry = self
                    .reassembly
                    .entry(msg_id)
                    .or_insert_with(|| FragmentEntry::new(usize::from(total_chunks), groups));
                entry.highest_wire_idx = entry.highest_wire_idx.max(chunk_idx);
                entry.last_rx_at = Instant::now();
                if entry.slots.len() != usize::from(total_chunks)
                    || entry.slots[chunk_idx].is_some()
                {
                    continue;
                }
                entry.slots[chunk_idx] = Some(chunk_data.to_vec());
                entry.got += 1;
                if groups > 0
                    && fec_try_recover(&mut entry.slots, &entry.parity, chunk_idx % groups)
                        .is_some()
                {
                    entry.got += 1;
                }
                if !is_ws
                    && entry.got < total_chunks
                    && entry.nack_rounds < NACK_MAX_ROUNDS_PER_MSG
                    && entry
                        .last_nack_at
                        .is_none_or(|t| t.elapsed() >= NACK_MIN_INTERVAL)
                {
                    let cands = Self::collect_gap_nack_candidates(entry, total_chunks);
                    if !cands.is_empty() {
                        entry.last_nack_at = Some(Instant::now());
                        entry.nack_rounds += 1;
                        immediate_nack = Some(cands);
                    }
                }
            }
            if let Some(missing) = immediate_nack {
                let _ = self
                    .send_selective_nack(msg_id, total_chunks, &missing)
                    .await;
            }
            if self
                .reassembly
                .get(&msg_id)
                .is_some_and(|e| e.got == total_chunks)
                && let Some(entry) = self.reassembly.remove(&msg_id)
            {
                let mut assembled = Vec::new();
                for part in entry.slots.into_iter().flatten() {
                    assembled.extend_from_slice(&part);
                }
                let (msg, _) =
                    decode_frame::<SessionMessage>(&assembled).map_err(|e| e.to_string())?;
                return Ok(msg);
            }
        }
    }
}

async fn send_framed_on_path(
    socket: &UdpSocket,
    path: &P2pTransportPath,
    msg: &SessionMessage,
) -> Result<(), String> {
    let framed = encode_frame(msg).map_err(|e| e.to_string())?;
    match *path {
        P2pTransportPath::DirectUdp(addr) => {
            send_to_compat(socket, &framed, addr)
                .await
                .map_err(|e| e.to_string())?;
        }
        P2pTransportPath::BlindRelay {
            relay_addr,
            session_tag,
            ..
        } => {
            let wire = encode_blind_relay_packet(&session_tag, &framed);
            send_to_compat(socket, &wire, relay_addr)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

async fn recv_handshake_msg(
    socket: &UdpSocket,
    path: &P2pTransportPath,
    timeout: Duration,
) -> Result<SessionMessage, String> {
    let mut buf = vec![0u8; 65_536];
    let deadline = Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("E2EE handshake timed out".into());
        }
        let (n, src) = match tokio::time::timeout(rem, recv_from_compat(socket, &mut buf))
            .await
            .map_err(|_| "E2EE handshake timed out".to_owned())?
        {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e.to_string()),
        };
        let raw = &buf[..n];
        // Also answer late Disco::Ping so peer finishes punch cleanly.
        // Guard `raw.len() <= 128` so `SessionMessage::SignedHello` (variant 0, >200B) can never
        // be misparsed by `bincode::deserialize` as `DiscoPacket::Ping` (variant 0, ~60B).
        if raw.len() <= 128
            && let Ok((
                DiscoPacket::Ping {
                    tx_id,
                    session_id,
                    sent_at_us,
                    ..
                },
                _,
            )) = decode_frame::<DiscoPacket>(raw)
        {
            let pong = DiscoPacket::Pong {
                tx_id,
                session_id,
                observed_sender_addr: src,
                sent_at_us,
            };
            if let Ok(b) = encode_frame(&pong) {
                let _ = send_to_compat(socket, &b, src).await;
            }
            continue;
        }
        let inner = match *path {
            P2pTransportPath::DirectUdp(_) => raw,
            P2pTransportPath::BlindRelay { session_tag, .. } => {
                if let Ok((tag, body)) = decode_blind_relay_packet(raw)
                    && tag == session_tag
                {
                    body
                } else {
                    continue;
                }
            }
        };
        if let Ok((msg, _)) = decode_frame::<SessionMessage>(inner) {
            return Ok(msg);
        }
    }
}

/// Registers a peer with `OmniDesk-Server` using an Ed25519 Proof-of-Possession signature
/// and returns `(observed_public_addr, host_cert)`.
///
/// Only set `peer_relay_assist = true` if this socket runs `BlindPeerRelayNode` to service
/// `PeerRelaySlotPrepare` and `0x52` blind-relay datagrams.
pub async fn register_with_signal_server_with_options(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    identity_sk: &SigningKey,
    device_id: &str,
    group_hash: Option<[u8; 32]>,
    nat_profile: Option<NatProfile>,
    peer_relay_assist: bool,
) -> Result<(SocketAddr, HostCertificateWire), String> {
    let now = now_unix();
    let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    let profile = nat_profile.unwrap_or_else(|| NatProfile {
        mapping: NatMappingKind::EndpointIndependent,
        public_v4: None,
        public_v6: None,
        upnp_mapped_v4: None,
        lan_addrs: gather_lan_candidates(local_port),
    });
    let reg = SignalEnvelope::RegisterPeer {
        device_id: device_id.to_owned(),
        identity_pubkey: identity_sk.verifying_key().to_bytes(),
        issued_at_unix: now,
        pop_signature: sign_register_pop(identity_sk, device_id, now),
        nat_profile: profile,
        peer_relay_assist,
        max_relay_kbps: if peer_relay_assist { 10_000 } else { 0 },
        group_hash,
    };
    let bytes = encode_frame(&reg).map_err(|e| e.to_string())?;
    send_to_compat(socket, &bytes, server_addr)
        .await
        .map_err(|e| e.to_string())?;

    let mut buf = vec![0u8; 8192];
    let normalized_server = normalize_socket_addr(server_addr);
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut next_retry = Instant::now() + Duration::from_millis(1200);
    loop {
        let now_inst = Instant::now();
        let rem = deadline.saturating_duration_since(now_inst);
        if rem.is_zero() {
            return Err(format!("RegisterPeer timed out to {server_addr}"));
        }
        let step_wait = rem.min(next_retry.saturating_duration_since(now_inst));
        match tokio::time::timeout(step_wait, recv_from_compat(socket, &mut buf)).await {
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(format!("RegisterPeer timed out to {server_addr}"));
                }
                let _ = send_to_compat(socket, &bytes, server_addr).await;
                next_retry = Instant::now() + Duration::from_millis(1200);
                continue;
            }
            Ok(Ok((n, src))) => {
                if src != normalized_server {
                    continue;
                }
                if let Ok((env, _)) = decode_frame::<SignalEnvelope>(&buf[..n]) {
                    match env {
                        SignalEnvelope::RegisterAck {
                            observed_addr,
                            host_cert,
                            ..
                        } => return Ok((normalize_socket_addr(observed_addr), host_cert)),
                        SignalEnvelope::Error { code, message } => {
                            return Err(format!("RegisterPeer error {code}: {message}"));
                        }
                        _ => {}
                    }
                }
            }
            Ok(Err(e)) => return Err(e.to_string()),
        }
    }
}

/// Registers an ephemeral peer (with `peer_relay_assist = false`) on `OmniDesk-Server`.
pub async fn register_with_signal_server(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    identity_sk: &SigningKey,
    device_id: &str,
    group_hash: Option<[u8; 32]>,
) -> Result<(SocketAddr, HostCertificateWire), String> {
    register_with_signal_server_with_options(
        socket,
        server_addr,
        identity_sk,
        device_id,
        group_hash,
        None,
        false,
    )
    .await
}

async fn request_relay_path_inner(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    session_id: Uuid,
    req: SignalEnvelope,
) -> Result<P2pTransportPath, String> {
    send_to_compat(
        socket,
        &encode_frame(&req).map_err(|e| e.to_string())?,
        server_addr,
    )
    .await
    .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 8192];
    let normalized_server = normalize_socket_addr(server_addr);
    let (relay_addr, session_tag, path) = loop {
        let (n, src) =
            tokio::time::timeout(Duration::from_secs(5), recv_from_compat(socket, &mut buf))
                .await
                .map_err(|_| "PeerRelayRequest timed out".to_owned())?
                .map_err(|e| e.to_string())?;
        if src != normalized_server {
            continue;
        }
        if let Ok((env, _)) = decode_frame::<SignalEnvelope>(&buf[..n]) {
            match env {
                SignalEnvelope::PeerRelayReady {
                    session_id: sid,
                    relay_addr,
                    session_tag,
                    grant,
                } if sid == session_id => {
                    let path = P2pTransportPath::granted_relay(relay_addr, session_tag, &grant);
                    break (normalize_socket_addr(relay_addr), session_tag, path);
                }
                SignalEnvelope::Error { code, message } => {
                    return Err(format!("PeerRelay failed ({code}): {message}"));
                }
                _ => {}
            }
        }
    };
    // Prime relay leg A
    let prime = encode_blind_relay_packet(&session_tag, b"prime");
    let _ = send_to_compat(socket, &prime, relay_addr).await;
    Ok(path)
}

async fn request_blind_relay_path(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    session_id: Uuid,
    my_device_id: &str,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
) -> Result<P2pTransportPath, String> {
    let req = SignalEnvelope::PeerRelayRequest {
        session_id,
        requester_device_id: my_device_id.to_owned(),
        target_device_id: target_device_id.to_owned(),
        group_hash,
    };
    request_relay_path_inner(socket, server_addr, session_id, req).await
}

async fn request_dedicated_relay_path(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    session_id: Uuid,
    my_device_id: &str,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
    vip_ticket: Option<&SignedRelayTicket>,
) -> Result<P2pTransportPath, String> {
    let req = if let Some(ticket) = vip_ticket {
        SignalEnvelope::DedicatedRelayTicketRequest {
            session_id,
            requester_device_id: my_device_id.to_owned(),
            target_device_id: target_device_id.to_owned(),
            ticket: ticket.clone(),
        }
    } else {
        SignalEnvelope::DedicatedRelayRequest {
            session_id,
            requester_device_id: my_device_id.to_owned(),
            target_device_id: target_device_id.to_owned(),
            group_hash,
        }
    };
    request_relay_path_inner(socket, server_addr, session_id, req).await
}

fn should_retry_over_tcp_ws(err: &str) -> bool {
    !err.contains("PEER_OFFLINE")
        && !err.contains("NODE_DRAINING")
        && !err.contains("E2EE handshake verification failed")
        && !err.contains("invalid server node_pubkey")
}

/// Controller-side explicit TCP WebSocket (`/ws/session`) relay connector: establishes signaling
/// and E2EE `BlindRelay` strictly over lossless TCP WebSocket (`LocalWsUdpBridge`).
pub async fn connect_to_remote_host_via_tcp_ws(
    server_node: &DiscoveredSignalNode,
    client_sk: &SigningKey,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
) -> Result<EncryptedUdpPeerSession, String> {
    connect_to_remote_host_inner(
        server_node,
        None,
        client_sk,
        target_device_id,
        group_hash,
        ConnectionMode::PeerRelay,
        P2pNetworkOptions::default(),
        true,
    )
    .await
}

/// Controller-side: connects to a remote `target_device_id` via `server_node` honoring `mode`
/// (`Auto`, `ForceDirect`, `PeerRelay`, or `ForceRelay`) with explicit IPv6/UPnP options and
/// optional secondary STUN node address for 3-endpoint RFC 5780 NAT classification.
#[allow(clippy::too_many_arguments)]
pub async fn connect_to_remote_host_with_options(
    server_node: &DiscoveredSignalNode,
    secondary_stun_addr: Option<SocketAddr>,
    client_sk: &SigningKey,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
    mode: ConnectionMode,
    options: P2pNetworkOptions,
) -> Result<EncryptedUdpPeerSession, String> {
    let prefer_tcp_ws =
        mode != ConnectionMode::ForceDirect && is_routed_via_tun_proxy(server_node.addr);
    match connect_to_remote_host_inner(
        server_node,
        secondary_stun_addr,
        client_sk,
        target_device_id,
        group_hash,
        mode,
        options.clone(),
        prefer_tcp_ws,
    )
    .await
    {
        Ok(sess) => Ok(sess),
        Err(udp_err)
            if !prefer_tcp_ws
                && mode != ConnectionMode::ForceDirect
                && should_retry_over_tcp_ws(&udp_err) =>
        {
            tracing::warn!(
                target = %target_device_id,
                server = %server_node.addr,
                error = %udp_err,
                "UDP P2P/relay session setup failed; automatically falling back to TCP WebSocket /ws/session relay"
            );
            connect_to_remote_host_inner(
                server_node,
                secondary_stun_addr,
                client_sk,
                target_device_id,
                group_hash,
                if mode == ConnectionMode::ForceRelay {
                    ConnectionMode::ForceRelay
                } else {
                    ConnectionMode::PeerRelay
                },
                options,
                true,
            )
            .await
            .map_err(|ws_err| format!("{udp_err} (TCP WebSocket fallback also failed: {ws_err})"))
        }
        Err(err) => Err(err),
    }
}

/// Controller-side: connects to a remote `target_device_id` via `server_node` honoring `mode`
/// (`Auto`, `ForceDirect`, `PeerRelay`, or `ForceRelay`).
pub async fn connect_to_remote_host_with_mode(
    server_node: &DiscoveredSignalNode,
    client_sk: &SigningKey,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
    mode: ConnectionMode,
) -> Result<EncryptedUdpPeerSession, String> {
    connect_to_remote_host_with_options(
        server_node,
        None,
        client_sk,
        target_device_id,
        group_hash,
        mode,
        P2pNetworkOptions::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_to_remote_host_inner(
    server_node: &DiscoveredSignalNode,
    secondary_stun_addr: Option<SocketAddr>,
    client_sk: &SigningKey,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
    mode: ConnectionMode,
    options: P2pNetworkOptions,
    force_tcp_ws: bool,
) -> Result<EncryptedUdpPeerSession, String> {
    let client_vk = client_sk.verifying_key();
    let my_device_id = derive_device_id(client_vk.as_bytes());
    let mut socket = Arc::new(bind_dual_stack_udp_socket(options.enable_ipv6, 0)?);
    let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    let (mut my_nat_profile, udp_rtt) = if force_tcp_ws {
        (
            NatProfile {
                mapping: NatMappingKind::Unknown,
                public_v4: None,
                public_v6: if options.enable_ipv6 {
                    gather_global_ipv6_candidate(local_port)
                } else {
                    None
                },
                upnp_mapped_v4: None,
                lan_addrs: gather_lan_candidates(local_port)
                    .into_iter()
                    .filter(|a| options.enable_ipv6 || a.is_ipv4())
                    .collect(),
            },
            None,
        )
    } else {
        probe_nat_profile_with_options(
            &socket,
            server_node.addr,
            server_node.stun_alt_addr(),
            secondary_stun_addr,
            local_port,
            options.clone(),
            None,
        )
        .await
    };

    let mut ws_bridge: Option<Arc<LocalWsUdpBridge>> = None;
    let mut effective_server_addr = server_node.addr;
    let mut effective_mode = if force_tcp_ws && mode == ConnectionMode::Auto {
        ConnectionMode::PeerRelay
    } else {
        mode
    };

    // Fast-path: if UDP STUN echo succeeded (and not routed via TUN / forced TCP), register directly
    // over UDP; otherwise transparently use TCP WebSocket `/ws/session`.
    let udp_reg_res = if !force_tcp_ws && udp_rtt.is_some() {
        register_with_signal_server_with_options(
            &socket,
            server_node.addr,
            client_sk,
            &my_device_id,
            group_hash,
            Some(my_nat_profile.clone()),
            false,
        )
        .await
    } else if force_tcp_ws {
        Err(format!(
            "TCP WebSocket /ws/session preferred for {}",
            server_node.addr
        ))
    } else {
        Err(format!("UDP STUN unreachable to {}", server_node.addr))
    };

    let (my_pub_addr, _) = match udp_reg_res {
        Ok(res) => res,
        Err(udp_err) => {
            let ws_url = server_node.ws_session_url();
            tracing::warn!(
                server = %server_node.addr,
                ws_url = %ws_url,
                error = %udp_err,
                "Direct UDP signaling failed; falling back to TCP WebSocket /ws/session bridge"
            );
            let bridge = LocalWsUdpBridge::connect(ws_url)
                .await
                .map_err(|ws_err| format!("{udp_err}; WebSocket fallback failed: {ws_err}"))?;
            effective_server_addr = bridge.local_server_addr;
            let res = register_with_signal_server_with_options(
                &socket,
                effective_server_addr,
                client_sk,
                &my_device_id,
                group_hash,
                Some(my_nat_profile.clone()),
                false,
            )
            .await?;
            ws_bridge = Some(bridge);
            if effective_mode == ConnectionMode::Auto {
                effective_mode = ConnectionMode::PeerRelay;
            }
            res
        }
    };
    if my_nat_profile.public_v4.is_none()
        && my_pub_addr.is_ipv4()
        && !my_pub_addr.ip().is_loopback()
        && !my_pub_addr.ip().is_unspecified()
    {
        my_nat_profile.public_v4 = Some(my_pub_addr);
    }
    if options.enable_ipv6
        && my_nat_profile.public_v6.is_none()
        && my_pub_addr.is_ipv6()
        && !my_pub_addr.ip().is_loopback()
        && !my_pub_addr.ip().is_unspecified()
    {
        my_nat_profile.public_v6 = Some(my_pub_addr);
    }

    let session_id = Uuid::new_v4();
    let intent = SignalEnvelope::ConnectIntent {
        session_id,
        from_device_id: my_device_id.clone(),
        from_pubkey: client_vk.to_bytes(),
        intent_signature: sign_connect_intent(
            client_sk,
            session_id,
            &my_device_id,
            target_device_id,
        ),
        target_device_id: target_device_id.to_owned(),
        mode: effective_mode,
        controller_profile: my_nat_profile.clone(),
        group_hash,
    };
    send_to_compat(
        &socket,
        &encode_frame(&intent).map_err(|e| e.to_string())?,
        effective_server_addr,
    )
    .await
    .map_err(|e| e.to_string())?;

    // Wait for HostCandidatesAck from server
    let mut buf = vec![0u8; 8192];
    let normalized_server = normalize_socket_addr(effective_server_addr);
    let host_profile = loop {
        let (n, src) =
            tokio::time::timeout(Duration::from_secs(6), recv_from_compat(&socket, &mut buf))
                .await
                .map_err(|_| "ConnectIntent timed out waiting for HostCandidatesAck".to_owned())?
                .map_err(|e| e.to_string())?;
        if src != normalized_server {
            continue;
        }
        if let Ok((env, _)) = decode_frame::<SignalEnvelope>(&buf[..n]) {
            match env {
                SignalEnvelope::HostCandidatesAck {
                    session_id: sid,
                    host_profile,
                    ..
                } if sid == session_id => break host_profile,
                SignalEnvelope::Error { code, message } => {
                    return Err(format!("ConnectIntent rejected ({code}): {message}"));
                }
                _ => {}
            }
        }
    };

    let punch_start = Instant::now();
    let mut path = match effective_mode {
        ConnectionMode::PeerRelay => {
            request_blind_relay_path(
                &socket,
                effective_server_addr,
                session_id,
                &my_device_id,
                target_device_id,
                group_hash,
            )
            .await?
        }
        ConnectionMode::ForceRelay => {
            request_dedicated_relay_path(
                &socket,
                effective_server_addr,
                session_id,
                &my_device_id,
                target_device_id,
                group_hash,
                options.vip_relay_ticket.as_ref(),
            )
            .await?
        }
        ConnectionMode::ForceDirect => {
            match punch_direct_for_pair(
                Arc::clone(&socket),
                session_id,
                my_device_id.clone(),
                my_nat_profile.mapping,
                &host_profile,
                Duration::from_secs(4),
                true,
                options.clone(),
            )
            .await
            {
                Ok(outcome) => {
                    socket = outcome.socket;
                    P2pTransportPath::DirectUdp(outcome.peer_addr)
                }
                Err(_) => {
                    return Err(format!(
                        "ERR_NAT_TRAVERSAL_FAILED: 强制直连打洞失败 (local_nat={:?}, host_nat={:?})，请切换为智能自动或允许中继模式",
                        my_nat_profile.mapping, host_profile.mapping
                    ));
                }
            }
        }
        ConnectionMode::Auto => {
            // 800ms fast L0–L3 race: if no direct hit within 800ms, immediately open relay for
            // instant screen display while spawning background L3/L4 direct upgrade after handshake.
            let punch_budget = auto_punch_budget(&host_profile);
            match punch_direct_for_pair(
                Arc::clone(&socket),
                session_id,
                my_device_id.clone(),
                my_nat_profile.mapping,
                &host_profile,
                punch_budget,
                false,
                options.clone(),
            )
            .await
            {
                Ok(outcome) => {
                    socket = outcome.socket;
                    P2pTransportPath::DirectUdp(outcome.peer_addr)
                }
                Err(_) => {
                    request_blind_relay_path(
                        &socket,
                        effective_server_addr,
                        session_id,
                        &my_device_id,
                        target_device_id,
                        group_hash,
                    )
                    .await?
                }
            }
        }
    };

    // Complete mutual Ed25519 + X25519 E2EE handshake!
    let server_vk = VerifyingKey::from_bytes(&server_node.node_pubkey)
        .map_err(|_| "invalid server node_pubkey in SignedNetMap".to_owned())?;
    let hello = match recv_handshake_msg(&socket, &path, hello_wait_for(&path)).await {
        Ok(msg) => msg,
        Err(err)
            if err.contains("E2EE handshake timed out")
                && matches!(path, P2pTransportPath::DirectUdp(_))
                && effective_mode == ConnectionMode::Auto =>
        {
            // The host can lose the direct punch (one dropped Pong) and already be
            // waiting on PeerRelayReady. Follow it instead of failing the session.
            tracing::warn!(
                error = %err,
                "No SignedHello on the direct path; falling back to blind relay"
            );
            path = request_blind_relay_path(
                &socket,
                effective_server_addr,
                session_id,
                &my_device_id,
                target_device_id,
                group_hash,
            )
            .await?;
            recv_handshake_msg(&socket, &path, Duration::from_secs(6)).await?
        }
        Err(err) => return Err(err),
    };
    let host_quic_fp = match &hello {
        SessionMessage::SignedHello {
            dtls_fingerprint, ..
        } => *dtls_fingerprint,
        _ => None,
    };
    let (client_keys, kx_reply) = client_complete_handshake_with_identity(
        Some(&server_vk),
        target_device_id,
        client_sk,
        &hello,
        host_quic_fp,
    )
    .map_err(|e| format!("E2EE handshake verification failed: {e}"))?;
    send_framed_on_path(&socket, &path, &kx_reply).await?;
    // Send a quick redundant copy of `ClientKeyExchange` after 20ms to survive single-packet UDP loss
    // across cross-border links, and retain it in `pending_kx_reply` for automatic retransmission on duplicate `SignedHello`.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = send_framed_on_path(&socket, &path, &kx_reply).await;

    // Upgrade to native `quinn` QUIC Dual-Plane transport whenever host advertised a signed TLS 1.3
    // BLAKE3 certificate fingerprint (`SignedHello.dtls_fingerprint = Some(fp)`).
    let quic_runtime = if let Some(fp) = host_quic_fp {
        let omni_sock = OmniQuicSocket::new(Arc::clone(&socket), path.clone());
        let rt = QuicDualPlaneRuntime::establish_client(omni_sock, fp, Duration::from_secs(5))
            .await
            .map_err(|e| format!("QUIC Dual-Plane handshake failed: {e}"))?;
        Some(rt)
    } else {
        None
    };

    let handshake_rtt_ms = punch_start.elapsed().as_millis() as u64;
    let keep_ws_bridge = if matches!(path, P2pTransportPath::DirectUdp(_)) {
        None
    } else {
        ws_bridge
    };
    let relay_tag_opt = match path {
        P2pTransportPath::BlindRelay { session_tag, .. } => Some(session_tag),
        P2pTransportPath::DirectUdp(_) => None,
    };
    let mut session = EncryptedUdpPeerSession {
        session_id,
        local_device_id: my_device_id,
        peer_device_id: target_device_id.to_owned(),
        path,
        handshake_rtt_ms,
        transcript_hash: client_keys.transcript_hash,
        bulk_channel_token: client_keys.bulk_channel_token,
        socket,
        cipher: AeadSessionCipher::new(&client_keys.tx_rt_key, &client_keys.rx_rt_key),
        bulk_cipher: Some(AeadSessionCipher::new(
            &client_keys.tx_bulk_key,
            &client_keys.rx_bulk_key,
        )),
        next_msg_id: 1,
        reassembly: HashMap::new(),
        sent_cache: SentChunkRing::default(),
        pending_kx_reply: if quic_runtime.is_some() {
            None
        } else {
            Some(kx_reply)
        },
        _ws_bridge: keep_ws_bridge,
        _port_map_guard: None,
        upgrade_ping_task: None,
        hard_upgrade_rx: None,
        relay_release_ctx: None,
        draining_relay: None,
        upgraded_to_direct: false,
        last_upgrade_duration_ms: None,
        pending_direct_upgrade: None,
        quic: quic_runtime,
    };
    if effective_mode == ConnectionMode::Auto
        && !session.is_ws_bridged()
        && let Some(relay_session_tag) = relay_tag_opt
    {
        session.pending_direct_upgrade = Some(DirectUpgradeConfig {
            server_addr: effective_server_addr,
            my_nat_mapping: my_nat_profile.mapping,
            peer_profile: host_profile,
            options,
            relay_session_tag,
        });
    }
    Ok(session)
}

/// Returns `true` when an outgoing signaling attempt failed because the target device is registered
/// on a different signal node in `SignedNetMap` or the queried signal node itself was unreachable.
pub fn should_failover_signal_node(err: &str) -> bool {
    err.contains("PEER_OFFLINE")
        || err.contains("NODE_DRAINING")
        || err.contains("ConnectIntent timed out")
        || err.contains("PeerRelayRequest timed out")
        || err.contains("RegisterPeer timed out")
        || err.contains("WebSocket fallback failed")
        || err.contains("WebSocket fallback timed out")
        || err.contains("UDP STUN unreachable")
        || err.contains("E2EE handshake timed out")
        || err.contains("Timed out waiting for SignedHello")
        || err.contains("Host relay fallback timed out")
}

/// Controller-side multi-node connector with explicit `P2pNetworkOptions` (IPv6 / UPnP) and
/// automatic 3-endpoint RFC 5780 STUN probing using the secondary candidate node.
pub async fn connect_to_remote_host_across_nodes_with_options(
    candidate_nodes: &[DiscoveredSignalNode],
    client_sk: &SigningKey,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
    mode: ConnectionMode,
    options: P2pNetworkOptions,
) -> Result<(EncryptedUdpPeerSession, DiscoveredSignalNode), String> {
    let Some(first) = candidate_nodes.first() else {
        return Err("SignedNetMap contains no candidate signal nodes".to_owned());
    };
    if candidate_nodes.len() == 1 {
        let sess = connect_to_remote_host_with_options(
            first,
            None,
            client_sk,
            target_device_id,
            group_hash,
            mode,
            options,
        )
        .await?;
        return Ok((sess, first.clone()));
    }

    let mut offline_err: Option<String> = None;
    let mut other_err: Option<String> = None;
    for (idx, node) in candidate_nodes.iter().enumerate() {
        let secondary_stun = candidate_nodes
            .iter()
            .find(|other| other.addr.ip() != node.addr.ip())
            .or_else(|| candidate_nodes.iter().find(|other| other.addr != node.addr))
            .map(|other| other.addr);
        match connect_to_remote_host_with_options(
            node,
            secondary_stun,
            client_sk,
            target_device_id,
            group_hash,
            mode,
            options.clone(),
        )
        .await
        {
            Ok(sess) => {
                if idx > 0 {
                    tracing::info!(
                        target = %target_device_id,
                        node_id = %node.node_id,
                        attempt = idx + 1,
                        "Connected to target host via multi-node signal failover"
                    );
                }
                return Ok((sess, node.clone()));
            }
            Err(err) => {
                let can_failover =
                    idx + 1 < candidate_nodes.len() && should_failover_signal_node(&err);
                if err.contains("PEER_OFFLINE") {
                    if offline_err.is_none() {
                        offline_err = Some(err.clone());
                    }
                } else if other_err.is_none() {
                    other_err = Some(err.clone());
                }
                if can_failover {
                    tracing::info!(
                        target = %target_device_id,
                        failed_node = %node.node_id,
                        next_node = %candidate_nodes[idx + 1].node_id,
                        reason = %err,
                        "Target not reachable via signal node; failing over to next node in SignedNetMap"
                    );
                    continue;
                }
                return Err(other_err.or(offline_err).unwrap_or(err));
            }
        }
    }
    Err(other_err.or(offline_err).unwrap_or_else(|| {
        "ConnectIntent rejected (PEER_OFFLINE): Target device is offline".to_owned()
    }))
}

/// Controller-side multi-node connector: attempts `candidate_nodes` in priority order.
pub async fn connect_to_remote_host_across_nodes(
    candidate_nodes: &[DiscoveredSignalNode],
    client_sk: &SigningKey,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
    mode: ConnectionMode,
) -> Result<(EncryptedUdpPeerSession, DiscoveredSignalNode), String> {
    connect_to_remote_host_across_nodes_with_options(
        candidate_nodes,
        client_sk,
        target_device_id,
        group_hash,
        mode,
        P2pNetworkOptions::default(),
    )
    .await
}

fn hello_wait_for(path: &P2pTransportPath) -> Duration {
    match path {
        // Host retransmits SignedHello every 400ms. Two seconds covers a late
        // punch without burning the whole budget before the relay fallback.
        P2pTransportPath::DirectUdp(_) => Duration::from_secs(2),
        P2pTransportPath::BlindRelay { .. } => Duration::from_secs(6),
    }
}

/// Controller-side convenience wrapper using `ConnectionMode::Auto`.
pub async fn connect_to_remote_host(
    server_node: &DiscoveredSignalNode,
    client_sk: &SigningKey,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
) -> Result<EncryptedUdpPeerSession, String> {
    connect_to_remote_host_with_mode(
        server_node,
        client_sk,
        target_device_id,
        group_hash,
        ConnectionMode::Auto,
    )
    .await
}

/// Host-side simultaneous UDP punch + early `PeerRelayReady` watcher so `PeerRelayReady` arriving
/// from `server_addr` during `ConnectionMode::Auto` hole punching is never discarded.
async fn punch_or_accept_host_relay(
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    session_id: Uuid,
    host_device_id: String,
    candidates: Vec<SocketAddr>,
    punch_budget: Duration,
) -> Result<P2pTransportPath, String> {
    if candidates.is_empty() {
        return wait_for_host_relay(&socket, server_addr, session_id).await;
    }
    let tx_id = [0x3Au8; 12];
    let ping = DiscoPacket::Ping {
        tx_id,
        session_id,
        sender_device_id: host_device_id,
        sent_at_us: 1_000,
    };
    let encoded_ping = encode_frame(&ping).map_err(|e| e.to_string())?;
    let probe_task = tokio::spawn(run_punch_sender(
        Arc::clone(&socket),
        encoded_ping,
        candidates,
        Vec::new(),
        MAX_PUNCH_PACKETS_PER_SEC,
        PRIORITY_RESEND_MAX,
        std::time::Instant::now() + punch_budget,
    ));

    let mut buf = vec![0u8; 8192];
    let normalized_server = normalize_socket_addr(server_addr);
    let res = tokio::time::timeout(punch_budget, async {
        loop {
            let (n, src) = match recv_from_compat(&socket, &mut buf).await {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e.to_string()),
            };
            if src == normalized_server
                && let Ok((
                    SignalEnvelope::PeerRelayReady {
                        session_id: sid,
                        relay_addr,
                        session_tag,
                        grant,
                    },
                    _,
                )) = decode_frame::<SignalEnvelope>(&buf[..n])
                && sid == session_id
            {
                let path = P2pTransportPath::granted_relay(relay_addr, session_tag, &grant);
                let prime = encode_blind_relay_packet(&session_tag, b"prime-host");
                let _ = send_to_compat(&socket, &prime, normalize_socket_addr(relay_addr)).await;
                return Ok(path);
            }
            if n <= 128
                && let Ok((pkt, _)) = decode_frame::<DiscoPacket>(&buf[..n])
            {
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
                            observed_sender_addr: src,
                            sent_at_us,
                        };
                        if let Ok(bytes) = encode_frame(&pong) {
                            let _ = send_to_compat(&socket, &bytes, src).await;
                        }
                    }
                    DiscoPacket::Pong {
                        tx_id: peer_tx,
                        session_id: sid,
                        sent_at_us,
                        ..
                    } if sid == session_id => {
                        let echo_pong = DiscoPacket::Pong {
                            tx_id: peer_tx,
                            session_id: sid,
                            observed_sender_addr: src,
                            sent_at_us,
                        };
                        if let Ok(bytes) = encode_frame(&echo_pong) {
                            let _ = send_to_compat(&socket, &bytes, src).await;
                        }
                        return Ok(P2pTransportPath::DirectUdp(src));
                    }
                    _ => {}
                }
            }
        }
    })
    .await;

    probe_task.abort();
    match res {
        Ok(Ok(path)) => Ok(path),
        _ => wait_for_host_relay(&socket, server_addr, session_id).await,
    }
}

async fn wait_for_host_relay(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    session_id: Uuid,
) -> Result<P2pTransportPath, String> {
    let mut buf = vec![0u8; 8192];
    let normalized_server = normalize_socket_addr(server_addr);
    let (relay_addr, session_tag, path) = loop {
        let (n, src) =
            tokio::time::timeout(Duration::from_secs(6), recv_from_compat(socket, &mut buf))
                .await
                .map_err(|_| "Host relay fallback timed out waiting for PeerRelayReady".to_owned())?
                .map_err(|e| e.to_string())?;
        if src != normalized_server {
            continue;
        }
        if let Ok((
            SignalEnvelope::PeerRelayReady {
                session_id: sid,
                relay_addr,
                session_tag,
                grant,
            },
            _,
        )) = decode_frame::<SignalEnvelope>(&buf[..n])
            && sid == session_id
        {
            let path = P2pTransportPath::granted_relay(relay_addr, session_tag, &grant);
            break (normalize_socket_addr(relay_addr), session_tag, path);
        }
    };
    let prime = encode_blind_relay_packet(&session_tag, b"prime-host");
    let _ = send_to_compat(socket, &prime, relay_addr).await;
    Ok(path)
}

/// Host-side multi-node listener with explicit `P2pNetworkOptions` (dual-stack IPv6 + UPnP/PCP/NAT-PMP
/// automatic lease renewal + 3-endpoint RFC 5780 STUN probing).
#[allow(clippy::too_many_arguments)]
pub async fn accept_incoming_p2p_session_multi_node_with_options(
    nodes: &[DiscoveredSignalNode],
    host_sk: &SigningKey,
    host_device_id: &str,
    group_hash: Option<[u8; 32]>,
    enable_peer_relay: bool,
    options: P2pNetworkOptions,
    nat_kind_shared: Arc<RwLock<String>>,
    observed_public_addr: Arc<RwLock<Option<String>>>,
) -> Result<(EncryptedUdpPeerSession, DiscoveredSignalNode, SocketAddr), String> {
    if nodes.is_empty() {
        return Err("no signal nodes provided for host registration".to_owned());
    }
    let mut set = tokio::task::JoinSet::new();

    for (idx, node) in nodes.iter().cloned().enumerate() {
        let sk = host_sk.clone();
        let dev_id = host_device_id.to_owned();
        let nat_out = Arc::clone(&nat_kind_shared);
        let pub_out = Arc::clone(&observed_public_addr);
        let secondary_stun_addr = nodes
            .iter()
            .find(|other| other.addr.ip() != node.addr.ip())
            .or_else(|| nodes.iter().find(|other| other.addr != node.addr))
            .map(|other| other.addr);
        let node_options = options.clone();

        set.spawn(async move {
            let peer_relay = if enable_peer_relay {
                BlindPeerRelayNode::from_pubkey_bytes(&node.node_pubkey, 8)
                    .ok()
                    .map(Arc::new)
            } else {
                None
            };
            loop {
                let options = node_options.clone();
                let socket = match bind_dual_stack_udp_socket(options.enable_ipv6, 0) {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        tracing::warn!(node_id = %node.node_id, error = %e, "Host UDP bind failed; retrying in 3s");
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        continue;
                    }
                };
                let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
                let tun_routed = is_routed_via_tun_proxy(node.addr);
                let port_map_guard = if !tun_routed && options.enable_upnp {
                    Some(
                        map_udp_port_with_renewal(local_port, 3600, Duration::from_millis(600))
                            .await,
                    )
                } else {
                    None
                };
                let pre_mapped_upnp = port_map_guard.as_ref().and_then(|g| g.mapped_addr());
                let (nat_profile, udp_rtt) = if tun_routed {
                    (
                        NatProfile {
                            mapping: NatMappingKind::Unknown,
                            public_v4: None,
                            public_v6: if options.enable_ipv6 {
                                gather_global_ipv6_candidate(local_port)
                            } else {
                                None
                            },
                            upnp_mapped_v4: pre_mapped_upnp,
                            lan_addrs: gather_lan_candidates(local_port)
                                .into_iter()
                                .filter(|a| options.enable_ipv6 || a.is_ipv4())
                                .collect(),
                        },
                        None,
                    )
                } else {
                    probe_nat_profile_with_options(
                        &socket,
                        node.addr,
                        node.stun_alt_addr(),
                        secondary_stun_addr,
                        local_port,
                        options.clone(),
                        pre_mapped_upnp,
                    )
                    .await
                };
                if idx == 0 {
                    *nat_out.write() = format!("{:?}", nat_profile.mapping);
                }

                let mut ws_bridge: Option<Arc<LocalWsUdpBridge>> = None;
                let mut effective_server_addr = node.addr;
                let udp_reg_res = if !tun_routed && udp_rtt.is_some() {
                    register_with_signal_server_with_options(
                        &socket,
                        node.addr,
                        &sk,
                        &dev_id,
                        group_hash,
                        Some(nat_profile.clone()),
                        peer_relay.is_some(),
                    )
                    .await
                } else if tun_routed {
                    Err(format!(
                        "TUN virtual route detected for {}; preferring TCP WebSocket /ws/session",
                        node.addr
                    ))
                } else {
                    Err(format!("UDP STUN unreachable to {}", node.addr))
                };

                let (obs_addr, host_cert) = match udp_reg_res {
                    Ok(v) => v,
                    Err(udp_err) => {
                        let ws_url = node.ws_session_url();
                        tracing::debug!(
                            device_id = %dev_id,
                            node_id = %node.node_id,
                            server = %node.addr,
                            error = %udp_err,
                            "Host UDP registration unavailable; using TCP WebSocket /ws/session bridge"
                        );
                        match LocalWsUdpBridge::connect(ws_url).await {
                            Ok(bridge) => {
                                effective_server_addr = bridge.local_server_addr;
                                match register_with_signal_server_with_options(
                                    &socket,
                                    effective_server_addr,
                                    &sk,
                                    &dev_id,
                                    group_hash,
                                    Some(nat_profile.clone()),
                                    false,
                                )
                                .await
                                {
                                    Ok(v) => {
                                        ws_bridge = Some(bridge);
                                        v
                                    }
                                    Err(ws_reg_err) => {
                                        tracing::warn!(
                                            device_id = %dev_id,
                                            node_id = %node.node_id,
                                            error = %ws_reg_err,
                                            "Host WebSocket RegisterPeer failed; retrying in 5s"
                                        );
                                        eprintln!(
                                            "OMNIDESK_HOST_REGISTER_FAILED device_id={dev_id} node={} error={ws_reg_err}",
                                            node.node_id
                                        );
                                        tokio::time::sleep(Duration::from_secs(5)).await;
                                        continue;
                                    }
                                }
                            }
                            Err(ws_err) => {
                                tracing::warn!(
                                    device_id = %dev_id,
                                    node_id = %node.node_id,
                                    error = %ws_err,
                                    "Host WebSocket fallback connect failed; retrying in 5s"
                                );
                                eprintln!(
                                    "OMNIDESK_HOST_REGISTER_FAILED device_id={dev_id} node={} error={ws_err}",
                                    node.node_id
                                );
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                continue;
                            }
                        }
                    }
                };

                if (idx == 0 || pub_out.read().is_none())
                    && (!obs_addr.ip().is_loopback() || pub_out.read().is_none())
                {
                    *pub_out.write() = Some(obs_addr.to_string());
                }
                tracing::info!(
                    device_id = %dev_id,
                    node_id = %node.node_id,
                    signal_addr = %node.addr,
                    observed_public_addr = %obs_addr,
                    nat_mapping = ?nat_profile.mapping,
                    upnp_mapped = ?nat_profile.upnp_mapped_v4,
                    primary = (idx == 0),
                    via_ws_bridge = ws_bridge.is_some(),
                    "Host registered and listening for incoming P2P sessions"
                );
                if idx == 0 {
                    println!(
                        "OMNIDESK_HOST_READY device_id={dev_id} public_addr={obs_addr} server={} auth=required ws_fallback={}",
                        node.addr,
                        ws_bridge.is_some()
                    );
                }

                match accept_incoming_p2p_session_with_options(
                    Arc::clone(&socket),
                    effective_server_addr,
                    &sk,
                    &dev_id,
                    host_cert,
                    if ws_bridge.is_none() {
                        peer_relay.clone()
                    } else {
                        None
                    },
                    Some(nat_profile),
                    group_hash,
                    ws_bridge,
                    port_map_guard,
                    options,
                )
                .await
                {
                    Ok(session) => return (session, node, obs_addr),
                    Err(err) => {
                        tracing::warn!(
                            device_id = %dev_id,
                            node_id = %node.node_id,
                            error = %err,
                            "Incoming session handshake failed on node; re-registering"
                        );
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        });
    }

    match set.join_next().await {
        Some(Ok(res)) => Ok(res),
        Some(Err(join_err)) => Err(format!("host listener task panicked: {join_err}")),
        None => Err("all host listener tasks exited unexpectedly".to_owned()),
    }
}

/// Host-side multi-node listener (backwards-compatible wrapper with default IPv6/UPnP options).
#[allow(clippy::too_many_arguments)]
pub async fn accept_incoming_p2p_session_multi_node(
    nodes: &[DiscoveredSignalNode],
    host_sk: &SigningKey,
    host_device_id: &str,
    group_hash: Option<[u8; 32]>,
    enable_peer_relay: bool,
    nat_kind_shared: Arc<RwLock<String>>,
    observed_public_addr: Arc<RwLock<Option<String>>>,
) -> Result<(EncryptedUdpPeerSession, DiscoveredSignalNode, SocketAddr), String> {
    accept_incoming_p2p_session_multi_node_with_options(
        nodes,
        host_sk,
        host_device_id,
        group_hash,
        enable_peer_relay,
        P2pNetworkOptions::default(),
        nat_kind_shared,
        observed_public_addr,
    )
    .await
}

/// Host-side: accepts one incoming `WakeAndPunch` (or `PeerRelayReady`) on a registered UDP socket.
#[allow(clippy::too_many_arguments)]
pub async fn accept_incoming_p2p_session_with_keepalive(
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    host_sk: &SigningKey,
    host_device_id: &str,
    host_cert: HostCertificateWire,
    peer_relay: Option<Arc<BlindPeerRelayNode>>,
    nat_profile: Option<NatProfile>,
    group_hash: Option<[u8; 32]>,
    ws_bridge: Option<Arc<LocalWsUdpBridge>>,
) -> Result<EncryptedUdpPeerSession, String> {
    accept_incoming_p2p_session_with_options(
        socket,
        server_addr,
        host_sk,
        host_device_id,
        host_cert,
        peer_relay,
        nat_profile,
        group_hash,
        ws_bridge,
        None,
        P2pNetworkOptions::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn accept_incoming_p2p_session_with_options(
    mut socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    host_sk: &SigningKey,
    host_device_id: &str,
    mut host_cert: HostCertificateWire,
    peer_relay: Option<Arc<BlindPeerRelayNode>>,
    nat_profile: Option<NatProfile>,
    group_hash: Option<[u8; 32]>,
    ws_bridge: Option<Arc<LocalWsUdpBridge>>,
    port_map_guard: Option<PortMapLeaseGuard>,
    options: P2pNetworkOptions,
) -> Result<EncryptedUdpPeerSession, String> {
    let mut buf = vec![0u8; 65_536];
    let mut refresh_tick = tokio::time::interval(Duration::from_secs(30));
    refresh_tick.tick().await;
    let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    let peer_relay_assist = peer_relay.is_some() && ws_bridge.is_none();
    let normalized_server = normalize_socket_addr(server_addr);
    let my_nat_mapping = nat_profile
        .as_ref()
        .map_or(NatMappingKind::Unknown, |p| p.mapping);

    let (session_id, peer_device_id, requested_mode, controller_profile) = loop {
        tokio::select! {
            _ = refresh_tick.tick() => {
                if let Some(ref br) = ws_bridge
                    && !br.is_alive()
                {
                    return Err("WebSocket signaling bridge closed".into());
                }
                let now = now_unix();
                let mut profile = nat_profile.clone().unwrap_or_else(|| NatProfile {
                    mapping: NatMappingKind::Unknown,
                    public_v4: None,
                    public_v6: if options.enable_ipv6 {
                        gather_global_ipv6_candidate(local_port)
                    } else {
                        None
                    },
                    upnp_mapped_v4: None,
                    lan_addrs: gather_lan_candidates(local_port)
                        .into_iter()
                        .filter(|a| options.enable_ipv6 || a.is_ipv4())
                        .collect(),
                });
                if let Some(ref guard) = port_map_guard
                    && let Some(fresh_upnp) = guard.mapped_addr()
                {
                    profile.upnp_mapped_v4 = Some(fresh_upnp);
                }
                let reg = SignalEnvelope::RegisterPeer {
                    device_id: host_device_id.to_owned(),
                    identity_pubkey: host_sk.verifying_key().to_bytes(),
                    issued_at_unix: now,
                    pop_signature: sign_register_pop(host_sk, host_device_id, now),
                    nat_profile: profile,
                    peer_relay_assist,
                    max_relay_kbps: if peer_relay_assist { 10_000 } else { 0 },
                    group_hash,
                };
                if let Ok(bytes) = encode_frame(&reg) {
                    let _ = send_to_compat(&socket, &bytes, server_addr).await;
                }
            }
            recv_res = recv_from_compat(&socket, &mut buf) => {
                let (n, src) = match recv_res {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e.to_string()),
                };
                let raw = &buf[..n];
                // Service blind PeerRelay forwarding when configured on this host socket.
                if raw.first() == Some(&PEER_RELAY_MAGIC)
                    && let Some(relay) = &peer_relay
                {
                    if let Some(dst) = relay.route_datagram(src, raw, now_unix()) {
                        let _ = send_to_compat(&socket, raw, dst).await;
                    }
                    continue;
                }
                if src != normalized_server {
                    continue;
                }
                if let Ok((env, _)) = decode_frame::<SignalEnvelope>(raw) {
                    match env {
                        SignalEnvelope::RegisterAck { host_cert: refreshed, .. } => {
                            host_cert = refreshed;
                        }
                        SignalEnvelope::WakeAndPunch {
                            session_id,
                            from_device_id,
                            mode,
                            controller_profile,
                        } => break (session_id, from_device_id, mode, controller_profile),
                        SignalEnvelope::PeerRelaySlotPrepare { grant } => {
                            if let Some(relay) = &peer_relay {
                                if let Err(err) = relay.authorize_slot(&grant, now_unix()) {
                                    tracing::warn!(error = %err, "Rejected invalid PeerRelaySlotPrepare grant");
                                } else {
                                    tracing::info!(
                                        grant_id = %grant.payload.grant_id,
                                        max_kbps = grant.payload.max_kbps,
                                        "Authorized blind PeerRelay slot on host socket"
                                    );
                                }
                            }
                        }
                        SignalEnvelope::PeerRelayReversePunch {
                            session_tag,
                            peer_candidates,
                        } if peer_relay.is_some() => {
                            punch_reverse_candidates(&socket, session_tag, &peer_candidates).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    };

    let punch_start = Instant::now();
    let path = match requested_mode {
        ConnectionMode::PeerRelay | ConnectionMode::ForceRelay => {
            wait_for_host_relay(&socket, server_addr, session_id).await?
        }
        ConnectionMode::ForceDirect => {
            let outcome = punch_direct_for_pair(
                Arc::clone(&socket),
                session_id,
                host_device_id.to_owned(),
                my_nat_mapping,
                &controller_profile,
                Duration::from_secs(4),
                true,
                options.clone(),
            )
            .await?;
            socket = outcome.socket;
            P2pTransportPath::DirectUdp(outcome.peer_addr)
        }
        ConnectionMode::Auto => {
            let candidates = direct_l0_to_l3_candidates(&controller_profile, options.enable_ipv6);
            let punch_budget = auto_punch_budget(&controller_profile);
            punch_or_accept_host_relay(
                Arc::clone(&socket),
                server_addr,
                session_id,
                host_device_id.to_owned(),
                candidates,
                punch_budget,
            )
            .await?
        }
    };

    host_complete_handshake(HostHandshakeArgs {
        socket,
        path,
        server_addr,
        session_id,
        peer_device_id,
        requested_mode,
        controller_profile,
        host_sk,
        host_device_id,
        host_cert,
        ws_bridge,
        port_map_guard,
        options,
        my_nat_mapping,
        punch_start,
    })
    .await
}

/// Inputs for [`host_complete_handshake`]: the chosen path plus everything the host needs to
/// sign its hello and build the session.
struct HostHandshakeArgs<'a> {
    socket: Arc<UdpSocket>,
    path: P2pTransportPath,
    server_addr: SocketAddr,
    session_id: Uuid,
    peer_device_id: String,
    requested_mode: ConnectionMode,
    controller_profile: NatProfile,
    host_sk: &'a SigningKey,
    host_device_id: &'a str,
    host_cert: HostCertificateWire,
    ws_bridge: Option<Arc<LocalWsUdpBridge>>,
    port_map_guard: Option<PortMapLeaseGuard>,
    options: P2pNetworkOptions,
    my_nat_mapping: NatMappingKind,
    punch_start: Instant,
}

/// Host side of the E2EE handshake once a transport path exists: sends `SignedHello`, waits for
/// `ClientKeyExchange`, brings up QUIC and returns the session. Shared by signalled sessions and
/// LAN-direct sessions.
async fn host_complete_handshake(
    args: HostHandshakeArgs<'_>,
) -> Result<EncryptedUdpPeerSession, String> {
    let HostHandshakeArgs {
        socket,
        mut path,
        server_addr,
        session_id,
        peer_device_id,
        requested_mode,
        controller_profile,
        host_sk,
        host_device_id,
        host_cert,
        ws_bridge,
        port_map_guard,
        options,
        my_nat_mapping,
        punch_start,
    } = args;
    // Host initiates E2EE SignedHello embedding an ephemeral QUIC TLS 1.3 BLAKE3 certificate
    // fingerprint (`dtls_fingerprint = Some(fp)`) signed by the host Ed25519 key.
    let quic_cert = QuicEphemeralCert::generate()?;
    let (responder, hello) =
        HostHandshake::begin(host_sk, host_cert, Some(quic_cert.fingerprint()));
    let likely_browser_ws_client = requested_mode == ConnectionMode::PeerRelay
        && controller_profile.public_v4.is_none()
        && controller_profile.public_v6.is_none()
        && controller_profile.upnp_mapped_v4.is_none()
        && controller_profile.lan_addrs.is_empty();
    let hello_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if Instant::now() >= hello_deadline {
            break;
        }
        send_framed_on_path(&socket, &path, &hello).await?;
        let slice = Duration::from_millis(400)
            .min(hello_deadline.saturating_duration_since(Instant::now()));
        match recv_host_handshake_step(&socket, &path, server_addr, session_id, slice).await {
            Ok(HostHandshakeStep::KeyExchange(reply)) => {
                let (host_keys, verified_client_id) =
                    responder.finish(&reply).map_err(|e| e.to_string())?;
                let keep_ws_bridge = if matches!(path, P2pTransportPath::DirectUdp(_)) {
                    None
                } else {
                    ws_bridge
                };
                let relay_tag_opt = match path {
                    P2pTransportPath::BlindRelay { session_tag, .. } => Some(session_tag),
                    P2pTransportPath::DirectUdp(_) => None,
                };
                // Establish native `quinn` QUIC Dual-Plane transport over `OmniQuicSocket`.
                // Browser WebSocket clients (empty NatProfile + PeerRelay) do not speak raw UDP QUIC
                // and transparently fall back after a brief 350ms peek without breaking web control.
                let omni_sock = OmniQuicSocket::new(Arc::clone(&socket), path.clone());
                let quic_wait = if likely_browser_ws_client {
                    Duration::from_millis(350)
                } else {
                    Duration::from_secs(4)
                };
                let quic_runtime = match QuicDualPlaneRuntime::establish_host(
                    omni_sock, &quic_cert, quic_wait,
                )
                .await
                {
                    Ok(rt) => Some(rt),
                    Err(err) if likely_browser_ws_client => {
                        tracing::debug!(
                            error = %err,
                            "Peer did not initiate QUIC (browser/legacy client); continuing on AEAD-UDP session"
                        );
                        None
                    }
                    Err(err) => return Err(format!("QUIC host handshake failed: {err}")),
                };
                let mut session = EncryptedUdpPeerSession {
                    session_id,
                    local_device_id: host_device_id.to_owned(),
                    peer_device_id: if verified_client_id.is_empty() {
                        peer_device_id
                    } else {
                        verified_client_id
                    },
                    path,
                    handshake_rtt_ms: punch_start.elapsed().as_millis() as u64,
                    transcript_hash: host_keys.transcript_hash,
                    bulk_channel_token: host_keys.bulk_channel_token,
                    socket,
                    cipher: AeadSessionCipher::new(&host_keys.tx_rt_key, &host_keys.rx_rt_key),
                    bulk_cipher: Some(AeadSessionCipher::new(
                        &host_keys.tx_bulk_key,
                        &host_keys.rx_bulk_key,
                    )),
                    next_msg_id: 1,
                    reassembly: HashMap::new(),
                    sent_cache: SentChunkRing::default(),
                    pending_kx_reply: None,
                    _ws_bridge: keep_ws_bridge,
                    _port_map_guard: port_map_guard,
                    upgrade_ping_task: None,
                    hard_upgrade_rx: None,
                    relay_release_ctx: None,
                    draining_relay: None,
                    upgraded_to_direct: false,
                    last_upgrade_duration_ms: None,
                    pending_direct_upgrade: None,
                    quic: quic_runtime,
                };
                if requested_mode == ConnectionMode::Auto
                    && !session.is_ws_bridged()
                    && let Some(relay_session_tag) = relay_tag_opt
                {
                    session.pending_direct_upgrade = Some(DirectUpgradeConfig {
                        server_addr,
                        my_nat_mapping,
                        peer_profile: controller_profile,
                        options,
                        relay_session_tag,
                    });
                }
                return Ok(session);
            }
            Ok(HostHandshakeStep::SwitchedToRelay(relay_path)) => {
                tracing::info!(
                    "Controller left the direct path; sending SignedHello via blind relay"
                );
                path = relay_path;
            }
            Ok(HostHandshakeStep::Ignored) | Err(_) => {}
        }
    }
    Err("Host E2EE handshake timed out waiting for ClientKeyExchange".into())
}

#[cfg(test)]
mod transport_bench {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use omnidesk_proto::{
        ChromaSubsampling, CodecFormat, SessionMessage, encode_blind_relay_packet, encode_frame,
    };
    use tokio::net::{TcpListener, TcpStream};

    fn video(seq: u64, payload: usize) -> SessionMessage {
        SessionMessage::VideoFrame {
            seq,
            pts_us: 0,
            display_id: 0,
            width: 1920,
            height: 1080,
            codec: CodecFormat::H264,
            chroma: ChromaSubsampling::Yuv420,
            keyframe: payload >= 100_000,
            tiles: Vec::new(),
            bitstream: vec![0xAB; payload],
        }
    }

    async fn send_chunked(
        session: &mut EncryptedUdpPeerSession,
        msg: &SessionMessage,
        max_chunk: usize,
    ) -> Result<(), String> {
        let framed = encode_frame(msg).map_err(|e| e.to_string())?;
        let msg_id = session.next_msg_id;
        session.next_msg_id = session.next_msg_id.wrapping_add(1);
        let chunks: Vec<&[u8]> = if framed.is_empty() {
            vec![&[][..]]
        } else {
            framed.chunks(max_chunk.max(1)).collect()
        };
        let total_chunks = u16::try_from(chunks.len()).map_err(|_| "too many chunks".to_owned())?;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut plain = Vec::with_capacity(8 + chunk.len());
            plain.extend_from_slice(&msg_id.to_be_bytes());
            plain.extend_from_slice(&(idx as u16).to_be_bytes());
            plain.extend_from_slice(&total_chunks.to_be_bytes());
            plain.extend_from_slice(chunk);
            let sealed = session
                .cipher
                .seal_packet(&plain)
                .map_err(|e| e.to_string())?;
            match session.path {
                P2pTransportPath::DirectUdp(peer) => {
                    let mut pkt = Vec::with_capacity(1 + sealed.len());
                    pkt.push(DIRECT_E2EE_MAGIC);
                    pkt.extend_from_slice(&sealed);
                    session
                        .socket
                        .send_to(&pkt, peer)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                P2pTransportPath::BlindRelay {
                    relay_addr,
                    session_tag,
                    ..
                } => {
                    let wire = encode_blind_relay_packet(&session_tag, &sealed);
                    session
                        .socket
                        .send_to(&wire, relay_addr)
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    }

    async fn splice(left: TcpStream, right: TcpStream) {
        let left = match tokio_tungstenite::accept_async(left).await {
            Ok(s) => s,
            Err(_) => return,
        };
        let right = match tokio_tungstenite::accept_async(right).await {
            Ok(s) => s,
            Err(_) => return,
        };
        let (mut left_tx, mut left_rx) = left.split();
        let (mut right_tx, mut right_rx) = right.split();
        loop {
            tokio::select! {
                msg = left_rx.next() => {
                    if !forward(&mut right_tx, &mut left_tx, msg).await { break; }
                }
                msg = right_rx.next() => {
                    if !forward(&mut left_tx, &mut right_tx, msg).await { break; }
                }
            }
        }
    }

    async fn forward<T, U>(
        dst: &mut T,
        src: &mut U,
        msg: Option<Result<WsMessage, tokio_tungstenite::tungstenite::Error>>,
    ) -> bool
    where
        T: SinkExt<WsMessage> + Unpin,
        U: SinkExt<WsMessage> + Unpin,
    {
        match msg {
            Some(Ok(WsMessage::Binary(bin))) => dst.send(WsMessage::Binary(bin)).await.is_ok(),
            Some(Ok(WsMessage::Ping(p))) => src.send(WsMessage::Pong(p)).await.is_ok(),
            Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => false,
            _ => true,
        }
    }

    async fn ws_relay_url() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (left, _) = listener.accept().await.expect("accept left");
            let (right, _) = listener.accept().await.expect("accept right");
            let _ = left.set_nodelay(true);
            let _ = right.set_nodelay(true);
            splice(left, right).await;
        });
        format!("ws://127.0.0.1:{port}/ws/session")
    }

    async fn tcp_pair() -> (
        EncryptedUdpPeerSession,
        EncryptedUdpPeerSession,
        Arc<LocalWsUdpBridge>,
        Arc<LocalWsUdpBridge>,
    ) {
        let url = ws_relay_url().await;
        let url_b = url.clone();
        // Both clients must be connecting before the relay finishes either WebSocket
        // handshake: the relay accepts both TCP sockets first, then upgrades them.
        let bridge_a_task = tokio::spawn(async move { LocalWsUdpBridge::connect(url).await });
        let bridge_b = LocalWsUdpBridge::connect(url_b).await.expect("bridge b");
        let bridge_a = bridge_a_task
            .await
            .expect("bridge a task")
            .expect("bridge a");
        let (mut host, mut client) = EncryptedUdpPeerSession::establish_loopback_pair()
            .await
            .expect("keys");
        let tag = [9u8; 16];
        host.path = P2pTransportPath::BlindRelay {
            relay_addr: bridge_a.local_server_addr,
            session_tag: tag,
            granted_kbps: None,
        };
        client.path = P2pTransportPath::BlindRelay {
            relay_addr: bridge_b.local_server_addr,
            session_tag: tag,
            granted_kbps: None,
        };
        host._ws_bridge = Some(Arc::clone(&bridge_a));
        client._ws_bridge = Some(Arc::clone(&bridge_b));
        let _ = host
            .socket
            .send_to(&[1u8], bridge_a.local_server_addr)
            .await;
        let _ = client
            .socket
            .send_to(&[1u8], bridge_b.local_server_addr)
            .await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        (host, client, bridge_a, bridge_b)
    }

    fn spawn_echo(mut peer: EncryptedUdpPeerSession) {
        tokio::spawn(async move {
            loop {
                let msg = match peer.recv_message(Duration::from_secs(2)).await {
                    Ok(msg) => msg,
                    Err(_) => break,
                };
                let (id, stop) = match &msg {
                    SessionMessage::FrameTimingProbe { probe_id, .. } => {
                        (*probe_id, *probe_id == u64::MAX)
                    }
                    SessionMessage::VideoFrame { seq, .. } => (*seq, false),
                    _ => continue,
                };
                if peer
                    .send_message(&SessionMessage::FrameTimingAck {
                        probe_id: id,
                        sent_at_us: 0,
                        host_to_client_oneway_us: 0,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                if stop {
                    break;
                }
            }
        });
    }

    async fn roundtrip(
        client: &mut EncryptedUdpPeerSession,
        msg: SessionMessage,
        id: u64,
        coalesced: bool,
    ) -> Option<u128> {
        let started = Instant::now();
        let sent = if coalesced {
            send_chunked(client, &msg, 32 * 1024).await
        } else {
            client.send_message(&msg).await.map(|_| ())
        };
        if sent.is_err() {
            return None;
        }
        let deadline = Instant::now() + Duration::from_millis(800);
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match client.recv_message(rem).await {
                Ok(SessionMessage::FrameTimingAck { probe_id, .. }) if probe_id == id => {
                    return Some(started.elapsed().as_micros());
                }
                Ok(_) => continue,
                Err(_) => return None,
            }
        }
        None
    }

    fn report(path: &str, kind: &str, samples: &[u128]) {
        if samples.is_empty() {
            eprintln!("BENCH path={path} kind={kind} n=0");
            return;
        }
        let mut v = samples.to_vec();
        v.sort_unstable();
        let pick = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
        let avg = v.iter().copied().sum::<u128>() / v.len() as u128;
        eprintln!(
            "BENCH path={path} kind={kind} n={} min_us={} p50_us={} p99_us={} avg_us={}",
            v.len(),
            v[0],
            pick(0.50),
            pick(0.99),
            avg
        );
    }

    async fn measure(path: &str, mut client: EncryptedUdpPeerSession, coalesced: bool) {
        let mut small = Vec::new();
        for id in 0..48u64 {
            if let Some(us) = roundtrip(
                &mut client,
                SessionMessage::FrameTimingProbe {
                    probe_id: id,
                    sent_at_us: 0,
                    target_bitrate_kbps: 0,
                },
                id,
                coalesced,
            )
            .await
                && id >= 8
            {
                small.push(us);
            }
        }
        report(path, "input_rtt", &small);

        let mut pframe = Vec::new();
        for seq in 1_000..1_012u64 {
            if let Some(us) = roundtrip(&mut client, video(seq, 16 * 1024), seq, coalesced).await {
                pframe.push(us);
            }
        }
        report(path, "pframe_16kib_rtt", &pframe);

        let mut key = Vec::new();
        for seq in 2_000..2_006u64 {
            if let Some(us) = roundtrip(&mut client, video(seq, 160 * 1024), seq, coalesced).await {
                key.push(us);
            }
        }
        report(path, "keyframe_160kib_rtt", &key);
        if path == "tcp" {
            assert_eq!(key.len(), 6, "TCP relay dropped a 160 KiB keyframe");
            let mut sorted = key.clone();
            sorted.sort_unstable();
            assert!(
                sorted[sorted.len() / 2] < 20_000,
                "TCP relay keyframe p50 {} us",
                sorted[sorted.len() / 2]
            );
        }

        let burst_started = Instant::now();
        let mut queued = 0u64;
        for seq in 3_000..3_008u64 {
            let msg = video(seq, 160 * 1024);
            let ok = if coalesced {
                send_chunked(&mut client, &msg, 32 * 1024).await.is_ok()
            } else {
                client.send_message(&msg).await.is_ok()
            };
            if ok {
                queued += 1;
            }
        }
        let ack = roundtrip(
            &mut client,
            SessionMessage::FrameTimingProbe {
                probe_id: 3_100,
                sent_at_us: 0,
                target_bitrate_kbps: 0,
            },
            3_100,
            coalesced,
        )
        .await;
        if ack.is_some() {
            let us = burst_started.elapsed().as_micros().max(1);
            let bytes = queued * 160 * 1024;
            let mbps = (bytes as f64 * 8.0) / (us as f64);
            eprintln!(
                "BENCH path={path} kind=keyframe_burst frames={queued} wall_us={us} payload_mbps={mbps:.1}"
            );
        } else {
            eprintln!("BENCH path={path} kind=keyframe_burst frames={queued} wall_us=timeout");
        }
        let _ = client
            .send_message(&SessionMessage::FrameTimingProbe {
                probe_id: u64::MAX,
                sent_at_us: 0,
                target_bitrate_kbps: 0,
            })
            .await;
    }

    #[tokio::test]
    async fn transport_direct_vs_tcp_bench() {
        crate::enable_high_resolution_timer();
        let (host, client) = EncryptedUdpPeerSession::establish_loopback_pair()
            .await
            .expect("direct pair");
        spawn_echo(host);
        measure("direct", client, false).await;

        let (host, client, bridge_a, bridge_b) = tcp_pair().await;
        spawn_echo(host);
        measure("tcp", client, false).await;
        drop(bridge_a);
        drop(bridge_b);

        let (host, client, bridge_a, bridge_b) = tcp_pair().await;
        spawn_echo(host);
        measure("tcp_coalesced", client, true).await;
        drop(bridge_a);
        drop(bridge_b);
    }
}

enum HostHandshakeStep {
    KeyExchange(SessionMessage),
    SwitchedToRelay(P2pTransportPath),
    Ignored,
}

/// One slice of the host handshake wait. A `PeerRelayReady` for this session, while
/// we are still on a direct path, means the controller gave up punching.
async fn recv_host_handshake_step(
    socket: &UdpSocket,
    path: &P2pTransportPath,
    server_addr: SocketAddr,
    session_id: Uuid,
    timeout: Duration,
) -> Result<HostHandshakeStep, String> {
    let mut buf = vec![0u8; 65_536];
    let deadline = Instant::now() + timeout;
    let normalized_server = normalize_socket_addr(server_addr);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("E2EE handshake timed out".into());
        }
        let (n, src) = match tokio::time::timeout(rem, recv_from_compat(socket, &mut buf))
            .await
            .map_err(|_| "E2EE handshake timed out".to_owned())?
        {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e.to_string()),
        };
        let raw = &buf[..n];
        if src == normalized_server
            && matches!(path, P2pTransportPath::DirectUdp(_))
            && let Ok((
                SignalEnvelope::PeerRelayReady {
                    session_id: sid,
                    relay_addr,
                    session_tag,
                    grant,
                },
                _,
            )) = decode_frame::<SignalEnvelope>(raw)
            && sid == session_id
        {
            let path = P2pTransportPath::granted_relay(relay_addr, session_tag, &grant);
            let prime = encode_blind_relay_packet(&session_tag, b"prime-host");
            let _ = send_to_compat(socket, &prime, normalize_socket_addr(relay_addr)).await;
            return Ok(HostHandshakeStep::SwitchedToRelay(path));
        }
        if raw.len() <= 128
            && let Ok((
                DiscoPacket::Ping {
                    tx_id,
                    session_id: sid,
                    sent_at_us,
                    ..
                },
                _,
            )) = decode_frame::<DiscoPacket>(raw)
            && sid == session_id
        {
            let pong = DiscoPacket::Pong {
                tx_id,
                session_id: sid,
                observed_sender_addr: src,
                sent_at_us,
            };
            if let Ok(b) = encode_frame(&pong) {
                let _ = send_to_compat(socket, &b, src).await;
            }
            continue;
        }
        let inner = match *path {
            P2pTransportPath::DirectUdp(_) => raw,
            P2pTransportPath::BlindRelay { session_tag, .. } => {
                if let Ok((tag, body)) = decode_blind_relay_packet(raw)
                    && tag == session_tag
                {
                    body
                } else {
                    continue;
                }
            }
        };
        if let Ok((msg, _)) = decode_frame::<SessionMessage>(inner) {
            return Ok(match msg {
                SessionMessage::ClientKeyExchange { .. } => HostHandshakeStep::KeyExchange(msg),
                _ => HostHandshakeStep::Ignored,
            });
        }
    }
}

/// Host-side: accepts one incoming `WakeAndPunch` (or `PeerRelayReady`) on a registered UDP socket,
/// optionally servicing blind `PeerRelay` slots (`PeerRelaySlotPrepare` + `0x52` packets) while idle.
pub async fn accept_incoming_p2p_session_with_relay(
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    host_sk: &SigningKey,
    host_device_id: &str,
    host_cert: HostCertificateWire,
    peer_relay: Option<Arc<BlindPeerRelayNode>>,
) -> Result<EncryptedUdpPeerSession, String> {
    accept_incoming_p2p_session_with_keepalive(
        socket,
        server_addr,
        host_sk,
        host_device_id,
        host_cert,
        peer_relay,
        None,
        None,
        None,
    )
    .await
}

/// Host-side convenience wrapper without blind PeerRelay assistance.
pub async fn accept_incoming_p2p_session(
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    host_sk: &SigningKey,
    host_device_id: &str,
    host_cert: HostCertificateWire,
) -> Result<EncryptedUdpPeerSession, String> {
    accept_incoming_p2p_session_with_relay(
        socket,
        server_addr,
        host_sk,
        host_device_id,
        host_cert,
        None,
    )
    .await
}

/// Host-side access policy controlling incoming remote sessions.
#[derive(Debug, Clone)]
pub struct HostAuthPolicy<'a> {
    /// Master switch: if `false`, ALL incoming remote control attempts (including same account) are rejected.
    pub allow_incoming_control: bool,
    /// When `true` and `host_group_hash` matches the controller's cryptographic proof, skip password prompt.
    pub allow_same_account_direct: bool,
    /// Console Zero-Trust Lock: when `true`, reject any peer that cannot prove ownership of `host_group_hash`
    /// even if they possess a temporary access code or permanent password.
    pub same_account_only: bool,
    /// Account isolation hash from Console login (`None` if host is not signed into an account).
    pub host_group_hash: Option<[u8; 32]>,
    /// Allowed temporary verification codes.
    pub expected_codes: &'a [&'a str],
    /// Independent permanent unattended password (allows privacy curtain & unattended login).
    pub permanent_password: Option<&'a FixedPassword>,
    /// Whether incoming non-same-account sessions must also pass RFC 6238 TOTP 2FA verification.
    pub require_2fa: bool,
    /// Raw TOTP shared secret bytes when `require_2fa` is enabled.
    pub totp_secret: Option<&'a [u8]>,
}

/// Host-side zero-cleartext Argon2id + BLAKE3 challenge-response verification over an active E2EE session.
///
/// Enforces:
/// 1. `allow_incoming_control`: if `false`, rejects every peer (including same-account).
/// 2. `allow_same_account_direct`: if `true`, accepts a peer proving ownership of the same `group_hash`
///    bound to the session `transcript_hash` without requiring an access password.
/// 3. Otherwise requires a valid Argon2id + BLAKE3 proof matching one of `expected_codes`.
pub async fn authenticate_host_session(
    session: &mut EncryptedUdpPeerSession,
    policy: &HostAuthPolicy<'_>,
    displays: Vec<DisplayInfoWire>,
) -> Result<&'static str, String> {
    if !policy.allow_incoming_control {
        let reason = "CONTROL_DISABLED:对方设备已禁止远程控制";
        session
            .send_final_and_close(
                &SessionMessage::AuthResult {
                    accepted: false,
                    reason: Some(reason.to_owned()),
                    displays: vec![],
                    negotiated_codec: CodecFormat::TileLz4,
                    new_trusted_device_token: None,
                },
                reason,
            )
            .await;
        return Err("incoming remote control disabled by host policy".to_owned());
    }

    let mut salt = [0u8; 16];
    let mut challenge = [0u8; 32];
    match policy.permanent_password {
        Some(fixed) => salt = fixed.salt,
        None => OsRng.fill_bytes(&mut salt),
    }
    OsRng.fill_bytes(&mut challenge);

    let enforce_2fa = policy.require_2fa && policy.totp_secret.is_some();
    let challenge_pkt = SessionMessage::AuthChallenge {
        salt,
        challenge,
        require_2fa: enforce_2fa,
    };
    let auth_deadline = Instant::now() + Duration::from_secs(12);
    let resp = if session.is_quic() {
        session.send_message(&challenge_pkt).await?;
        let rem = auth_deadline.saturating_duration_since(Instant::now());
        session
            .recv_message(rem)
            .await
            .map_err(|e| format!("waiting for AuthResponse failed: {e}"))?
    } else {
        loop {
            session.send_message(&challenge_pkt).await?;
            let rem = auth_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(
                    "waiting for AuthResponse failed: timed out waiting for encrypted peer message"
                        .to_owned(),
                );
            }
            let step = rem.min(Duration::from_millis(1500));
            match session.recv_message(step).await {
                Ok(msg) => break msg,
                Err(_) if Instant::now() < auth_deadline => continue,
                Err(e) => return Err(format!("waiting for AuthResponse failed: {e}")),
            }
        }
    };

    let (proof, totp_code, trusted_device_token) = match resp {
        SessionMessage::AuthResponse {
            proof,
            totp_code,
            trusted_device_token,
            ..
        } => (proof, totp_code, trusted_device_token),
        other => {
            let reason = "AUTH_REJECTED:协议错误：未完成访问鉴权";
            session
                .send_final_and_close(
                    &SessionMessage::AuthResult {
                        accepted: false,
                        reason: Some(reason.to_owned()),
                        displays: vec![],
                        negotiated_codec: CodecFormat::TileLz4,
                        new_trusted_device_token: None,
                    },
                    reason,
                )
                .await;
            return Err(format!("expected AuthResponse, got {other:?}"));
        }
    };

    // 1. Verify cryptographic same-account proof bound to this E2EE session transcript
    let same_account_verified = match (policy.host_group_hash, trusted_device_token.as_deref()) {
        (Some(gh), Some(tok)) if tok.len() == 32 => {
            let mut tok_arr = [0u8; 32];
            tok_arr.copy_from_slice(tok);
            let expected_acct = compute_auth_proof(&gh, &challenge, &session.transcript_hash);
            constant_time_eq_32(&tok_arr, &expected_acct)
        }
        _ => false,
    };

    // 1a. Enforce Console Same-Account Zero-Trust Lock (reject non-same-account peers even with access code)
    if policy.same_account_only && !same_account_verified {
        let reason = "CONTROL_DISABLED:对方设备已开启仅限同账户连接（零信任锁定）";
        session
            .send_final_and_close(
                &SessionMessage::AuthResult {
                    accepted: false,
                    reason: Some(reason.to_owned()),
                    displays: vec![],
                    negotiated_codec: CodecFormat::TileLz4,
                    new_trusted_device_token: None,
                },
                reason,
            )
            .await;
        return Err("authentication rejected: same_account_only zero-trust lock active".to_owned());
    }

    if same_account_verified && policy.allow_same_account_direct {
        session
            .send_message(&SessionMessage::AuthResult {
                accepted: true,
                reason: None,
                displays,
                negotiated_codec: CodecFormat::TileLz4,
                new_trusted_device_token: None,
            })
            .await?;
        session.activate_pending_direct_upgrade();
        return Ok("same_account");
    }

    // 2. If client attempted passwordless connect (zero proof), prompt for access code clearly
    if proof == [0u8; 32] {
        let msg = if same_account_verified && !policy.allow_same_account_direct {
            "AUTH_REQUIRED:对方设备已关闭同账户免密直连，请输入验证码或访问密码"
        } else {
            "AUTH_REQUIRED:请输入对方设备的验证码或访问密码"
        };
        session
            .send_final_and_close(
                &SessionMessage::AuthResult {
                    accepted: false,
                    reason: Some(msg.to_owned()),
                    displays: vec![],
                    negotiated_codec: CodecFormat::TileLz4,
                    new_trusted_device_token: None,
                },
                msg,
            )
            .await;
        return Err("authentication required: access code missing".to_owned());
    }

    // 3. Verify Argon2id + BLAKE3 password proof (permanent unattended password vs temporary code)
    let mut matched_method: Option<&'static str> = None;
    if let Some(fixed) = policy.permanent_password {
        let expected_proof =
            compute_auth_proof(&fixed.verifier, &challenge, &session.transcript_hash);
        if constant_time_eq_32(&proof, &expected_proof) {
            matched_method = Some("permanent_password");
        }
    }

    if matched_method.is_none() {
        for candidate in policy.expected_codes {
            let code = candidate.trim();
            if code.is_empty() {
                continue;
            }
            if let Ok(verifier) = derive_password_verifier(code, &salt) {
                let expected_proof =
                    compute_auth_proof(&verifier, &challenge, &session.transcript_hash);
                if constant_time_eq_32(&proof, &expected_proof) {
                    matched_method = Some("access_code");
                    break;
                }
            }
        }
    }

    if let Some(method) = matched_method {
        if enforce_2fa {
            let secret = policy.totp_secret.unwrap_or(&[]);
            let now_u64 = u64::try_from(now_unix()).unwrap_or(0);
            let totp_ok = totp_code
                .as_deref()
                .map(str::trim)
                .is_some_and(|code| omnidesk_crypto::verify_totp(secret, code, now_u64));
            if !totp_ok {
                let reason = "AUTH_2FA_REQUIRED:对方设备已启用 TOTP 两步验证，请输入 6 位动态码";
                session
                    .send_final_and_close(
                        &SessionMessage::AuthResult {
                            accepted: false,
                            reason: Some(reason.to_owned()),
                            displays: vec![],
                            negotiated_codec: CodecFormat::TileLz4,
                            new_trusted_device_token: None,
                        },
                        reason,
                    )
                    .await;
                return Err("authentication rejected: invalid or missing TOTP 2FA code".to_owned());
            }
        }
        session
            .send_message(&SessionMessage::AuthResult {
                accepted: true,
                reason: None,
                displays,
                negotiated_codec: CodecFormat::TileLz4,
                new_trusted_device_token: None,
            })
            .await?;
        session.activate_pending_direct_upgrade();
        Ok(method)
    } else {
        let reason = "AUTH_REJECTED:验证码或访问密码错误";
        session
            .send_final_and_close(
                &SessionMessage::AuthResult {
                    accepted: false,
                    reason: Some(reason.to_owned()),
                    displays: vec![],
                    negotiated_codec: CodecFormat::TileLz4,
                    new_trusted_device_token: None,
                },
                reason,
            )
            .await;
        Err("authentication rejected: invalid access code".to_owned())
    }
}

fn extract_quic_close_auth_reason(err: &str, had_password: bool) -> Option<String> {
    if let Some((_, rest)) = err.split_once("application_closed:") {
        let reason = rest.strip_suffix(']').unwrap_or(rest).trim();
        if reason.starts_with("AUTH_REQUIRED:")
            || reason.starts_with("AUTH_REJECTED:")
            || reason.starts_with("CONTROL_DISABLED:")
            || reason.starts_with("AUTH_2FA_REQUIRED:")
        {
            return Some(reason.to_owned());
        }
        // Backward compatibility with v0.2.7 hosts whose `Drop` sent `session_closed` right after
        // writing an `AuthResult(accepted: false)` that got preempted by `CONNECTION_CLOSE`.
        if reason == "session_closed" {
            return Some(if had_password {
                "AUTH_REJECTED:验证码或访问密码错误（或对方设备已拒绝连接）".to_owned()
            } else {
                "AUTH_REQUIRED:请输入对方设备的验证码或访问密码".to_owned()
            });
        }
    }
    None
}

/// Controller-side zero-cleartext Argon2id + BLAKE3 challenge-response authentication over an active E2EE session.
///
/// If `client_group_hash` is provided, sends a transcript-bound same-account proof so hosts with
/// `allow_same_account_direct = true` can authorize the session without prompting for a password.
pub async fn authenticate_client_session(
    session: &mut EncryptedUdpPeerSession,
    access_code: Option<&str>,
    client_group_hash: Option<[u8; 32]>,
) -> Result<Vec<DisplayInfoWire>, String> {
    let trimmed_code = access_code.map(str::trim).filter(|s| !s.is_empty());
    if trimmed_code.is_none() && client_group_hash.is_none() {
        return Err("AUTH_REQUIRED:请输入对方设备的验证码或访问密码".to_owned());
    }

    let had_password = trimmed_code.is_some();
    let challenge_msg = session
        .recv_message(Duration::from_secs(12))
        .await
        .map_err(|e| {
            extract_quic_close_auth_reason(&e, had_password)
                .unwrap_or_else(|| format!("等待被控端安全验证挑战超时: {e}"))
        })?;

    let (salt, challenge, require_2fa) = match challenge_msg {
        SessionMessage::AuthChallenge {
            salt,
            challenge,
            require_2fa,
        } => (salt, challenge, require_2fa),
        SessionMessage::AuthResult {
            accepted: false,
            reason,
            ..
        } => {
            let r = reason.unwrap_or_else(|| {
                "AUTH_REJECTED:被控端拒绝连接（可能已禁止远程控制或触发限流）".to_owned()
            });
            return Err(r);
        }
        other => {
            return Err(format!("被控端安全验证协议异常: {other:?}"));
        }
    };

    let (effective_code, parsed_totp) = match trimmed_code {
        Some(raw) if require_2fa => {
            if let Some((pw, otp)) = raw.rsplit_once("::") {
                (Some(pw.trim()), Some(otp.trim().to_owned()))
            } else {
                (Some(raw), None)
            }
        }
        other => (other, None),
    };

    let proof = match effective_code.filter(|s| !s.is_empty()) {
        Some(code) => {
            let verifier = derive_password_verifier(code, &salt)
                .map_err(|e| format!("密码密钥派生失败: {e}"))?;
            compute_auth_proof(&verifier, &challenge, &session.transcript_hash)
        }
        None => [0u8; 32],
    };

    let trusted_device_token = client_group_hash
        .map(|gh| compute_auth_proof(&gh, &challenge, &session.transcript_hash).to_vec());

    let auth_resp_pkt = SessionMessage::AuthResponse {
        proof,
        use_permanent_password: false,
        totp_code: parsed_totp,
        trusted_device_token,
    };
    let result_deadline = Instant::now() + Duration::from_secs(12);
    let result_msg = if session.is_quic() {
        if let Err(e) = session.send_message(&auth_resp_pkt).await {
            if let Some(auth_reason) = extract_quic_close_auth_reason(&e, had_password) {
                return Err(auth_reason);
            }
            return Err(e);
        }
        loop {
            let rem = result_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(
                    "等待被控端验证结果超时: timed out waiting for encrypted peer message"
                        .to_owned(),
                );
            }
            match session.recv_message(rem).await {
                Ok(SessionMessage::AuthChallenge { .. }) => continue,
                Ok(msg) => break msg,
                Err(e) => {
                    if let Some(auth_reason) = extract_quic_close_auth_reason(&e, had_password) {
                        return Err(auth_reason);
                    }
                    return Err(format!("等待被控端验证结果失败: {e}"));
                }
            }
        }
    } else {
        let mut need_send = true;
        loop {
            if need_send {
                session.send_message(&auth_resp_pkt).await?;
            }
            let rem = result_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(
                    "等待被控端验证结果超时: timed out waiting for encrypted peer message"
                        .to_owned(),
                );
            }
            let step = rem.min(Duration::from_millis(1500));
            match session.recv_message(step).await {
                Ok(SessionMessage::AuthChallenge { .. }) => {
                    // Ignore duplicate retransmitted AuthChallenge while waiting for AuthResult
                    need_send = false;
                    continue;
                }
                Ok(msg) => break msg,
                Err(_) if Instant::now() < result_deadline => {
                    need_send = true;
                    continue;
                }
                Err(e) => return Err(format!("等待被控端验证结果超时: {e}")),
            }
        }
    };

    match result_msg {
        SessionMessage::AuthResult {
            accepted: true,
            displays,
            ..
        } => {
            session.activate_pending_direct_upgrade();
            Ok(displays)
        }
        SessionMessage::AuthResult {
            accepted: false,
            reason,
            ..
        } => {
            let r = reason.unwrap_or_else(|| "验证码或访问密码错误".to_owned());
            if r.starts_with("AUTH_REQUIRED:")
                || r.starts_with("AUTH_REJECTED:")
                || r.starts_with("CONTROL_DISABLED:")
            {
                Err(r)
            } else {
                Err(format!("AUTH_REJECTED:{r}"))
            }
        }
        other => Err(format!("被控端验证响应异常: {other:?}")),
    }
}

#[cfg(test)]
mod relay_grant_tests {
    use super::*;

    /// Both ends must know what the relay granted, whichever way they learn of the relay.
    #[tokio::test]
    async fn the_relay_grant_reaches_the_session_path() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let session_id = Uuid::new_v4();
        let session_tag = [5u8; 16];
        let ready = encode_frame(&SignalEnvelope::PeerRelayReady {
            session_id,
            relay_addr: server_addr,
            session_tag,
            grant: SignedPeerRelayGrant {
                payload: omnidesk_proto::PeerRelayGrantPayload {
                    grant_id: Uuid::new_v4(),
                    session_tag,
                    max_kbps: 4_096,
                    max_bytes: 1,
                    expires_at_unix: 0,
                },
                signature: Vec::new(),
            },
        })
        .unwrap();
        let expected = P2pTransportPath::BlindRelay {
            relay_addr: server_addr,
            session_tag,
            granted_kbps: Some(4_096),
        };
        let to = socket.local_addr().unwrap();
        let announce = || server.send_to(&ready, to);

        announce().await.unwrap();
        let path = request_blind_relay_path(&socket, server_addr, session_id, "a", "b", None);
        assert_eq!(path.await.unwrap(), expected);

        announce().await.unwrap();
        let path = wait_for_host_relay(&socket, server_addr, session_id);
        assert_eq!(path.await.unwrap(), expected);

        announce().await.unwrap();
        let path = punch_or_accept_host_relay(
            Arc::clone(&socket),
            server_addr,
            session_id,
            "b".to_owned(),
            vec!["127.0.0.1:9".parse().unwrap()],
            Duration::from_secs(2),
        );
        assert_eq!(path.await.unwrap(), expected);

        announce().await.unwrap();
        let direct = P2pTransportPath::DirectUdp("127.0.0.1:9".parse().unwrap());
        let step = recv_host_handshake_step(
            &socket,
            &direct,
            server_addr,
            session_id,
            Duration::from_secs(2),
        );
        assert!(matches!(
            step.await,
            Ok(HostHandshakeStep::SwitchedToRelay(path)) if path == expected
        ));
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn access_code_persists_and_proof_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let c1 = load_or_generate_access_code(dir.path()).expect("gen");
        assert_eq!(c1.len(), 6);
        let c2 = load_or_generate_access_code(dir.path()).expect("reload");
        assert_eq!(c1, c2);

        let salt = [0x11u8; 16];
        let challenge = [0x22u8; 32];
        let transcript = [0x33u8; 32];
        let v_ok = derive_password_verifier(&c1, &salt).expect("argon2");
        let v_bad = derive_password_verifier("wrong-code", &salt).expect("argon2");
        let p_ok = compute_auth_proof(&v_ok, &challenge, &transcript);
        let p_bad = compute_auth_proof(&v_bad, &challenge, &transcript);
        assert!(constant_time_eq_32(&p_ok, &p_ok));
        assert!(!constant_time_eq_32(&p_ok, &p_bad));
    }

    #[tokio::test]
    async fn tuned_udp_session_transfers_multichunk_video_frames_with_stray_packets() {
        let host_sock = Arc::new(bind_tuned_udp_socket("127.0.0.1:0").expect("host bind"));
        let client_sock = Arc::new(bind_tuned_udp_socket("127.0.0.1:0").expect("client bind"));
        let host_addr = host_sock.local_addr().expect("host addr");
        let client_addr = client_sock.local_addr().expect("client addr");

        let k_a = [0x42u8; 32];
        let k_b = [0x99u8; 32];
        let mut host = EncryptedUdpPeerSession {
            session_id: Uuid::new_v4(),
            local_device_id: "715779457".to_owned(),
            peer_device_id: "254302511".to_owned(),
            path: P2pTransportPath::DirectUdp(client_addr),
            socket: Arc::clone(&host_sock),
            cipher: AeadSessionCipher::new(&k_a, &k_b),
            bulk_cipher: None,
            transcript_hash: [0x11u8; 32],
            bulk_channel_token: [0x22u8; 16],
            handshake_rtt_ms: 1,
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: None,
        };
        let mut client = EncryptedUdpPeerSession {
            session_id: host.session_id,
            local_device_id: "254302511".to_owned(),
            peer_device_id: "715779457".to_owned(),
            path: P2pTransportPath::DirectUdp(host_addr),
            socket: Arc::clone(&client_sock),
            cipher: AeadSessionCipher::new(&k_b, &k_a),
            bulk_cipher: None,
            transcript_hash: [0x11u8; 32],
            bulk_channel_token: [0x22u8; 16],
            handshake_rtt_ms: 1,
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: None,
        };

        // Inject an unauthenticated stray packet (matching DIRECT_E2EE_MAGIC) before valid video chunks.
        let mut stray = vec![DIRECT_E2EE_MAGIC];
        stray.extend_from_slice(&[0xDE; 48]);
        host_sock
            .send_to(&stray, client_addr)
            .await
            .expect("send stray");

        // Send 5 large 96 KiB multi-chunk VideoFrames (> Windows default 64 KiB SO_RCVBUF).
        let payload = vec![0xA5u8; 96 * 1024];
        let sender = tokio::spawn(async move {
            for seq in 0..5u64 {
                let msg = SessionMessage::VideoFrame {
                    seq,
                    pts_us: seq * 16_666,
                    display_id: 0,
                    width: 1920,
                    height: 1080,
                    codec: omnidesk_proto::CodecFormat::H264,
                    chroma: omnidesk_proto::ChromaSubsampling::Yuv420,
                    keyframe: seq == 0,
                    tiles: Vec::new(),
                    bitstream: payload.clone(),
                };
                host.send_message(&msg).await.expect("send VideoFrame");
            }
        });

        for expected_seq in 0..5u64 {
            let received = client
                .recv_message(Duration::from_secs(5))
                .await
                .unwrap_or_else(|e| panic!("recv frame #{expected_seq} failed: {e}"));
            match received {
                SessionMessage::VideoFrame {
                    seq,
                    width,
                    height,
                    bitstream,
                    ..
                } => {
                    assert_eq!(seq, expected_seq);
                    assert_eq!((width, height), (1920, 1080));
                    assert_eq!(bitstream.len(), 96 * 1024);
                }
                other => panic!("unexpected message: {other:?}"),
            }
        }
        sender.await.expect("sender task");
    }

    async fn make_loopback_peer_pair() -> (EncryptedUdpPeerSession, EncryptedUdpPeerSession) {
        let host_sock = Arc::new(bind_tuned_udp_socket("127.0.0.1:0").expect("host bind"));
        let client_sock = Arc::new(bind_tuned_udp_socket("127.0.0.1:0").expect("client bind"));
        let host_addr = host_sock.local_addr().expect("host addr");
        let client_addr = client_sock.local_addr().expect("client addr");
        let k_a = [0x42u8; 32];
        let k_b = [0x99u8; 32];
        let sid = Uuid::new_v4();
        let host = EncryptedUdpPeerSession {
            session_id: sid,
            local_device_id: "960051570".to_owned(),
            peer_device_id: "254302511".to_owned(),
            path: P2pTransportPath::DirectUdp(client_addr),
            socket: host_sock,
            cipher: AeadSessionCipher::new(&k_a, &k_b),
            bulk_cipher: None,
            transcript_hash: [0x55u8; 32],
            bulk_channel_token: [0x66u8; 16],
            handshake_rtt_ms: 1,
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: None,
        };
        let client = EncryptedUdpPeerSession {
            session_id: sid,
            local_device_id: "254302511".to_owned(),
            peer_device_id: "960051570".to_owned(),
            path: P2pTransportPath::DirectUdp(host_addr),
            socket: client_sock,
            cipher: AeadSessionCipher::new(&k_b, &k_a),
            bulk_cipher: None,
            transcript_hash: [0x55u8; 32],
            bulk_channel_token: [0x66u8; 16],
            handshake_rtt_ms: 1,
            next_msg_id: 1,
            reassembly: HashMap::new(),
            sent_cache: SentChunkRing::default(),
            pending_kx_reply: None,
            _ws_bridge: None,
            _port_map_guard: None,
            upgrade_ping_task: None,
            hard_upgrade_rx: None,
            relay_release_ctx: None,
            draining_relay: None,
            upgraded_to_direct: false,
            last_upgrade_duration_ms: None,
            pending_direct_upgrade: None,
            quic: None,
        };
        (host, client)
    }

    #[tokio::test]
    async fn same_account_direct_and_same_account_only_policies_work_independently() {
        let gh = [0xABu8; 32];
        let other_gh = [0xCDu8; 32];

        // Case 1 (default): allow_same_account_direct = true, same_account_only = false
        // Same-account peer connects WITHOUT code!
        {
            let (mut host, mut client) = make_loopback_peer_pair().await;
            let host_task = tokio::spawn(async move {
                let policy = HostAuthPolicy {
                    allow_incoming_control: true,
                    allow_same_account_direct: true,
                    same_account_only: false,
                    host_group_hash: Some(gh),
                    expected_codes: &["abc123"],
                    permanent_password: None,
                    require_2fa: false,
                    totp_secret: None,
                };
                authenticate_host_session(&mut host, &policy, vec![]).await
            });
            let client_res = authenticate_client_session(&mut client, None, Some(gh)).await;
            assert!(
                client_res.is_ok(),
                "same-account passwordless connect failed: {client_res:?}"
            );
            assert_eq!(
                host_task.await.expect("join").expect("host auth"),
                "same_account"
            );
        }

        // The stored verifier accepts the fixed password, and a temporary code still works
        // next to it with the same salt. Anything else is refused.
        let fixed = FixedPassword::new(" Long-Pass 1 ").expect("fixed password");
        for (given, expected) in [
            ("Long-Pass 1", Some("permanent_password")),
            ("abc123", Some("access_code")),
            ("long-pass 1", None),
        ] {
            let (mut host, mut client) = make_loopback_peer_pair().await;
            let fixed = fixed.clone();
            let host_task = tokio::spawn(async move {
                let policy = HostAuthPolicy {
                    allow_incoming_control: true,
                    allow_same_account_direct: true,
                    same_account_only: false,
                    host_group_hash: Some(gh),
                    expected_codes: &["abc123"],
                    permanent_password: Some(&fixed),
                    require_2fa: false,
                    totp_secret: None,
                };
                authenticate_host_session(&mut host, &policy, vec![]).await
            });
            let client_res = authenticate_client_session(&mut client, Some(given), None).await;
            assert_eq!(client_res.is_ok(), expected.is_some(), "{given}");
            assert_eq!(host_task.await.expect("join").ok(), expected, "{given}");
        }

        // Case 2: Console Zero-Trust Lock ON (same_account_only = true, allow_same_account_direct = true)
        // Other-account peer MUST be rejected even with valid temporary code!
        {
            let (mut host, mut client) = make_loopback_peer_pair().await;
            let host_task = tokio::spawn(async move {
                let policy = HostAuthPolicy {
                    allow_incoming_control: true,
                    allow_same_account_direct: true,
                    same_account_only: true,
                    host_group_hash: Some(gh),
                    expected_codes: &["abc123"],
                    permanent_password: None,
                    require_2fa: false,
                    totp_secret: None,
                };
                authenticate_host_session(&mut host, &policy, vec![]).await
            });
            let client_err =
                authenticate_client_session(&mut client, Some("abc123"), Some(other_gh))
                    .await
                    .expect_err("other account must be blocked by same_account_only lock");
            assert!(
                client_err.starts_with("CONTROL_DISABLED:"),
                "unexpected err: {client_err}"
            );
            assert!(host_task.await.expect("join").is_err());
        }

        // Case 3: allow_same_account_direct = false, same_account_only = false
        // Same-account peer without code gets explicit AUTH_REQUIRED prompt.
        {
            let (mut host, mut client) = make_loopback_peer_pair().await;
            let host_task = tokio::spawn(async move {
                let policy = HostAuthPolicy {
                    allow_incoming_control: true,
                    allow_same_account_direct: false,
                    same_account_only: false,
                    host_group_hash: Some(gh),
                    expected_codes: &["abc123"],
                    permanent_password: None,
                    require_2fa: false,
                    totp_secret: None,
                };
                authenticate_host_session(&mut host, &policy, vec![]).await
            });
            let client_err = authenticate_client_session(&mut client, None, Some(gh))
                .await
                .expect_err("same-account without code should prompt when direct disabled");
            assert!(
                client_err.starts_with("AUTH_REQUIRED:"),
                "unexpected err: {client_err}"
            );
            assert!(host_task.await.expect("join").is_err());
        }
    }

    #[test]
    fn clear_text_fixed_password_file_is_replaced_by_a_verifier() {
        let dir = tempfile::tempdir().expect("tempdir");
        let legacy = dir.path().join("unattended_password");
        fs::write(&legacy, "Hunter2 Hunter2\n").expect("legacy file");
        let first = FixedPassword::load(dir.path()).expect("load").expect("set");
        assert!(!legacy.exists());
        for entry in fs::read_dir(dir.path()).expect("dir") {
            let raw = fs::read(entry.expect("entry").path()).expect("read");
            assert!(!raw.windows(7).any(|w| w == b"Hunter2"));
        }
        assert!(FixedPassword::load(dir.path()).expect("load") == Some(first));
        FixedPassword::save(dir.path(), None).expect("clear");
        assert!(FixedPassword::load(dir.path()).expect("load").is_none());
    }

    #[test]
    fn multi_node_ranking_prioritizes_target_node_and_failover_classifies_peer_offline() {
        use omnidesk_proto::{NetMapPayload, NodeTelemetry, SignalNodeInfo};

        let mk_node = |id: &str, ip: &str, status: NodeLifecycle| SignalNodeInfo {
            node_id: id.to_owned(),
            region_id: "test".to_owned(),
            host_domain: String::new(),
            ipv4_addrs: vec![ip.parse().unwrap()],
            ipv6_addrs: vec![],
            stun_alt_port: 0,
            ws_port: 36580,
            node_pubkey: [0x11u8; 32],
            status,
            weight: 100,
            telemetry: NodeTelemetry::default(),
        };

        let nm = SignedNetMap {
            payload: NetMapPayload {
                revision: 3,
                issued_at_unix: 100,
                expires_at_unix: 9_999_999_999,
                signal_nodes: vec![
                    mk_node(
                        "sig-cn-shanghai-01",
                        "124.220.66.4:36580",
                        NodeLifecycle::Online,
                    ),
                    mk_node(
                        "sig-oracle-01",
                        "168.138.10.196:36580",
                        NodeLifecycle::Online,
                    ),
                    mk_node("sig-dead-01", "203.0.113.9:36580", NodeLifecycle::Online),
                    mk_node("sig-off-01", "203.0.113.10:36580", NodeLifecycle::Offline),
                ],
            },
            signature: vec![],
        };

        let primary = DiscoveredSignalNode {
            node_id: "sig-cn-shanghai-01".to_owned(),
            addr: "124.220.66.4:36580".parse().unwrap(),
            stun_alt_port: 0,
            ws_port: 36580,
            node_pubkey: [0x11u8; 32],
        };
        let mut probes = HashMap::new();
        probes.insert(
            "sig-cn-shanghai-01".to_owned(),
            ClientProbeSample {
                rtt_ewma_ms: 45.0,
                jitter_ewma_ms: 1.0,
                loss_ratio: 0.0,
                estimated_downlink_mbps: 100.0,
            },
        );
        probes.insert(
            "sig-oracle-01".to_owned(),
            ClientProbeSample {
                rtt_ewma_ms: 185.0,
                jitter_ewma_ms: 2.0,
                loss_ratio: 0.0,
                estimated_downlink_mbps: 100.0,
            },
        );
        probes.insert(
            "sig-dead-01".to_owned(),
            ClientProbeSample {
                rtt_ewma_ms: 999.0,
                jitter_ewma_ms: 50.0,
                loss_ratio: 1.0,
                estimated_downlink_mbps: 1.0,
            },
        );

        // When target device reports connectedNodeId = sig-oracle-01, route directly to sig-oracle-01 first!
        let ranked = ConsoleNetClient::rank_candidate_nodes(
            &nm,
            &primary,
            None,
            &probes,
            Some("sig-oracle-01"),
        );
        let ids: Vec<&str> = ranked.iter().map(|n| n.node_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["sig-oracle-01", "sig-cn-shanghai-01", "sig-dead-01"]
        );

        // Healthy host multi-homing selects reachable online nodes (<900ms) and skips dead/offline nodes.
        let healthy = ConsoleNetClient::healthy_host_nodes(&nm, &primary, None, &probes, 4);
        let healthy_ids: Vec<&str> = healthy.iter().map(|n| n.node_id.as_str()).collect();
        assert_eq!(healthy_ids, vec!["sig-cn-shanghai-01", "sig-oracle-01"]);

        assert!(should_failover_signal_node(
            "ConnectIntent rejected (PEER_OFFLINE): Target device is offline"
        ));
        assert!(!should_failover_signal_node("AUTH_REJECTED:bad password"));
        assert!(!should_failover_signal_node(
            "ERR_NAT_TRAVERSAL_FAILED: direct punch failed"
        ));
    }
}

#[cfg(test)]
mod fec_tests {
    use super::*;

    fn make_frame(len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        OsRng.fill_bytes(&mut data);
        data
    }

    /// Chunks `framed`, drops `lost`, then feeds data + parity through recovery.
    fn roundtrip_with_loss(framed: &[u8], max_chunk: usize, lost: &[usize]) -> Option<Vec<u8>> {
        let chunks: Vec<&[u8]> = framed.chunks(max_chunk).collect();
        let parity = fec_build_parity(&chunks, framed.len(), max_chunk);
        let mut slots: Vec<Option<Vec<u8>>> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| (!lost.contains(&i)).then(|| c.to_vec()))
            .collect();
        let parity: Vec<Option<Vec<u8>>> = parity.into_iter().map(Some).collect();
        for g in 0..parity.len() {
            let _ = fec_try_recover(&mut slots, &parity, g);
        }
        let mut out = Vec::new();
        for s in slots {
            out.extend_from_slice(&s?);
        }
        Some(out)
    }

    #[test]
    fn fec_recovers_one_loss_per_group_including_short_last_chunk() {
        // 300 chunks + short tail, like a ~330 KB 1080p keyframe.
        let framed = make_frame(1100 * 300 + 357);
        let total = framed.len().div_ceil(1100);
        let groups = fec_group_count(total);
        // Lose exactly one chunk in every group, including the short last chunk.
        let mut lost: Vec<usize> = (0..groups).map(|g| g + groups * 3).collect();
        lost.retain(|&i| i < total);
        let last_group = (total - 1) % groups;
        lost.retain(|&i| i % groups != last_group);
        lost.push(total - 1);
        let rebuilt = roundtrip_with_loss(&framed, 1100, &lost).expect("all groups recover");
        assert_eq!(rebuilt, framed);
    }

    #[test]
    fn fec_interleaving_survives_a_burst_of_consecutive_losses() {
        let framed = make_frame(1100 * 200);
        let groups = fec_group_count(200);
        // A burst of `groups` consecutive packets touches every group exactly once.
        let lost: Vec<usize> = (50..50 + groups).collect();
        let rebuilt = roundtrip_with_loss(&framed, 1100, &lost).expect("burst recovers");
        assert_eq!(rebuilt, framed);
    }

    #[test]
    fn fec_reports_unrecoverable_double_loss_in_one_group() {
        let framed = make_frame(1100 * 40);
        let groups = fec_group_count(40);
        assert!(roundtrip_with_loss(&framed, 1100, &[0, groups]).is_none());
        assert!(
            fec_build_parity(&framed.chunks(1100).take(3).collect::<Vec<_>>(), 3300, 1100)
                .is_empty()
        );
    }

    #[tokio::test]
    async fn loopback_session_delivers_parity_protected_multichunk_frames() {
        let (mut host, mut client) = EncryptedUdpPeerSession::establish_loopback_pair()
            .await
            .expect("pair");
        for seq in 0..3u64 {
            let msg = SessionMessage::VideoFrame {
                seq,
                pts_us: 0,
                display_id: 0,
                width: 1920,
                height: 1080,
                codec: omnidesk_proto::CodecFormat::H264,
                chroma: omnidesk_proto::ChromaSubsampling::Yuv420,
                keyframe: seq == 0,
                tiles: Vec::new(),
                bitstream: make_frame(120_000),
            };
            host.send_message(&msg).await.expect("send");
            let got = client
                .recv_message(Duration::from_secs(2))
                .await
                .expect("recv");
            assert_eq!(got, msg);
        }
    }

    #[tokio::test]
    async fn nack_recovers_heavy_burst_and_tail_drops_beyond_fec() {
        // Insert a lossy UDP proxy between `host` and `client` that drops:
        // - 5 chunks belonging to the SAME FEC group (unrecoverable by single-parity XOR FEC!), plus
        // - the last 6 datagrams of the initial burst (tail + parity drop -> exercises 20ms tail-stall NACK!).
        let (mut host, mut client) = EncryptedUdpPeerSession::establish_loopback_pair()
            .await
            .expect("pair");
        let proxy_for_host = bind_tuned_udp_socket("127.0.0.1:0").expect("proxy_for_host");
        let proxy_for_client = bind_tuned_udp_socket("127.0.0.1:0").expect("proxy_for_client");
        let proxy_h_addr = proxy_for_host.local_addr().unwrap();
        let proxy_c_addr = proxy_for_client.local_addr().unwrap();
        let real_client_addr = match host.path {
            P2pTransportPath::DirectUdp(a) => a,
            _ => unreachable!(),
        };
        let real_host_addr = match client.path {
            P2pTransportPath::DirectUdp(a) => a,
            _ => unreachable!(),
        };
        host.path = P2pTransportPath::DirectUdp(proxy_h_addr);
        client.path = P2pTransportPath::DirectUdp(proxy_c_addr);

        let proxy_task = tokio::spawn(async move {
            let mut h_buf = vec![0u8; 65_536];
            let mut c_buf = vec![0u8; 65_536];
            let mut h2c_idx = 0usize;
            loop {
                tokio::select! {
                    Ok((n, _)) = proxy_for_host.recv_from(&mut h_buf) => {
                        let idx = h2c_idx;
                        h2c_idx += 1;
                        // Total initial packets for ~88 KB frame: 81 data + 9 parity = 90 packets (0..90).
                        // Drop 5 packets in group 0 (0, 9, 18, 27, 36) AND tail packets 82..90!
                        // Allow all retransmitted packets (`idx >= 90`) through!
                        let drop_same_group = matches!(idx, 0 | 9 | 18 | 27 | 36);
                        let drop_tail = (82..90).contains(&idx);
                        if !drop_same_group && !drop_tail {
                            let _ = proxy_for_client.send_to(&h_buf[..n], real_client_addr).await;
                        }
                    }
                    Ok((n, _)) = proxy_for_client.recv_from(&mut c_buf) => {
                        // Forward selective NACKs from client back to host
                        let _ = proxy_for_host.send_to(&c_buf[..n], real_host_addr).await;
                    }
                }
            }
        });

        let msg = SessionMessage::VideoFrame {
            seq: 42,
            pts_us: 123_456,
            display_id: 0,
            width: 1920,
            height: 1080,
            codec: omnidesk_proto::CodecFormat::H264,
            chroma: omnidesk_proto::ChromaSubsampling::Yuv420,
            keyframe: true,
            tiles: Vec::new(),
            bitstream: make_frame(88_000),
        };

        let msg_for_send = msg.clone();
        let host_task = tokio::spawn(async move {
            host.send_message(&msg_for_send).await.expect("send");
            // Keep host in `recv_message` briefly so it services incoming NACKs just like `host_runtime`
            let _ = host.recv_message(Duration::from_millis(250)).await;
            host.nack_retransmitted_chunks()
        });

        let t0 = Instant::now();
        let got = client
            .recv_message(Duration::from_secs(2))
            .await
            .expect("client must recover frame via selective NACK");
        let elapsed = t0.elapsed();
        assert_eq!(got, msg);
        let retransmitted = host_task.await.expect("host_task");
        proxy_task.abort();
        assert!(
            retransmitted >= 5,
            "expected selective NACK retransmission, got {retransmitted}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "NACK recovery took too long: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn three_endpoint_nat_probe_classifies_linear_and_avoids_single_port_false_eim() {
        let s1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let s2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let s3 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let a1 = s1.local_addr().unwrap();
        let a2 = s2.local_addr().unwrap();
        let a3 = s3.local_addr().unwrap();

        let spawn_stun = |sock: Arc<UdpSocket>, reported_port: u16| {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                    if let Ok((SignalEnvelope::StunEchoRequest { tx_id, sent_at_us }, _)) =
                        decode_frame::<SignalEnvelope>(&buf[..n])
                    {
                        let reply = SignalEnvelope::StunEchoResponse {
                            tx_id,
                            sent_at_us,
                            observed_addr: SocketAddr::from(([203, 0, 113, 55], reported_port)),
                            telemetry: omnidesk_proto::NodeTelemetry::default(),
                        };
                        let _ = sock.send_to(&encode_frame(&reply).unwrap(), src).await;
                    }
                }
            })
        };

        let t1 = spawn_stun(s1, 41000);
        let t2 = spawn_stun(s2, 41002);
        let t3 = spawn_stun(s3, 41004);

        let client_sock = bind_dual_stack_udp_socket(true, 0).expect("dual-stack bind");
        let local_port = client_sock.local_addr().unwrap().port();
        let opts = P2pNetworkOptions {
            enable_ipv6: true,
            enable_upnp: false,
            vip_relay_ticket: None,
        };

        // 1. Single-port observation must report `Unknown` (never falsely assume `EndpointIndependent`)
        let (single_prof, rtt_single) = probe_nat_profile_with_options(
            &client_sock,
            a1,
            None,
            None,
            local_port,
            opts.clone(),
            None,
        )
        .await;
        assert!(rtt_single.is_some());
        assert_eq!(single_prof.mapping, NatMappingKind::Unknown);

        // 2. 3-endpoint RFC 5780 probe classifies AddressDependentLinear { delta: 2 } accurately
        let (tri_prof, rtt_tri) = probe_nat_profile_with_options(
            &client_sock,
            a1,
            Some(a2),
            Some(a3),
            local_port,
            opts,
            Some("203.0.113.55:49999".parse().unwrap()),
        )
        .await;
        assert!(rtt_tri.is_some());
        assert_eq!(
            tri_prof.mapping,
            NatMappingKind::AddressDependentLinear { delta: 2 }
        );
        assert_eq!(
            tri_prof.upnp_mapped_v4,
            Some("203.0.113.55:49999".parse().unwrap())
        );

        t1.abort();
        t2.abort();
        t3.abort();
    }

    #[tokio::test]
    async fn background_direct_upgrade_switches_from_relay_to_p2p_under_50ms_and_releases_slot() {
        let (mut host, mut client) = EncryptedUdpPeerSession::establish_loopback_pair()
            .await
            .expect("pair");
        let host_direct_addr = host.local_socket_addr().unwrap();
        let client_direct_addr = client.local_socket_addr().unwrap();
        let session_tag = [0x7Eu8; 16];

        // Mock relay + signaling server recording PeerRelayRelease
        let relay_srv = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_srv.local_addr().unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<[u8; 16]>();
        let srv_sock = Arc::clone(&relay_srv);
        let srv_task = tokio::spawn(async move {
            let mut release_tx = Some(release_tx);
            let mut leg_a: Option<SocketAddr> = None;
            let mut leg_b: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((n, src)) = srv_sock.recv_from(&mut buf).await else {
                    break;
                };
                let raw = &buf[..n];
                if raw.first() == Some(&PEER_RELAY_MAGIC)
                    && let Ok((tag, _)) = decode_blind_relay_packet(raw)
                    && tag == session_tag
                {
                    if leg_a.is_none() || leg_a == Some(src) {
                        leg_a = Some(src);
                        if let Some(b) = leg_b {
                            let _ = srv_sock.send_to(raw, b).await;
                        }
                    } else if leg_b.is_none() || leg_b == Some(src) {
                        leg_b = Some(src);
                        if let Some(a) = leg_a {
                            let _ = srv_sock.send_to(raw, a).await;
                        }
                    }
                    continue;
                }
                if let Ok((
                    SignalEnvelope::PeerRelayRelease {
                        session_tag: rel_tag,
                        ..
                    },
                    _,
                )) = decode_frame::<SignalEnvelope>(raw)
                    && let Some(tx) = release_tx.take()
                {
                    let _ = tx.send(rel_tag);
                }
            }
        });

        // Start both ends on BlindRelay (simulating Auto 800ms race instant relay fallback)
        host.path = P2pTransportPath::BlindRelay {
            relay_addr,
            session_tag,
            granted_kbps: None,
        };
        client.path = P2pTransportPath::BlindRelay {
            relay_addr,
            session_tag,
            granted_kbps: None,
        };
        let prime = encode_blind_relay_packet(&session_tag, b"prime");
        send_to_compat(&host.socket, &prime, relay_addr)
            .await
            .unwrap();
        send_to_compat(&client.socket, &prime, relay_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Verify live E2EE messaging works over BlindRelay first
        host.send_message(&SessionMessage::ClipboardText {
            text: "via-relay".into(),
        })
        .await
        .unwrap();
        let rx_relay = client.recv_message(Duration::from_secs(1)).await.unwrap();
        assert_eq!(
            rx_relay,
            SessionMessage::ClipboardText {
                text: "via-relay".into()
            }
        );

        // Now enable background direct upgrade on both peers!
        // Note: on loopback, filter_direct_punch_candidates filters 127.0.0.1, so we feed a direct
        // DiscoPacket::Ping + AEAD upgrade directly or start with non-loopback LAN candidates;
        // let's exercise the real `complete_direct_upgrade` via in-band Disco Ping/Pong + AEAD!
        host.relay_release_ctx = Some((relay_addr, session_tag));
        client.relay_release_ctx = Some((relay_addr, session_tag));
        let ping = encode_frame(&DiscoPacket::Ping {
            tx_id: [0x55; 12],
            session_id: host.session_id,
            sender_device_id: client.local_device_id.clone(),
            sent_at_us: 1_000,
        })
        .unwrap();
        send_to_compat(&client.socket, &ping, host_direct_addr)
            .await
            .unwrap();

        let host_task = tokio::spawn(async move {
            // Host receives Ping (answers Pong), then receives client's direct AEAD message and upgrades!
            let m = host.recv_message(Duration::from_secs(2)).await.unwrap();
            assert_eq!(
                m,
                SessionMessage::ClipboardText {
                    text: "after-upgrade-direct".into()
                }
            );
            assert!(matches!(host.path, P2pTransportPath::DirectUdp(_)));
            assert!(host.is_upgraded_to_direct());
            assert!(host.last_upgrade_duration_ms().unwrap_or(999) < 50);
            host.send_message(&SessionMessage::ClipboardText {
                text: "host-direct-ack".into(),
            })
            .await
            .unwrap();
            host
        });

        // Client keeps pumping `recv_message` briefly to catch Pong & upgrade, then sends direct message!
        let _ = client.recv_message(Duration::from_millis(120)).await;
        assert!(
            matches!(client.path, P2pTransportPath::DirectUdp(addr) if addr.port() == host_direct_addr.port()),
            "client should upgrade to DirectUdp, got {:?}",
            client.path
        );
        assert!(client.is_upgraded_to_direct());
        assert!(client.last_upgrade_duration_ms().unwrap_or(999) < 50);

        client
            .send_message(&SessionMessage::ClipboardText {
                text: "after-upgrade-direct".into(),
            })
            .await
            .unwrap();
        let ack = client.recv_message(Duration::from_secs(2)).await.unwrap();
        assert_eq!(
            ack,
            SessionMessage::ClipboardText {
                text: "host-direct-ack".into()
            }
        );

        let host_done = host_task.await.unwrap();
        assert!(
            matches!(host_done.path, P2pTransportPath::DirectUdp(addr) if addr.port() == client_direct_addr.port())
        );

        let released_tag = tokio::time::timeout(Duration::from_secs(1), release_rx)
            .await
            .expect("server must receive PeerRelayRelease")
            .unwrap();
        assert_eq!(released_tag, session_tag);
        srv_task.abort();
    }

    #[tokio::test]
    async fn quic_loopback_session_delivers_rt_video_with_fec_and_concurrent_bulk_streams() {
        let (mut host, mut client) = EncryptedUdpPeerSession::establish_quic_loopback_pair()
            .await
            .expect("QUIC loopback pair");
        assert!(host.is_quic());
        assert!(client.is_quic());
        assert!(host.quic_rtt_ms().is_some());
        assert!(client.quic_rtt_ms().is_some());

        let host_qp = host.quic_peer().expect("host quic peer");
        let client_qp = client.quic_peer().expect("client quic peer");

        // Concurrent Bulk-Plane Bi-Stream (128 KiB framed file transfer) while RT Video + Control run!
        let bulk_host = tokio::spawn(async move {
            let (mut send, mut recv) = host_qp.accept_bulk_stream().await.expect("accept bulk");
            let mut tag = [0u8; 4];
            recv.read_exact(&mut tag).await.expect("tag");
            assert_eq!(&tag, crate::quic_transport::QUIC_STREAM_TAG_FILE);
            let msg = crate::quic_transport::read_quic_stream_msg(&mut recv)
                .await
                .expect("read bulk msg")
                .expect("some bulk msg");
            match msg {
                SessionMessage::FileTransferChunk {
                    transfer_id,
                    payload,
                    ..
                } => {
                    assert_eq!(transfer_id, "quic-bulk-1");
                    assert_eq!(payload.len(), 128 * 1024);
                    crate::quic_transport::write_quic_stream_msg(
                        &mut send,
                        &SessionMessage::FileTransferComplete {
                            transfer_id,
                            success: true,
                            message: Some("saved-via-quic-stream".into()),
                        },
                    )
                    .await
                    .expect("write ack");
                    send.finish().expect("finish");
                }
                other => panic!("unexpected bulk msg: {other:?}"),
            }
        });

        let bulk_client = tokio::spawn(async move {
            let (mut send, mut recv) = client_qp.open_bulk_stream().await.expect("open bulk");
            send.write_all(crate::quic_transport::QUIC_STREAM_TAG_FILE)
                .await
                .expect("write tag");
            crate::quic_transport::write_quic_stream_msg(
                &mut send,
                &SessionMessage::FileTransferChunk {
                    transfer_id: "quic-bulk-1".into(),
                    chunk_index: 0,
                    uncompressed_len: 128 * 1024,
                    chunk_blake3: [0x11; 32],
                    compressed: false,
                    payload: vec![0xCD; 128 * 1024],
                },
            )
            .await
            .expect("write chunk");
            send.finish().expect("finish");
            let ack = crate::quic_transport::read_quic_stream_msg(&mut recv)
                .await
                .expect("read ack")
                .expect("some ack");
            assert!(matches!(
                ack,
                SessionMessage::FileTransferComplete {
                    success: true,
                    message: Some(ref m),
                    ..
                } if m == "saved-via-quic-stream"
            ));
        });

        // Send a 120 KiB multi-chunk VideoFrame (RT-Plane QUIC datagrams + 10% XOR FEC) + reliable control!
        let large_frame = SessionMessage::VideoFrame {
            seq: 42,
            pts_us: 123_456,
            display_id: 0,
            width: 1920,
            height: 1080,
            codec: omnidesk_proto::CodecFormat::H264,
            chroma: omnidesk_proto::ChromaSubsampling::Yuv420,
            keyframe: true,
            tiles: Vec::new(),
            bitstream: vec![0x5A; 120 * 1024],
        };
        host.send_message(&large_frame).await.expect("send video");
        host.send_message(&SessionMessage::ClipboardText {
            text: "quic-reliable-ctrl".into(),
        })
        .await
        .expect("send ctrl");

        let mut got_video = false;
        let mut got_ctrl = false;
        for _ in 0..4 {
            if got_video && got_ctrl {
                break;
            }
            match client
                .recv_message(Duration::from_secs(3))
                .await
                .expect("recv")
            {
                SessionMessage::VideoFrame { seq, bitstream, .. } => {
                    assert_eq!(seq, 42);
                    assert_eq!(bitstream.len(), 120 * 1024);
                    got_video = true;
                }
                SessionMessage::ClipboardText { text } => {
                    assert_eq!(text, "quic-reliable-ctrl");
                    got_ctrl = true;
                }
                other => panic!("unexpected msg: {other:?}"),
            }
        }
        assert!(got_video && got_ctrl);

        bulk_host.await.expect("bulk host");
        bulk_client.await.expect("bulk client");

        // Test live 0-RTT QUIC network socket roaming (Wi-Fi -> 5G simulation)
        let migrated_addr = client
            .migrate_quic_network_socket(true)
            .expect("migrate quic socket");
        assert_ne!(migrated_addr.port(), 0);
        client
            .send_message(&SessionMessage::ClipboardText {
                text: "after-roam".into(),
            })
            .await
            .expect("send after roam");
        let roamed = host
            .recv_message(Duration::from_secs(3))
            .await
            .expect("recv roam");
        assert_eq!(
            roamed,
            SessionMessage::ClipboardText {
                text: "after-roam".into()
            }
        );
    }

    #[tokio::test]
    async fn quic_session_upgrades_from_blind_relay_to_direct_udp_under_50ms_and_releases_slot() {
        let session_tag = [0x8Cu8; 16];
        let relay_srv = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_srv.local_addr().unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<[u8; 16]>();
        let srv_sock = Arc::clone(&relay_srv);
        let srv_task = tokio::spawn(async move {
            let mut release_tx = Some(release_tx);
            let mut leg_a: Option<SocketAddr> = None;
            let mut leg_b: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((n, src)) = srv_sock.recv_from(&mut buf).await else {
                    break;
                };
                let raw = &buf[..n];
                if raw.first() == Some(&PEER_RELAY_MAGIC)
                    && let Ok((tag, _)) = decode_blind_relay_packet(raw)
                    && tag == session_tag
                {
                    if leg_a.is_none() || leg_a == Some(src) {
                        leg_a = Some(src);
                        if let Some(b) = leg_b {
                            let _ = srv_sock.send_to(raw, b).await;
                        }
                    } else if leg_b.is_none() || leg_b == Some(src) {
                        leg_b = Some(src);
                        if let Some(a) = leg_a {
                            let _ = srv_sock.send_to(raw, a).await;
                        }
                    }
                    continue;
                }
                if let Ok((
                    SignalEnvelope::PeerRelayRelease {
                        session_tag: rel_tag,
                        ..
                    },
                    _,
                )) = decode_frame::<SignalEnvelope>(raw)
                    && let Some(tx) = release_tx.take()
                {
                    let _ = tx.send(rel_tag);
                }
            }
        });

        let host_sock = Arc::new(bind_dual_stack_udp_socket(true, 0).expect("host sock"));
        let client_sock = Arc::new(bind_dual_stack_udp_socket(true, 0).expect("client sock"));
        let host_direct_addr =
            SocketAddr::from(([127, 0, 0, 1], host_sock.local_addr().unwrap().port()));
        let client_direct_addr =
            SocketAddr::from(([127, 0, 0, 1], client_sock.local_addr().unwrap().port()));

        // Prime both relay legs
        let prime = encode_blind_relay_packet(&session_tag, b"prime");
        send_to_compat(&host_sock, &prime, relay_addr)
            .await
            .unwrap();
        send_to_compat(&client_sock, &prime, relay_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let relay_path = P2pTransportPath::BlindRelay {
            relay_addr,
            session_tag,
            granted_kbps: None,
        };
        let cert = QuicEphemeralCert::generate().expect("cert");
        let fp = cert.fingerprint();
        let host_omni = OmniQuicSocket::new(Arc::clone(&host_sock), relay_path.clone());
        let client_omni = OmniQuicSocket::new(Arc::clone(&client_sock), relay_path.clone());

        let host_rt_task = tokio::spawn({
            let omni = host_omni.clone();
            async move {
                QuicDualPlaneRuntime::establish_host(omni, &cert, Duration::from_secs(5)).await
            }
        });
        let client_rt =
            QuicDualPlaneRuntime::establish_client(client_omni.clone(), fp, Duration::from_secs(5))
                .await
                .expect("client QUIC over BlindRelay");
        let host_rt = host_rt_task
            .await
            .expect("host join")
            .expect("host QUIC over BlindRelay");

        let sid = Uuid::new_v4();
        let key = [0x42u8; 32];
        let mut host = EncryptedUdpPeerSession::from_established_quic(
            sid,
            "host-quic".into(),
            "client-quic".into(),
            Arc::clone(&host_sock),
            relay_path.clone(),
            AeadSessionCipher::new(&key, &key),
            1,
            host_rt,
        );
        let mut client = EncryptedUdpPeerSession::from_established_quic(
            sid,
            "client-quic".into(),
            "host-quic".into(),
            Arc::clone(&client_sock),
            relay_path,
            AeadSessionCipher::new(&key, &key),
            1,
            client_rt,
        );
        host.relay_release_ctx = Some((relay_addr, session_tag));
        client.relay_release_ctx = Some((relay_addr, session_tag));

        // Arm direct upgrade watchers on both OmniQuicSockets
        if let Some(ref mut q) = host.quic {
            q.direct_hit_rx = Some(q.omni_socket.arm_direct_upgrade_watcher(sid));
        }
        if let Some(ref mut q) = client.quic {
            q.direct_hit_rx = Some(q.omni_socket.arm_direct_upgrade_watcher(sid));
        }

        // 1. Exchange message over QUIC BlindRelay first
        host.send_message(&SessionMessage::ClipboardText {
            text: "quic-via-relay".into(),
        })
        .await
        .unwrap();
        let m1 = client.recv_message(Duration::from_secs(2)).await.unwrap();
        assert_eq!(
            m1,
            SessionMessage::ClipboardText {
                text: "quic-via-relay".into()
            }
        );

        // 2. Fire direct Disco Ping from client -> host to trigger live < 50ms QUIC path cutover!
        let ping = encode_frame(&DiscoPacket::Ping {
            tx_id: [0x77; 12],
            session_id: sid,
            sender_device_id: "client-quic".into(),
            sent_at_us: 2_000,
        })
        .unwrap();
        send_to_compat(&client_sock, &ping, host_direct_addr)
            .await
            .unwrap();

        let host_task = tokio::spawn(async move {
            let msg = host.recv_message(Duration::from_secs(3)).await.unwrap();
            assert_eq!(
                msg,
                SessionMessage::ClipboardText {
                    text: "quic-after-direct-upgrade".into()
                }
            );
            assert!(matches!(host.path, P2pTransportPath::DirectUdp(_)));
            assert!(host.is_upgraded_to_direct());
            assert!(host.last_upgrade_duration_ms().unwrap_or(999) < 50);
            host.send_message(&SessionMessage::ClipboardText {
                text: "quic-host-direct-ack".into(),
            })
            .await
            .unwrap();
            host
        });

        // Client pumps recv briefly so OmniQuicSocket catches host's direct Disco Pong and swaps route!
        let _ = client.recv_message(Duration::from_millis(120)).await;
        assert!(
            matches!(client.path, P2pTransportPath::DirectUdp(addr) if addr.port() == host_direct_addr.port()),
            "client QUIC should upgrade to DirectUdp, got {:?}",
            client.path
        );
        assert!(client.is_upgraded_to_direct());
        assert!(client.last_upgrade_duration_ms().unwrap_or(999) < 50);

        client
            .send_message(&SessionMessage::ClipboardText {
                text: "quic-after-direct-upgrade".into(),
            })
            .await
            .unwrap();
        let ack = client.recv_message(Duration::from_secs(3)).await.unwrap();
        assert_eq!(
            ack,
            SessionMessage::ClipboardText {
                text: "quic-host-direct-ack".into()
            }
        );

        let host_done = host_task.await.unwrap();
        assert!(
            matches!(host_done.path, P2pTransportPath::DirectUdp(addr) if addr.port() == client_direct_addr.port())
        );

        let released_tag = tokio::time::timeout(Duration::from_secs(1), release_rx)
            .await
            .expect("server must receive PeerRelayRelease after QUIC upgrade")
            .unwrap();
        assert_eq!(released_tag, session_tag);
        srv_task.abort();
    }

    #[tokio::test]
    async fn three_node_quic_make_before_break_migrates_from_draining_relay_without_drops() {
        let old_tag = [0x1Au8; 16];
        let new_tag = [0x2Bu8; 16];

        // Spawn Relay A (captures PeerRelayRelease) and Relay B (healthy backup)
        let relay_a_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_a_addr = relay_a_sock.local_addr().unwrap();
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel::<[u8; 16]>();
        let relay_a_task = {
            let sock = Arc::clone(&relay_a_sock);
            tokio::spawn(async move {
                let mut rel_tx = Some(rel_tx);
                let mut leg_a: Option<SocketAddr> = None;
                let mut leg_b: Option<SocketAddr> = None;
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                    let raw = &buf[..n];
                    if raw.first() == Some(&PEER_RELAY_MAGIC)
                        && let Ok((tag, _)) = decode_blind_relay_packet(raw)
                        && tag == old_tag
                    {
                        if leg_a.is_none() || leg_a == Some(src) {
                            leg_a = Some(src);
                            if let Some(b) = leg_b {
                                let _ = sock.send_to(raw, b).await;
                            }
                        } else if leg_b.is_none() || leg_b == Some(src) {
                            leg_b = Some(src);
                            if let Some(a) = leg_a {
                                let _ = sock.send_to(raw, a).await;
                            }
                        }
                        continue;
                    }
                    if let Ok((SignalEnvelope::PeerRelayRelease { session_tag, .. }, _)) =
                        decode_frame::<SignalEnvelope>(raw)
                        && session_tag == old_tag
                        && let Some(tx) = rel_tx.take()
                    {
                        let _ = tx.send(session_tag);
                    }
                }
            })
        };

        let relay_b_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_b_addr = relay_b_sock.local_addr().unwrap();
        let relay_b_task = {
            let sock = Arc::clone(&relay_b_sock);
            tokio::spawn(async move {
                let mut leg_a: Option<SocketAddr> = None;
                let mut leg_b: Option<SocketAddr> = None;
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                    let raw = &buf[..n];
                    if raw.first() == Some(&PEER_RELAY_MAGIC)
                        && let Ok((tag, _)) = decode_blind_relay_packet(raw)
                        && tag == new_tag
                    {
                        if leg_a.is_none() || leg_a == Some(src) {
                            leg_a = Some(src);
                            if let Some(b) = leg_b {
                                let _ = sock.send_to(raw, b).await;
                            }
                        } else if leg_b.is_none() || leg_b == Some(src) {
                            leg_b = Some(src);
                            if let Some(a) = leg_a {
                                let _ = sock.send_to(raw, a).await;
                            }
                        }
                    }
                }
            })
        };

        let host_sock = Arc::new(bind_dual_stack_udp_socket(true, 0).expect("host sock"));
        let client_sock = Arc::new(bind_dual_stack_udp_socket(true, 0).expect("client sock"));
        let prime = encode_blind_relay_packet(&old_tag, b"prime");
        send_to_compat(&host_sock, &prime, relay_a_addr)
            .await
            .unwrap();
        send_to_compat(&client_sock, &prime, relay_a_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let path_a = P2pTransportPath::BlindRelay {
            relay_addr: relay_a_addr,
            session_tag: old_tag,
            granted_kbps: None,
        };
        let cert = QuicEphemeralCert::generate().unwrap();
        let fp = cert.fingerprint();
        let host_rt_task = tokio::spawn({
            let omni = OmniQuicSocket::new(Arc::clone(&host_sock), path_a.clone());
            async move {
                QuicDualPlaneRuntime::establish_host(omni, &cert, Duration::from_secs(5)).await
            }
        });
        let client_rt = QuicDualPlaneRuntime::establish_client(
            OmniQuicSocket::new(Arc::clone(&client_sock), path_a.clone()),
            fp,
            Duration::from_secs(5),
        )
        .await
        .expect("client QUIC over Relay A");
        let host_rt = host_rt_task.await.unwrap().expect("host QUIC over Relay A");

        let sid = Uuid::new_v4();
        let key = [0x51u8; 32];
        let mut host = EncryptedUdpPeerSession::from_established_quic(
            sid,
            "host".into(),
            "client".into(),
            Arc::clone(&host_sock),
            path_a.clone(),
            AeadSessionCipher::new(&key, &key),
            1,
            host_rt,
        );
        let mut client = EncryptedUdpPeerSession::from_established_quic(
            sid,
            "client".into(),
            "host".into(),
            Arc::clone(&client_sock),
            path_a,
            AeadSessionCipher::new(&key, &key),
            1,
            client_rt,
        );

        host.send_message(&SessionMessage::ClipboardText {
            text: "via-relay-a".into(),
        })
        .await
        .unwrap();
        assert_eq!(
            client.recv_message(Duration::from_secs(2)).await.unwrap(),
            SessionMessage::ClipboardText {
                text: "via-relay-a".into()
            }
        );

        // Execute Make-Before-Break migration to Relay B on both sides (< 50ms) and verify zero drops!
        let h_ms = host
            .migrate_relay_make_before_break(relay_b_addr, new_tag, Some(relay_a_addr))
            .await
            .expect("host migrate");
        let c_ms = client
            .migrate_relay_make_before_break(relay_b_addr, new_tag, None)
            .await
            .expect("client migrate");
        assert!(h_ms < 50 && c_ms < 50);

        host.send_message(&SessionMessage::ClipboardText {
            text: "ctrl-via-relay-b".into(),
        })
        .await
        .unwrap();
        host.send_message(&SessionMessage::RequestFrame { keyframe: true })
            .await
            .unwrap();

        let mut got_ctrl = false;
        let mut got_rt = false;
        for _ in 0..4 {
            if got_ctrl && got_rt {
                break;
            }
            match client.recv_message(Duration::from_secs(2)).await.unwrap() {
                SessionMessage::ClipboardText { text } => {
                    assert_eq!(text, "ctrl-via-relay-b");
                    got_ctrl = true;
                }
                SessionMessage::RequestFrame { keyframe } => {
                    assert!(keyframe);
                    got_rt = true;
                }
                other => panic!("unexpected msg after Make-Before-Break: {other:?}"),
            }
        }
        assert!(got_ctrl && got_rt);

        let released = tokio::time::timeout(Duration::from_secs(1), rel_rx)
            .await
            .expect("Relay A must receive PeerRelayRelease")
            .unwrap();
        assert_eq!(released, old_tag);

        relay_a_task.abort();
        relay_b_task.abort();
    }

    #[tokio::test]
    async fn quic_auth_rejection_surfaces_exact_reason_instead_of_connection_lost() {
        // Case 1: Current host rejecting passwordless connect (same-account disabled) -> AUTH_REQUIRED
        {
            let (mut host, mut client) = EncryptedUdpPeerSession::establish_quic_loopback_pair()
                .await
                .expect("quic pair");
            let host_task = tokio::spawn(async move {
                let policy = HostAuthPolicy {
                    allow_incoming_control: true,
                    allow_same_account_direct: false,
                    same_account_only: false,
                    host_group_hash: Some([0xAA; 32]),
                    expected_codes: &["654321"],
                    permanent_password: None,
                    require_2fa: false,
                    totp_secret: None,
                };
                let res = authenticate_host_session(&mut host, &policy, vec![]).await;
                assert!(res.is_err());
                // `host` drops immediately here!
            });
            let client_err = authenticate_client_session(&mut client, None, Some([0xAA; 32]))
                .await
                .expect_err("must reject passwordless connect when same-account direct is off");
            host_task.await.unwrap();
            assert!(
                client_err.starts_with("AUTH_REQUIRED:"),
                "expected AUTH_REQUIRED prompt, got: {client_err}"
            );
            assert!(!client_err.contains("QUIC stream write len failed"));
        }

        // Case 2: Wrong password over QUIC -> AUTH_REJECTED
        {
            let (mut host, mut client) = EncryptedUdpPeerSession::establish_quic_loopback_pair()
                .await
                .expect("quic pair 2");
            let host_task = tokio::spawn(async move {
                let policy = HostAuthPolicy {
                    allow_incoming_control: true,
                    allow_same_account_direct: false,
                    same_account_only: false,
                    host_group_hash: None,
                    expected_codes: &["888999"],
                    permanent_password: None,
                    require_2fa: false,
                    totp_secret: None,
                };
                let _ = authenticate_host_session(&mut host, &policy, vec![]).await;
            });
            let client_err = authenticate_client_session(&mut client, Some("111222"), None)
                .await
                .expect_err("must reject wrong code");
            host_task.await.unwrap();
            assert!(
                client_err.starts_with("AUTH_REJECTED:"),
                "expected AUTH_REJECTED, got: {client_err}"
            );
        }

        // Case 3: Legacy v0.2.7 host simulator that drops `EncryptedUdpPeerSession` (`session_closed`)
        // immediately after reading `AuthResponse` without flushing `AuthResult`!
        {
            let (mut host, mut client) = EncryptedUdpPeerSession::establish_quic_loopback_pair()
                .await
                .expect("quic pair legacy");
            let host_task = tokio::spawn(async move {
                host.send_message(&SessionMessage::AuthChallenge {
                    salt: [7u8; 16],
                    challenge: [9u8; 32],
                    require_2fa: false,
                })
                .await
                .unwrap();
                let _ = host.recv_message(Duration::from_secs(5)).await.unwrap();
                // Simulate un-upgraded v0.2.7 immediate drop (`conn.close(0, b"session_closed")`)
                drop(host);
            });
            let client_err = authenticate_client_session(&mut client, None, Some([0xBB; 32]))
                .await
                .expect_err("legacy v0.2.7 drop must map to AUTH_REQUIRED");
            host_task.await.unwrap();
            assert!(
                client_err.starts_with("AUTH_REQUIRED:"),
                "expected AUTH_REQUIRED fallback for legacy session_closed, got: {client_err}"
            );
        }
    }
}
