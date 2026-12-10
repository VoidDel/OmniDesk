//! LAN peer discovery (UDP beacons) and Wake-on-LAN magic packets.
//!
//! Every running host announces itself on UDP [`LAN_DISCOVERY_PORT`]:
//! - IPv4: a directed broadcast on each local subnet (so machines with VPN, Hyper-V, WSL or Docker
//!   adapters still reach the real LAN) plus the limited broadcast `255.255.255.255`.
//! - IPv6: the link-local multicast group [`LAN_DISCOVERY_V6_GROUP`] on every interface.
//!
//! A node answers a probe (sent at start-up and on "rescan") and any peer it has not seen yet with
//! a unicast beacon, so new machines show up within a second instead of after the next 10 s
//! announcement. Each beacon carries the MAC address of the interface it leaves on, which is
//! what Wake-on-LAN needs later.
//!
//! Beacons are not authenticated: a forged one can only add a list entry. Connecting verifies
//! that the host's key hashes to the device ID, so a forged entry cannot impersonate a device.

use dashmap::DashMap;
use omnidesk_proto::{decode_frame, encode_frame};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

/// UDP port the beacons are sent to and received on.
pub const LAN_DISCOVERY_PORT: u16 = 36587;
/// Link-local IPv6 multicast group for beacons (`ff02::4f6d:6e69`, "Omni").
pub const LAN_DISCOVERY_V6_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x4f6d, 0x6e69);
/// A peer not heard from for this long is dropped from the list (three missed announcements).
pub const LAN_PEER_TTL_MS: u64 = 35_000;

const ANNOUNCE_EVERY: Duration = Duration::from_secs(10);
/// While the default port is taken, try to get it back this often.
const REBIND_EVERY: Duration = Duration::from_secs(30);
/// At most one unicast answer per source address in this window.
const REPLY_MIN_GAP: Duration = Duration::from_millis(800);
const MAX_HOSTNAME_CHARS: usize = 64;
const MAX_PLATFORM_CHARS: usize = 16;
const MAX_DEVICE_ID_CHARS: usize = 32;

#[derive(Debug, Error)]
pub enum LanError {
    #[error("invalid MAC address format: {0}")]
    InvalidMacAddress(String),
    #[error("LAN socket I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("beacon frame error: {0}")]
    Proto(#[from] omnidesk_proto::ProtoError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanBeacon {
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    /// UDP port of the host's LAN-direct listener.
    pub direct_port: u16,
    /// MAC address of the interface this beacon left on.
    pub mac_address: Option<String>,
    pub timestamp_ms: u64,
    /// Asks every receiver to answer with a unicast beacon right away.
    pub probe: bool,
}

/// Beacon layout of releases before `probe` existed. Still accepted so a mixed LAN keeps working.
#[derive(Deserialize)]
struct LegacyLanBeacon {
    device_id: String,
    hostname: String,
    platform: String,
    direct_port: u16,
    mac_address: Option<String>,
    timestamp_ms: u64,
}

fn decode_beacon(raw: &[u8]) -> Option<LanBeacon> {
    if let Ok((beacon, _)) = decode_frame::<LanBeacon>(raw) {
        return Some(beacon);
    }
    let (old, _) = decode_frame::<LegacyLanBeacon>(raw).ok()?;
    Some(LanBeacon {
        device_id: old.device_id,
        hostname: old.hostname,
        platform: old.platform,
        direct_port: old.direct_port,
        mac_address: old.mac_address,
        timestamp_ms: old.timestamp_ms,
        probe: false,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanPeerRecord {
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    /// The peer's LAN-direct listener (its IP plus the port from its beacon).
    pub addr: SocketAddr,
    pub mac_address: Option<String>,
    pub last_seen_ms: u64,
}

/// Health of the discovery sockets, for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDiscoveryStatus {
    /// Port the IPv4 beacon socket is bound to (0 when it could not bind at all).
    pub discovery_port: u16,
    /// False when another program holds [`LAN_DISCOVERY_PORT`]: this machine can still find
    /// peers that answer its probes, but cannot hear their broadcasts.
    pub discovery_port_ok: bool,
    pub ipv6: bool,
    pub direct_port: u16,
    /// False when the LAN-direct listener had to use a different port than the default.
    pub direct_port_ok: bool,
    pub error: Option<String>,
}

/// What this machine says about itself in beacons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanIdentity {
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
}

impl LanIdentity {
    /// Hostname from the environment, platform from the build target.
    pub fn local(device_id: &str) -> Self {
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| format!("omnidesk-{device_id}"));
        Self {
            device_id: device_id.to_owned(),
            hostname,
            platform: std::env::consts::OS.to_owned(),
        }
    }
}

/// Parses `AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF` into a 6-byte hardware address.
pub fn parse_mac_address(text: &str) -> Result<[u8; 6], LanError> {
    let trimmed = text.trim();
    let sep = if trimmed.contains(':') { ':' } else { '-' };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 6 {
        return Err(LanError::InvalidMacAddress(trimmed.to_owned()));
    }
    let mut mac = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(LanError::InvalidMacAddress(trimmed.to_owned()));
        }
        mac[idx] = u8::from_str_radix(part, 16)
            .map_err(|_| LanError::InvalidMacAddress(trimmed.to_owned()))?;
    }
    Ok(mac)
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 || bytes.iter().all(|b| *b == 0) || bytes.iter().all(|b| *b == 0xFF) {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// Builds an IEEE 802.3 102-byte Wake-on-LAN Magic Packet (`6 * 0xFF` followed by `16 * MAC`).
pub fn build_wol_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0xFFu8; 102];
    for i in 0..16 {
        let start = 6 + i * 6;
        pkt[start..start + 6].copy_from_slice(&mac);
    }
    pkt
}

/// Sends a Wake-on-LAN magic packet over UDP (enables `SO_BROADCAST` when targeting broadcast).
pub async fn send_wol_magic_packet(
    mac: [u8; 6],
    target_addr: SocketAddr,
) -> Result<usize, LanError> {
    let bind_addr: SocketAddr = if target_addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    let _ = sock.set_broadcast(true);
    let pkt = build_wol_magic_packet(mac);
    let sent = sock.send_to(&pkt, target_addr).await?;
    Ok(sent)
}

// ---------------------------------------------------------------------------------------------
// Interfaces and MAC addresses
// ---------------------------------------------------------------------------------------------

/// An IPv4 interface beacons are broadcast on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanInterface {
    pub name: String,
    pub index: Option<u32>,
    pub ipv4: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub broadcast: Ipv4Addr,
    pub mac: Option<String>,
}

impl LanInterface {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.netmask);
        u32::from(ip) & mask == u32::from(self.ipv4) & mask
    }
}

fn mac_key(name: &str, index: Option<u32>) -> String {
    if cfg!(windows) {
        format!("#{}", index.unwrap_or(0))
    } else {
        name.to_owned()
    }
}

/// Usable IPv4 interfaces: not loopback, not a TUN proxy (`198.18.0.0/15`), with their subnet
/// broadcast address and MAC.
pub fn lan_interfaces() -> Vec<LanInterface> {
    let macs = mac_table();
    let mut out: Vec<LanInterface> = Vec::new();
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return out;
    };
    for iface in ifaces {
        let if_addrs::IfAddr::V4(v4) = &iface.addr else {
            continue;
        };
        let ip = v4.ip;
        let o = ip.octets();
        if ip.is_loopback() || ip.is_unspecified() || (o[0] == 198 && (o[1] & 0xFE) == 18) {
            continue;
        }
        let broadcast = v4
            .broadcast
            .unwrap_or_else(|| Ipv4Addr::from(u32::from(ip) | !u32::from(v4.netmask)));
        if out.iter().any(|i| i.ipv4 == ip) {
            continue;
        }
        out.push(LanInterface {
            name: iface.name.clone(),
            index: iface.index,
            ipv4: ip,
            netmask: v4.netmask,
            broadcast,
            mac: macs.get(&mac_key(&iface.name, iface.index)).cloned(),
        });
    }
    out
}

/// Interface indexes with a link-local IPv6 address, plus the MAC of each.
fn ipv6_link_interfaces() -> Vec<(u32, Option<String>)> {
    let macs = mac_table();
    let mut out: Vec<(u32, Option<String>)> = Vec::new();
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return out;
    };
    for iface in ifaces {
        let if_addrs::IfAddr::V6(v6) = &iface.addr else {
            continue;
        };
        let Some(index) = iface.index else {
            continue;
        };
        if iface.is_loopback() || (v6.ip.segments()[0] & 0xFFC0) != 0xFE80 {
            continue;
        }
        if out.iter().any(|(i, _)| *i == index) {
            continue;
        }
        out.push((index, macs.get(&mac_key(&iface.name, Some(index))).cloned()));
    }
    out
}

/// MAC addresses keyed by interface index (`#<n>`, Windows) or interface name (elsewhere).
#[cfg(windows)]
fn mac_table() -> HashMap<String, String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GET_ADAPTERS_ADDRESSES_FLAGS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    // GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
    let flags = GET_ADAPTERS_ADDRESSES_FLAGS(0x2 | 0x4 | 0x8);
    let mut out = HashMap::new();
    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        // u64 storage keeps the buffer 8-byte aligned for IP_ADAPTER_ADDRESSES_LH.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `head` points to `size` writable bytes; the API fills a linked list inside them.
        let rc = unsafe { GetAdaptersAddresses(0, flags, None, Some(head), &mut size) };
        if rc == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != 0 {
            return out;
        }
        let mut cur = head.cast_const();
        while !cur.is_null() {
            // SAFETY: every node lives inside `buf`, which outlives this loop.
            let a = unsafe { &*cur };
            let len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
            if let Some(mac) = format_mac(&a.PhysicalAddress[..len]) {
                // SAFETY: plain integer fields of the leading union.
                let v4_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
                for idx in [v4_index, a.Ipv6IfIndex] {
                    if idx != 0 {
                        out.insert(format!("#{idx}"), mac.clone());
                    }
                }
            }
            cur = a.Next.cast_const();
        }
        return out;
    }
    out
}

#[cfg(target_os = "linux")]
fn mac_table() -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else {
        return out;
    };
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(text) = std::fs::read_to_string(entry.path().join("address")) else {
            continue;
        };
        if let Ok(bytes) = parse_mac_address(&text)
            && let Some(mac) = format_mac(&bytes)
        {
            out.insert(name, mac);
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn mac_table() -> HashMap<String, String> {
    let mut out = HashMap::new();
    // SAFETY: getifaddrs/freeifaddrs pair; every pointer is checked before use and the list is
    // only read while it is alive.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null()
                && i32::from((*ifa.ifa_addr).sa_family) == libc::AF_LINK
                && !ifa.ifa_name.is_null()
            {
                let sdl = ifa.ifa_addr.cast::<libc::sockaddr_dl>();
                let nlen = usize::from((*sdl).sdl_nlen);
                let alen = usize::from((*sdl).sdl_alen);
                if alen == 6 {
                    let data = std::ptr::addr_of!((*sdl).sdl_data).cast::<u8>();
                    let bytes = std::slice::from_raw_parts(data.add(nlen), 6);
                    if let Some(mac) = format_mac(bytes) {
                        let name = std::ffi::CStr::from_ptr(ifa.ifa_name)
                            .to_string_lossy()
                            .into_owned();
                        out.insert(name, mac);
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn mac_table() -> HashMap<String, String> {
    HashMap::new()
}

// ---------------------------------------------------------------------------------------------
// Discovery service
// ---------------------------------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct Shared {
    identity: LanIdentity,
    direct_port: u16,
    peers: DashMap<String, LanPeerRecord>,
    probe: Notify,
    status: RwLock<LanDiscoveryStatus>,
}

/// Handle to the running discovery service. Cheap to clone.
#[derive(Clone)]
pub struct LanDiscovery {
    shared: Arc<Shared>,
}

impl LanDiscovery {
    /// Starts discovery on a background task; abort the returned handle to stop it.
    /// `direct_port` is the LAN-direct listener's port, advertised in every beacon.
    pub fn spawn(
        identity: LanIdentity,
        direct_port: u16,
        direct_port_ok: bool,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let shared = Arc::new(Shared {
            identity,
            direct_port,
            peers: DashMap::new(),
            probe: Notify::new(),
            status: RwLock::new(LanDiscoveryStatus {
                discovery_port: 0,
                discovery_port_ok: false,
                ipv6: false,
                direct_port,
                direct_port_ok,
                error: None,
            }),
        });
        let handle = tokio::spawn(run_discovery(Arc::clone(&shared)));
        (Self { shared }, handle)
    }

    /// Peers heard from within [`LAN_PEER_TTL_MS`], sorted by hostname.
    pub fn peers(&self) -> Vec<LanPeerRecord> {
        prune(&self.shared.peers, now_ms());
        let mut out: Vec<LanPeerRecord> = self
            .shared
            .peers
            .iter()
            .map(|e| e.value().clone())
            .collect();
        out.sort_by(|a, b| {
            a.hostname
                .to_lowercase()
                .cmp(&b.hostname.to_lowercase())
                .then_with(|| a.device_id.cmp(&b.device_id))
        });
        out
    }

    /// The live record for `device_id` (spaces ignored), if the peer is on this LAN.
    pub fn find(&self, device_id: &str) -> Option<LanPeerRecord> {
        let clean: String = device_id.chars().filter(|c| !c.is_whitespace()).collect();
        let rec = self.shared.peers.get(&clean)?.value().clone();
        (now_ms().saturating_sub(rec.last_seen_ms) <= LAN_PEER_TTL_MS).then_some(rec)
    }

    pub fn status(&self) -> LanDiscoveryStatus {
        self.shared.status.read().clone()
    }

    /// Sends a probe now; every peer answers within about a second.
    pub fn probe_now(&self) {
        self.shared.probe.notify_one();
    }
}

fn prune(peers: &DashMap<String, LanPeerRecord>, now: u64) {
    peers.retain(|_, v| now.saturating_sub(v.last_seen_ms) <= LAN_PEER_TTL_MS);
}

fn bind_v4(port: u16) -> std::io::Result<UdpSocket> {
    let sock = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?;
    sock.set_broadcast(true)?;
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock)
}

fn bind_v6(port: u16, interfaces: &[(u32, Option<String>)]) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    sock.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    let mut joined = 0;
    for (index, _) in interfaces {
        if sock
            .join_multicast_v6(&LAN_DISCOVERY_V6_GROUP, *index)
            .is_ok()
        {
            joined += 1;
        }
    }
    if joined == 0 {
        return Err(std::io::Error::other("no IPv6 interface joined the group"));
    }
    let _ = sock.set_multicast_loop_v6(false);
    let _ = sock.set_multicast_hops_v6(1);
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

async fn recv_opt(
    sock: Option<Arc<UdpSocket>>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// Socket state plus the reply rate limiter. Split out of the task loop so tests can drive it
/// over loopback with explicit targets.
struct Engine {
    shared: Arc<Shared>,
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    /// Destination port for broadcasts and multicasts (the well-known port outside tests).
    target_port: u16,
    last_reply: HashMap<IpAddr, Instant>,
}

impl Engine {
    fn beacon(&self, mac: Option<String>, probe: bool) -> LanBeacon {
        LanBeacon {
            device_id: self.shared.identity.device_id.clone(),
            hostname: self.shared.identity.hostname.clone(),
            platform: self.shared.identity.platform.clone(),
            direct_port: self.shared.direct_port,
            mac_address: mac,
            timestamp_ms: now_ms(),
            probe,
        }
    }

    async fn send(&self, sock: &UdpSocket, beacon: &LanBeacon, target: SocketAddr) {
        if let Ok(wire) = encode_frame(beacon) {
            let _ = sock.send_to(&wire, target).await;
        }
    }

    /// Broadcasts on every IPv4 subnet and multicasts on every IPv6 link.
    async fn announce(&self, probe: bool) {
        let interfaces = lan_interfaces();
        if let Some(v4) = &self.v4 {
            for iface in &interfaces {
                let beacon = self.beacon(iface.mac.clone(), probe);
                self.send(
                    v4,
                    &beacon,
                    SocketAddr::from((iface.broadcast, self.target_port)),
                )
                .await;
            }
            // Limited broadcast as well: reaches the LAN even when the subnet mask is odd.
            let primary_mac = interfaces.iter().find_map(|i| i.mac.clone());
            let beacon = self.beacon(primary_mac, probe);
            self.send(
                v4,
                &beacon,
                SocketAddr::from((Ipv4Addr::BROADCAST, self.target_port)),
            )
            .await;
        }
        if let Some(v6) = &self.v6 {
            for (index, mac) in ipv6_link_interfaces() {
                let beacon = self.beacon(mac, probe);
                let target = SocketAddrV6::new(LAN_DISCOVERY_V6_GROUP, self.target_port, 0, index);
                self.send(v6, &beacon, SocketAddr::V6(target)).await;
            }
        }
    }

    /// Records a received beacon and answers probes and first sightings.
    async fn handle(&mut self, raw: &[u8], src: SocketAddr, via_v6: bool) {
        let Some(beacon) = decode_beacon(raw) else {
            return;
        };
        let id = beacon.device_id.trim();
        if id.is_empty()
            || id.len() > MAX_DEVICE_ID_CHARS
            || !id.chars().all(|c| c.is_ascii_alphanumeric())
            || id == self.shared.identity.device_id
            || beacon.direct_port == 0
        {
            return;
        }
        let now = now_ms();
        let mut addr = src;
        addr.set_port(beacon.direct_port);
        let mac_address = beacon
            .mac_address
            .as_deref()
            .and_then(|m| parse_mac_address(m).ok())
            .and_then(|b| format_mac(&b));
        let record = LanPeerRecord {
            device_id: id.to_owned(),
            hostname: beacon
                .hostname
                .trim()
                .chars()
                .take(MAX_HOSTNAME_CHARS)
                .collect(),
            platform: beacon
                .platform
                .trim()
                .chars()
                .take(MAX_PLATFORM_CHARS)
                .collect(),
            addr,
            mac_address,
            last_seen_ms: now,
        };
        let is_new = match self.shared.peers.get_mut(id) {
            Some(mut existing) => {
                let fresh = now.saturating_sub(existing.last_seen_ms) <= LAN_PEER_TTL_MS;
                if fresh && existing.addr.is_ipv4() && addr.is_ipv6() {
                    // Keep the IPv4 address while it is alive; IPv6 only refreshes the entry.
                    existing.last_seen_ms = now;
                    if existing.mac_address.is_none() {
                        existing.mac_address = record.mac_address.clone();
                    }
                } else {
                    *existing = record;
                }
                !fresh
            }
            None => {
                self.shared.peers.insert(id.to_owned(), record);
                true
            }
        };
        if !(beacon.probe || is_new) {
            return;
        }
        let ip = src.ip();
        if self
            .last_reply
            .get(&ip)
            .is_some_and(|at| at.elapsed() < REPLY_MIN_GAP)
        {
            return;
        }
        self.last_reply
            .retain(|_, at| at.elapsed() < Duration::from_secs(60));
        self.last_reply.insert(ip, Instant::now());
        let mac = match ip {
            IpAddr::V4(v4) => {
                let interfaces = lan_interfaces();
                interfaces
                    .iter()
                    .find(|i| i.contains(v4))
                    .or(interfaces.first())
                    .and_then(|i| i.mac.clone())
            }
            IpAddr::V6(_) => {
                let scope = match src {
                    SocketAddr::V6(v6) => v6.scope_id(),
                    SocketAddr::V4(_) => 0,
                };
                ipv6_link_interfaces()
                    .into_iter()
                    .find(|(i, _)| *i == scope)
                    .and_then(|(_, m)| m)
            }
        };
        let reply = self.beacon(mac, false);
        let sock = if via_v6 { &self.v6 } else { &self.v4 };
        if let Some(sock) = sock {
            self.send(sock, &reply, src).await;
        }
    }

    fn publish_status(&self, error: Option<String>) {
        let port = self
            .v4
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map_or(0, |a| a.port());
        let mut st = self.shared.status.write();
        st.discovery_port = port;
        st.discovery_port_ok = port == LAN_DISCOVERY_PORT;
        st.ipv6 = self.v6.is_some();
        st.error = error;
    }
}

enum Event {
    Tick,
    Probe,
    Rebind,
    Datagram(usize, SocketAddr, bool),
    RecvError,
}

async fn run_discovery(shared: Arc<Shared>) {
    let mut error = None;
    let v4 = match bind_v4(LAN_DISCOVERY_PORT) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::warn!(
                port = LAN_DISCOVERY_PORT,
                error = %err,
                "LAN discovery port is taken; this machine will only see peers that answer its probes"
            );
            error = Some(format!("UDP {LAN_DISCOVERY_PORT}: {err}"));
            match bind_v4(0) {
                Ok(s) => Some(s),
                Err(err) => {
                    error = Some(format!("UDP: {err}"));
                    None
                }
            }
        }
    };
    let v6 = bind_v6(LAN_DISCOVERY_PORT, &ipv6_link_interfaces())
        .map_err(|err| tracing::debug!(error = %err, "IPv6 LAN discovery unavailable"))
        .ok();
    let mut engine = Engine {
        shared: Arc::clone(&shared),
        v4: v4.map(Arc::new),
        v6: v6.map(Arc::new),
        target_port: LAN_DISCOVERY_PORT,
        last_reply: HashMap::new(),
    };
    engine.publish_status(error);
    engine.announce(true).await;

    let mut announce = tokio::time::interval(ANNOUNCE_EVERY);
    announce.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    announce.tick().await;
    let mut rebind = tokio::time::interval(REBIND_EVERY);
    rebind.tick().await;
    let mut buf4 = vec![0u8; 2048];
    let mut buf6 = vec![0u8; 2048];
    loop {
        let event = tokio::select! {
            _ = announce.tick() => Event::Tick,
            _ = shared.probe.notified() => Event::Probe,
            _ = rebind.tick() => Event::Rebind,
            r = recv_opt(engine.v4.clone(), &mut buf4) => match r {
                Ok((n, src)) => Event::Datagram(n, src, false),
                Err(_) => Event::RecvError,
            },
            r = recv_opt(engine.v6.clone(), &mut buf6) => match r {
                Ok((n, src)) => Event::Datagram(n, src, true),
                Err(_) => Event::RecvError,
            },
        };
        match event {
            Event::Tick => {
                prune(&shared.peers, now_ms());
                engine.announce(false).await;
            }
            Event::Probe => engine.announce(true).await,
            Event::Rebind => {
                let on_default = engine
                    .v4
                    .as_ref()
                    .and_then(|s| s.local_addr().ok())
                    .is_some_and(|a| a.port() == LAN_DISCOVERY_PORT);
                if !on_default && let Ok(sock) = bind_v4(LAN_DISCOVERY_PORT) {
                    tracing::info!("LAN discovery port is free again; listening for broadcasts");
                    engine.v4 = Some(Arc::new(sock));
                    engine.publish_status(None);
                    engine.announce(true).await;
                }
                if engine.v6.is_none()
                    && let Ok(sock) = bind_v6(LAN_DISCOVERY_PORT, &ipv6_link_interfaces())
                {
                    engine.v6 = Some(Arc::new(sock));
                    let err = shared.status.read().error.clone();
                    engine.publish_status(err);
                }
            }
            Event::Datagram(n, src, via_v6) => {
                let raw = if via_v6 {
                    buf6[..n].to_vec()
                } else {
                    buf4[..n].to_vec()
                };
                engine.handle(&raw, src, via_v6).await;
            }
            // Windows reports ICMP "port unreachable" from an earlier unicast reply as a receive
            // error; it says nothing about this socket, so keep going.
            Event::RecvError => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(device_id: &str, hostname: &str, direct_port: u16) -> Arc<Shared> {
        Arc::new(Shared {
            identity: LanIdentity {
                device_id: device_id.to_owned(),
                hostname: hostname.to_owned(),
                platform: "test".to_owned(),
            },
            direct_port,
            peers: DashMap::new(),
            probe: Notify::new(),
            status: RwLock::new(LanDiscoveryStatus {
                discovery_port: 0,
                discovery_port_ok: false,
                ipv6: false,
                direct_port,
                direct_port_ok: true,
                error: None,
            }),
        })
    }

    async fn engine(device_id: &str, hostname: &str, direct_port: u16) -> Engine {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Engine {
            shared: shared(device_id, hostname, direct_port),
            v4: Some(Arc::new(sock)),
            v6: None,
            target_port: 0,
            last_reply: HashMap::new(),
        }
    }

    async fn recv(engine: &mut Engine) -> bool {
        let sock = Arc::clone(engine.v4.as_ref().unwrap());
        let mut buf = [0u8; 2048];
        match tokio::time::timeout(Duration::from_millis(300), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                engine.handle(&buf[..n], src, false).await;
                true
            }
            _ => false,
        }
    }

    #[test]
    fn parses_mac_and_builds_standard_102_byte_magic_packet() {
        let mac = parse_mac_address("00:1A:2B:3C:4D:5E").expect("colon mac");
        assert_eq!(mac, [0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);
        let dash = parse_mac_address("00-1a-2b-3c-4d-5e").expect("dash mac");
        assert_eq!(mac, dash);
        assert!(parse_mac_address("invalid-mac").is_err());

        let pkt = build_wol_magic_packet(mac);
        assert_eq!(&pkt[0..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
        }
        assert_eq!(format_mac(&[0; 6]), None);
        assert_eq!(format_mac(&mac).as_deref(), Some("00:1A:2B:3C:4D:5E"));
    }

    #[tokio::test]
    async fn probe_is_answered_and_both_sides_learn_each_other() {
        let mut a = engine("111222333", "alpha", 36588).await;
        let mut b = engine("444555666", "beta", 40000).await;
        let b_addr = b.v4.as_ref().unwrap().local_addr().unwrap();

        // A probes B directly (stands in for the broadcast).
        let probe = a.beacon(Some("AA:BB:CC:DD:EE:01".into()), true);
        a.send(a.v4.as_ref().unwrap(), &probe, b_addr).await;

        assert!(recv(&mut b).await, "B receives the probe");
        let seen_a = b.shared.peers.get("111222333").unwrap().clone();
        assert_eq!(seen_a.addr.port(), 36588);
        assert_eq!(seen_a.mac_address.as_deref(), Some("AA:BB:CC:DD:EE:01"));

        assert!(recv(&mut a).await, "A receives B's unicast answer");
        let seen_b = a.shared.peers.get("444555666").unwrap().clone();
        assert_eq!(
            seen_b.addr.port(),
            40000,
            "address uses the advertised direct port"
        );
        assert_eq!(seen_b.hostname, "beta");

        // A has never answered B before (B is new to A), so A answers once; B already knows A
        // and the answer is not a probe, so the exchange stops there.
        assert!(recv(&mut b).await);
        assert!(!recv(&mut a).await, "no reply storm");
    }

    #[tokio::test]
    async fn ignores_own_beacons_and_garbage() {
        let mut a = engine("111222333", "alpha", 36588).await;
        let own = a.beacon(None, true);
        let wire = encode_frame(&own).unwrap();
        let src: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        a.handle(&wire, src, false).await;
        a.handle(b"not a beacon", src, false).await;
        let mut bad = own.clone();
        bad.device_id = "../../etc".into();
        a.handle(&encode_frame(&bad).unwrap(), src, false).await;
        assert!(a.shared.peers.is_empty());
    }

    #[tokio::test]
    async fn legacy_beacons_are_still_understood() {
        #[derive(Serialize)]
        struct Old {
            device_id: String,
            hostname: String,
            platform: String,
            direct_port: u16,
            mac_address: Option<String>,
            timestamp_ms: u64,
        }
        let wire = encode_frame(&Old {
            device_id: "999888777".into(),
            hostname: "old".into(),
            platform: "windows".into(),
            direct_port: 36588,
            mac_address: None,
            timestamp_ms: 1,
        })
        .unwrap();
        let beacon = decode_beacon(&wire).expect("legacy beacon");
        assert_eq!(beacon.device_id, "999888777");
        assert!(!beacon.probe);
    }

    #[test]
    fn stale_peers_are_pruned_and_find_ignores_spaces() {
        let s = shared("1", "me", 1);
        let now = now_ms();
        let rec = |id: &str, seen: u64| LanPeerRecord {
            device_id: id.into(),
            hostname: id.into(),
            platform: "x".into(),
            addr: "192.168.1.2:36588".parse().unwrap(),
            mac_address: None,
            last_seen_ms: seen,
        };
        s.peers.insert("123456789".into(), rec("123456789", now));
        s.peers
            .insert("222".into(), rec("222", now - LAN_PEER_TTL_MS - 1));
        let d = LanDiscovery { shared: s };
        assert_eq!(d.peers().len(), 1);
        assert!(d.find("123 456 789").is_some());
        assert!(d.find("222").is_none());
    }

    #[test]
    fn interface_subnet_match() {
        let i = LanInterface {
            name: "eth0".into(),
            index: Some(1),
            ipv4: Ipv4Addr::new(192, 168, 1, 10),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            broadcast: Ipv4Addr::new(192, 168, 1, 255),
            mac: None,
        };
        assert!(i.contains(Ipv4Addr::new(192, 168, 1, 77)));
        assert!(!i.contains(Ipv4Addr::new(192, 168, 2, 77)));
    }
}
