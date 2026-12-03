//! Local Area Network (LAN) Ed25519-authenticated peer beacon discovery and Wake-on-LAN (WoL) sender.

use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use omnidesk_crypto::derive_device_id;
use omnidesk_proto::{decode_frame, encode_frame};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::net::UdpSocket;

pub const DEFAULT_LAN_DISCOVERY_PORT: u16 = 36589;

#[derive(Debug, Error)]
pub enum LanError {
    #[error("invalid MAC address format: {0}")]
    InvalidMacAddress(String),
    #[error("LAN socket I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("beacon frame error: {0}")]
    Proto(#[from] omnidesk_proto::ProtoError),
    #[error("unauthenticated LAN beacon")]
    BadSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanBeacon {
    pub device_id: String,
    pub pubkey: [u8; 32],
    pub hostname: String,
    pub platform: String,
    pub direct_port: u16,
    pub mac_address: Option<String>,
    pub timestamp_ms: u64,
    pub signature: Vec<u8>,
}

impl LanBeacon {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = b"OMNIDESK_LAN_BEACON_V1:".to_vec();
        buf.extend_from_slice(self.device_id.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&self.pubkey);
        buf.extend_from_slice(self.hostname.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.platform.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&self.direct_port.to_be_bytes());
        buf.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        buf
    }

    pub fn sign_new(
        identity_sk: &SigningKey,
        hostname: String,
        platform: String,
        direct_port: u16,
        mac_address: Option<String>,
        timestamp_ms: u64,
    ) -> Self {
        let pubkey = identity_sk.verifying_key().to_bytes();
        let device_id = derive_device_id(&pubkey);
        let mut beacon = Self {
            device_id,
            pubkey,
            hostname,
            platform,
            direct_port,
            mac_address,
            timestamp_ms,
            signature: Vec::new(),
        };
        let sig = identity_sk.sign(&beacon.signing_bytes());
        beacon.signature = sig.to_bytes().to_vec();
        beacon
    }

    pub fn verify(&self) -> Result<(), LanError> {
        if derive_device_id(&self.pubkey) != self.device_id {
            return Err(LanError::BadSignature);
        }
        let vk = VerifyingKey::from_bytes(&self.pubkey).map_err(|_| LanError::BadSignature)?;
        let sig = Signature::from_slice(&self.signature).map_err(|_| LanError::BadSignature)?;
        vk.verify(&self.signing_bytes(), &sig)
            .map_err(|_| LanError::BadSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanPeerRecord {
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    pub addr: SocketAddr,
    pub mac_address: Option<String>,
    pub last_seen_ms: u64,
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

fn create_reusable_udp(bind_addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_broadcast(true);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

/// Discovers LAN OmniDesk peers via Ed25519-authenticated UDP beacons.
pub struct LanDiscoveryNode {
    socket: Arc<UdpSocket>,
    identity_sk: Option<SigningKey>,
    self_beacon: LanBeacon,
    peers: Arc<DashMap<String, LanPeerRecord>>,
}

impl LanDiscoveryNode {
    pub async fn bind(bind_addr: SocketAddr, self_beacon: LanBeacon) -> Result<Self, LanError> {
        let socket = create_reusable_udp(bind_addr)?;
        Ok(Self {
            socket: Arc::new(socket),
            identity_sk: None,
            self_beacon,
            peers: Arc::new(DashMap::new()),
        })
    }

    pub async fn bind_authenticated(
        bind_addr: SocketAddr,
        identity_sk: SigningKey,
        hostname: String,
        platform: String,
        direct_port: u16,
        mac_address: Option<String>,
    ) -> Result<Self, LanError> {
        let socket = create_reusable_udp(bind_addr)?;
        let self_beacon = LanBeacon::sign_new(
            &identity_sk,
            hostname,
            platform,
            direct_port,
            mac_address,
            0,
        );
        Ok(Self {
            socket: Arc::new(socket),
            identity_sk: Some(identity_sk),
            self_beacon,
            peers: Arc::new(DashMap::new()),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, LanError> {
        Ok(self.socket.local_addr()?)
    }

    pub async fn announce_to(&self, target: SocketAddr, now_ms: u64) -> Result<(), LanError> {
        let beacon = if let Some(ref sk) = self.identity_sk {
            LanBeacon::sign_new(
                sk,
                self.self_beacon.hostname.clone(),
                self.self_beacon.platform.clone(),
                self.self_beacon.direct_port,
                self.self_beacon.mac_address.clone(),
                now_ms,
            )
        } else {
            let mut b = self.self_beacon.clone();
            b.timestamp_ms = now_ms;
            b
        };
        let wire = encode_frame(&beacon)?;
        self.socket.send_to(&wire, target).await?;
        Ok(())
    }

    pub async fn recv_once(&self, now_ms: u64) -> Result<Option<LanPeerRecord>, LanError> {
        let mut buf = [0u8; 2048];
        let (len, from) = self.socket.recv_from(&mut buf).await?;
        let (beacon, _): (LanBeacon, usize) = decode_frame(&buf[..len])?;
        if beacon.device_id == self.self_beacon.device_id {
            return Ok(None);
        }
        beacon.verify()?;
        let mut peer_addr = from;
        peer_addr.set_port(beacon.direct_port);
        let record = LanPeerRecord {
            device_id: beacon.device_id.clone(),
            hostname: beacon.hostname,
            platform: beacon.platform,
            addr: peer_addr,
            mac_address: beacon.mac_address,
            last_seen_ms: now_ms,
        };
        self.peers.insert(beacon.device_id, record.clone());
        Ok(Some(record))
    }

    pub fn list_peers(&self) -> Vec<LanPeerRecord> {
        let mut out: Vec<LanPeerRecord> = self.peers.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        out
    }

    pub fn find_peer(&self, device_id: &str) -> Option<LanPeerRecord> {
        self.peers.get(device_id).map(|e| e.value().clone())
    }

    pub fn prune_stale(&self, max_age_ms: u64, now_ms: u64) -> usize {
        let before = self.peers.len();
        self.peers
            .retain(|_, v| now_ms.saturating_sub(v.last_seen_ms) <= max_age_ms);
        before.saturating_sub(self.peers.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_crypto::generate_identity_keypair;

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
    }

    #[tokio::test]
    async fn lan_discovery_announces_verifies_ed25519_beacon_and_discovers_peer() {
        let (sk_a, vk_a) = generate_identity_keypair();
        let expected_id_a = derive_device_id(vk_a.as_bytes());
        let (sk_b, _) = generate_identity_keypair();

        let node_a = LanDiscoveryNode::bind_authenticated(
            "127.0.0.1:0".parse().unwrap(),
            sk_a,
            "workstation-alpha".to_owned(),
            "linux".to_owned(),
            36588,
            Some("AA:BB:CC:DD:EE:01".to_owned()),
        )
        .await
        .expect("bind A");

        let node_b = LanDiscoveryNode::bind_authenticated(
            "127.0.0.1:0".parse().unwrap(),
            sk_b,
            "studio-beta".to_owned(),
            "mac".to_owned(),
            36589,
            Some("AA:BB:CC:DD:EE:02".to_owned()),
        )
        .await
        .expect("bind B");

        node_a
            .announce_to(node_b.local_addr().unwrap(), 5_000)
            .await
            .expect("announce");
        let found = node_b
            .recv_once(5_010)
            .await
            .expect("recv")
            .expect("peer record");
        assert_eq!(found.device_id, expected_id_a);
        assert_eq!(found.addr.port(), 36588);
        assert_eq!(node_b.list_peers().len(), 1);

        let wol_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mac = parse_mac_address("AA:BB:CC:DD:EE:01").unwrap();
        let sent = send_wol_magic_packet(mac, wol_rx.local_addr().unwrap())
            .await
            .expect("wol send");
        assert_eq!(sent, 102);
        let mut rx_buf = [0u8; 128];
        let (rx_len, _) = wol_rx.recv_from(&mut rx_buf).await.unwrap();
        assert_eq!(rx_len, 102);
        assert_eq!(&rx_buf[0..6], &[0xFF; 6]);
    }
}
