//! Local Area Network (LAN) peer beacon discovery and Wake-on-LAN (WoL) magic packet sender.

use dashmap::DashMap;
use omnidesk_proto::{decode_frame, encode_frame};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::net::UdpSocket;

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
    pub direct_port: u16,
    pub mac_address: Option<String>,
    pub timestamp_ms: u64,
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

/// Discovers LAN OmniDesk peers via authenticated UDP beacons.
pub struct LanDiscoveryNode {
    socket: Arc<UdpSocket>,
    self_beacon: LanBeacon,
    peers: Arc<DashMap<String, LanPeerRecord>>,
}

impl LanDiscoveryNode {
    pub async fn bind(bind_addr: SocketAddr, self_beacon: LanBeacon) -> Result<Self, LanError> {
        let socket = UdpSocket::bind(bind_addr).await?;
        let _ = socket.set_broadcast(true);
        Ok(Self {
            socket: Arc::new(socket),
            self_beacon,
            peers: Arc::new(DashMap::new()),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, LanError> {
        Ok(self.socket.local_addr()?)
    }

    pub async fn announce_to(&self, target: SocketAddr, now_ms: u64) -> Result<(), LanError> {
        let mut beacon = self.self_beacon.clone();
        beacon.timestamp_ms = now_ms;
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
    async fn lan_discovery_announces_and_discovers_peer_over_udp() {
        let node_a = LanDiscoveryNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            LanBeacon {
                device_id: "111222333".to_owned(),
                hostname: "workstation-alpha".to_owned(),
                platform: "linux".to_owned(),
                direct_port: 36588,
                mac_address: Some("AA:BB:CC:DD:EE:01".to_owned()),
                timestamp_ms: 0,
            },
        )
        .await
        .expect("bind A");

        let node_b = LanDiscoveryNode::bind(
            "127.0.0.1:0".parse().unwrap(),
            LanBeacon {
                device_id: "444555666".to_owned(),
                hostname: "studio-beta".to_owned(),
                platform: "mac".to_owned(),
                direct_port: 36589,
                mac_address: Some("AA:BB:CC:DD:EE:02".to_owned()),
                timestamp_ms: 0,
            },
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
        assert_eq!(found.device_id, "111222333");
        assert_eq!(found.addr.port(), 36588);
        assert_eq!(node_b.list_peers().len(), 1);

        // Send real WoL UDP packet to node_b's ephemeral socket and verify 102 bytes arrive!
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
