//! Dual-Plane Split-Path Router & Dedicated Bulk-UDP Transport (`DualPlaneTransport`):
//! Separates `RT-Plane` (real-time screen/audio/input/PTY) from `Bulk-UDP-Plane` (file transfer over independent UDP).

use omnidesk_crypto::AeadSessionCipher;
use omnidesk_proto::{SessionMessage, decode_frame, encode_frame};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Wire prefix byte (`'B'`) identifying `Bulk-UDP-Plane` datagrams.
pub const BULK_UDP_MAGIC: u8 = 0x42;
const MAX_BULK_CHUNK_PAYLOAD: usize = 1100;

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
    // 1. Dedicated Bulk UDP endpoint when negotiated (eliminates socket-buffer HoL blocking!)
    // 2. Direct UDP even if loss is up to 12% (zero relay cost, completely decoupled from RT relay!)
    // 3. Separate PeerRelay UDP slot
    let bulk_udp_plane = if let Some(bulk_sock) = fallback_bulk_udp {
        BulkUdpRouteKind::DedicatedBulkUdpSocket(bulk_sock)
    } else if let Some((addr, loss)) = direct_udp
        && loss <= 0.12
    {
        BulkUdpRouteKind::OpportunisticDirectUdp(addr)
    } else if let Some((relay, tag)) = peer_relay_bulk.or(peer_relay_rt) {
        BulkUdpRouteKind::PeerRelayBulkUdp { relay, tag }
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

type BulkReassemblyMap = HashMap<u32, (u16, Vec<Option<Vec<u8>>>)>;

/// Dedicated `Bulk-UDP-Plane` encrypted socket using HKDF-derived `tx_bulk_key` / `rx_bulk_key`
/// and `bulk_channel_token`, completely decoupled from the `RT-Plane` video/audio/input socket.
pub struct BulkUdpLane {
    socket: Arc<UdpSocket>,
    bulk_token: [u8; 16],
    peer_addr: RwLock<Option<SocketAddr>>,
    cipher: tokio::sync::Mutex<AeadSessionCipher>,
    next_msg_id: AtomicU32,
    reassembly: tokio::sync::Mutex<BulkReassemblyMap>,
}

impl BulkUdpLane {
    pub async fn bind_for_peer(
        peer_hint: SocketAddr,
        bulk_token: [u8; 16],
        cipher: AeadSessionCipher,
        initial_peer: Option<SocketAddr>,
    ) -> Result<Self, String> {
        let bind_addr = if peer_hint.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let socket = crate::bind_tuned_udp_socket(&bind_addr.to_string())
            .map_err(|e| format!("failed to bind Bulk-UDP socket: {e}"))?;
        Ok(Self {
            socket: Arc::new(socket),
            bulk_token,
            peer_addr: RwLock::new(initial_peer),
            cipher: tokio::sync::Mutex::new(cipher),
            next_msg_id: AtomicU32::new(1),
            reassembly: tokio::sync::Mutex::new(HashMap::new()),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, String> {
        self.socket.local_addr().map_err(|e| e.to_string())
    }

    pub fn bulk_token(&self) -> [u8; 16] {
        self.bulk_token
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        *self.peer_addr.read()
    }

    pub fn set_peer_addr(&self, addr: SocketAddr) {
        *self.peer_addr.write() = Some(addr);
    }

    pub async fn send_message(&self, msg: &SessionMessage) -> Result<usize, String> {
        let dst = self
            .peer_addr()
            .ok_or_else(|| "Bulk-UDP peer address not yet bound".to_owned())?;
        let framed = encode_frame(msg).map_err(|e| e.to_string())?;
        let msg_id = self.next_msg_id.fetch_add(1, Ordering::Relaxed);

        let chunks: Vec<&[u8]> = if framed.is_empty() {
            vec![&[][..]]
        } else {
            framed.chunks(MAX_BULK_CHUNK_PAYLOAD).collect()
        };
        let total_chunks = u16::try_from(chunks.len())
            .map_err(|_| "bulk message too large for UDP chunking".to_owned())?;

        let mut sent_bytes = 0usize;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut plain = Vec::with_capacity(8 + chunk.len());
            plain.extend_from_slice(&msg_id.to_be_bytes());
            plain.extend_from_slice(&(idx as u16).to_be_bytes());
            plain.extend_from_slice(&total_chunks.to_be_bytes());
            plain.extend_from_slice(chunk);

            let sealed = {
                let mut cipher = self.cipher.lock().await;
                cipher.seal_packet(&plain).map_err(|e| e.to_string())?
            };

            let mut wire = Vec::with_capacity(1 + 16 + sealed.len());
            wire.push(BULK_UDP_MAGIC);
            wire.extend_from_slice(&self.bulk_token);
            wire.extend_from_slice(&sealed);

            self.socket
                .send_to(&wire, dst)
                .await
                .map_err(|e| e.to_string())?;
            sent_bytes += wire.len();

            if total_chunks > 8 && (idx + 1).is_multiple_of(8) {
                tokio::time::sleep(Duration::from_micros(350)).await;
            }
        }
        Ok(sent_bytes)
    }

    pub async fn recv_message(&self, timeout: Duration) -> Result<SessionMessage, String> {
        let mut buf = vec![0u8; 65_536];
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("timed out waiting for Bulk-UDP message".to_owned());
            }
            let (n, src) = tokio::time::timeout(rem, self.socket.recv_from(&mut buf))
                .await
                .map_err(|_| "timed out waiting for Bulk-UDP message".to_owned())?
                .map_err(|e| e.to_string())?;
            if n < 1 + 16 + 24 {
                continue;
            }
            if buf[0] != BULK_UDP_MAGIC || buf[1..17] != self.bulk_token {
                continue;
            }
            let plain = {
                let mut cipher = self.cipher.lock().await;
                match cipher.open_packet(&buf[17..n]) {
                    Ok(p) => p,
                    Err(_) => continue,
                }
            };
            // Authenticated packet! Update peer NAT mapping dynamically.
            *self.peer_addr.write() = Some(src);

            if plain.len() < 8 {
                continue;
            }
            let msg_id = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
            let chunk_idx = u16::from_be_bytes([plain[4], plain[5]]) as usize;
            let total_chunks = u16::from_be_bytes([plain[6], plain[7]]);
            let chunk_data = &plain[8..];

            if total_chunks <= 1 {
                let (msg, _) =
                    decode_frame::<SessionMessage>(chunk_data).map_err(|e| e.to_string())?;
                return Ok(msg);
            }
            if chunk_idx >= usize::from(total_chunks) {
                continue;
            }
            let mut map = self.reassembly.lock().await;
            if map.len() > 24 {
                map.clear();
            }
            let entry = map
                .entry(msg_id)
                .or_insert_with(|| (0, vec![None; usize::from(total_chunks)]));
            if entry.1.len() == usize::from(total_chunks) && entry.1[chunk_idx].is_none() {
                entry.1[chunk_idx] = Some(chunk_data.to_vec());
                entry.0 += 1;
            }
            if entry.0 == total_chunks
                && let Some((_, slots)) = map.remove(&msg_id)
            {
                let mut assembled = Vec::new();
                for part in slots.into_iter().flatten() {
                    assembled.extend_from_slice(&part);
                }
                let (msg, _) =
                    decode_frame::<SessionMessage>(&assembled).map_err(|e| e.to_string())?;
                return Ok(msg);
            }
        }
    }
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

    #[tokio::test]
    async fn dedicated_bulk_udp_lane_transfers_multi_chunk_payload_with_aead_nat_binding() {
        let c2h_key = [0x41u8; 32];
        let h2c_key = [0x82u8; 32];
        let token = [0x5Au8; 16];
        let localhost: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let host_lane = BulkUdpLane::bind_for_peer(
            localhost,
            token,
            AeadSessionCipher::new(&h2c_key, &c2h_key),
            None,
        )
        .await
        .expect("bind host bulk lane");
        let host_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_lane.local_addr().unwrap().port(),
        );

        let client_lane = BulkUdpLane::bind_for_peer(
            localhost,
            token,
            AeadSessionCipher::new(&c2h_key, &h2c_key),
            Some(host_addr),
        )
        .await
        .expect("bind client bulk lane");

        let large_chunk = vec![0xCDu8; 18 * 1024];
        client_lane
            .send_message(&SessionMessage::FileTransferChunk {
                transfer_id: "tx-dual-plane-01".to_owned(),
                chunk_index: 0,
                uncompressed_len: large_chunk.len() as u32,
                chunk_blake3: [0x11u8; 32],
                compressed: false,
                payload: large_chunk.clone(),
            })
            .await
            .expect("client send multi-datagram chunk");

        let received = host_lane
            .recv_message(Duration::from_secs(3))
            .await
            .expect("host recv reassembled bulk chunk");
        match received {
            SessionMessage::FileTransferChunk {
                transfer_id,
                payload,
                ..
            } => {
                assert_eq!(transfer_id, "tx-dual-plane-01");
                assert_eq!(payload, large_chunk);
            }
            other => panic!("unexpected message: {other:?}"),
        }

        // Host dynamically learned client's authenticated NAT address and can send completion back!
        assert!(host_lane.peer_addr().is_some());
        host_lane
            .send_message(&SessionMessage::FileTransferComplete {
                transfer_id: "tx-dual-plane-01".to_owned(),
                success: true,
                message: Some("Bulk-UDP OK".to_owned()),
            })
            .await
            .expect("host send ack");

        let ack = client_lane
            .recv_message(Duration::from_secs(3))
            .await
            .expect("client recv ack");
        assert!(matches!(
            ack,
            SessionMessage::FileTransferComplete { success: true, .. }
        ));
    }
}
