//! Syncthing-inspired Client-to-Client Blind UDP Relay (`PeerRelay`):
//! - Zero decryption capability (forwards opaque `[0x52 | session_tag(16B) | ciphertext]`)
//! - Zero peer identity exposure (`session_tag` is an ephemeral 128-bit random token)
//! - Strict Non-Exit policy (never dials arbitrary external hosts; only splices two authorized legs).

use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;
use omnidesk_crypto::verify_peer_relay_grant;
use omnidesk_proto::{SignedPeerRelayGrant, decode_blind_relay_packet, encode_blind_relay_packet};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

#[derive(Debug)]
struct RelaySlot {
    leg_a: Option<SocketAddr>,
    leg_b: Option<SocketAddr>,
    bytes_forwarded: u64,
    max_bytes: u64,
    max_bytes_per_sec: u64,
    window_sec: i64,
    window_bytes: u64,
    expires_at_unix: i64,
}

/// Blind UDP packet splicer hosted by opt-in or self-owned `PeerRelay` client nodes.
pub struct BlindPeerRelayNode {
    signal_vk: VerifyingKey,
    slots: DashMap<[u8; 16], RelaySlot>,
    max_slots: usize,
}

impl BlindPeerRelayNode {
    pub fn new(signal_vk: VerifyingKey, max_slots: usize) -> Self {
        Self {
            signal_vk,
            slots: DashMap::new(),
            max_slots: max_slots.max(1),
        }
    }

    pub fn from_pubkey_bytes(pubkey_bytes: &[u8; 32], max_slots: usize) -> Result<Self, String> {
        let vk = VerifyingKey::from_bytes(pubkey_bytes)
            .map_err(|_| "invalid signaling Ed25519 public key bytes".to_owned())?;
        Ok(Self::new(vk, max_slots))
    }

    /// Registers an authorized splice slot after verifying the signaling server's Ed25519 grant.
    pub fn authorize_slot(
        &self,
        grant: &SignedPeerRelayGrant,
        now_unix: i64,
    ) -> Result<(), String> {
        verify_peer_relay_grant(&self.signal_vk, grant, now_unix).map_err(|e| e.to_string())?;
        self.slots.retain(|_, s| now_unix <= s.expires_at_unix);
        if self.slots.len() >= self.max_slots
            && !self.slots.contains_key(&grant.payload.session_tag)
        {
            return Err("peer relay slot capacity reached".to_owned());
        }
        let max_bytes_per_sec = u64::from(grant.payload.max_kbps.max(64)).saturating_mul(1000) / 8;
        self.slots.insert(
            grant.payload.session_tag,
            RelaySlot {
                leg_a: None,
                leg_b: None,
                bytes_forwarded: 0,
                max_bytes: grant.payload.max_bytes,
                max_bytes_per_sec,
                window_sec: now_unix,
                window_bytes: 0,
                expires_at_unix: grant.payload.expires_at_unix,
            },
        );
        Ok(())
    }

    /// Processes a single incoming blind UDP datagram, returning the address to forward it to
    /// if both legs have paired and quota permits. The caller forwards `datagram` unchanged: the
    /// outer `[0x52 | session_tag | ciphertext]` framing is identical on both legs, so there is
    /// nothing to re-encode or copy. Never inspects or decrypts `ciphertext`.
    pub fn route_datagram(
        &self,
        from: SocketAddr,
        datagram: &[u8],
        now_unix: i64,
    ) -> Option<SocketAddr> {
        let (tag, ciphertext) = decode_blind_relay_packet(datagram).ok()?;
        let mut slot = self.slots.get_mut(&tag)?;
        if now_unix > slot.expires_at_unix {
            drop(slot);
            self.slots.remove(&tag);
            return None;
        }

        let peer_target = match (slot.leg_a, slot.leg_b) {
            (None, _) => {
                slot.leg_a = Some(from);
                None
            }
            (Some(a), None) if a == from => None,
            (Some(a), None) => {
                slot.leg_b = Some(from);
                if ciphertext.is_empty() { None } else { Some(a) }
            }
            (Some(a), Some(b)) if from == a => Some(b),
            (Some(a), Some(b)) if from == b => Some(a),
            // Reject unsolicited third-party injectors!
            _ => return None,
        };

        let dst = peer_target?;
        let next_bytes = slot.bytes_forwarded.saturating_add(datagram.len() as u64);
        if next_bytes > slot.max_bytes {
            return None;
        }
        if slot.window_sec != now_unix {
            slot.window_sec = now_unix;
            slot.window_bytes = 0;
        }
        let next_window = slot.window_bytes.saturating_add(datagram.len() as u64);
        if slot.max_bytes_per_sec > 0 && next_window > slot.max_bytes_per_sec {
            return None;
        }
        slot.window_bytes = next_window;
        slot.bytes_forwarded = next_bytes;
        Some(dst)
    }

    /// Evicts all active relay slots immediately (e.g. host watchdog triggered) and returns
    /// `(session_tag, known_peer_addrs)` so peers receive `PeerRelayEvict` notifications.
    pub fn evict_all(&self) -> Vec<([u8; 16], Vec<SocketAddr>)> {
        let keys: Vec<[u8; 16]> = self.slots.iter().map(|e| *e.key()).collect();
        let mut evicted = Vec::with_capacity(keys.len());
        for tag in keys {
            if let Some((t, slot)) = self.slots.remove(&tag) {
                let mut addrs = Vec::new();
                for addr in [slot.leg_a, slot.leg_b].into_iter().flatten() {
                    if !addrs.contains(&addr) {
                        addrs.push(addr);
                    }
                }
                evicted.push((t, addrs));
            }
        }
        evicted
    }

    /// Runs the async UDP blind-forwarding loop until cancelled.
    pub async fn serve_udp(self: Arc<Self>, socket: Arc<UdpSocket>) {
        let mut buf = [0u8; 65535];
        while let Ok((n, src)) = socket.recv_from(&mut buf).await {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if let Some(dst) = self.route_datagram(src, &buf[..n], now) {
                let _ = socket.send_to(&buf[..n], dst).await;
            }
        }
    }
}

/// Zero-disturbance host watchdog determining when an opt-in `PeerRelay` helper should
/// gracefully evict active splice slots (`< 300ms` migration target).
#[derive(Debug, Clone, Copy)]
pub struct PeerRelayWatchdogConfig {
    pub max_cpu_ratio: f32,
    pub forbid_metered: bool,
    pub forbid_fullscreen: bool,
}

impl Default for PeerRelayWatchdogConfig {
    fn default() -> Self {
        Self {
            max_cpu_ratio: 0.70,
            forbid_metered: true,
            forbid_fullscreen: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PeerRelayWatchdogState {
    pub cpu_ratio: f32,
    pub metered_network: bool,
    pub fullscreen_active: bool,
}

impl PeerRelayWatchdogConfig {
    pub fn should_evict(&self, state: &PeerRelayWatchdogState) -> Option<&'static str> {
        if self.forbid_metered && state.metered_network {
            return Some("metered network active");
        }
        if self.forbid_fullscreen && state.fullscreen_active {
            return Some("host fullscreen app active");
        }
        if state.cpu_ratio > self.max_cpu_ratio {
            return Some("host CPU load exceeded threshold");
        }
        None
    }
}

/// Sends empty `[0x52 | session_tag]` pinhole packets to both session peers so a Helper
/// sitting behind Restricted-Cone NAT punches outbound return paths before traffic arrives.
pub async fn punch_reverse_candidates(
    socket: &UdpSocket,
    session_tag: [u8; 16],
    candidates: &[SocketAddr],
) {
    let bind_pkt = encode_blind_relay_packet(&session_tag, &[]);
    for &addr in candidates {
        let _ = crate::punch::send_to_compat(socket, &bind_pkt, addr).await;
    }
}

/// Pluggable relay provider interface reserved for future dedicated cloud relay extensions.
#[async_trait::async_trait]
pub trait RelayProvider: Send + Sync {
    async fn allocate_relay_endpoint(&self, session_tag: [u8; 16]) -> Result<SocketAddr, String>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_crypto::{
        AeadSessionCipher, HostHandshake, client_complete_handshake, generate_identity_keypair,
        issue_host_certificate, sign_peer_relay_grant,
    };
    use omnidesk_proto::PeerRelayGrantPayload;
    use uuid::Uuid;

    #[tokio::test]
    async fn e2ee_traffic_traverses_blind_peer_relay_without_exposing_plaintext_or_id() {
        let (sig_sk, sig_vk) = generate_identity_keypair();
        let relay_node = Arc::new(BlindPeerRelayNode::new(sig_vk, 4));
        let session_tag = [0x77u8; 16];
        let grant = sign_peer_relay_grant(
            &sig_sk,
            PeerRelayGrantPayload {
                grant_id: Uuid::new_v4(),
                session_tag,
                max_kbps: 4096,
                max_bytes: 1_000_000,
                expires_at_unix: i64::MAX / 2,
            },
        )
        .unwrap();
        relay_node.authorize_slot(&grant, 1000).unwrap();

        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();
        let relay_runner = Arc::clone(&relay_node);
        let runner_sock = Arc::clone(&relay_sock);
        let handle = tokio::spawn(async move {
            relay_runner.serve_udp(runner_sock).await;
        });

        // Client A and Host B behind simulated symmetric NATs connect to Relay R
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Both send empty registration bind packets with session_tag
        client_sock
            .send_to(&encode_blind_relay_packet(&session_tag, &[]), relay_addr)
            .await
            .unwrap();
        host_sock
            .send_to(&encode_blind_relay_packet(&session_tag, &[]), relay_addr)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;

        // Perform full E2EE handshake between A and B; Relay R only sees ChaCha20-Poly1305 ciphertext!
        let (root_sk, root_vk) = generate_identity_keypair();
        let (host_sk, host_vk) = generate_identity_keypair();
        let (client_sk, _) = generate_identity_keypair();
        let cert = issue_host_certificate(&root_sk, "999888777", host_vk.to_bytes(), 100);
        let (responder, hello) = HostHandshake::begin(&host_sk, cert, None);
        let (client_keys, kx_reply) =
            client_complete_handshake(&root_vk, "999888777", &client_sk, &hello, None).unwrap();
        let (host_keys, _) = responder.finish(&kx_reply).unwrap();

        let mut c_cipher = AeadSessionCipher::new(&client_keys.tx_rt_key, &client_keys.rx_rt_key);
        let mut h_cipher = AeadSessionCipher::new(&host_keys.tx_rt_key, &host_keys.rx_rt_key);

        let secret_payload = b"ultra-secret-remote-desktop-frame";
        let sealed = c_cipher.seal_packet(secret_payload).unwrap();
        let wire_pkt = encode_blind_relay_packet(&session_tag, &sealed);
        // Verify plaintext is nowhere in the relayed packet
        assert!(
            !wire_pkt
                .windows(secret_payload.len())
                .any(|w| w == secret_payload)
        );

        client_sock.send_to(&wire_pkt, relay_addr).await.unwrap();
        let mut recv_buf = [0u8; 1024];
        let (n, _) = host_sock.recv_from(&mut recv_buf).await.unwrap();
        let (rx_tag, rx_ct) = decode_blind_relay_packet(&recv_buf[..n]).unwrap();
        assert_eq!(rx_tag, session_tag);
        assert_eq!(h_cipher.open_packet(rx_ct).unwrap(), secret_payload);

        handle.abort();
    }

    #[tokio::test]
    async fn peer_relay_watchdog_and_reverse_pinhole_punch_work() {
        let cfg = PeerRelayWatchdogConfig::default();
        assert!(
            cfg.should_evict(&PeerRelayWatchdogState::default())
                .is_none()
        );
        assert_eq!(
            cfg.should_evict(&PeerRelayWatchdogState {
                cpu_ratio: 0.85,
                ..Default::default()
            }),
            Some("host CPU load exceeded threshold")
        );
        assert_eq!(
            cfg.should_evict(&PeerRelayWatchdogState {
                metered_network: true,
                ..Default::default()
            }),
            Some("metered network active")
        );

        let helper = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let tag = [0x3Cu8; 16];
        punch_reverse_candidates(&helper, tag, &[target_addr]).await;

        let mut buf = [0u8; 128];
        let (n, _) = target.recv_from(&mut buf).await.unwrap();
        let (rx_tag, payload) = decode_blind_relay_packet(&buf[..n]).unwrap();
        assert_eq!(rx_tag, tag);
        assert!(payload.is_empty());
    }
}
