//! Native `quinn` QUIC Dual-Plane transport (`omnidesk-quic-v1`) supporting:
//! - Custom `OmniQuicSocket` (`quinn::AsyncUdpSocket`) transparently carrying QUIC over:
//!   1. Direct dual-stack IPv4/IPv6 UDP (`[0x51 | quic_packet]`)
//!   2. BlindRelay & Syncthing-style `PeerRelay` (`[0x52 | session_tag(16B) | 0x51 | quic_packet]`)
//!   3. Lossless TCP WebSocket `/ws/session` bridge (`LocalWsUdpBridge`)
//! - Live `< 50ms` path migration (`BlindRelay -> DirectUdp`, `Relay A -> Relay B` Make-Before-Break,
//!   Hard-side 256-socket adoption, and Wi-Fi/5G `rebind_abstract()` network roaming) with 250ms drain grace;
//! - Unreliable QUIC datagrams (RT-Plane: input, audio, chunked video + XOR FEC/NACK, zero HoL blocking);
//! - Multiplexed reliable QUIC bidirectional streams (Bulk-Plane: file transfers, PTY, RDP/SSH tunnels);
//! - Ephemeral `rcgen` TLS 1.3 certificates pinned via Ed25519-signed BLAKE3 fingerprint (`SignedHello.dtls_fingerprint`);
//! - TLS 1.3 0-RTT early data (`enable_early_data` / `max_early_data_size = u32::MAX`) + BBR congestion control.

use bytes::Bytes;
use omnidesk_proto::{
    DiscoPacket, PEER_RELAY_MAGIC, SessionMessage, decode_blind_relay_packet, decode_frame,
    encode_blind_relay_packet, encode_frame,
};
use parking_lot::RwLock;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, RecvStream, SendStream,
    ServerConfig, TransportConfig, UdpPoller,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use uuid::Uuid;

use crate::p2p_session::P2pTransportPath;
use crate::punch::{normalize_socket_addr, target_addr_for_socket};

pub const OMNIDESK_QUIC_ALPN: &[u8] = b"omnidesk-quic-v1";
/// Single-byte outer magic prefix (`'Q'`) separating QUIC datagrams from `0x52` (`PeerRelay`),
/// `0x4F 0x44` (`"OD"` Signal/Disco), and `0x45` (`'E'` legacy direct AEAD) on shared UDP sockets.
pub const QUIC_DIRECT_MAGIC: u8 = 0x51;
/// 4-byte preamble identifying a dedicated Bulk-Plane file transfer bidirectional QUIC stream.
pub const QUIC_STREAM_TAG_FILE: &[u8; 4] = b"FILE";
/// The receiver echoes this before either side sends a file request or offer.
pub const QUIC_STREAM_TAG_RESUME: &[u8; 4] = b"FR01";
/// Maximum reliable control/bulk frame size over a QUIC stream (16 MiB).
const MAX_QUIC_STREAM_FRAME: usize = 16 * 1024 * 1024;
/// Grace window accepting in-flight packets from the old relay slot after upgrading to direct P2P.
const QUIC_RELAY_DRAIN_GRACE: Duration = Duration::from_millis(2000);

/// The bytes [`write_quic_stream_msg`] puts on the stream, for a sender that paces them itself.
pub fn encode_quic_stream_msg(msg: &SessionMessage) -> Result<Vec<u8>, String> {
    let framed = encode_frame(msg).map_err(|e| e.to_string())?;
    let len_u32 = u32::try_from(framed.len())
        .map_err(|_| "QUIC stream message exceeds u32 length".to_owned())?;
    let mut wire = Vec::with_capacity(4 + framed.len());
    wire.extend_from_slice(&len_u32.to_be_bytes());
    wire.extend_from_slice(&framed);
    Ok(wire)
}

/// Writes a length-prefixed `SessionMessage` onto a reliable QUIC `SendStream`.
pub async fn write_quic_stream_msg(
    send: &mut SendStream,
    msg: &SessionMessage,
) -> Result<usize, String> {
    let wire = encode_quic_stream_msg(msg)?;
    send.write_all(&wire)
        .await
        .map_err(|e| format!("QUIC stream write failed: {e}"))?;
    Ok(wire.len())
}

/// Reads the next length-prefixed `SessionMessage` from a reliable QUIC `RecvStream`.
/// Returns `Ok(None)` when the peer cleanly finishes (`FIN`) the stream before the next header.
pub async fn read_quic_stream_msg(recv: &mut RecvStream) -> Result<Option<SessionMessage>, String> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(format!("QUIC stream read len failed: {e}")),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_QUIC_STREAM_FRAME {
        return Err(format!("invalid QUIC stream frame length: {len}"));
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload)
        .await
        .map_err(|e| format!("QUIC stream read payload failed: {e}"))?;
    let (msg, _) = decode_frame::<SessionMessage>(&payload).map_err(|e| e.to_string())?;
    Ok(Some(msg))
}

/// Pre-generated ephemeral TLS 1.3 host certificate material so the host can sign its BLAKE3
/// fingerprint inside `SessionMessage::SignedHello` before constructing the QUIC server endpoint.
#[derive(Clone)]
pub struct QuicEphemeralCert {
    cert_der: CertificateDer<'static>,
    key_der_bytes: Vec<u8>,
    fingerprint: [u8; 32],
}

impl QuicEphemeralCert {
    pub fn generate() -> Result<Self, String> {
        let cert = rcgen::generate_simple_self_signed(vec!["omnidesk.peer".to_owned()])
            .map_err(|e| format!("rcgen self-signed cert failed: {e}"))?;
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let fingerprint = *blake3::hash(cert_der.as_ref()).as_bytes();
        let key_der_bytes = cert.key_pair.serialize_der();
        Ok(Self {
            cert_der,
            key_der_bytes,
            fingerprint,
        })
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    fn to_server_config(&self) -> Result<ServerConfig, String> {
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der_bytes.clone()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![self.cert_der.clone()], key_der)
            .map_err(|e| e.to_string())?;
        server_tls.alpn_protocols = vec![OMNIDESK_QUIC_ALPN.to_vec()];
        // RFC 9001: QUIC 0-RTT early data requires `u32::MAX`.
        server_tls.max_early_data_size = u32::MAX;

        let quic_server = QuicServerConfig::try_from(server_tls).map_err(|e| e.to_string())?;
        let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_server));
        server_cfg.transport_config(build_transport_config());
        Ok(server_cfg)
    }
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected_blake3: Option<[u8; 32]>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedFingerprintVerifier {
    #[allow(deprecated)]
    fn new(expected_blake3: Option<[u8; 32]>) -> Self {
        Self {
            expected_blake3,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Some(expected) = self.expected_blake3 {
            let actual = *blake3::hash(end_entity.as_ref()).as_bytes();
            let mut diff = 0u8;
            for (a, b) in actual.iter().zip(expected.iter()) {
                diff |= a ^ b;
            }
            if diff != 0 {
                return Err(RustlsError::General(
                    "QUIC peer TLS certificate fingerprint mismatch".to_owned(),
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_client_config(expected_fingerprint: Option<[u8; 32]>) -> Result<ClientConfig, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedFingerprintVerifier::new(
            expected_fingerprint,
        )))
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![OMNIDESK_QUIC_ALPN.to_vec()];
    // Enable TLS 1.3 0-RTT early data for roaming & rapid reconnects.
    client_tls.enable_early_data = true;

    let quic_client = QuicClientConfig::try_from(client_tls).map_err(|e| e.to_string())?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(build_transport_config());
    Ok(client_cfg)
}

/// How often each end sends a QUIC keep-alive PING.
pub const QUIC_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
/// A peer not heard from for this long is treated as disconnected.
/// QUIC close reason a host sends when its user ended the session (not a network failure).
pub const CLOSE_REASON_HOST_DISCONNECTED: &str = "HOST_DISCONNECTED";
/// The host process is being replaced (another Windows session became active, or the service is
/// restarting). The host is reachable again shortly.
pub const CLOSE_REASON_HOST_RESTARTING: &str = "HOST_RESTARTING";

pub const QUIC_PEER_TIMEOUT: Duration = Duration::from_secs(10);

fn build_transport_config() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    // Heartbeat: both ends PING every 2 s even while the screen is idle, and a peer silent for
    // 10 s is gone. The effective idle timeout is the smaller of the two peers' values.
    transport.keep_alive_interval(Some(QUIC_HEARTBEAT_INTERVAL));
    transport.max_idle_timeout(Some(QUIC_PEER_TIMEOUT.try_into().unwrap()));
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(4 * 1024 * 1024);
    transport.max_concurrent_bidi_streams(64u32.into());
    transport.max_concurrent_uni_streams(32u32.into());
    // Safe MTU so `[0x52 | session_tag(16B) | 0x51 | 1200B] = 1218B` never fragments even over IPv6 1280B MTU.
    transport.initial_mtu(1200);
    transport.min_mtu(1200);
    transport.mtu_discovery_config(None);
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    Arc::new(transport)
}

/// Event emitted by [`OmniQuicSocket`] when a background P2P direct probe hits while running on relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmniQuicDirectHit {
    pub peer_addr: SocketAddr,
    pub via_quic_packet: bool,
}

struct OmniQuicRouteState {
    socket: Arc<UdpSocket>,
    path: P2pTransportPath,
    logical_remote: SocketAddr,
    draining_relay: Option<(Arc<UdpSocket>, [u8; 16], Instant)>,
    disco_session_id: Option<Uuid>,
    direct_hit_tx: Option<mpsc::UnboundedSender<OmniQuicDirectHit>>,
    direct_hit_reported: bool,
}

/// Custom `quinn::AsyncUdpSocket` transparently multiplexing QUIC packets across:
/// - Direct dual-stack IPv4/IPv6 UDP (`[0x51 | quic_packet]`)
/// - BlindRelay & `PeerRelay` (`[0x52 | session_tag(16B) | 0x51 | quic_packet]`)
/// - TCP WebSocket `/ws/session` bridge (`LocalWsUdpBridge`)
/// - In-flight `< 50ms` path migration (`BlindRelay -> DirectUdp` or `Relay A -> Relay B`) without
///   dropping the active QUIC connection or triggering address-family mismatches.
#[derive(Clone)]
pub struct OmniQuicSocket {
    state: Arc<RwLock<OmniQuicRouteState>>,
}

impl fmt::Debug for OmniQuicSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.read();
        f.debug_struct("OmniQuicSocket")
            .field("path", &st.path)
            .field("logical_remote", &st.logical_remote)
            .finish()
    }
}

impl OmniQuicSocket {
    pub fn new(socket: Arc<UdpSocket>, path: P2pTransportPath) -> Self {
        let logical_remote = match path {
            P2pTransportPath::DirectUdp(addr) => normalize_socket_addr(addr),
            P2pTransportPath::BlindRelay { relay_addr, .. } => normalize_socket_addr(relay_addr),
        };
        Self {
            state: Arc::new(RwLock::new(OmniQuicRouteState {
                socket,
                path,
                logical_remote,
                draining_relay: None,
                disco_session_id: None,
                direct_hit_tx: None,
                direct_hit_reported: false,
            })),
        }
    }

    pub fn logical_remote(&self) -> SocketAddr {
        self.state.read().logical_remote
    }

    pub fn current_path(&self) -> P2pTransportPath {
        self.state.read().path.clone()
    }

    pub fn current_socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.state.read().socket)
    }

    /// Registers a sidechannel receiver for background `Disco::Pong` or direct `0x51` hits while on relay.
    pub fn arm_direct_upgrade_watcher(
        &self,
        session_id: Uuid,
    ) -> mpsc::UnboundedReceiver<OmniQuicDirectHit> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut st = self.state.write();
        st.disco_session_id = Some(session_id);
        st.direct_hit_tx = Some(tx);
        st.direct_hit_reported = false;
        rx
    }

    /// Atomically switches the underlying physical transport path (e.g., `BlindRelay -> DirectUdp`
    /// or `Relay A -> Relay B` Make-Before-Break) while keeping `logical_remote` stable for `quinn`
    /// and preserving a 250ms drain window for stray in-flight packets on the old relay slot.
    pub fn swap_route(
        &self,
        new_socket: Option<Arc<UdpSocket>>,
        new_path: P2pTransportPath,
    ) -> (Arc<UdpSocket>, Option<[u8; 16]>) {
        let mut st = self.state.write();
        let old_socket = Arc::clone(&st.socket);
        let old_tag = match st.path {
            P2pTransportPath::BlindRelay { session_tag, .. } => Some(session_tag),
            P2pTransportPath::DirectUdp(_) => None,
        };
        if let Some(sock) = new_socket {
            st.socket = sock;
        }
        st.path = new_path;
        st.direct_hit_tx = None;
        if let Some(tag) = old_tag {
            st.draining_relay = Some((Arc::clone(&old_socket), tag, Instant::now()));
        }
        (old_socket, old_tag)
    }
}

struct OmniQuicPoller {
    state: Arc<RwLock<OmniQuicRouteState>>,
}

impl fmt::Debug for OmniQuicPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OmniQuicPoller").finish()
    }
}

impl UdpPoller for OmniQuicPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let sock = Arc::clone(&self.state.read().socket);
        sock.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for OmniQuicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(OmniQuicPoller {
            state: Arc::clone(&self.state),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let (sock, path) = {
            let st = self.state.read();
            (Arc::clone(&st.socket), st.path.clone())
        };
        let payload = transmit.contents;
        match path {
            P2pTransportPath::DirectUdp(peer_addr) => {
                let mut framed = Vec::with_capacity(1 + payload.len());
                framed.push(QUIC_DIRECT_MAGIC);
                framed.extend_from_slice(payload);
                let target = target_addr_for_socket(&sock, peer_addr);
                sock.try_send_to(&framed, target).map(|_| ())
            }
            P2pTransportPath::BlindRelay {
                relay_addr,
                session_tag,
                ..
            } => {
                let mut inner = Vec::with_capacity(1 + payload.len());
                inner.push(QUIC_DIRECT_MAGIC);
                inner.extend_from_slice(payload);
                let wire = encode_blind_relay_packet(&session_tag, &inner);
                let target = target_addr_for_socket(&sock, relay_addr);
                sock.try_send_to(&wire, target).map(|_| ())
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut scratch = [0u8; 4096];
        loop {
            let (sock, path, logical_remote, draining, disco_sid) = {
                let mut st = self.state.write();
                if let Some((_, _, since)) = &st.draining_relay
                    && since.elapsed() >= QUIC_RELAY_DRAIN_GRACE
                {
                    st.draining_relay = None;
                }
                (
                    Arc::clone(&st.socket),
                    st.path.clone(),
                    st.logical_remote,
                    st.draining_relay
                        .as_ref()
                        .map(|(s, t, _)| (Arc::clone(s), *t)),
                    st.disco_session_id,
                )
            };

            // Also drain any stray in-flight relay packets if a different old socket is still draining.
            if let Some((ref old_sock, old_tag)) = draining
                && !Arc::ptr_eq(&sock, old_sock)
            {
                let mut old_rb = ReadBuf::new(&mut scratch);
                if let Poll::Ready(Ok(_src)) = old_sock.poll_recv_from(cx, &mut old_rb) {
                    let pkt = old_rb.filled();
                    if pkt.first() == Some(&PEER_RELAY_MAGIC)
                        && let Ok((tag, body)) = decode_blind_relay_packet(pkt)
                        && tag == old_tag
                        && body.first() == Some(&QUIC_DIRECT_MAGIC)
                    {
                        let quic_bytes = &body[1..];
                        let copy_len = quic_bytes.len().min(bufs[0].len());
                        bufs[0][..copy_len].copy_from_slice(&quic_bytes[..copy_len]);
                        meta[0] = RecvMeta {
                            addr: logical_remote,
                            len: copy_len,
                            stride: copy_len,
                            ecn: None,
                            dst_ip: None,
                        };
                        return Poll::Ready(Ok(1));
                    }
                }
            }

            let mut rb = ReadBuf::new(&mut scratch);
            let src = match sock.poll_recv_from(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(raw_src)) => normalize_socket_addr(raw_src),
            };
            let pkt = rb.filled();
            if pkt.is_empty() {
                continue;
            }

            let quic_slice: Option<&[u8]> = match path {
                P2pTransportPath::DirectUdp(_) => {
                    if pkt[0] == QUIC_DIRECT_MAGIC {
                        Some(&pkt[1..])
                    } else if let Some((_, old_tag)) = draining
                        && pkt[0] == PEER_RELAY_MAGIC
                        && let Ok((tag, body)) = decode_blind_relay_packet(pkt)
                        && tag == old_tag
                        && body.first() == Some(&QUIC_DIRECT_MAGIC)
                    {
                        Some(&body[1..])
                    } else {
                        None
                    }
                }
                P2pTransportPath::BlindRelay { session_tag, .. } => {
                    if pkt[0] == PEER_RELAY_MAGIC
                        && let Ok((tag, body)) = decode_blind_relay_packet(pkt)
                        && tag == session_tag
                        && body.first() == Some(&QUIC_DIRECT_MAGIC)
                    {
                        Some(&body[1..])
                    } else if pkt[0] == QUIC_DIRECT_MAGIC {
                        // Peer already switched to DirectUdp! Notify upgrade controller and feed QUIC immediately.
                        let tx_opt = {
                            let mut st = self.state.write();
                            if !st.direct_hit_reported {
                                st.direct_hit_reported = true;
                                st.direct_hit_tx.clone()
                            } else {
                                None
                            }
                        };
                        if let Some(tx) = tx_opt {
                            let _ = tx.send(OmniQuicDirectHit {
                                peer_addr: src,
                                via_quic_packet: true,
                            });
                        }
                        Some(&pkt[1..])
                    } else if pkt.len() <= 160
                        && let Some(expected_sid) = disco_sid
                        && let Ok((disco, _)) = decode_frame::<DiscoPacket>(pkt)
                    {
                        match disco {
                            DiscoPacket::Ping {
                                tx_id,
                                session_id: sid,
                                sent_at_us,
                                ..
                            } if sid == expected_sid => {
                                let pong = DiscoPacket::Pong {
                                    tx_id,
                                    session_id: sid,
                                    observed_sender_addr: src,
                                    sent_at_us,
                                };
                                if let Ok(bytes) = encode_frame(&pong) {
                                    let target = target_addr_for_socket(&sock, src);
                                    let _ = sock.try_send_to(&bytes, target);
                                }
                            }
                            DiscoPacket::Pong {
                                tx_id,
                                session_id: sid,
                                sent_at_us,
                                ..
                            } if sid == expected_sid => {
                                let echo = DiscoPacket::Pong {
                                    tx_id,
                                    session_id: sid,
                                    observed_sender_addr: src,
                                    sent_at_us,
                                };
                                if let Ok(bytes) = encode_frame(&echo) {
                                    let target = target_addr_for_socket(&sock, src);
                                    let _ = sock.try_send_to(&bytes, target);
                                }
                                let tx_opt = {
                                    let mut st = self.state.write();
                                    if !st.direct_hit_reported {
                                        st.direct_hit_reported = true;
                                        st.direct_hit_tx.clone()
                                    } else {
                                        None
                                    }
                                };
                                if let Some(tx) = tx_opt {
                                    let _ = tx.send(OmniQuicDirectHit {
                                        peer_addr: src,
                                        via_quic_packet: false,
                                    });
                                }
                            }
                            _ => {}
                        }
                        None
                    } else {
                        None
                    }
                }
            };

            if let Some(quic_bytes) = quic_slice
                && !quic_bytes.is_empty()
            {
                let copy_len = quic_bytes.len().min(bufs[0].len());
                bufs[0][..copy_len].copy_from_slice(&quic_bytes[..copy_len]);
                meta[0] = RecvMeta {
                    addr: logical_remote,
                    len: copy_len,
                    stride: copy_len,
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let st = self.state.read();
        let port = st.socket.local_addr()?.port();
        // Keep local_addr family matched to `logical_remote` so `quinn` never sees a V4/V6
        // mismatch even when the underlying OS socket is dual-stack `[::]:port` or upgrades across families.
        if st.logical_remote.is_ipv6() {
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
        } else {
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
        }
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Ephemeral self-signed TLS 1.3 QUIC endpoint for OmniDesk P2P Dual-Plane sessions.
pub struct QuicDualPlaneEndpoint {
    endpoint: Endpoint,
    cert_fingerprint: [u8; 32],
    abstract_socket: Option<OmniQuicSocket>,
}

impl QuicDualPlaneEndpoint {
    /// Creates a QUIC server/host endpoint with a fresh ephemeral self-signed certificate.
    pub fn bind_host(bind_addr: SocketAddr) -> Result<Self, String> {
        let std_sock = std::net::UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
        Self::bind_host_with_socket(std_sock)
    }

    /// Creates a QUIC server/host endpoint adopting an already-bound UDP socket
    /// (e.g., a dual-stack socket or a winning Birthday-Paradox hard-side socket).
    pub fn bind_host_with_socket(std_sock: std::net::UdpSocket) -> Result<Self, String> {
        let cert = QuicEphemeralCert::generate()?;
        let server_cfg = cert.to_server_config()?;
        let runtime =
            quinn::default_runtime().ok_or_else(|| "no async runtime for QUIC".to_owned())?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(server_cfg),
            std_sock,
            runtime,
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            endpoint,
            cert_fingerprint: cert.fingerprint(),
            abstract_socket: None,
        })
    }

    /// Creates a QUIC server/host endpoint over [`OmniQuicSocket`] using pre-generated `cert`
    /// (whose BLAKE3 fingerprint was already signed inside `SessionMessage::SignedHello`).
    pub fn bind_host_with_abstract_socket(
        omni_socket: OmniQuicSocket,
        cert: &QuicEphemeralCert,
    ) -> Result<Self, String> {
        let server_cfg = cert.to_server_config()?;
        let runtime =
            quinn::default_runtime().ok_or_else(|| "no async runtime for QUIC".to_owned())?;
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            Arc::new(omni_socket.clone()),
            runtime,
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            endpoint,
            cert_fingerprint: cert.fingerprint(),
            abstract_socket: Some(omni_socket),
        })
    }

    /// Creates a QUIC client/controller endpoint pinning `expected_fingerprint` (from `SignedHello`).
    pub fn bind_client(
        bind_addr: SocketAddr,
        expected_fingerprint: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let std_sock = std::net::UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
        Self::bind_client_with_socket(std_sock, expected_fingerprint)
    }

    /// Creates a QUIC client/controller endpoint adopting an already-bound UDP socket.
    pub fn bind_client_with_socket(
        std_sock: std::net::UdpSocket,
        expected_fingerprint: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let client_cfg = build_client_config(expected_fingerprint)?;
        let runtime =
            quinn::default_runtime().ok_or_else(|| "no async runtime for QUIC".to_owned())?;
        let mut endpoint = Endpoint::new(EndpointConfig::default(), None, std_sock, runtime)
            .map_err(|e| e.to_string())?;
        endpoint.set_default_client_config(client_cfg);
        Ok(Self {
            endpoint,
            cert_fingerprint: expected_fingerprint.unwrap_or([0u8; 32]),
            abstract_socket: None,
        })
    }

    /// Creates a QUIC client/controller endpoint over [`OmniQuicSocket`] pinning `expected_fingerprint`.
    pub fn bind_client_with_abstract_socket(
        omni_socket: OmniQuicSocket,
        expected_fingerprint: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let client_cfg = build_client_config(expected_fingerprint)?;
        let runtime =
            quinn::default_runtime().ok_or_else(|| "no async runtime for QUIC".to_owned())?;
        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Arc::new(omni_socket.clone()),
            runtime,
        )
        .map_err(|e| e.to_string())?;
        endpoint.set_default_client_config(client_cfg);
        Ok(Self {
            endpoint,
            cert_fingerprint: expected_fingerprint.unwrap_or([0u8; 32]),
            abstract_socket: Some(omni_socket),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, String> {
        self.endpoint.local_addr().map_err(|e| e.to_string())
    }

    /// 32-byte BLAKE3 digest of this host's ephemeral TLS 1.3 DER certificate.
    pub fn cert_fingerprint(&self) -> [u8; 32] {
        self.cert_fingerprint
    }

    pub fn abstract_socket(&self) -> Option<&OmniQuicSocket> {
        self.abstract_socket.as_ref()
    }

    /// Performs zero-drop QUIC connection migration onto a new OS UDP socket (e.g., Wi-Fi -> 5G).
    pub fn migrate_socket(&self, new_bind_addr: SocketAddr) -> Result<SocketAddr, String> {
        let std_sock = std::net::UdpSocket::bind(new_bind_addr).map_err(|e| e.to_string())?;
        self.migrate_to_socket(std_sock)
    }

    /// Performs zero-drop QUIC connection migration onto an already-bound OS UDP socket.
    pub fn migrate_to_socket(&self, std_sock: std::net::UdpSocket) -> Result<SocketAddr, String> {
        let bound = std_sock.local_addr().map_err(|e| e.to_string())?;
        self.endpoint.rebind(std_sock).map_err(|e| e.to_string())?;
        Ok(bound)
    }

    /// Performs zero-drop QUIC connection migration onto a new [`OmniQuicSocket`] via `rebind_abstract`.
    pub fn migrate_abstract_socket(&mut self, new_socket: OmniQuicSocket) -> Result<(), String> {
        self.endpoint
            .rebind_abstract(Arc::new(new_socket.clone()))
            .map_err(|e| e.to_string())?;
        self.abstract_socket = Some(new_socket);
        Ok(())
    }

    pub async fn accept(&self) -> Result<QuicPeerSession, String> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| "QUIC endpoint closed".to_owned())?;
        let connecting = incoming.accept().map_err(|e| e.to_string())?;
        // Complete full 1-RTT TLS confirmation (each session generates a fresh ephemeral cert,
        // so 0.5-RTT early return before ClientFinished only risked half-open UDP blackholes).
        let conn = connecting.await.map_err(|e| e.to_string())?;
        Ok(QuicPeerSession { conn })
    }

    pub async fn connect(&self, remote_addr: SocketAddr) -> Result<QuicPeerSession, String> {
        let connecting = self
            .endpoint
            .connect(remote_addr, "omnidesk.peer")
            .map_err(|e| e.to_string())?;
        let conn = connecting.await.map_err(|e| e.to_string())?;
        Ok(QuicPeerSession { conn })
    }
}

/// Active QUIC peer connection exposing both unreliable RT-Plane datagrams and reliable Bulk-Plane streams.
#[derive(Clone)]
pub struct QuicPeerSession {
    conn: Connection,
}

impl QuicPeerSession {
    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    pub fn rtt(&self) -> Duration {
        self.conn.rtt()
    }

    /// Packets sent and lost since the connection started.
    pub fn packet_counts(&self) -> (u64, u64) {
        let path = self.conn.stats().path;
        (path.sent_packets, path.lost_packets)
    }

    pub fn max_datagram_size(&self) -> usize {
        self.conn.max_datagram_size().unwrap_or(1150)
    }

    /// Sends raw pre-framed bytes as an unreliable QUIC datagram (RT-Plane).
    pub fn send_raw_datagram(&self, data: Bytes) -> Result<(), String> {
        self.conn.send_datagram(data).map_err(|e| e.to_string())
    }

    /// Receives the next raw unreliable QUIC datagram (RT-Plane).
    pub async fn recv_raw_datagram(&self) -> Result<Bytes, String> {
        self.conn.read_datagram().await.map_err(|e| e.to_string())
    }

    /// Sends a low-latency `SessionMessage` as an unreliable QUIC datagram (RT-Plane).
    pub fn send_rt_message(&self, msg: &SessionMessage) -> Result<(), String> {
        let wire = encode_frame(msg).map_err(|e| e.to_string())?;
        self.conn.send_datagram(wire).map_err(|e| e.to_string())
    }

    /// Receives the next unreliable RT-Plane `SessionMessage` datagram.
    pub async fn recv_rt_message(&self) -> Result<SessionMessage, String> {
        let raw: Bytes = self.conn.read_datagram().await.map_err(|e| e.to_string())?;
        let (msg, _) = decode_frame::<SessionMessage>(&raw).map_err(|e| e.to_string())?;
        Ok(msg)
    }

    /// Opens a reliable, flow-controlled bidirectional QUIC stream (Bulk-Plane file/PTY/RDP).
    pub async fn open_bulk_stream(&self) -> Result<(SendStream, RecvStream), String> {
        self.conn.open_bi().await.map_err(|e| e.to_string())
    }

    /// Probe without sending any file data. Old hosts close unknown streams, so
    /// retry the original FILE protocol on a fresh stream only before the offer.
    pub async fn open_file_stream(&self) -> Result<(SendStream, RecvStream, bool), String> {
        let (mut send, mut recv) = self.open_bulk_stream().await?;
        let mut echo = [0; 4];
        if send.write_all(QUIC_STREAM_TAG_RESUME).await.is_ok()
            && matches!(
                tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut echo)).await,
                Ok(Ok(_))
            )
            && &echo == QUIC_STREAM_TAG_RESUME
        {
            return Ok((send, recv, true));
        }
        drop((send, recv));
        let (mut send, recv) = self.open_bulk_stream().await?;
        send.write_all(QUIC_STREAM_TAG_FILE)
            .await
            .map_err(|e| e.to_string())?;
        Ok((send, recv, false))
    }

    /// Accepts an incoming reliable bidirectional QUIC stream.
    pub async fn accept_bulk_stream(&self) -> Result<(SendStream, RecvStream), String> {
        self.conn.accept_bi().await.map_err(|e| e.to_string())
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"session_closed");
    }

    pub fn close_with_reason(&self, error_code: u32, reason: &[u8]) {
        let max_len = reason.len().min(512);
        self.conn.close(error_code.into(), &reason[..max_len]);
    }

    /// Formats the underlying `quinn::ConnectionError` (which `quinn::WriteError::ConnectionLost`
    /// omits from its `Display` impl), preserving any UTF-8 `APPLICATION_CLOSE` reason phrase.
    pub fn close_reason_detail(&self) -> Option<String> {
        self.conn.close_reason().map(|err| match err {
            quinn::ConnectionError::ApplicationClosed(ac) => {
                format!("application_closed:{}", String::from_utf8_lossy(&ac.reason))
            }
            other => other.to_string(),
        })
    }

    pub fn enrich_error(&self, prefix: &str, err: impl fmt::Display) -> String {
        if let Some(detail) = self.close_reason_detail() {
            format!("{prefix}: {err} [{detail}]")
        } else {
            format!("{prefix}: {err}")
        }
    }
}

/// Classifies whether a `SessionMessage` belongs on the unreliable zero-HoL QUIC Datagram plane
/// (RT-Plane: input, audio, video, RTT probes) or the reliable ordered QUIC Bidirectional Stream
/// plane (Bulk/Control: auth, files, PTY, RDP/SSH tunnels, clipboard, chat, whiteboard).
pub fn is_rt_datagram_message(msg: &SessionMessage) -> bool {
    matches!(
        msg,
        SessionMessage::VideoFrame { .. }
            | SessionMessage::AudioFrame { .. }
            | SessionMessage::PointerMove { .. }
            | SessionMessage::PointerButton { .. }
            | SessionMessage::PointerWheel { .. }
            | SessionMessage::KeyEvent { .. }
            | SessionMessage::FrameTimingProbe { .. }
            | SessionMessage::FrameTimingAck { .. }
            | SessionMessage::RequestFrame { .. }
            | SessionMessage::CursorShape { .. }
    )
}

/// Full-duplex Dual-Plane QUIC runtime attached inside a live peer session:
/// - `peer`: lock-free QUIC `Connection` for RT-Plane unreliable datagrams and on-demand multi-stream bulk I/O;
/// - `control_send` / `control_rx`: persistent reliable QUIC bidirectional stream for ordered control,
///   authentication, PTY, tunnel, clipboard, and file messages (backed by a cancel-safe reader task);
/// - `endpoint` / `omni_socket`: retains the QUIC endpoint and custom `AsyncUdpSocket` for live `< 50ms`
///   `BlindRelay -> DirectUdp` or `Relay A -> Relay B` Make-Before-Break path migration.
pub struct QuicDualPlaneRuntime {
    pub endpoint: QuicDualPlaneEndpoint,
    pub omni_socket: OmniQuicSocket,
    pub peer: QuicPeerSession,
    control_send: Arc<AsyncMutex<SendStream>>,
    pub(crate) control_rx: mpsc::Receiver<Result<SessionMessage, String>>,
    control_rx_task: Option<tokio::task::JoinHandle<()>>,
    pub direct_hit_rx: Option<mpsc::UnboundedReceiver<OmniQuicDirectHit>>,
    closed_explicitly: std::sync::atomic::AtomicBool,
}

impl Drop for QuicDualPlaneRuntime {
    fn drop(&mut self) {
        if let Some(task) = self.control_rx_task.take() {
            task.abort();
        }
        if !self
            .closed_explicitly
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.peer.close();
        }
    }
}

fn spawn_control_stream_reader(
    mut recv: RecvStream,
    peer_for_err: QuicPeerSession,
    expect_ctrl_preamble: bool,
) -> (
    mpsc::Receiver<Result<SessionMessage, String>>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(256);
    let task = tokio::spawn(async move {
        if expect_ctrl_preamble {
            let mut magic = [0u8; 4];
            if let Err(e) = recv.read_exact(&mut magic).await {
                let _ = tx
                    .send(Err(
                        peer_for_err.enrich_error("QUIC control preamble read failed", e)
                    ))
                    .await;
                return;
            }
            if &magic != b"CTRL" {
                let _ = tx
                    .send(Err("invalid QUIC control stream preamble".to_owned()))
                    .await;
                return;
            }
        }
        let mut len_buf = [0u8; 4];
        loop {
            if let Err(e) = recv.read_exact(&mut len_buf).await {
                let _ = tx
                    .send(Err(
                        peer_for_err.enrich_error("QUIC stream closed or read len failed", e)
                    ))
                    .await;
                return;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_QUIC_STREAM_FRAME {
                let _ = tx
                    .send(Err(format!("invalid QUIC stream frame length: {len}")))
                    .await;
                return;
            }
            let mut payload = vec![0u8; len];
            if let Err(e) = recv.read_exact(&mut payload).await {
                let _ = tx
                    .send(Err(
                        peer_for_err.enrich_error("QUIC stream read payload failed", e)
                    ))
                    .await;
                return;
            }
            // A message this build does not know (a newer peer) is skipped, not fatal: the
            // length prefix keeps the stream in sync, and ending the session over it would
            // disconnect mixed-version pairs.
            let decoded = match decode_frame::<SessionMessage>(&payload) {
                Ok((msg, _)) => msg,
                Err(e) => {
                    tracing::debug!(error = %e, len, "Skipping an undecodable control message");
                    continue;
                }
            };
            if tx.send(Ok(decoded)).await.is_err() {
                return;
            }
        }
    });
    (rx, task)
}

impl QuicDualPlaneRuntime {
    /// Establishes the Host (QUIC server) side over `omni_socket` and accepts the primary control bi-stream.
    pub async fn establish_host(
        omni_socket: OmniQuicSocket,
        cert: &QuicEphemeralCert,
        timeout: Duration,
    ) -> Result<Self, String> {
        let endpoint =
            QuicDualPlaneEndpoint::bind_host_with_abstract_socket(omni_socket.clone(), cert)?;
        let peer = tokio::time::timeout(timeout, endpoint.accept())
            .await
            .map_err(|_| "QUIC host accept timed out".to_owned())??;
        let (send, mut recv) = tokio::time::timeout(timeout, peer.accept_bulk_stream())
            .await
            .map_err(|_| "QUIC host control stream accept timed out".to_owned())??;
        let mut magic = [0u8; 4];
        tokio::time::timeout(timeout, recv.read_exact(&mut magic))
            .await
            .map_err(|_| "QUIC control preamble timed out".to_owned())?
            .map_err(|e| format!("QUIC control preamble read failed: {e}"))?;
        if &magic != b"CTRL" {
            return Err("invalid QUIC control stream preamble".to_owned());
        }
        let (control_rx, task) = spawn_control_stream_reader(recv, peer.clone(), false);
        Ok(Self {
            endpoint,
            omni_socket,
            peer,
            control_send: Arc::new(AsyncMutex::new(send)),
            control_rx,
            control_rx_task: Some(task),
            direct_hit_rx: None,
            closed_explicitly: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Establishes the Controller (QUIC client) side over `omni_socket` pinning `expected_fp`
    /// and opens the primary reliable control bi-stream.
    pub async fn establish_client(
        omni_socket: OmniQuicSocket,
        expected_fp: [u8; 32],
        timeout: Duration,
    ) -> Result<Self, String> {
        let logical_remote = omni_socket.logical_remote();
        let endpoint = QuicDualPlaneEndpoint::bind_client_with_abstract_socket(
            omni_socket.clone(),
            Some(expected_fp),
        )?;
        let peer = tokio::time::timeout(timeout, endpoint.connect(logical_remote))
            .await
            .map_err(|_| "QUIC client connect timed out".to_owned())??;
        let (mut send, recv) = tokio::time::timeout(timeout, peer.open_bulk_stream())
            .await
            .map_err(|_| "QUIC client control stream open timed out".to_owned())??;
        // Send a 4-byte stream preamble (`b"CTRL"`) so the host immediately sees the bi-stream open!
        send.write_all(b"CTRL")
            .await
            .map_err(|e| peer.enrich_error("QUIC control stream preamble write failed", e))?;
        let (control_rx, task) = spawn_control_stream_reader(recv, peer.clone(), false);
        Ok(Self {
            endpoint,
            omni_socket,
            peer,
            control_send: Arc::new(AsyncMutex::new(send)),
            control_rx,
            control_rx_task: Some(task),
            direct_hit_rx: None,
            closed_explicitly: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Sends a length-prefixed `SessionMessage` reliably over the QUIC control/bulk stream.
    pub async fn send_reliable_message(&self, msg: &SessionMessage) -> Result<usize, String> {
        let framed = encode_frame(msg).map_err(|e| e.to_string())?;
        let len_u32 = u32::try_from(framed.len())
            .map_err(|_| "QUIC stream message exceeds u32 length".to_owned())?;
        let mut send = self.control_send.lock().await;
        send.write_all(&len_u32.to_be_bytes())
            .await
            .map_err(|e| self.peer.enrich_error("QUIC stream write len failed", e))?;
        send.write_all(&framed).await.map_err(|e| {
            self.peer
                .enrich_error("QUIC stream write payload failed", e)
        })?;
        Ok(4 + framed.len())
    }

    /// Flushes a terminal control/auth message (`FIN`), waits briefly for peer acknowledgment so
    /// `CONNECTION_CLOSE` never preempts `AuthResult`, and closes the QUIC connection carrying
    /// `close_reason` inside the RFC 9000 `APPLICATION_CLOSE` frame as a backup carrier.
    pub async fn send_final_and_close(
        &self,
        msg: &SessionMessage,
        error_code: u32,
        close_reason: &str,
    ) -> Result<(), String> {
        let framed = encode_frame(msg).map_err(|e| e.to_string())?;
        let len_u32 = u32::try_from(framed.len())
            .map_err(|_| "QUIC stream message exceeds u32 length".to_owned())?;
        {
            let mut send = self.control_send.lock().await;
            let write_ok = send.write_all(&len_u32.to_be_bytes()).await.is_ok()
                && send.write_all(&framed).await.is_ok();
            if write_ok {
                let _ = send.finish();
                let _ = tokio::time::timeout(Duration::from_millis(450), send.stopped()).await;
            }
        }
        self.closed_explicitly
            .store(true, std::sync::atomic::Ordering::Release);
        self.peer
            .close_with_reason(error_code, close_reason.as_bytes());
        // Yield briefly so the endpoint I/O driver transmits the final packet before drop.
        tokio::time::sleep(Duration::from_millis(20)).await;
        Ok(())
    }

    /// Cancel-safe receive of the next reliable `SessionMessage` from the QUIC control/bulk stream.
    pub async fn recv_reliable_message(&mut self) -> Result<SessionMessage, String> {
        match self.control_rx.recv().await {
            Some(res) => res,
            None => Err(self.peer.close_reason_detail().map_or_else(
                || "QUIC control stream closed".to_owned(),
                |d| format!("QUIC control stream closed [{d}]"),
            )),
        }
    }

    /// Opens a fresh independent bidirectional QUIC stream for concurrent Bulk-Plane file transfers
    /// or RDP/SSH tunnels without contending with the primary control stream or RT datagrams.
    pub async fn open_bulk_stream(&self) -> Result<(SendStream, RecvStream), String> {
        self.peer.open_bulk_stream().await
    }

    /// Accepts an incoming independent Bulk-Plane bidirectional QUIC stream.
    pub async fn accept_bulk_stream(&self) -> Result<(SendStream, RecvStream), String> {
        self.peer.accept_bulk_stream().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::punch::bind_dual_stack_udp_socket;

    #[tokio::test]
    async fn legacy_file_host_receives_only_one_offer_after_unknown_tag() {
        let host = QuicDualPlaneEndpoint::bind_host("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = QuicDualPlaneEndpoint::bind_client(
            "127.0.0.1:0".parse().unwrap(),
            Some(host.cert_fingerprint()),
        )
        .unwrap();
        let (server, peer) =
            tokio::join!(host.accept(), client.connect(host.local_addr().unwrap()));
        let server = server.unwrap();
        let peer = peer.unwrap();
        let legacy = async {
            let mut tag = [0; 4];
            {
                let (_send, mut recv) = server.accept_bulk_stream().await.unwrap();
                recv.read_exact(&mut tag).await.unwrap();
                assert_eq!(&tag, QUIC_STREAM_TAG_RESUME);
            }
            let (_send, mut recv) = server.accept_bulk_stream().await.unwrap();
            recv.read_exact(&mut tag).await.unwrap();
            assert_eq!(&tag, QUIC_STREAM_TAG_FILE);
            assert_eq!(recv.read_to_end(32).await.unwrap(), b"offer");
        };
        let modern = async {
            let (mut send, _recv, resume) = peer.open_file_stream().await.unwrap();
            assert!(!resume);
            send.write_all(b"offer").await.unwrap();
            send.finish().unwrap();
        };
        tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(legacy, modern);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn quic_dual_plane_datagrams_streams_and_rebind_migration_succeed() {
        let host = QuicDualPlaneEndpoint::bind_host("127.0.0.1:0".parse().unwrap()).expect("host");
        let host_addr = host.local_addr().unwrap();
        let fp = host.cert_fingerprint();

        let client = QuicDualPlaneEndpoint::bind_client("127.0.0.1:0".parse().unwrap(), Some(fp))
            .expect("client");

        let host_task = tokio::spawn(async move {
            let conn = host.accept().await.expect("accept");
            let rt_msg = conn.recv_rt_message().await.expect("recv rt");
            assert!(matches!(
                rt_msg,
                SessionMessage::RequestFrame { keyframe: true }
            ));
            conn.send_rt_message(&SessionMessage::ClipboardText {
                text: "quic-rt-ack".into(),
            })
            .expect("send rt");

            let (mut send, mut recv) = conn.accept_bulk_stream().await.expect("accept bi");
            let data = recv.read_to_end(1024 * 1024).await.expect("read bi");
            assert_eq!(data.len(), 65_536);
            send.write_all(b"bulk-ok").await.expect("write bi");
            send.finish().expect("finish bi");

            let post_mig = conn.recv_rt_message().await.expect("recv post-mig");
            assert!(matches!(post_mig, SessionMessage::SessionClose));
        });

        let c_sess = client.connect(host_addr).await.expect("connect");
        c_sess
            .send_rt_message(&SessionMessage::RequestFrame { keyframe: true })
            .expect("send rt");
        let ack = c_sess.recv_rt_message().await.expect("recv ack");
        assert!(matches!(ack, SessionMessage::ClipboardText { text } if text == "quic-rt-ack"));

        let (mut send, mut recv) = c_sess.open_bulk_stream().await.expect("open bi");
        send.write_all(&vec![0xAB; 65_536])
            .await
            .expect("write bulk");
        send.finish().expect("finish bulk");
        let reply = recv.read_to_end(1024).await.expect("read reply");
        assert_eq!(reply, b"bulk-ok");

        let new_local = client
            .migrate_socket("127.0.0.1:0".parse().unwrap())
            .expect("migrate");
        assert_ne!(new_local.port(), 0);
        c_sess
            .send_rt_message(&SessionMessage::SessionClose)
            .expect("send post-mig");

        host_task.await.expect("host task");
    }

    #[tokio::test]
    async fn omni_quic_socket_runs_over_blind_relay_and_migrates_seamlessly_to_direct_udp() {
        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();
        let session_tag = [0x9Au8; 16];

        // Mock blind relay splicing `0x52 | session_tag | 0x51 | QUIC`
        let relay_runner = Arc::clone(&relay_sock);
        let relay_task = tokio::spawn(async move {
            let mut leg_a: Option<SocketAddr> = None;
            let mut leg_b: Option<SocketAddr> = None;
            let mut buf = [0u8; 4096];
            while let Ok((n, src)) = relay_runner.recv_from(&mut buf).await {
                if buf[0] != PEER_RELAY_MAGIC {
                    continue;
                }
                if let Ok((tag, _)) = decode_blind_relay_packet(&buf[..n])
                    && tag == session_tag
                {
                    if leg_a.is_none() || leg_a == Some(src) {
                        leg_a = Some(src);
                        if let Some(b) = leg_b {
                            let _ = relay_runner.send_to(&buf[..n], b).await;
                        }
                    } else if leg_b.is_none() || leg_b == Some(src) {
                        leg_b = Some(src);
                        if let Some(a) = leg_a {
                            let _ = relay_runner.send_to(&buf[..n], a).await;
                        }
                    }
                }
            }
        });

        let host_udp = Arc::new(bind_dual_stack_udp_socket(true, 0).expect("host dual-stack"));
        let client_udp = Arc::new(bind_dual_stack_udp_socket(true, 0).expect("client dual-stack"));
        let host_direct = SocketAddr::from(([127, 0, 0, 1], host_udp.local_addr().unwrap().port()));
        let client_direct =
            SocketAddr::from(([127, 0, 0, 1], client_udp.local_addr().unwrap().port()));

        // Prime both relay legs
        let prime = encode_blind_relay_packet(&session_tag, b"prime");
        crate::punch::send_to_compat(&host_udp, &prime, relay_addr)
            .await
            .unwrap();
        crate::punch::send_to_compat(&client_udp, &prime, relay_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let cert = QuicEphemeralCert::generate().expect("cert");
        let fp = cert.fingerprint();
        let host_omni = OmniQuicSocket::new(
            Arc::clone(&host_udp),
            P2pTransportPath::BlindRelay {
                relay_addr,
                session_tag,
                granted_kbps: None,
            },
        );
        let client_omni = OmniQuicSocket::new(
            Arc::clone(&client_udp),
            P2pTransportPath::BlindRelay {
                relay_addr,
                session_tag,
                granted_kbps: None,
            },
        );

        let host_omni_clone = host_omni.clone();
        let host_task = tokio::spawn(async move {
            let mut rt = QuicDualPlaneRuntime::establish_host(
                host_omni_clone,
                &cert,
                Duration::from_secs(5),
            )
            .await
            .expect("host QUIC over BlindRelay");

            // 1. Reliable control stream over BlindRelay
            let msg1 = rt.recv_reliable_message().await.expect("recv ctrl relay");
            assert_eq!(
                msg1,
                SessionMessage::ClipboardText {
                    text: "ctrl-over-relay".into()
                }
            );
            rt.send_reliable_message(&SessionMessage::ClipboardText {
                text: "ctrl-relay-ack".into(),
            })
            .await
            .unwrap();

            // 2. Live cutover from BlindRelay -> DirectUdp without restarting QUIC!
            rt.omni_socket
                .swap_route(None, P2pTransportPath::DirectUdp(client_direct));

            // 3. Unreliable RT datagram + second concurrent Bulk Bi-Stream over DirectUdp!
            let rt_msg = rt.peer.recv_rt_message().await.expect("recv rt direct");
            assert!(matches!(
                rt_msg,
                SessionMessage::RequestFrame { keyframe: true }
            ));
            let (mut b_send, mut b_recv) = rt.accept_bulk_stream().await.expect("accept bulk");
            let bulk_data = b_recv.read_to_end(256 * 1024).await.expect("read bulk");
            assert_eq!(bulk_data.len(), 128 * 1024);
            b_send.write_all(b"direct-bulk-ok").await.unwrap();
            b_send.finish().unwrap();
            rt
        });

        let mut c_rt =
            QuicDualPlaneRuntime::establish_client(client_omni.clone(), fp, Duration::from_secs(5))
                .await
                .expect("client QUIC over BlindRelay");

        c_rt.send_reliable_message(&SessionMessage::ClipboardText {
            text: "ctrl-over-relay".into(),
        })
        .await
        .unwrap();
        let ack = c_rt.recv_reliable_message().await.unwrap();
        assert_eq!(
            ack,
            SessionMessage::ClipboardText {
                text: "ctrl-relay-ack".into()
            }
        );

        // Kill the relay completely — prove traffic now flows 100% over DirectUdp on the SAME QUIC conn!
        let t_swap = Instant::now();
        c_rt.omni_socket
            .swap_route(None, P2pTransportPath::DirectUdp(host_direct));
        assert!(t_swap.elapsed() < Duration::from_millis(50));
        relay_task.abort();

        c_rt.peer
            .send_rt_message(&SessionMessage::RequestFrame { keyframe: true })
            .unwrap();
        let (mut b_send, mut b_recv) = c_rt.open_bulk_stream().await.expect("open bulk");
        b_send.write_all(&vec![0x5Au8; 128 * 1024]).await.unwrap();
        b_send.finish().unwrap();
        let reply = b_recv.read_to_end(1024).await.unwrap();
        assert_eq!(reply, b"direct-bulk-ok");

        let _host_done = host_task.await.unwrap();
    }
}
