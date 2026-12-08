//! Native `quinn` QUIC Dual-Plane transport supporting:
//! - Unreliable QUIC datagrams for ultra-low-latency RT-Plane video/input frames (zero HOL blocking);
//! - Multiplexed reliable QUIC bidirectional streams for Bulk-Plane file transfer / PTY / RDP tunnels;
//! - Ephemeral `rcgen` TLS 1.3 certificates pinned via BLAKE3 fingerprint (`SignedHello.dtls_fingerprint`);
//! - Zero-drop `rebind()` UDP socket connection migration across Wi-Fi / cellular / NAT changes.

use bytes::Bytes;
use omnidesk_proto::{SessionMessage, decode_frame, encode_frame};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const OMNIDESK_QUIC_ALPN: &[u8] = b"omnidesk-quic-v1";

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

fn build_transport_config() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    Arc::new(transport)
}

/// Ephemeral self-signed TLS 1.3 QUIC endpoint for OmniDesk P2P Dual-Plane sessions.
pub struct QuicDualPlaneEndpoint {
    endpoint: Endpoint,
    cert_fingerprint: [u8; 32],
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
        let cert = rcgen::generate_simple_self_signed(vec!["omnidesk.peer".to_owned()])
            .map_err(|e| format!("rcgen self-signed cert failed: {e}"))?;
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let cert_fingerprint = *blake3::hash(cert_der.as_ref()).as_bytes();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| e.to_string())?;
        server_tls.alpn_protocols = vec![OMNIDESK_QUIC_ALPN.to_vec()];

        let quic_server = QuicServerConfig::try_from(server_tls).map_err(|e| e.to_string())?;
        let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_server));
        server_cfg.transport_config(build_transport_config());

        let runtime =
            quinn::default_runtime().ok_or_else(|| "no async runtime for QUIC".to_owned())?;
        let endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            std_sock,
            runtime,
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            endpoint,
            cert_fingerprint,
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

    /// Creates a QUIC client/controller endpoint adopting an already-bound UDP socket
    /// (e.g., a dual-stack socket or a winning Birthday-Paradox hard-side socket).
    pub fn bind_client_with_socket(
        std_sock: std::net::UdpSocket,
        expected_fingerprint: Option<[u8; 32]>,
    ) -> Result<Self, String> {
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

        let quic_client = QuicClientConfig::try_from(client_tls).map_err(|e| e.to_string())?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_client));
        client_cfg.transport_config(build_transport_config());

        let runtime =
            quinn::default_runtime().ok_or_else(|| "no async runtime for QUIC".to_owned())?;
        let mut endpoint = Endpoint::new(quinn::EndpointConfig::default(), None, std_sock, runtime)
            .map_err(|e| e.to_string())?;
        endpoint.set_default_client_config(client_cfg);
        Ok(Self {
            endpoint,
            cert_fingerprint: expected_fingerprint.unwrap_or([0u8; 32]),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, String> {
        self.endpoint.local_addr().map_err(|e| e.to_string())
    }

    /// 32-byte BLAKE3 digest of this host's ephemeral TLS 1.3 DER certificate.
    pub fn cert_fingerprint(&self) -> [u8; 32] {
        self.cert_fingerprint
    }

    /// Performs zero-drop QUIC connection migration onto a new OS UDP socket (e.g., Wi-Fi -> 5G).
    pub fn migrate_socket(&self, new_bind_addr: SocketAddr) -> Result<SocketAddr, String> {
        let std_sock = std::net::UdpSocket::bind(new_bind_addr).map_err(|e| e.to_string())?;
        self.migrate_to_socket(std_sock)
    }

    /// Performs zero-drop QUIC connection migration onto an already-bound UDP socket
    /// (e.g., a winning Hard-side Birthday-Paradox socket after background P2P punch succeeds).
    pub fn migrate_to_socket(&self, std_sock: std::net::UdpSocket) -> Result<SocketAddr, String> {
        let bound = std_sock.local_addr().map_err(|e| e.to_string())?;
        self.endpoint.rebind(std_sock).map_err(|e| e.to_string())?;
        Ok(bound)
    }

    pub async fn accept(&self) -> Result<QuicPeerSession, String> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| "QUIC endpoint closed".to_owned())?;
        let conn = incoming.await.map_err(|e| e.to_string())?;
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
    pub async fn open_bulk_stream(&self) -> Result<(quinn::SendStream, quinn::RecvStream), String> {
        self.conn.open_bi().await.map_err(|e| e.to_string())
    }

    /// Accepts an incoming reliable bidirectional QUIC stream.
    pub async fn accept_bulk_stream(
        &self,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), String> {
        self.conn.accept_bi().await.map_err(|e| e.to_string())
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"session_closed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quic_dual_plane_datagrams_streams_and_rebind_migration_succeed() {
        let host = QuicDualPlaneEndpoint::bind_host("127.0.0.1:0".parse().unwrap()).expect("host");
        let host_addr = host.local_addr().unwrap();
        let fp = host.cert_fingerprint();

        let client = QuicDualPlaneEndpoint::bind_client("127.0.0.1:0".parse().unwrap(), Some(fp))
            .expect("client");

        let host_task = tokio::spawn(async move {
            let conn = host.accept().await.expect("accept");
            // 1. Verify unreliable RT-Plane datagram
            let rt_msg = conn.recv_rt_message().await.expect("recv rt");
            assert!(matches!(
                rt_msg,
                SessionMessage::RequestFrame { keyframe: true }
            ));
            conn.send_rt_message(&SessionMessage::ClipboardText {
                text: "quic-rt-ack".into(),
            })
            .expect("send rt");

            // 2. Verify reliable Bulk-Plane bidirectional stream
            let (mut send, mut recv) = conn.accept_bulk_stream().await.expect("accept bi");
            let data = recv.read_to_end(1024 * 1024).await.expect("read bi");
            assert_eq!(data.len(), 65_536);
            send.write_all(b"bulk-ok").await.expect("write bi");
            send.finish().expect("finish bi");

            // 3. Verify datagram after client UDP socket migration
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

        // Migrate client to a new ephemeral UDP port without dropping QUIC session!
        let new_local = client
            .migrate_socket("127.0.0.1:0".parse().unwrap())
            .expect("migrate");
        assert_ne!(new_local.port(), 0);
        c_sess
            .send_rt_message(&SessionMessage::SessionClose)
            .expect("send post-mig");

        host_task.await.expect("host task");
    }
}
