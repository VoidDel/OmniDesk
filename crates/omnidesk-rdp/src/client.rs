//! Pure-Rust async RDP client (`ironrdp` + `ironrdp-tokio`) with RGBA framebuffer & FastPath input.

use ironrdp_connector::{
    ClientConnector, Config, ConnectionOutcome, ConnectorError, ConnectorErrorKind, Credentials,
    DesktopSize, ServerName,
};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{
    Database as InputDatabase, MouseButton as RdpMouseButton, MousePosition,
    Operation as InputOperation, Scancode as RdpScancode, WheelRotations,
};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType};
use ironrdp_pdu::geometry::Rectangle as _;
use ironrdp_pdu::nego::FailureCode;
use ironrdp_pdu::rdp::capability_sets::{MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::reqwest::ReqwestNetworkClient;
use ironrdp_tokio::{TokioFramed, connect_begin, connect_finalize, mark_as_upgraded};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;

#[derive(Debug, Error)]
pub enum RdpClientError {
    #[error("RDP TCP/TLS I/O error: {0}")]
    Io(String),
    #[error("RDP connector handshake failed: {0}")]
    Connector(String),
    #[error("RDP active session error: {0}")]
    Session(String),
    #[error("RDP certificate parsing error: {0}")]
    Certificate(String),
    /// The password was not sent: the user has to accept `presented` first.
    #[error("RDP server certificate {presented} is not trusted")]
    CertificateUntrusted {
        /// SHA-256 of the certificate the server showed, as lowercase hex.
        presented: String,
        /// The certificate pinned for this server, when it has changed.
        expected: Option<String>,
        /// `false` when the server does not support NLA and would be given the password itself.
        nla: bool,
    },
}

/// How the server's certificate is checked before any credential is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpCertPolicy {
    /// The server is the loopback of a device already authenticated by the end-to-end encrypted
    /// tunnel, so nobody can sit between the two.
    AuthenticatedTunnel,
    /// The SHA-256 (lowercase hex) pinned for this server, or `None` on first contact. With NLA a
    /// first contact may go on, because CredSSP only completes with the holder of the
    /// certificate's key and that holder must already know the password. Without NLA it may not.
    Pinned(Option<String>),
}

/// How the password reaches the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RdpSecurity {
    /// CredSSP only. `PROTOCOL_SSL` is not offered, so nobody on the path can downgrade to it.
    Nla,
    /// Plain TLS for servers without NLA (xrdp); the server receives the password.
    TlsOnly,
}

#[derive(Debug, Clone)]
pub struct IronRdpConnectOptions {
    pub host: String,
    pub port: u16,
    /// Optional logical server hostname used for TLS SNI / CredSSP SPN when tunneling via `127.0.0.1:<port>`.
    pub server_name_override: Option<String>,
    pub username: String,
    pub password: String,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
    pub cert_policy: RdpCertPolicy,
}

impl IronRdpConnectOptions {
    pub fn logical_server_name(&self) -> &str {
        self.server_name_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.host)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpDirtyRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpFrameOutcome {
    Updated(Vec<RdpDirtyRect>),
    Idle,
    Terminated,
}

/// Builds a negotiated `ironrdp_connector::Config` for cross-platform desktop control.
fn build_connector_config(opts: &IronRdpConnectOptions, security: RdpSecurity) -> Config {
    let platform = if cfg!(windows) {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::MACINTOSH
    } else {
        MajorPlatformType::UNIX
    };

    Config {
        credentials: Credentials::UsernamePassword {
            username: opts.username.clone(),
            password: opts.password.clone(),
        },
        domain: opts.domain.clone().filter(|d| !d.trim().is_empty()),
        enable_tls: security == RdpSecurity::TlsOnly,
        enable_credssp: security == RdpSecurity::Nla,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0x0409,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize {
            width: opts.width.clamp(640, 7680),
            height: opts.height.clamp(480, 4320),
        },
        monitor_layout: None,
        monitor_extended_layout: None,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        relative_mouse_input: false,
        enable_standard_rdp_security: false,
        connection_type: ConnectionType::Lan,
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        support_dyn_vc_gfx_protocol: false,
        bitmap: None,
        client_build: 26100,
        client_name: "OmniDesk".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        platform,
        enable_server_pointer: true,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
        enable_audio_capture: false,
        compression_type: Some(CompressionType::Rdp61),
        pointer_software_rendering: true,
        multitransport_flags: None,
        performance_flags: PerformanceFlags::default(),
        desktop_scale_factor: 0,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
    }
}

/// Parses an ASN.1 DER TLV header and returns `(tag, value_slice, remainder)`.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), RdpClientError> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| RdpClientError::Certificate("unexpected EOF reading DER tag".to_owned()))?;
    let (&first_len, rest) = rest.split_first().ok_or_else(|| {
        RdpClientError::Certificate("unexpected EOF reading DER length".to_owned())
    })?;
    let (len, content_start) = if first_len & 0x80 == 0 {
        (usize::from(first_len), rest)
    } else {
        let num_octets = usize::from(first_len & 0x7F);
        if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
            return Err(RdpClientError::Certificate(
                "invalid DER length octets".to_owned(),
            ));
        }
        let mut len = 0usize;
        for &b in &rest[..num_octets] {
            len = (len << 8) | usize::from(b);
        }
        (len, &rest[num_octets..])
    };
    if content_start.len() < len {
        return Err(RdpClientError::Certificate(
            "truncated DER TLV value".to_owned(),
        ));
    }
    Ok((tag, &content_start[..len], &content_start[len..]))
}

/// Extracts `tbsCertificate.subjectPublicKeyInfo.subjectPublicKey` BIT STRING bytes from an X.509 DER
/// server certificate as required by MS-CSSP (CredSSP TLS public-key binding).
pub fn extract_subject_public_key_from_der_cert(
    cert_der: &[u8],
) -> Result<Vec<u8>, RdpClientError> {
    let (cert_tag, cert_body, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return Err(RdpClientError::Certificate(
            "X.509 Certificate must start with SEQUENCE".to_owned(),
        ));
    }
    let (tbs_tag, mut cursor, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(RdpClientError::Certificate(
            "TBSCertificate must be a SEQUENCE".to_owned(),
        ));
    }

    // Optional [0] EXPLICIT Version
    let (first_tag, _, after_first) = read_der_tlv(cursor)?;
    if first_tag == 0xA0 {
        cursor = after_first;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 TLV elements)
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }

    // Next element is SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    let (spki_tag, spki_body, _) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return Err(RdpClientError::Certificate(
            "SubjectPublicKeyInfo must be a SEQUENCE".to_owned(),
        ));
    }
    let (_, _, spki_rest) = read_der_tlv(spki_body)?;
    let (bit_tag, bit_str, _) = read_der_tlv(spki_rest)?;
    if bit_tag != 0x03 || bit_str.is_empty() {
        return Err(RdpClientError::Certificate(
            "subjectPublicKey must be a non-empty BIT STRING".to_owned(),
        ));
    }
    if bit_str[0] != 0 {
        return Err(RdpClientError::Certificate(
            "subjectPublicKey BIT STRING is not byte-aligned".to_owned(),
        ));
    }
    Ok(bit_str[1..].to_vec())
}

/// Accepts any certificate but proves that the server holds its private key.
///
/// RDP hosts present self-signed machine certificates, so there is no chain to check. Who the
/// certificate belongs to is decided after the handshake by [`RdpCertPolicy`] and by CredSSP's
/// public-key binding; both are worthless unless the handshake signature is really verified,
/// because otherwise anybody could replay the genuine server's certificate.
#[derive(Debug)]
struct RdpTlsCertVerifier {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for RdpTlsCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

async fn dial(opts: &IronRdpConnectOptions) -> Result<TcpStream, RdpClientError> {
    let addr_str = format!("{}:{}", opts.host, opts.port);
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr_str))
        .await
        .map_err(|_| RdpClientError::Io(format!("RDP TCP connect timed out to {addr_str}")))?
        .map_err(|e| RdpClientError::Io(format!("RDP TCP connect failed to {addr_str}: {e}")))?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

async fn tls_handshake(
    tcp: TcpStream,
    logical_name: &str,
) -> Result<TlsStream<TcpStream>, RdpClientError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RdpClientError::Io(format!("TLS config init failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RdpTlsCertVerifier { algorithms }))
        .with_no_client_auth();
    // MS-CSSP requires TLS session resumption to be disabled.
    tls_cfg.resumption = rustls::client::Resumption::disabled();

    let server_name = rustls::pki_types::ServerName::try_from(logical_name.to_owned())
        .unwrap_or_else(|_| {
            rustls::pki_types::ServerName::IpAddress(rustls::pki_types::IpAddr::V4(
                rustls::pki_types::Ipv4Addr::from([127, 0, 0, 1]),
            ))
        });
    tokio::time::timeout(
        Duration::from_secs(10),
        TlsConnector::from(Arc::new(tls_cfg)).connect(server_name, tcp),
    )
    .await
    .map_err(|_| RdpClientError::Io("RDP TLS handshake timed out".to_owned()))?
    .map_err(|e| RdpClientError::Io(format!("RDP TLS handshake failed: {e}")))
}

/// Decides whether credentials may be sent to the holder of the certificate `presented`.
fn check_certificate(
    policy: &RdpCertPolicy,
    security: RdpSecurity,
    presented: &str,
) -> Result<(), RdpClientError> {
    let nla = security == RdpSecurity::Nla;
    let expected = match policy {
        RdpCertPolicy::AuthenticatedTunnel => return Ok(()),
        RdpCertPolicy::Pinned(None) if nla => return Ok(()),
        RdpCertPolicy::Pinned(expected) => expected,
    };
    if expected.as_deref() == Some(presented) {
        return Ok(());
    }
    Err(RdpClientError::CertificateUntrusted {
        presented: presented.to_owned(),
        expected: expected.clone(),
        nla,
    })
}

/// Whether a refused NLA request means that the server has no NLA but may accept plain TLS:
/// either it says so, or (xrdp) it answers with a protocol that was not offered.
fn server_lacks_nla(err: &ConnectorError) -> bool {
    match err.kind() {
        ConnectorErrorKind::Negotiation(failure) => {
            failure.code() == FailureCode::SSL_REQUIRED_BY_SERVER
        }
        ConnectorErrorKind::Reason(_) => true,
        _ => false,
    }
}

/// Active cross-platform pure-Rust `ironrdp` session decoding directly into an RGBA framebuffer.
pub struct IronRdpClientSession {
    framed: TokioFramed<TlsStream<TcpStream>>,
    active_stage: ActiveStage,
    image: DecodedImage,
    input_db: InputDatabase,
    cert_sha256: String,
}

impl IronRdpClientSession {
    pub async fn connect(opts: IronRdpConnectOptions) -> Result<Self, RdpClientError> {
        let logical_name = opts.logical_server_name().to_owned();
        let mut security = RdpSecurity::Nla;
        let (raw_tcp, mut connector, should_upgrade) = loop {
            let tcp = dial(&opts).await?;
            let client_addr = tcp
                .local_addr()
                .unwrap_or_else(|_| "127.0.0.1:0".parse().expect("static addr"));
            let mut connector =
                ClientConnector::new(build_connector_config(&opts, security), client_addr);
            let mut pre_tls_framed = TokioFramed::new(tcp);
            match connect_begin(&mut pre_tls_framed, &mut connector).await {
                Ok(upgrade) => break (pre_tls_framed.into_inner_no_leftover(), connector, upgrade),
                // Safe even when the refusal is forged: without NLA only a pinned or explicitly
                // accepted certificate gets the password.
                Err(e) if security == RdpSecurity::Nla && server_lacks_nla(&e) => {
                    security = RdpSecurity::TlsOnly;
                }
                Err(e) => {
                    return Err(RdpClientError::Connector(format!(
                        "connect_begin failed: {e}"
                    )));
                }
            }
        };

        let tls_stream = tls_handshake(raw_tcp, &logical_name).await?;
        let cert_der = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or_else(|| {
                RdpClientError::Certificate("RDP server presented no TLS certificate".to_owned())
            })?;
        let cert_sha256 = hex::encode(Sha256::digest(cert_der.as_ref()));
        check_certificate(&opts.cert_policy, security, &cert_sha256)?;
        let server_public_key = extract_subject_public_key_from_der_cert(cert_der.as_ref())?;

        let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
        let mut framed = TokioFramed::new(tls_stream);
        let mut net_client = ReqwestNetworkClient::new();

        let conn_result = connect_finalize(
            upgraded,
            connector,
            &mut framed,
            &mut net_client,
            ServerName::new(logical_name),
            server_public_key,
            None,
        )
        .await
        .and_then(ConnectionOutcome::into_connected)
        .map_err(|e| RdpClientError::Connector(format!("connect_finalize failed: {e}")))?;

        let image = DecodedImage::new(
            PixelFormat::RgbA32,
            conn_result.desktop_size.width,
            conn_result.desktop_size.height,
        );
        let active_stage = ActiveStageBuilder {
            static_channels: conn_result.static_channels,
            user_channel_id: conn_result.user_channel_id,
            io_channel_id: conn_result.io_channel_id,
            message_channel_id: conn_result.message_channel_id,
            share_id: conn_result.share_id,
            compression_type: conn_result.compression_type,
            enable_server_pointer: conn_result.enable_server_pointer,
            pointer_software_rendering: conn_result.pointer_software_rendering,
        }
        .build();

        Ok(Self {
            framed,
            active_stage,
            image,
            input_db: InputDatabase::new(),
            cert_sha256,
        })
    }

    /// SHA-256 (lowercase hex) of the server's certificate, to pin for the next connection.
    pub fn cert_sha256(&self) -> &str {
        &self.cert_sha256
    }

    pub fn dimensions(&self) -> (u16, u16) {
        (self.image.width(), self.image.height())
    }

    pub fn rgba_bytes(&self) -> &[u8] {
        self.image.data()
    }

    /// Steps incoming RDP PDUs up to `timeout` and updates the RGBA framebuffer.
    pub async fn step_pdu(&mut self, timeout: Duration) -> Result<RdpFrameOutcome, RdpClientError> {
        let mut dirty_rects = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let wait = if dirty_rects.is_empty() {
                rem
            } else {
                rem.min(Duration::from_millis(2))
            };

            let (action, payload) = match tokio::time::timeout(wait, self.framed.read_pdu()).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => return Err(RdpClientError::Io(format!("read_pdu failed: {e}"))),
                Err(_) => break,
            };

            let outputs = self
                .active_stage
                .process(
                    &mut self.image,
                    action,
                    &payload,
                    self.framed.last_read_at(),
                )
                .map_err(|e| RdpClientError::Session(e.to_string()))?;

            for out in outputs {
                match out {
                    ActiveStageOutput::ResponseFrame(frame) => {
                        ironrdp_tokio::FramedWrite::write_all(&mut self.framed, &frame)
                            .await
                            .map_err(|e| RdpClientError::Io(format!("write_all failed: {e}")))?;
                    }
                    ActiveStageOutput::GraphicsUpdate(rect) => {
                        dirty_rects.push(RdpDirtyRect {
                            x: rect.left,
                            y: rect.top,
                            width: rect.width(),
                            height: rect.height(),
                        });
                    }
                    ActiveStageOutput::Terminate(_) => {
                        return Ok(RdpFrameOutcome::Terminated);
                    }
                    _ => {}
                }
            }

            if dirty_rects.len() >= 16 {
                break;
            }
        }

        if dirty_rects.is_empty() {
            Ok(RdpFrameOutcome::Idle)
        } else {
            Ok(RdpFrameOutcome::Updated(dirty_rects))
        }
    }

    async fn dispatch_input_ops(
        &mut self,
        ops: impl IntoIterator<Item = InputOperation>,
    ) -> Result<(), RdpClientError> {
        let events = self.input_db.apply(ops);
        if events.is_empty() {
            return Ok(());
        }
        let outputs = self
            .active_stage
            .process_fastpath_input(&mut self.image, &events)
            .map_err(|e| RdpClientError::Session(e.to_string()))?;
        for out in outputs {
            if let ActiveStageOutput::ResponseFrame(frame) = out {
                ironrdp_tokio::FramedWrite::write_all(&mut self.framed, &frame)
                    .await
                    .map_err(|e| RdpClientError::Io(format!("FastPath input write failed: {e}")))?;
            }
        }
        Ok(())
    }

    pub async fn send_pointer_move(&mut self, x: u16, y: u16) -> Result<(), RdpClientError> {
        let (w, h) = self.dimensions();
        let clamped = MousePosition {
            x: x.min(w.saturating_sub(1)),
            y: y.min(h.saturating_sub(1)),
        };
        self.dispatch_input_ops([InputOperation::MouseMove(clamped)])
            .await
    }

    pub async fn send_mouse_button(
        &mut self,
        web_button: u8,
        pressed: bool,
    ) -> Result<(), RdpClientError> {
        let Some(btn) = RdpMouseButton::from_web_button(web_button) else {
            return Ok(());
        };
        let op = if pressed {
            InputOperation::MouseButtonPressed(btn)
        } else {
            InputOperation::MouseButtonReleased(btn)
        };
        self.dispatch_input_ops([op]).await
    }

    pub async fn send_wheel(&mut self, vertical: bool, units: i16) -> Result<(), RdpClientError> {
        self.dispatch_input_ops([InputOperation::WheelRotations(WheelRotations {
            is_vertical: vertical,
            rotation_units: units,
        })])
        .await
    }

    pub async fn send_scancode(
        &mut self,
        scancode: u16,
        pressed: bool,
    ) -> Result<(), RdpClientError> {
        let code = RdpScancode::from_u16(scancode);
        let op = if pressed {
            InputOperation::KeyPressed(code)
        } else {
            InputOperation::KeyReleased(code)
        };
        self.dispatch_input_ops([op]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 128 {
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    const PASSWORD: &str = "Password123!";

    fn options(host: &str, port: u16, cert_policy: RdpCertPolicy) -> IronRdpConnectOptions {
        IronRdpConnectOptions {
            host: host.to_owned(),
            port,
            server_name_override: None,
            username: "Administrator".to_owned(),
            password: PASSWORD.to_owned(),
            domain: Some("CORP".to_owned()),
            width: 1920,
            height: 1080,
            cert_policy,
        }
    }

    const PROTOCOL_RDP: u32 = 0;
    const PROTOCOL_SSL: u32 = 1;
    const PROTOCOL_HYBRID: u32 = 2;
    const PROTOCOL_HYBRID_EX: u32 = 8;

    /// What a [`FakeServer`] saw on one connection.
    #[derive(Debug)]
    struct Seen {
        /// `requestedProtocols` of the X.224 connection request.
        offered: u32,
        /// Bytes the client sent inside TLS; credentials would be among them.
        tls_bytes: usize,
    }

    /// Answers the RDP negotiation like `answer` says for the offered protocols, then completes
    /// TLS with `cert` signed by `key` and records what the client sends next.
    struct FakeServer {
        port: u16,
        cert_sha256: String,
        seen: tokio::sync::mpsc::UnboundedReceiver<Seen>,
    }

    impl FakeServer {
        async fn start(
            cert: &rcgen::CertifiedKey,
            key: &rcgen::KeyPair,
            answer: fn(u32) -> u32,
        ) -> Self {
            #[derive(Debug)]
            struct Fixed(Arc<rustls::sign::CertifiedKey>);
            impl rustls::server::ResolvesServerCert for Fixed {
                fn resolve(
                    &self,
                    _hello: rustls::server::ClientHello<'_>,
                ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                    Some(Arc::clone(&self.0))
                }
            }

            let der = cert.cert.der().clone();
            let cert_sha256 = hex::encode(Sha256::digest(der.as_ref()));
            let key_der =
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8 key");
            let signer =
                rustls::crypto::ring::sign::any_supported_type(&key_der).expect("signing key");
            let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(Arc::new(
                rustls::sign::CertifiedKey::new(vec![der], signer),
            ))));
            cfg.send_tls13_tickets = 0;
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let (tx, seen) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                while let Ok((mut tcp, _)) = listener.accept().await {
                    let mut head = [0u8; 4];
                    tcp.read_exact(&mut head).await.expect("tpkt header");
                    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
                    let mut body = vec![0u8; len - 4];
                    tcp.read_exact(&mut body).await.expect("tpkt body");
                    let tail: [u8; 4] = body[body.len() - 4..].try_into().expect("protocols");
                    let offered = u32::from_le_bytes(tail);

                    let mut confirm = vec![
                        0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02,
                        0x00, 0x08, 0x00,
                    ];
                    confirm.extend_from_slice(&answer(offered).to_le_bytes());
                    tcp.write_all(&confirm).await.expect("confirm");

                    let mut tls_bytes = 0;
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 4096];
                        tls_bytes = tls.read(&mut buf).await.unwrap_or(0);
                    }
                    let _ = tx.send(Seen { offered, tls_bytes });
                }
            });
            Self {
                port,
                cert_sha256,
                seen,
            }
        }

        async fn connect(&self, policy: RdpCertPolicy) -> RdpClientError {
            IronRdpClientSession::connect(options("127.0.0.1", self.port, policy))
                .await
                .err()
                .expect("the fake server never completes a session")
        }
    }

    fn machine_cert() -> rcgen::CertifiedKey {
        rcgen::generate_simple_self_signed(vec!["rdp-host".to_owned()]).expect("certificate")
    }

    #[tokio::test]
    async fn nla_never_offers_plain_tls() {
        let cert = machine_cert();
        let mut server = FakeServer::start(&cert, &cert.key_pair, |_| PROTOCOL_HYBRID).await;
        server.connect(RdpCertPolicy::Pinned(None)).await;
        let seen = server.seen.recv().await.expect("connection");
        assert_eq!(seen.offered, PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX);
        assert!(seen.tls_bytes > 0, "first contact goes on to CredSSP");
    }

    #[tokio::test]
    async fn a_changed_certificate_stops_before_credentials() {
        let cert = machine_cert();
        let mut server = FakeServer::start(&cert, &cert.key_pair, |_| PROTOCOL_HYBRID).await;
        let pinned = "00".repeat(32);
        let err = server
            .connect(RdpCertPolicy::Pinned(Some(pinned.clone())))
            .await;
        match err {
            RdpClientError::CertificateUntrusted {
                presented,
                expected,
                nla,
            } => {
                assert_eq!(presented, server.cert_sha256);
                assert_eq!(expected, Some(pinned));
                assert!(nla);
            }
            other => panic!("unexpected error: {other}"),
        }
        assert_eq!(server.seen.recv().await.expect("connection").tls_bytes, 0);
    }

    #[tokio::test]
    async fn a_replayed_certificate_fails_the_handshake() {
        let genuine = machine_cert();
        let attacker_key = rcgen::KeyPair::generate().expect("key");
        let mut server = FakeServer::start(&genuine, &attacker_key, |_| PROTOCOL_HYBRID).await;
        // Even the pin matches: only the handshake signature tells the two servers apart.
        let err = server
            .connect(RdpCertPolicy::Pinned(Some(server.cert_sha256.clone())))
            .await;
        assert!(
            matches!(&err, RdpClientError::Io(m) if m.contains("TLS handshake failed")),
            "unexpected error: {err}"
        );
        assert_eq!(server.seen.recv().await.expect("connection").tls_bytes, 0);
    }

    #[tokio::test]
    async fn without_nla_the_password_needs_an_accepted_certificate() {
        // xrdp: TLS when offered, otherwise an answer that was not offered.
        fn xrdp(offered: u32) -> u32 {
            if offered & PROTOCOL_SSL != 0 {
                PROTOCOL_SSL
            } else {
                PROTOCOL_RDP
            }
        }
        let cert = machine_cert();
        let mut server = FakeServer::start(&cert, &cert.key_pair, xrdp).await;
        let err = server.connect(RdpCertPolicy::Pinned(None)).await;
        assert!(
            matches!(
                &err,
                RdpClientError::CertificateUntrusted { presented, expected: None, nla: false }
                    if *presented == server.cert_sha256
            ),
            "unexpected error: {err}"
        );
        let nla = server.seen.recv().await.expect("NLA attempt");
        assert_eq!(nla.offered, PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX);
        let tls = server.seen.recv().await.expect("TLS attempt");
        assert_eq!((tls.offered, tls.tls_bytes), (PROTOCOL_SSL, 0));

        // Once accepted, the same server gets past the check.
        server
            .connect(RdpCertPolicy::Pinned(Some(server.cert_sha256.clone())))
            .await;
        server.seen.recv().await.expect("NLA attempt");
        assert!(server.seen.recv().await.expect("TLS attempt").tls_bytes > 0);
    }

    #[test]
    fn extracts_subject_public_key_from_synthetic_x509_der() {
        let pubkey_raw = b"omnidesk-rdp-spki-pubkey-bytes-32";
        let mut bit_string_val = vec![0x00]; // 0 unused bits
        bit_string_val.extend_from_slice(pubkey_raw);

        let alg_id = wrap_der(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]);
        let spk_bits = wrap_der(0x03, &bit_string_val);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&alg_id);
        spki_inner.extend_from_slice(&spk_bits);
        let spki = wrap_der(0x30, &spki_inner);

        let version = wrap_der(0xA0, &[0x02, 0x01, 0x02]);
        let serial = wrap_der(0x02, &[0x01]);
        let sig_alg = alg_id.clone();
        let issuer = wrap_der(0x30, &[]);
        let validity = wrap_der(0x30, &[]);
        let subject = wrap_der(0x30, &[]);

        let mut tbs_inner = Vec::new();
        for field in [version, serial, sig_alg, issuer, validity, subject, spki] {
            tbs_inner.extend_from_slice(&field);
        }
        let tbs = wrap_der(0x30, &tbs_inner);
        let cert_sig = wrap_der(0x03, &[0x00, 0xAA, 0xBB]);
        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(&alg_id);
        cert_inner.extend_from_slice(&cert_sig);
        let cert_der = wrap_der(0x30, &cert_inner);

        let extracted = extract_subject_public_key_from_der_cert(&cert_der).expect("extract spki");
        assert_eq!(extracted, pubkey_raw);
    }
}
