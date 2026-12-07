//! Pure-Rust async RDP client (`ironrdp` + `ironrdp-tokio`) with RGBA framebuffer & FastPath input.

use ironrdp::connector::{
    self, ClientConnector, Credentials, DesktopSize, Sequence as _, ServerName,
};
use ironrdp::core::WriteBuf;
use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::input::{
    Database as InputDatabase, MouseButton as RdpMouseButton, MousePosition,
    Operation as InputOperation, Scancode as RdpScancode, WheelRotations,
};
use ironrdp::pdu::gcc::KeyboardType;
use ironrdp::pdu::geometry::Rectangle as _;
use ironrdp::pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp::pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::reqwest::ReqwestNetworkClient;
use ironrdp_tokio::{TokioFramed, connect_begin, connect_finalize, mark_as_upgraded};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
    pub enable_credssp: bool,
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

/// Builds a negotiated `ironrdp::connector::Config` for cross-platform desktop control.
pub fn build_connector_config(opts: &IronRdpConnectOptions) -> connector::Config {
    let platform = if cfg!(windows) {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::MACINTOSH
    } else {
        MajorPlatformType::UNIX
    };

    connector::Config {
        credentials: Credentials::UsernamePassword {
            username: opts.username.clone(),
            password: opts.password.clone(),
        },
        domain: opts.domain.clone().filter(|d| !d.trim().is_empty()),
        enable_tls: true,
        enable_credssp: opts.enable_credssp,
        keyboard_type: KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_layout: 0x0409,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize {
            width: opts.width.clamp(640, 7680),
            height: opts.height.clamp(480, 4320),
        },
        bitmap: None,
        client_build: 26100,
        client_name: "OmniDesk".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        platform,
        enable_server_pointer: true,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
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

/// Encodes the initial MS-RDPBCGR X.224 Connection Request TPKT PDU using `ClientConnector`.
pub fn encode_initial_x224_connection_request(
    opts: &IronRdpConnectOptions,
    client_addr: SocketAddr,
) -> Result<Vec<u8>, RdpClientError> {
    let cfg = build_connector_config(opts);
    let mut connector = ClientConnector::new(cfg, client_addr);
    let mut buf = WriteBuf::new();
    connector
        .step_no_input(&mut buf)
        .map_err(|e| RdpClientError::Connector(e.to_string()))?;
    Ok(buf.into_inner())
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

#[derive(Debug)]
struct RdpTlsCertVerifier;

impl rustls::client::danger::ServerCertVerifier for RdpTlsCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // RDP hosts routinely present self-signed machine certificates; CredSSP cryptographically
        // binds the server public key inside NTLMv2/Kerberos `pubKeyAuth`.
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA1,
            rustls::SignatureScheme::ECDSA_SHA1_Legacy,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ED448,
        ]
    }
}

/// Active cross-platform pure-Rust `ironrdp` session decoding directly into an RGBA framebuffer.
pub struct IronRdpClientSession {
    framed: TokioFramed<TlsStream<TcpStream>>,
    active_stage: ActiveStage,
    image: DecodedImage,
    input_db: InputDatabase,
}

impl IronRdpClientSession {
    pub async fn connect(opts: IronRdpConnectOptions) -> Result<Self, RdpClientError> {
        let addr_str = format!("{}:{}", opts.host, opts.port);
        let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr_str))
            .await
            .map_err(|_| RdpClientError::Io(format!("RDP TCP connect timed out to {addr_str}")))?
            .map_err(|e| {
                RdpClientError::Io(format!("RDP TCP connect failed to {addr_str}: {e}"))
            })?;
        let _ = tcp.set_nodelay(true);
        let client_addr = tcp
            .local_addr()
            .unwrap_or_else(|_| "127.0.0.1:0".parse().expect("static addr"));

        let connector_cfg = build_connector_config(&opts);
        let mut connector = ClientConnector::new(connector_cfg, client_addr);
        let mut pre_tls_framed = TokioFramed::new(tcp);

        let should_upgrade = connect_begin(&mut pre_tls_framed, &mut connector)
            .await
            .map_err(|e| RdpClientError::Connector(format!("connect_begin failed: {e}")))?;

        let raw_tcp = pre_tls_framed.into_inner_no_leftover();

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| RdpClientError::Io(format!("TLS config init failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RdpTlsCertVerifier))
            .with_no_client_auth();
        // MS-CSSP requires TLS session resumption to be disabled.
        tls_cfg.resumption = rustls::client::Resumption::disabled();

        let logical_name = opts.logical_server_name().to_owned();
        let pki_server_name = rustls::pki_types::ServerName::try_from(logical_name.clone())
            .unwrap_or_else(|_| {
                rustls::pki_types::ServerName::IpAddress(rustls::pki_types::IpAddr::V4(
                    rustls::pki_types::Ipv4Addr::from([127, 0, 0, 1]),
                ))
            });

        let tls_connector = TlsConnector::from(Arc::new(tls_cfg));
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(10),
            tls_connector.connect(pki_server_name, raw_tcp),
        )
        .await
        .map_err(|_| RdpClientError::Io("RDP TLS handshake timed out".to_owned()))?
        .map_err(|e| RdpClientError::Io(format!("RDP TLS handshake failed: {e}")))?;

        let cert_der = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or_else(|| {
                RdpClientError::Certificate("RDP server presented no TLS certificate".to_owned())
            })?;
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
        })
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
                .process(&mut self.image, action, &payload)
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

    #[test]
    fn encodes_valid_x224_tpkt_connection_request() {
        let opts = IronRdpConnectOptions {
            host: "10.20.4.18".to_owned(),
            port: 3389,
            server_name_override: None,
            username: "Administrator".to_owned(),
            password: "Password123!".to_owned(),
            domain: Some("CORP".to_owned()),
            width: 1920,
            height: 1080,
            enable_credssp: true,
        };
        let pdu = encode_initial_x224_connection_request(
            &opts,
            "127.0.0.1:54321".parse().expect("socket addr"),
        )
        .expect("encode X.224");
        // TPKT header starts with version 3, reserved 0, big-endian total length
        assert!(pdu.len() > 16);
        assert_eq!(pdu[0], 0x03);
        assert_eq!(pdu[1], 0x00);
        let tpkt_len = u16::from_be_bytes([pdu[2], pdu[3]]) as usize;
        assert_eq!(tpkt_len, pdu.len());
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
