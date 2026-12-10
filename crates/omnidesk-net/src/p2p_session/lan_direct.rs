//! LAN-direct sessions: a controller that found the host through LAN discovery connects
//! straight to the host's LAN listener, without the signal server.
//!
//! The E2EE handshake, QUIC and the post-handshake authentication are the same as for a
//! signalled session. Only the setup differs: the host certificate is self-signed, and the
//! controller accepts it only when the host's public key hashes to the device ID it asked for.
//!
//! Setup, all over UDP:
//! 1. controller → host `:36588`  `Request` (padded, so the host never answers with more bytes
//!    than it received).
//! 2. host `:36588` → controller   `Accept { session_port }`. The host has bound a fresh socket
//!    for this session; the listener port stays free for the next controller.
//! 3. controller → host `:session_port` `Open`. The controller sends first so that the host's
//!    replies come back on a flow it opened (stateful firewalls on the controller side).
//! 4. host `:session_port` → controller `SignedHello`, then the usual key exchange and QUIC.

use super::*;
use std::net::IpAddr;
use tokio::sync::{Semaphore, mpsc};

/// Preferred UDP port of the host's LAN listener. Advertised in LAN beacons; when it is taken the
/// listener falls back to a free port and the beacon carries that port instead.
pub const LAN_DIRECT_PORT: u16 = 36588;

const LAN_DIRECT_MAGIC: [u8; 8] = *b"ODLANDC1";
/// Requests shorter than this are dropped: the host's answer must never exceed the request.
const MIN_REQUEST_LEN: usize = 512;
const MAX_CONCURRENT_LAN_HANDSHAKES: usize = 4;
const REQUEST_RESEND: Duration = Duration::from_millis(300);
const OPEN_RESEND: Duration = Duration::from_millis(250);
/// How long the host keeps a session socket waiting for the controller's `Open`.
const HOST_OPEN_WAIT: Duration = Duration::from_secs(5);
const HELLO_WAIT: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Serialize, Deserialize)]
enum LanDirectPacket {
    Request {
        session_id: Uuid,
        controller_device_id: String,
        controller_pubkey: [u8; 32],
        target_device_id: String,
        signature: Vec<u8>,
        padding: Vec<u8>,
    },
    Accept {
        session_id: Uuid,
        session_port: u16,
    },
    Reject {
        session_id: Uuid,
        code: String,
    },
    Open {
        session_id: Uuid,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LanDirectFrame {
    magic: [u8; 8],
    packet: LanDirectPacket,
}

fn encode_lan_packet(packet: LanDirectPacket) -> Result<bytes::Bytes, String> {
    encode_frame(&LanDirectFrame {
        magic: LAN_DIRECT_MAGIC,
        packet,
    })
    .map_err(|e| e.to_string())
}

fn decode_lan_packet(raw: &[u8]) -> Option<LanDirectPacket> {
    let (frame, _) = decode_frame::<LanDirectFrame>(raw).ok()?;
    (frame.magic == LAN_DIRECT_MAGIC).then_some(frame.packet)
}

fn lan_request_transcript(session_id: &Uuid, controller_id: &str, target_id: &str) -> Vec<u8> {
    let mut msg = b"OMNIDESK_LAN_CONNECT_V1:".to_vec();
    msg.extend_from_slice(session_id.as_bytes());
    msg.extend_from_slice(controller_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(target_id.as_bytes());
    msg
}

fn build_request(
    client_sk: &SigningKey,
    session_id: Uuid,
    target_device_id: &str,
) -> Result<bytes::Bytes, String> {
    use ed25519_dalek::Signer;
    let pubkey = client_sk.verifying_key().to_bytes();
    let controller_device_id = derive_device_id(&pubkey);
    let signature = client_sk
        .sign(&lan_request_transcript(
            &session_id,
            &controller_device_id,
            target_device_id,
        ))
        .to_bytes()
        .to_vec();
    let make = |padding: Vec<u8>| LanDirectPacket::Request {
        session_id,
        controller_device_id: controller_device_id.clone(),
        controller_pubkey: pubkey,
        target_device_id: target_device_id.to_owned(),
        signature: signature.clone(),
        padding,
    };
    let base = encode_lan_packet(make(Vec::new()))?.len();
    encode_lan_packet(make(vec![0u8; MIN_REQUEST_LEN.saturating_sub(base)]))
}

fn verify_request(
    session_id: &Uuid,
    controller_device_id: &str,
    controller_pubkey: &[u8; 32],
    target_device_id: &str,
    signature: &[u8],
) -> bool {
    use ed25519_dalek::{Signature, Verifier};
    if derive_device_id(controller_pubkey) != controller_device_id {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(controller_pubkey) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    vk.verify(
        &lan_request_transcript(session_id, controller_device_id, target_device_id),
        &sig,
    )
    .is_ok()
}

fn same_ip(a: IpAddr, b: IpAddr) -> bool {
    normalize_socket_addr(SocketAddr::new(a, 0)).ip()
        == normalize_socket_addr(SocketAddr::new(b, 0)).ip()
}

/// Host-side LAN listener. Each accepted controller gets its own session socket, so one
/// listener serves any number of connection attempts.
pub struct LanDirectListener {
    socket: Arc<UdpSocket>,
    port: u16,
}

impl LanDirectListener {
    /// Binds [`LAN_DIRECT_PORT`], or a free port when that one is taken.
    pub fn bind() -> Result<Self, String> {
        Self::bind_port(LAN_DIRECT_PORT).or_else(|err| {
            tracing::warn!(
                port = LAN_DIRECT_PORT,
                error = %err,
                "LAN direct port is taken; listening on a free port instead"
            );
            Self::bind_port(0)
        })
    }

    /// Binds a specific port (0 picks a free one).
    pub fn bind_port(port: u16) -> Result<Self, String> {
        let socket = bind_dual_stack_udp_socket(true, port)?;
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();
        Ok(Self {
            socket: Arc::new(socket),
            port,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn is_default_port(&self) -> bool {
        self.port == LAN_DIRECT_PORT
    }

    /// Serves LAN connection requests until the task is dropped, handing every completed
    /// handshake to `sessions`. Authentication happens afterwards, exactly as for signalled
    /// sessions.
    pub async fn run(
        self,
        host_sk: SigningKey,
        host_device_id: String,
        sessions: mpsc::Sender<EncryptedUdpPeerSession>,
    ) {
        let host_sk = Arc::new(host_sk);
        let host_device_id: Arc<str> = Arc::from(host_device_id);
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_LAN_HANDSHAKES));
        // session_id -> (first seen, session port): answers resent requests with the same port.
        let mut inflight: HashMap<Uuid, (Instant, u16)> = HashMap::new();
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, src) = match recv_from_compat(&self.socket, &mut buf).await {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(e) => {
                    tracing::debug!(error = %e, "LAN direct listener receive failed");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            if n < MIN_REQUEST_LEN || !is_lan_peer(src) {
                continue;
            }
            let Some(LanDirectPacket::Request {
                session_id,
                controller_device_id,
                controller_pubkey,
                target_device_id,
                signature,
                ..
            }) = decode_lan_packet(&buf[..n])
            else {
                continue;
            };
            inflight.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(30));
            let reply = |packet: LanDirectPacket| {
                let socket = Arc::clone(&self.socket);
                async move {
                    if let Ok(bytes) = encode_lan_packet(packet) {
                        let _ = send_to_compat(&socket, &bytes, src).await;
                    }
                }
            };
            if let Some(&(_, session_port)) = inflight.get(&session_id) {
                reply(LanDirectPacket::Accept {
                    session_id,
                    session_port,
                })
                .await;
                continue;
            }
            if target_device_id != *host_device_id {
                reply(LanDirectPacket::Reject {
                    session_id,
                    code: "NOT_THIS_DEVICE".to_owned(),
                })
                .await;
                continue;
            }
            if !verify_request(
                &session_id,
                &controller_device_id,
                &controller_pubkey,
                &target_device_id,
                &signature,
            ) {
                continue;
            }
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                reply(LanDirectPacket::Reject {
                    session_id,
                    code: "BUSY".to_owned(),
                })
                .await;
                continue;
            };
            let session_socket = match bind_dual_stack_udp_socket(true, 0) {
                Ok(s) => Arc::new(s),
                Err(err) => {
                    tracing::warn!(error = %err, "LAN direct: could not bind a session socket");
                    continue;
                }
            };
            let Ok(session_port) = session_socket.local_addr().map(|a| a.port()) else {
                continue;
            };
            inflight.insert(session_id, (Instant::now(), session_port));
            reply(LanDirectPacket::Accept {
                session_id,
                session_port,
            })
            .await;
            tracing::info!(
                controller = %controller_device_id,
                from = %src,
                session_port,
                "LAN direct connection request accepted; waiting for the handshake"
            );
            let host_sk = Arc::clone(&host_sk);
            let host_device_id = Arc::clone(&host_device_id);
            let sessions = sessions.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match host_lan_handshake(
                    session_socket,
                    src.ip(),
                    session_id,
                    controller_device_id,
                    &host_sk,
                    &host_device_id,
                )
                .await
                {
                    Ok(session) => {
                        let _ = sessions.send(session).await;
                    }
                    Err(err) => {
                        tracing::info!(error = %err, "LAN direct handshake did not complete");
                    }
                }
            });
        }
    }
}

async fn host_lan_handshake(
    socket: Arc<UdpSocket>,
    controller_ip: IpAddr,
    session_id: Uuid,
    controller_device_id: String,
    host_sk: &SigningKey,
    host_device_id: &str,
) -> Result<EncryptedUdpPeerSession, String> {
    let mut buf = vec![0u8; 4096];
    let deadline = Instant::now() + HOST_OPEN_WAIT;
    let controller_addr = loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("controller never opened the LAN session socket".into());
        }
        let (n, src) = match tokio::time::timeout(rem, recv_from_compat(&socket, &mut buf)).await {
            Err(_) => return Err("controller never opened the LAN session socket".into()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(v)) => v,
        };
        if !same_ip(src.ip(), controller_ip) {
            continue;
        }
        if let Some(LanDirectPacket::Open { session_id: sid }) = decode_lan_packet(&buf[..n])
            && sid == session_id
        {
            break src;
        }
    };
    let host_cert = issue_host_certificate(
        host_sk,
        host_device_id,
        host_sk.verifying_key().to_bytes(),
        now_unix(),
    );
    host_complete_handshake(HostHandshakeArgs {
        socket,
        path: P2pTransportPath::DirectUdp(controller_addr),
        // No signal server on this path; nothing ever arrives from the unspecified address.
        server_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
        session_id,
        peer_device_id: controller_device_id,
        requested_mode: ConnectionMode::ForceDirect,
        controller_profile: NatProfile {
            mapping: NatMappingKind::Unknown,
            public_v4: None,
            public_v6: None,
            upnp_mapped_v4: None,
            lan_addrs: vec![controller_addr],
        },
        host_sk,
        host_device_id,
        host_cert,
        ws_bridge: None,
        port_map_guard: None,
        options: P2pNetworkOptions {
            enable_ipv6: controller_addr.is_ipv6(),
            enable_upnp: false,
            vip_relay_ticket: None,
        },
        my_nat_mapping: NatMappingKind::Unknown,
        punch_start: Instant::now(),
    })
    .await
}

/// Controller side: connects to a host found by LAN discovery at `host_addr` (its LAN listener)
/// without the signal server. `answer_timeout` bounds the wait for the host's first answer, so a
/// host that is not listening fails fast and the caller can fall back to the signalled path.
///
/// Errors start with `LAN_REJECTED:` when the host answered but refused (wrong device, busy).
pub async fn connect_lan_direct(
    host_addr: SocketAddr,
    client_sk: &SigningKey,
    target_device_id: &str,
    answer_timeout: Duration,
) -> Result<EncryptedUdpPeerSession, String> {
    let socket = Arc::new(bind_dual_stack_udp_socket(true, 0)?);
    let host_addr = normalize_socket_addr(host_addr);
    let session_id = Uuid::new_v4();
    let request = build_request(client_sk, session_id, target_device_id)?;
    let mut buf = vec![0u8; 65_536];
    let started = Instant::now();

    // 1. Request until the host answers.
    let deadline = Instant::now() + answer_timeout;
    let mut next_send = Instant::now();
    let session_addr = loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("LAN host {host_addr} did not answer"));
        }
        if now >= next_send {
            send_to_compat(&socket, &request, host_addr)
                .await
                .map_err(|e| format!("LAN request to {host_addr} failed: {e}"))?;
            next_send = now + REQUEST_RESEND;
        }
        let wait = next_send
            .min(deadline)
            .saturating_duration_since(Instant::now());
        let Ok(res) = tokio::time::timeout(wait, recv_from_compat(&socket, &mut buf)).await else {
            continue;
        };
        let (n, src) = match res {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e.to_string()),
        };
        if src != host_addr {
            continue;
        }
        match decode_lan_packet(&buf[..n]) {
            Some(LanDirectPacket::Accept {
                session_id: sid,
                session_port,
            }) if sid == session_id => break SocketAddr::new(src.ip(), session_port),
            Some(LanDirectPacket::Reject {
                session_id: sid,
                code,
            }) if sid == session_id => return Err(format!("LAN_REJECTED:{code}")),
            _ => {}
        }
    };

    // 2. Open the session socket and wait for the host's SignedHello on it.
    let open = encode_lan_packet(LanDirectPacket::Open { session_id })?;
    let deadline = Instant::now() + HELLO_WAIT;
    let mut next_send = Instant::now();
    let hello = loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("LAN host {session_addr} never sent its hello"));
        }
        if now >= next_send {
            let _ = send_to_compat(&socket, &open, session_addr).await;
            next_send = now + OPEN_RESEND;
        }
        let wait = next_send
            .min(deadline)
            .saturating_duration_since(Instant::now());
        let Ok(res) = tokio::time::timeout(wait, recv_from_compat(&socket, &mut buf)).await else {
            continue;
        };
        let (n, src) = match res {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e.to_string()),
        };
        if src != session_addr {
            continue;
        }
        if let Ok((msg @ SessionMessage::SignedHello { .. }, _)) =
            decode_frame::<SessionMessage>(&buf[..n])
        {
            break msg;
        }
    };

    // 3. Same E2EE + QUIC as a signalled session. `None` root key: the host's certificate is
    //    self-signed and must hash to `target_device_id`.
    let path = P2pTransportPath::DirectUdp(session_addr);
    let host_quic_fp = match &hello {
        SessionMessage::SignedHello {
            dtls_fingerprint, ..
        } => *dtls_fingerprint,
        _ => None,
    };
    let (client_keys, kx_reply) = client_complete_handshake_with_identity(
        None,
        target_device_id,
        client_sk,
        &hello,
        host_quic_fp,
    )
    .map_err(|e| format!("LAN E2EE handshake verification failed: {e}"))?;
    send_framed_on_path(&socket, &path, &kx_reply).await?;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = send_framed_on_path(&socket, &path, &kx_reply).await;

    let quic_runtime = if let Some(fp) = host_quic_fp {
        let omni_sock = OmniQuicSocket::new(Arc::clone(&socket), path.clone());
        Some(
            QuicDualPlaneRuntime::establish_client(omni_sock, fp, Duration::from_secs(5))
                .await
                .map_err(|e| format!("QUIC Dual-Plane handshake failed: {e}"))?,
        )
    } else {
        None
    };

    Ok(EncryptedUdpPeerSession {
        session_id,
        local_device_id: derive_device_id(&client_sk.verifying_key().to_bytes()),
        peer_device_id: target_device_id.to_owned(),
        path,
        handshake_rtt_ms: started.elapsed().as_millis() as u64,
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
        _ws_bridge: None,
        _port_map_guard: None,
        upgrade_ping_task: None,
        hard_upgrade_rx: None,
        relay_release_ctx: None,
        draining_relay: None,
        upgraded_to_direct: false,
        last_upgrade_duration_ms: None,
        pending_direct_upgrade: None,
        quic: quic_runtime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> (SigningKey, String) {
        let (sk, _) = generate_identity_keypair();
        let id = derive_device_id(&sk.verifying_key().to_bytes());
        (sk, id)
    }

    #[test]
    fn request_is_padded_and_verifies() {
        let (sk, _) = identity();
        let sid = Uuid::new_v4();
        let wire = build_request(&sk, sid, "123456789").unwrap();
        assert!(wire.len() >= MIN_REQUEST_LEN);
        let Some(LanDirectPacket::Request {
            session_id,
            controller_device_id,
            controller_pubkey,
            target_device_id,
            signature,
            ..
        }) = decode_lan_packet(&wire)
        else {
            panic!("not a request");
        };
        assert!(verify_request(
            &session_id,
            &controller_device_id,
            &controller_pubkey,
            &target_device_id,
            &signature
        ));
        // Tampering with the target breaks the signature.
        assert!(!verify_request(
            &session_id,
            &controller_device_id,
            &controller_pubkey,
            "987654321",
            &signature
        ));
    }

    #[tokio::test]
    async fn controller_and_host_complete_a_lan_session_without_a_server() {
        let (host_sk, host_id) = identity();
        let (client_sk, client_id) = identity();
        let listener = LanDirectListener::bind_port(0).unwrap();
        let port = listener.port();
        let (tx, mut rx) = mpsc::channel(1);
        let task = tokio::spawn(listener.run(host_sk, host_id.clone(), tx));

        let host_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let connect = connect_lan_direct(host_addr, &client_sk, &host_id, Duration::from_secs(2));
        let accept = async { rx.recv().await.expect("host session") };
        let (client, host) = tokio::join!(connect, accept);
        let mut client = client.expect("controller session");
        let mut host = host;

        assert_eq!(host.peer_device_id, client_id);
        assert_eq!(client.peer_device_id, host_id);
        assert!(client.is_quic() && host.is_quic());
        assert!(client.is_lan_path());

        client
            .send_message(&SessionMessage::ChatMessage {
                sender: "c".into(),
                text: "hello".into(),
                sent_at_ms: 1,
            })
            .await
            .unwrap();
        match host.recv_message(Duration::from_secs(3)).await.unwrap() {
            SessionMessage::ChatMessage { text, .. } => assert_eq!(text, "hello"),
            other => panic!("unexpected {other:?}"),
        }
        task.abort();
    }

    #[tokio::test]
    async fn lan_session_authenticates_with_the_access_code() {
        let (host_sk, host_id) = identity();
        let (client_sk, _) = identity();
        let listener = LanDirectListener::bind_port(0).unwrap();
        let port = listener.port();
        let (tx, mut rx) = mpsc::channel(1);
        let task = tokio::spawn(listener.run(host_sk, host_id.clone(), tx));

        let host_side = async {
            let mut host = rx.recv().await.expect("host session");
            let codes = ["482913"];
            let policy = HostAuthPolicy {
                allow_incoming_control: true,
                allow_same_account_direct: false,
                same_account_only: false,
                host_group_hash: None,
                expected_codes: &codes,
                permanent_password: None,
                require_2fa: false,
                totp_secret: None,
            };
            let res = authenticate_host_session(&mut host, &policy, Vec::new())
                .await
                .map(|m| m.to_owned());
            // Keep the session open until the controller has read the result.
            (res, host)
        };
        let client_side = async {
            let mut client = connect_lan_direct(
                SocketAddr::from(([127, 0, 0, 1], port)),
                &client_sk,
                &host_id,
                Duration::from_secs(2),
            )
            .await?;
            authenticate_client_session(&mut client, Some("482913"), None).await
        };
        let ((host_res, _host), client_res) = tokio::join!(host_side, client_side);
        assert!(client_res.is_ok(), "{client_res:?}");
        assert_eq!(host_res.as_deref(), Ok("access_code"));
        task.abort();
    }

    #[tokio::test]
    async fn wrong_device_id_is_rejected_quickly() {
        let (host_sk, host_id) = identity();
        let (client_sk, _) = identity();
        let listener = LanDirectListener::bind_port(0).unwrap();
        let port = listener.port();
        let (tx, _rx) = mpsc::channel(1);
        let task = tokio::spawn(listener.run(host_sk, host_id, tx));
        let err = connect_lan_direct(
            SocketAddr::from(([127, 0, 0, 1], port)),
            &client_sk,
            "000000001",
            Duration::from_secs(2),
        )
        .await
        .err()
        .expect("must fail");
        assert!(err.starts_with("LAN_REJECTED:NOT_THIS_DEVICE"), "{err}");
        task.abort();
    }

    #[tokio::test]
    async fn silent_host_times_out() {
        let (client_sk, _) = identity();
        // A bound socket that never answers.
        let quiet = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = quiet.local_addr().unwrap();
        let started = Instant::now();
        let res =
            connect_lan_direct(addr, &client_sk, "123456789", Duration::from_millis(400)).await;
        assert!(res.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
