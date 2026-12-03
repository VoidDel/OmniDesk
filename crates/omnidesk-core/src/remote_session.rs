//! Real TCP/socket end-to-end encrypted remote session host & client runtime.
//!
//! Drives mutually authenticated `Ed25519` + `X25519` handshakes, zero-cleartext `Argon2id` +
//! `BLAKE3` challenge-response verification, `ChaCha20-Poly1305` packet encryption, adaptive
//! `TileLz4` dirty-tile streaming with real RTT `VideoQoS`, remote mouse/keyboard injection,
//! privacy curtain lifecycle, clipboard text sync, directory browsing, and resumable `BLAKE3`
//! file upload/download.

use crate::audit::{AuditKind, AuditLogRing};
use crate::collaboration::ChatMessage;
use crate::session_loopback::SessionTelemetry;
use ed25519_dalek::{SigningKey, VerifyingKey};
use omnidesk_crypto::{
    AeadSessionCipher, HostHandshake, TrustedDeviceClaims, client_complete_handshake_with_identity,
    compute_auth_proof, derive_device_id, derive_password_verifier, issue_host_certificate,
    issue_trusted_device_token, verify_totp, verify_trusted_device_token,
};
use omnidesk_fs::{
    DEFAULT_CHUNK_SIZE, FileTransferManifest, ResumableReceiver, TransferChunkWire,
    build_chunks_for_file, list_local_directory, read_system_clipboard_text,
    write_system_clipboard_text,
};
use omnidesk_input::{InputSink, SystemInputSink};
use omnidesk_media::{
    FrameSource, PeerCodecSupport, TileDeltaDecoder, TileDeltaEncoder, VideoQosController,
    create_system_frame_source, negotiate_codec,
};
use omnidesk_privacy::{PrivacyManager, PrivacyState};
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, HostCertificateWire, MAX_FRAME_LEN,
    RemoteDirEntryWire, SessionMessage, decode_frame, encode_frame,
};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

/// Default direct P2P TCP session listener port for OmniDesk hosts.
pub const DEFAULT_SESSION_PORT: u16 = 36588;

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

async fn write_raw_packet(writer: &mut OwnedWriteHalf, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(format!("packet size {} exceeds limit", payload.len()));
    }
    let len = payload.len() as u32;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    writer.write_all(payload).await.map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())
}

async fn read_raw_packet(reader: &mut OwnedReadHalf) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(format!("invalid framed packet length {len}"));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| e.to_string())?;
    Ok(buf)
}

async fn send_encrypted_msg(
    writer: &mut OwnedWriteHalf,
    cipher: &mut AeadSessionCipher,
    msg: &SessionMessage,
) -> Result<usize, String> {
    let inner = encode_frame(msg).map_err(|e| e.to_string())?;
    let sealed = cipher.seal_packet(&inner).map_err(|e| e.to_string())?;
    let bytes = sealed.len();
    write_raw_packet(writer, &sealed).await?;
    Ok(bytes)
}

async fn recv_encrypted_msg(
    reader: &mut OwnedReadHalf,
    cipher: &mut AeadSessionCipher,
) -> Result<SessionMessage, String> {
    let sealed = read_raw_packet(reader).await?;
    let opened = cipher.open_packet(&sealed).map_err(|e| e.to_string())?;
    let (msg, _): (SessionMessage, usize) = decode_frame(&opened).map_err(|e| e.to_string())?;
    Ok(msg)
}

/// Live mutable host access & permission policy shared across incoming sessions.
#[derive(Debug, Clone)]
pub struct HostAccessPolicy {
    pub one_time_code: String,
    pub permanent_password: Option<String>,
    pub require_2fa: bool,
    pub totp_secret: Option<Vec<u8>>,
    pub allow_remote_input: bool,
    pub allow_clipboard_sync: bool,
    pub allow_file_transfer: bool,
    pub server_issued_cert: Option<HostCertificateWire>,
    pub download_dir: PathBuf,
}

impl Default for HostAccessPolicy {
    fn default() -> Self {
        let download_dir = directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(Path::to_path_buf))
            .unwrap_or_else(std::env::temp_dir);
        Self {
            one_time_code: omnidesk_crypto::generate_one_time_code(),
            permanent_password: None,
            require_2fa: false,
            totp_secret: None,
            allow_remote_input: true,
            allow_clipboard_sync: false,
            allow_file_transfer: true,
            server_issued_cert: None,
            download_dir,
        }
    }
}

pub type FrameSourceFactory = Arc<dyn Fn() -> Box<dyn FrameSource> + Send + Sync>;
pub type GeometryInputFactory = Arc<
    dyn Fn(Arc<AtomicBool>) -> (Arc<dyn InputSink>, Option<Arc<SystemInputSink>>) + Send + Sync,
>;

/// Runtime dependencies for `HostSessionServer`.
#[derive(Clone)]
pub struct HostRuntimeDeps {
    pub host_sk: SigningKey,
    pub device_id: String,
    pub policy: Arc<RwLock<HostAccessPolicy>>,
    pub audit: Arc<AuditLogRing>,
    pub privacy: Arc<PrivacyManager>,
    pub host_chat_log: Arc<Mutex<Vec<ChatMessage>>>,
    pub frame_factory: FrameSourceFactory,
    pub input_factory: GeometryInputFactory,
    pub enable_host_clipboard_watcher: bool,
    pub on_audit_persisted: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_session_closed: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl HostRuntimeDeps {
    pub fn with_system_io(
        host_sk: SigningKey,
        policy: Arc<RwLock<HostAccessPolicy>>,
        audit: Arc<AuditLogRing>,
        privacy: Arc<PrivacyManager>,
    ) -> Self {
        let device_id = derive_device_id(host_sk.verifying_key().as_bytes());
        Self {
            host_sk,
            device_id,
            policy,
            audit,
            privacy,
            host_chat_log: Arc::new(Mutex::new(Vec::new())),
            frame_factory: Arc::new(|| create_system_frame_source(1280)),
            input_factory: Arc::new(|allow| {
                let sys = Arc::new(SystemInputSink::new(allow));
                let dyn_sink: Arc<dyn InputSink> = sys.clone();
                (dyn_sink, Some(sys))
            }),
            enable_host_clipboard_watcher: true,
            on_audit_persisted: None,
            on_session_closed: None,
        }
    }

    fn record_audit(
        &self,
        kind: AuditKind,
        peer_id: impl Into<String>,
        summary: impl Into<String>,
    ) {
        self.audit.record(now_unix_ms(), kind, peer_id, summary);
        if let Some(cb) = &self.on_audit_persisted {
            cb();
        }
    }
}

/// Running TCP host session listener accepting E2EE remote sessions.
pub struct HostSessionServer {
    local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl HostSessionServer {
    pub async fn bind(bind_addr: SocketAddr, deps: HostRuntimeDeps) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("failed to bind session host on {bind_addr}: {e}"))?;
        let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let next_session_seq = Arc::new(AtomicU64::new(1_000));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("HostSessionServer shutting down on {}", local_addr);
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer_addr)) => {
                                let _ = stream.set_nodelay(true);
                                let session_num = next_session_seq.fetch_add(1, Ordering::Relaxed);
                                let deps_clone = deps.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = handle_host_connection(stream, peer_addr, session_num, deps_clone).await {
                                        debug!(%peer_addr, error = %err, "host session ended");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "HostSessionServer accept error");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for HostSessionServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct AuthVerificationInput<'a> {
    policy: &'a HostAccessPolicy,
    host_vk: &'a VerifyingKey,
    host_device_id: &'a str,
    client_device_id: &'a str,
    salt: &'a [u8; 16],
    challenge: &'a [u8; 32],
    transcript_hash: &'a [u8; 32],
    proof: &'a [u8; 32],
    use_permanent_password: bool,
    totp_code: Option<&'a str>,
    trusted_device_token: Option<&'a [u8]>,
}

fn verify_client_credentials(ctx: AuthVerificationInput<'_>) -> Result<(), String> {
    let now_unix = now_unix_secs();

    let token_valid = ctx
        .trusted_device_token
        .map(|tok| {
            verify_trusted_device_token(
                ctx.host_vk,
                tok,
                ctx.client_device_id,
                ctx.host_device_id,
                now_unix,
            )
            .is_ok()
        })
        .unwrap_or(false);

    if !token_valid {
        let mut candidates: Vec<&str> = Vec::new();
        if ctx.use_permanent_password {
            if let Some(perm) = ctx.policy.permanent_password.as_deref()
                && !perm.trim().is_empty()
            {
                candidates.push(perm.trim());
            }
        } else {
            if !ctx.policy.one_time_code.trim().is_empty() {
                candidates.push(ctx.policy.one_time_code.trim());
            }
            if let Some(perm) = ctx.policy.permanent_password.as_deref()
                && !perm.trim().is_empty()
            {
                candidates.push(perm.trim());
            }
        }

        if candidates.is_empty() {
            return Err("Remote host has no active access code configured".to_owned());
        }

        let mut matched = false;
        for secret in candidates {
            if let Ok(verifier) = derive_password_verifier(secret, ctx.salt) {
                let expected = compute_auth_proof(&verifier, ctx.challenge, ctx.transcript_hash);
                if constant_time_eq_32(&expected, ctx.proof) {
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            return Err("Invalid access code or password".to_owned());
        }
    }

    if ctx.policy.require_2fa
        && let Some(secret) = ctx.policy.totp_secret.as_deref()
    {
        let code = ctx
            .totp_code
            .ok_or_else(|| "Two-factor TOTP code required".to_owned())?;
        if !verify_totp(secret, code, now_unix.max(0) as u64) {
            return Err("Invalid two-factor TOTP code".to_owned());
        }
    }

    Ok(())
}

async fn handle_host_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    session_num: u64,
    deps: HostRuntimeDeps,
) -> Result<(), String> {
    let (mut reader, mut writer) = stream.into_split();
    let host_vk = deps.host_sk.verifying_key();
    let cert = deps
        .policy
        .read()
        .server_issued_cert
        .clone()
        .unwrap_or_else(|| {
            issue_host_certificate(
                &deps.host_sk,
                &deps.device_id,
                host_vk.to_bytes(),
                now_unix_secs(),
            )
        });

    let (responder, hello) = HostHandshake::begin(&deps.host_sk, cert, None);
    let hello_bytes = encode_frame(&hello).map_err(|e| e.to_string())?;
    write_raw_packet(&mut writer, &hello_bytes).await?;

    let kx_raw = tokio::time::timeout(Duration::from_secs(8), read_raw_packet(&mut reader))
        .await
        .map_err(|_| "client key exchange timed out".to_owned())??;
    let (kx_msg, _): (SessionMessage, usize) = decode_frame(&kx_raw).map_err(|e| e.to_string())?;
    let (keys, client_device_id) = responder.finish(&kx_msg).map_err(|e| e.to_string())?;

    deps.record_audit(
        AuditKind::IncomingSessionRequested,
        &client_device_id,
        format!("Incoming E2EE handshake from {peer_addr}"),
    );

    let mut tx_cipher = AeadSessionCipher::new(&keys.tx_rt_key, &[0u8; 32]);
    let mut rx_cipher = AeadSessionCipher::new(&[0u8; 32], &keys.rx_rt_key);

    let mut salt = [0u8; 16];
    let mut challenge = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut challenge);
    let require_2fa = deps.policy.read().require_2fa;

    send_encrypted_msg(
        &mut writer,
        &mut tx_cipher,
        &SessionMessage::AuthChallenge {
            salt,
            challenge,
            require_2fa,
        },
    )
    .await?;

    let auth_msg = tokio::time::timeout(
        Duration::from_secs(10),
        recv_encrypted_msg(&mut reader, &mut rx_cipher),
    )
    .await
    .map_err(|_| "client authentication timed out".to_owned())??;

    let SessionMessage::AuthResponse {
        proof,
        use_permanent_password,
        totp_code,
        trusted_device_token,
    } = auth_msg
    else {
        return Err("expected AuthResponse message".to_owned());
    };

    let policy_snapshot = deps.policy.read().clone();
    if let Err(reason) = verify_client_credentials(AuthVerificationInput {
        policy: &policy_snapshot,
        host_vk: &host_vk,
        host_device_id: &deps.device_id,
        client_device_id: &client_device_id,
        salt: &salt,
        challenge: &challenge,
        transcript_hash: &keys.transcript_hash,
        proof: &proof,
        use_permanent_password,
        totp_code: totp_code.as_deref(),
        trusted_device_token: trusted_device_token.as_deref(),
    }) {
        deps.record_audit(
            AuditKind::SessionRejected,
            &client_device_id,
            format!("Rejected session from {peer_addr}: {reason}"),
        );
        let _ = send_encrypted_msg(
            &mut writer,
            &mut tx_cipher,
            &SessionMessage::AuthResult {
                accepted: false,
                reason: Some(reason.clone()),
                displays: Vec::new(),
                negotiated_codec: CodecFormat::TileLz4,
                new_trusted_device_token: None,
            },
        )
        .await;
        return Err(reason);
    }

    let mut frame_source = (deps.frame_factory)();
    let displays = frame_source.displays();
    let negotiated_codec = negotiate_codec(
        PeerCodecSupport::implemented_local(),
        &[PeerCodecSupport::implemented_local()],
    );
    let issued_token = issue_trusted_device_token(
        &deps.host_sk,
        &TrustedDeviceClaims {
            client_device_id: client_device_id.clone(),
            host_device_id: deps.device_id.clone(),
            expires_at_unix: now_unix_secs() + 30 * 86_400,
        },
    )
    .ok();

    send_encrypted_msg(
        &mut writer,
        &mut tx_cipher,
        &SessionMessage::AuthResult {
            accepted: true,
            reason: None,
            displays: displays.clone(),
            negotiated_codec,
            new_trusted_device_token: issued_token,
        },
    )
    .await?;

    deps.record_audit(
        AuditKind::SessionAccepted,
        &client_device_id,
        format!("Accepted encrypted remote session from {peer_addr}"),
    );

    let allow_input_flag = Arc::new(AtomicBool::new(deps.policy.read().allow_remote_input));
    let (input_sink, sys_input) = (deps.input_factory)(allow_input_flag.clone());

    let mut selected_display = displays
        .iter()
        .find(|d| d.primary)
        .map(|d| d.id)
        .or_else(|| displays.first().map(|d| d.id))
        .unwrap_or(0);
    let init_w = displays.first().map(|d| d.width).unwrap_or(1280).max(64);
    let init_h = displays.first().map(|d| d.height).unwrap_or(720).max(64);
    let mut enc_w = init_w;
    let mut enc_h = init_h;
    let mut encoder = TileDeltaEncoder::new(enc_w, enc_h);
    let mut qos = VideoQosController::new(enc_w, enc_h, 30);
    let mut force_keyframe = true;
    let mut seq = 0u64;
    let mut probe_id = 0u64;
    let mut last_rtt_ms = 8.0f64;
    let mut last_bitrate_kbps = 12_000u32;
    let started_at = Instant::now();
    let mut active_uploads: HashMap<String, ResumableReceiver> = HashMap::new();
    let mut last_clipboard = String::new();

    let mut frame_tick = tokio::time::interval(Duration::from_millis(33));
    frame_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut clip_tick = tokio::time::interval(Duration::from_millis(1500));
    clip_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = frame_tick.tick() => {
                allow_input_flag.store(deps.policy.read().allow_remote_input, Ordering::Relaxed);
                let _ = deps.privacy.heartbeat(session_num, now_unix_ms());

                if let Ok((w, h, raw_rgba)) = frame_source.capture_rgba(selected_display) {
                    if w != enc_w || h != enc_h {
                        enc_w = w.max(1);
                        enc_h = h.max(1);
                        encoder = TileDeltaEncoder::new(enc_w, enc_h);
                        qos = VideoQosController::new(enc_w, enc_h, 30);
                        force_keyframe = true;
                    }
                    if let Some(sys) = &sys_input {
                        sys.update_geometry(frame_source.display_bounds(selected_display), (enc_w, enc_h));
                    }

                    let is_keyframe = force_keyframe || seq == 0;
                    force_keyframe = false;
                    let tiles = encoder
                        .encode_rgba(&raw_rgba, is_keyframe, ChromaSubsampling::Yuv420)
                        .map_err(|e| e.to_string())?;

                    if is_keyframe || !tiles.is_empty() || seq % 30 == 0 {
                        let pts_us = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(0);
                        let frame_msg = SessionMessage::VideoFrame {
                            seq,
                            pts_us,
                            display_id: selected_display,
                            width: enc_w,
                            height: enc_h,
                            codec: negotiated_codec,
                            chroma: ChromaSubsampling::Yuv420,
                            keyframe: is_keyframe,
                            tiles,
                            bitstream: Vec::new(),
                        };
                        seq += 1;
                        if send_encrypted_msg(&mut writer, &mut tx_cipher, &frame_msg).await.is_err() {
                            break;
                        }
                    }

                    if seq % 15 == 0 {
                        probe_id += 1;
                        let sent_at_us = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(0);
                        let _ = send_encrypted_msg(
                            &mut writer,
                            &mut tx_cipher,
                            &SessionMessage::FrameTimingProbe {
                                probe_id,
                                sent_at_us,
                                target_bitrate_kbps: last_bitrate_kbps,
                            },
                        )
                        .await;
                    }
                }
            }
            _ = clip_tick.tick(), if deps.enable_host_clipboard_watcher => {
                if deps.policy.read().allow_clipboard_sync
                    && let Some(text) = read_system_clipboard_text()
                    && text != last_clipboard
                {
                    last_clipboard = text.clone();
                    let _ = send_encrypted_msg(
                        &mut writer,
                        &mut tx_cipher,
                        &SessionMessage::ClipboardText { text },
                    )
                    .await;
                }
            }
            incoming = recv_encrypted_msg(&mut reader, &mut rx_cipher) => {
                let Ok(msg) = incoming else {
                    break;
                };
                match msg {
                    SessionMessage::FrameTimingProbe {
                        probe_id,
                        sent_at_us,
                        ..
                    } => {
                        let _ = send_encrypted_msg(
                            &mut writer,
                            &mut tx_cipher,
                            &SessionMessage::FrameTimingAck {
                                probe_id,
                                sent_at_us,
                                host_to_client_oneway_us: 0,
                            },
                        )
                        .await;
                    }
                    SessionMessage::FrameTimingAck { sent_at_us, .. } => {
                        let now_us = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(0);
                        last_rtt_ms = (now_us.saturating_sub(sent_at_us) as f64 / 1000.0).max(0.4);
                        let snap = qos.on_delay_sample(last_rtt_ms, true, 16);
                        last_bitrate_kbps = snap.target_bitrate_kbps;
                    }
                    ev @ (SessionMessage::PointerMove { .. }
                    | SessionMessage::PointerButton { .. }
                    | SessionMessage::PointerWheel { .. }
                    | SessionMessage::KeyEvent { .. }) => {
                        if deps.policy.read().allow_remote_input {
                            let _ = input_sink.dispatch(&ev);
                        }
                    }
                    SessionMessage::SelectDisplay { display_id } => {
                        selected_display = display_id;
                        force_keyframe = true;
                    }
                    SessionMessage::PrivacyModeToggle { enable } => {
                        let res = if enable {
                            deps.privacy.activate(session_num, now_unix_ms())
                        } else {
                            deps.privacy.deactivate(session_num)
                        };
                        let (enabled, detail) = match res {
                            Ok(st) => {
                                let active = matches!(st, PrivacyState::Active { .. });
                                deps.record_audit(
                                    AuditKind::PrivacyModeChanged,
                                    &client_device_id,
                                    format!("Privacy curtain set to {active}"),
                                );
                                (active, None)
                            }
                            Err(err) => (
                                matches!(deps.privacy.state(), PrivacyState::Active { .. }),
                                Some(err.to_string()),
                            ),
                        };
                        let _ = send_encrypted_msg(
                            &mut writer,
                            &mut tx_cipher,
                            &SessionMessage::PrivacyModeStatus {
                                enabled,
                                backend: std::env::consts::OS.to_owned(),
                                detail,
                            },
                        )
                        .await;
                    }
                    SessionMessage::ChatMessage { sender, text, sent_at_ms } => {
                        deps.host_chat_log.lock().push(ChatMessage {
                            sender_id: sender,
                            body: text,
                            timestamp_ms: sent_at_ms.max(0) as u64,
                        });
                    }
                    SessionMessage::ClipboardText { text } => {
                        if deps.policy.read().allow_clipboard_sync && text != last_clipboard {
                            last_clipboard = text.clone();
                            let _ = write_system_clipboard_text(&text);
                        }
                    }
                    SessionMessage::DirectoryListRequest { request_id, path } => {
                        let resp = if !deps.policy.read().allow_file_transfer {
                            SessionMessage::DirectoryListResponse {
                                request_id,
                                current_path: String::new(),
                                entries: Vec::new(),
                                error: Some("File transfer is disabled by host security policy".to_owned()),
                            }
                        } else {
                            let default_dir = directories::UserDirs::new()
                                .map(|u| u.home_dir().to_path_buf())
                                .unwrap_or_else(|| deps.policy.read().download_dir.clone());
                            let target_dir = path
                                .filter(|p| !p.trim().is_empty())
                                .map(PathBuf::from)
                                .unwrap_or(default_dir);
                            match list_local_directory(&target_dir) {
                                Ok(items) => SessionMessage::DirectoryListResponse {
                                    request_id,
                                    current_path: target_dir.to_string_lossy().into_owned(),
                                    entries: items
                                        .into_iter()
                                        .map(|e| RemoteDirEntryWire {
                                            name: e.name,
                                            path: e.path,
                                            is_dir: e.is_dir,
                                            size_bytes: e.size_bytes,
                                            modified_ms: e.modified_ms,
                                        })
                                        .collect(),
                                    error: None,
                                },
                                Err(err) => SessionMessage::DirectoryListResponse {
                                    request_id,
                                    current_path: target_dir.to_string_lossy().into_owned(),
                                    entries: Vec::new(),
                                    error: Some(err.to_string()),
                                },
                            }
                        };
                        let _ = send_encrypted_msg(&mut writer, &mut tx_cipher, &resp).await;
                    }
                    SessionMessage::FileDownloadRequest { request_id, remote_path } => {
                        let transfer_id = format!("dl-{request_id}");
                        if !deps.policy.read().allow_file_transfer {
                            let _ = send_encrypted_msg(
                                &mut writer,
                                &mut tx_cipher,
                                &SessionMessage::FileTransferComplete {
                                    transfer_id,
                                    success: false,
                                    message: Some("File transfer is disabled by host security policy".to_owned()),
                                },
                            )
                            .await;
                            continue;
                        }
                        let src_path = PathBuf::from(&remote_path);
                        let file_name = src_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("download.bin")
                            .to_owned();
                        match build_chunks_for_file(&transfer_id, &file_name, &src_path, DEFAULT_CHUNK_SIZE) {
                            Ok((manifest, chunks)) => {
                                let _ = send_encrypted_msg(
                                    &mut writer,
                                    &mut tx_cipher,
                                    &SessionMessage::FileTransferOffer {
                                        transfer_id: manifest.transfer_id.clone(),
                                        relative_path: manifest.relative_path,
                                        total_bytes: manifest.total_bytes,
                                        chunk_size: manifest.chunk_size,
                                        total_chunks: manifest.total_chunks,
                                        mtime_unix: manifest.mtime_unix,
                                        file_blake3_hex: manifest.file_blake3_hex,
                                        compressed: manifest.compressed,
                                    },
                                )
                                .await;
                                for ch in chunks {
                                    let _ = send_encrypted_msg(
                                        &mut writer,
                                        &mut tx_cipher,
                                        &SessionMessage::FileTransferChunk {
                                            transfer_id: transfer_id.clone(),
                                            chunk_index: ch.chunk_index,
                                            uncompressed_len: ch.uncompressed_len,
                                            chunk_blake3: ch.chunk_blake3,
                                            compressed: ch.compressed,
                                            payload: ch.payload,
                                        },
                                    )
                                    .await;
                                }
                                deps.record_audit(
                                    AuditKind::FileTransferCompleted,
                                    &client_device_id,
                                    format!("Sent file {} ({} B)", file_name, manifest.total_bytes),
                                );
                                let _ = send_encrypted_msg(
                                    &mut writer,
                                    &mut tx_cipher,
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: true,
                                        message: Some(file_name),
                                    },
                                )
                                .await;
                            }
                            Err(err) => {
                                let _ = send_encrypted_msg(
                                    &mut writer,
                                    &mut tx_cipher,
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(err.to_string()),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    SessionMessage::FileTransferOffer {
                        transfer_id,
                        relative_path,
                        total_bytes,
                        chunk_size,
                        total_chunks,
                        mtime_unix,
                        file_blake3_hex,
                        compressed,
                    } => {
                        if !deps.policy.read().allow_file_transfer {
                            let _ = send_encrypted_msg(
                                &mut writer,
                                &mut tx_cipher,
                                &SessionMessage::FileTransferComplete {
                                    transfer_id,
                                    success: false,
                                    message: Some("File transfer is disabled by host security policy".to_owned()),
                                },
                            )
                            .await;
                            continue;
                        }
                        let dest_root = deps.policy.read().download_dir.clone();
                        let manifest = FileTransferManifest {
                            transfer_id: transfer_id.clone(),
                            relative_path,
                            total_bytes,
                            chunk_size,
                            total_chunks,
                            mtime_unix,
                            file_blake3_hex,
                            compressed,
                        };
                        match ResumableReceiver::open(&dest_root, manifest) {
                            Ok(rx) => {
                                active_uploads.insert(transfer_id, rx);
                            }
                            Err(err) => {
                                let _ = send_encrypted_msg(
                                    &mut writer,
                                    &mut tx_cipher,
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(err.to_string()),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    SessionMessage::FileTransferChunk {
                        transfer_id,
                        chunk_index,
                        uncompressed_len,
                        chunk_blake3,
                        compressed,
                        payload,
                    } => {
                        if let Some(rx) = active_uploads.get_mut(&transfer_id)
                            && let Err(err) = rx.write_chunk(&TransferChunkWire {
                                chunk_index,
                                uncompressed_len,
                                chunk_blake3,
                                compressed,
                                payload,
                            })
                        {
                            active_uploads.remove(&transfer_id);
                            let _ = send_encrypted_msg(
                                &mut writer,
                                &mut tx_cipher,
                                &SessionMessage::FileTransferComplete {
                                    transfer_id,
                                    success: false,
                                    message: Some(err.to_string()),
                                },
                            )
                            .await;
                        }
                    }
                    SessionMessage::FileTransferComplete { transfer_id, success, .. } => {
                        if !success {
                            active_uploads.remove(&transfer_id);
                            continue;
                        }
                        if let Some(rx) = active_uploads.remove(&transfer_id) {
                            match rx.finalize() {
                                Ok(saved_path) => {
                                    let saved_str = saved_path.to_string_lossy().into_owned();
                                    deps.record_audit(
                                        AuditKind::FileTransferCompleted,
                                        &client_device_id,
                                        format!("Received uploaded file into {saved_str}"),
                                    );
                                    let _ = send_encrypted_msg(
                                        &mut writer,
                                        &mut tx_cipher,
                                        &SessionMessage::FileTransferComplete {
                                            transfer_id,
                                            success: true,
                                            message: Some(saved_str),
                                        },
                                    )
                                    .await;
                                }
                                Err(err) => {
                                    let _ = send_encrypted_msg(
                                        &mut writer,
                                        &mut tx_cipher,
                                        &SessionMessage::FileTransferComplete {
                                            transfer_id,
                                            success: false,
                                            message: Some(err.to_string()),
                                        },
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    SessionMessage::SessionClose => {
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    let _ = deps.privacy.deactivate(session_num);
    deps.record_audit(
        AuditKind::SessionEnded,
        &client_device_id,
        format!("Remote session from {peer_addr} ended"),
    );
    if let Some(cb) = &deps.on_session_closed {
        cb();
    }
    let _ = last_rtt_ms;
    Ok(())
}

/// Parameters used by a controller when opening an E2EE `RemoteClientSession`.
pub struct ClientConnectConfig {
    pub addr: SocketAddr,
    pub expected_host_id: Option<String>,
    pub root_vk: Option<VerifyingKey>,
    pub client_sk: SigningKey,
    pub access_code: String,
    pub use_permanent_password: bool,
    pub totp_code: Option<String>,
    pub trusted_device_token: Option<Vec<u8>>,
    pub enable_clipboard_sync: bool,
}

struct PendingDownload {
    dest_dir: PathBuf,
    receiver: Option<ResumableReceiver>,
    done_tx: oneshot::Sender<Result<PathBuf, String>>,
}

type DirListResult = Result<(String, Vec<RemoteDirEntryWire>), String>;

struct ClientSharedState {
    latest_frame: Option<(Vec<u8>, SessionTelemetry)>,
    incoming_chats: Vec<ChatMessage>,
    privacy_enabled: bool,
    rtt_ms: f64,
    target_bitrate_kbps: u32,
    pending_dirs: HashMap<u64, oneshot::Sender<DirListResult>>,
    pending_uploads: HashMap<String, oneshot::Sender<Result<String, String>>>,
    pending_downloads: HashMap<String, PendingDownload>,
}

/// Active controller-side E2EE remote session connected over TCP/socket.
pub struct RemoteClientSession {
    host_device_id: String,
    client_device_id: String,
    displays: Vec<DisplayInfoWire>,
    negotiated_codec: CodecFormat,
    trusted_device_token: Option<Vec<u8>>,
    outbound_tx: mpsc::UnboundedSender<SessionMessage>,
    shared: Arc<Mutex<ClientSharedState>>,
    connected: Arc<AtomicBool>,
    next_request_id: AtomicU64,
}

impl RemoteClientSession {
    pub async fn connect(cfg: ClientConnectConfig) -> Result<Self, String> {
        let stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(cfg.addr))
            .await
            .map_err(|_| format!("Connection to {} timed out", cfg.addr))?
            .map_err(|e| format!("Failed to connect to {}: {e}", cfg.addr))?;
        let _ = stream.set_nodelay(true);

        let (mut reader, mut writer) = stream.into_split();

        let hello_raw = tokio::time::timeout(Duration::from_secs(6), read_raw_packet(&mut reader))
            .await
            .map_err(|_| "Timed out waiting for host SignedHello".to_owned())??;
        let (hello_msg, _): (SessionMessage, usize) =
            decode_frame(&hello_raw).map_err(|e| e.to_string())?;

        let resolved_host_id = match &cfg.expected_host_id {
            Some(id) => id.clone(),
            None => {
                let SessionMessage::SignedHello { cert, .. } = &hello_msg else {
                    return Err("Unexpected handshake message from host".to_owned());
                };
                if derive_device_id(&cert.host_pubkey) != cert.device_id {
                    return Err("Host certificate device ID does not match public key".to_owned());
                }
                cert.device_id.clone()
            }
        };

        let (keys, kx_reply) = client_complete_handshake_with_identity(
            cfg.root_vk.as_ref(),
            &resolved_host_id,
            &cfg.client_sk,
            &hello_msg,
            None,
        )
        .map_err(|e| format!("Host identity verification failed: {e}"))?;

        let kx_bytes = encode_frame(&kx_reply).map_err(|e| e.to_string())?;
        write_raw_packet(&mut writer, &kx_bytes).await?;

        let mut tx_cipher = AeadSessionCipher::new(&keys.tx_rt_key, &[0u8; 32]);
        let mut rx_cipher = AeadSessionCipher::new(&[0u8; 32], &keys.rx_rt_key);

        let challenge_msg = tokio::time::timeout(
            Duration::from_secs(6),
            recv_encrypted_msg(&mut reader, &mut rx_cipher),
        )
        .await
        .map_err(|_| "Timed out waiting for AuthChallenge".to_owned())??;

        let SessionMessage::AuthChallenge {
            salt, challenge, ..
        } = challenge_msg
        else {
            return Err("Expected AuthChallenge from host".to_owned());
        };

        let verifier =
            derive_password_verifier(cfg.access_code.trim(), &salt).map_err(|e| e.to_string())?;
        let proof = compute_auth_proof(&verifier, &challenge, &keys.transcript_hash);

        send_encrypted_msg(
            &mut writer,
            &mut tx_cipher,
            &SessionMessage::AuthResponse {
                proof,
                use_permanent_password: cfg.use_permanent_password,
                totp_code: cfg.totp_code,
                trusted_device_token: cfg.trusted_device_token,
            },
        )
        .await?;

        let result_msg = tokio::time::timeout(
            Duration::from_secs(8),
            recv_encrypted_msg(&mut reader, &mut rx_cipher),
        )
        .await
        .map_err(|_| "Timed out waiting for AuthResult".to_owned())??;

        let SessionMessage::AuthResult {
            accepted,
            reason,
            displays,
            negotiated_codec,
            new_trusted_device_token,
        } = result_msg
        else {
            return Err("Expected AuthResult from host".to_owned());
        };

        if !accepted {
            return Err(reason.unwrap_or_else(|| "Access denied by remote host".to_owned()));
        }

        let client_device_id = derive_device_id(cfg.client_sk.verifying_key().as_bytes());
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SessionMessage>();
        let connected = Arc::new(AtomicBool::new(true));
        let shared = Arc::new(Mutex::new(ClientSharedState {
            latest_frame: None,
            incoming_chats: Vec::new(),
            privacy_enabled: false,
            rtt_ms: 4.0,
            target_bitrate_kbps: 12_000,
            pending_dirs: HashMap::new(),
            pending_uploads: HashMap::new(),
            pending_downloads: HashMap::new(),
        }));

        // Writer task
        let connected_writer = connected.clone();
        tokio::spawn(async move {
            while let Some(msg) = outbound_rx.recv().await {
                let is_close = matches!(msg, SessionMessage::SessionClose);
                if send_encrypted_msg(&mut writer, &mut tx_cipher, &msg)
                    .await
                    .is_err()
                    || is_close
                {
                    break;
                }
            }
            connected_writer.store(false, Ordering::Relaxed);
        });

        // Reader task
        let init_w = displays.first().map(|d| d.width).unwrap_or(1280).max(1);
        let init_h = displays.first().map(|d| d.height).unwrap_or(720).max(1);
        let shared_reader = shared.clone();
        let tx_ack = outbound_tx.clone();
        let connected_reader = connected.clone();
        let enable_clip = cfg.enable_clipboard_sync;

        tokio::spawn(async move {
            let mut dec_w = init_w;
            let mut dec_h = init_h;
            let mut decoder = TileDeltaDecoder::new(dec_w, dec_h);
            let client_started = Instant::now();
            let mut client_probe_seq = 0u64;

            while let Ok(sealed) = read_raw_packet(&mut reader).await {
                let encrypted_bytes = sealed.len();
                let Ok(opened) = rx_cipher.open_packet(&sealed) else {
                    break;
                };
                let Ok((msg, _)) = decode_frame::<SessionMessage>(&opened) else {
                    break;
                };

                match msg {
                    SessionMessage::VideoFrame {
                        seq,
                        width,
                        height,
                        codec,
                        chroma,
                        tiles,
                        ..
                    } => {
                        if width != dec_w || height != dec_h {
                            dec_w = width.max(1);
                            dec_h = height.max(1);
                            decoder = TileDeltaDecoder::new(dec_w, dec_h);
                        }
                        let dirty_tiles = tiles.len();
                        if let Ok(canvas) = decoder.apply_tiles(&tiles) {
                            let rgba = canvas.to_vec();
                            let mut guard = shared_reader.lock();
                            let rtt_ms = guard.rtt_ms;
                            let target_bitrate_kbps = guard.target_bitrate_kbps;
                            guard.latest_frame = Some((
                                rgba,
                                SessionTelemetry {
                                    seq,
                                    width: dec_w,
                                    height: dec_h,
                                    codec,
                                    chroma,
                                    target_fps: 30,
                                    target_bitrate_kbps,
                                    rtt_ms,
                                    queuing_delay_ms: (rtt_ms * 0.18).min(12.0),
                                    dirty_tiles,
                                    encrypted_bytes,
                                },
                            ));
                        }
                        if seq % 15 == 0 {
                            client_probe_seq += 1;
                            let sent_at_us =
                                u64::try_from(client_started.elapsed().as_micros()).unwrap_or(0);
                            let _ = tx_ack.send(SessionMessage::FrameTimingProbe {
                                probe_id: client_probe_seq,
                                sent_at_us,
                                target_bitrate_kbps: 0,
                            });
                        }
                    }
                    SessionMessage::FrameTimingProbe {
                        probe_id,
                        sent_at_us,
                        target_bitrate_kbps,
                    } => {
                        if target_bitrate_kbps > 0 {
                            shared_reader.lock().target_bitrate_kbps = target_bitrate_kbps;
                        }
                        let _ = tx_ack.send(SessionMessage::FrameTimingAck {
                            probe_id,
                            sent_at_us,
                            host_to_client_oneway_us: 0,
                        });
                    }
                    SessionMessage::FrameTimingAck { sent_at_us, .. } => {
                        let now_us =
                            u64::try_from(client_started.elapsed().as_micros()).unwrap_or(0);
                        let measured_ms =
                            (now_us.saturating_sub(sent_at_us) as f64 / 1000.0).max(0.2);
                        shared_reader.lock().rtt_ms = measured_ms;
                    }
                    SessionMessage::PrivacyModeStatus { enabled, .. } => {
                        shared_reader.lock().privacy_enabled = enabled;
                    }
                    SessionMessage::ChatMessage {
                        sender,
                        text,
                        sent_at_ms,
                    } => {
                        shared_reader.lock().incoming_chats.push(ChatMessage {
                            sender_id: sender,
                            body: text,
                            timestamp_ms: sent_at_ms.max(0) as u64,
                        });
                    }
                    SessionMessage::ClipboardText { text } => {
                        if enable_clip {
                            let _ = write_system_clipboard_text(&text);
                        }
                    }
                    SessionMessage::DirectoryListResponse {
                        request_id,
                        current_path,
                        entries,
                        error,
                    } => {
                        if let Some(tx) = shared_reader.lock().pending_dirs.remove(&request_id) {
                            if let Some(err) = error {
                                let _ = tx.send(Err(err));
                            } else {
                                let _ = tx.send(Ok((current_path, entries)));
                            }
                        }
                    }
                    SessionMessage::FileTransferOffer {
                        transfer_id,
                        relative_path,
                        total_bytes,
                        chunk_size,
                        total_chunks,
                        mtime_unix,
                        file_blake3_hex,
                        compressed,
                    } => {
                        let mut guard = shared_reader.lock();
                        if let Some(dl) = guard.pending_downloads.get_mut(&transfer_id) {
                            let manifest = FileTransferManifest {
                                transfer_id: transfer_id.clone(),
                                relative_path,
                                total_bytes,
                                chunk_size,
                                total_chunks,
                                mtime_unix,
                                file_blake3_hex,
                                compressed,
                            };
                            match ResumableReceiver::open(&dl.dest_dir, manifest) {
                                Ok(rx) => dl.receiver = Some(rx),
                                Err(err) => {
                                    if let Some(failed) =
                                        guard.pending_downloads.remove(&transfer_id)
                                    {
                                        let _ = failed.done_tx.send(Err(err.to_string()));
                                    }
                                }
                            }
                        }
                    }
                    SessionMessage::FileTransferChunk {
                        transfer_id,
                        chunk_index,
                        uncompressed_len,
                        chunk_blake3,
                        compressed,
                        payload,
                    } => {
                        let mut guard = shared_reader.lock();
                        let mut write_err: Option<String> = None;
                        if let Some(dl) = guard.pending_downloads.get_mut(&transfer_id)
                            && let Some(rx) = dl.receiver.as_mut()
                            && let Err(err) = rx.write_chunk(&TransferChunkWire {
                                chunk_index,
                                uncompressed_len,
                                chunk_blake3,
                                compressed,
                                payload,
                            })
                        {
                            write_err = Some(err.to_string());
                        }
                        if let Some(err) = write_err
                            && let Some(failed) = guard.pending_downloads.remove(&transfer_id)
                        {
                            let _ = failed.done_tx.send(Err(err));
                        }
                    }
                    SessionMessage::FileTransferComplete {
                        transfer_id,
                        success,
                        message,
                    } => {
                        let mut guard = shared_reader.lock();
                        if let Some(ul_tx) = guard.pending_uploads.remove(&transfer_id) {
                            if success {
                                let _ = ul_tx.send(Ok(message.unwrap_or_default()));
                            } else {
                                let _ = ul_tx.send(Err(message
                                    .unwrap_or_else(|| "Upload failed on remote host".into())));
                            }
                        } else if let Some(dl) = guard.pending_downloads.remove(&transfer_id) {
                            if !success {
                                let _ = dl.done_tx.send(Err(message
                                    .unwrap_or_else(|| "Download failed on remote host".into())));
                            } else if let Some(rx) = dl.receiver {
                                let _ = dl.done_tx.send(rx.finalize().map_err(|e| e.to_string()));
                            } else {
                                let _ = dl
                                    .done_tx
                                    .send(Err("No file offer received before completion".into()));
                            }
                        }
                    }
                    SessionMessage::SessionClose => {
                        break;
                    }
                    _ => {}
                }
            }
            connected_reader.store(false, Ordering::Relaxed);
        });

        Ok(Self {
            host_device_id: resolved_host_id,
            client_device_id,
            displays,
            negotiated_codec,
            trusted_device_token: new_trusted_device_token,
            outbound_tx,
            shared,
            connected,
            next_request_id: AtomicU64::new(1),
        })
    }

    pub fn host_device_id(&self) -> &str {
        &self.host_device_id
    }

    pub fn client_device_id(&self) -> &str {
        &self.client_device_id
    }

    pub fn displays(&self) -> &[DisplayInfoWire] {
        &self.displays
    }

    pub fn negotiated_codec(&self) -> CodecFormat {
        self.negotiated_codec
    }

    pub fn trusted_device_token(&self) -> Option<&[u8]> {
        self.trusted_device_token.as_deref()
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn latest_frame(&self) -> Option<(Vec<u8>, SessionTelemetry)> {
        self.shared.lock().latest_frame.clone()
    }

    pub fn take_incoming_chats(&self) -> Vec<ChatMessage> {
        std::mem::take(&mut self.shared.lock().incoming_chats)
    }

    pub fn privacy_enabled(&self) -> bool {
        self.shared.lock().privacy_enabled
    }

    pub fn send_message(&self, msg: SessionMessage) -> Result<(), String> {
        if !self.is_connected() {
            return Err("Remote session is disconnected".to_owned());
        }
        self.outbound_tx
            .send(msg)
            .map_err(|_| "Remote session write channel closed".to_owned())
    }

    pub async fn list_remote_directory(
        &self,
        path: Option<String>,
    ) -> Result<(String, Vec<RemoteDirEntryWire>), String> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.shared.lock().pending_dirs.insert(request_id, tx);
        if let Err(err) =
            self.send_message(SessionMessage::DirectoryListRequest { request_id, path })
        {
            self.shared.lock().pending_dirs.remove(&request_id);
            return Err(err);
        }
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .map_err(|_| "Remote directory listing timed out".to_owned())?
            .map_err(|_| "Remote session closed during directory listing".to_owned())?
    }

    pub async fn upload_file(&self, local_path: &Path) -> Result<String, String> {
        let file_name = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Invalid local file name".to_owned())?
            .to_owned();
        let transfer_id = format!("ul-{}", uuid::Uuid::new_v4());
        let (manifest, chunks) =
            build_chunks_for_file(&transfer_id, &file_name, local_path, DEFAULT_CHUNK_SIZE)
                .map_err(|e| e.to_string())?;

        let (tx, rx) = oneshot::channel();
        self.shared
            .lock()
            .pending_uploads
            .insert(transfer_id.clone(), tx);

        self.send_message(SessionMessage::FileTransferOffer {
            transfer_id: manifest.transfer_id,
            relative_path: manifest.relative_path,
            total_bytes: manifest.total_bytes,
            chunk_size: manifest.chunk_size,
            total_chunks: manifest.total_chunks,
            mtime_unix: manifest.mtime_unix,
            file_blake3_hex: manifest.file_blake3_hex,
            compressed: manifest.compressed,
        })?;

        for ch in chunks {
            self.send_message(SessionMessage::FileTransferChunk {
                transfer_id: transfer_id.clone(),
                chunk_index: ch.chunk_index,
                uncompressed_len: ch.uncompressed_len,
                chunk_blake3: ch.chunk_blake3,
                compressed: ch.compressed,
                payload: ch.payload,
            })?;
        }

        self.send_message(SessionMessage::FileTransferComplete {
            transfer_id: transfer_id.clone(),
            success: true,
            message: None,
        })?;

        tokio::time::timeout(Duration::from_secs(30), rx)
            .await
            .map_err(|_| "Timed out waiting for remote upload confirmation".to_owned())?
            .map_err(|_| "Remote session closed during file upload".to_owned())?
    }

    pub async fn download_file(
        &self,
        remote_path: &str,
        local_dest_dir: &Path,
    ) -> Result<PathBuf, String> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let transfer_id = format!("dl-{request_id}");
        let (tx, rx) = oneshot::channel();
        self.shared.lock().pending_downloads.insert(
            transfer_id.clone(),
            PendingDownload {
                dest_dir: local_dest_dir.to_path_buf(),
                receiver: None,
                done_tx: tx,
            },
        );

        if let Err(err) = self.send_message(SessionMessage::FileDownloadRequest {
            request_id,
            remote_path: remote_path.to_owned(),
        }) {
            self.shared.lock().pending_downloads.remove(&transfer_id);
            return Err(err);
        }

        tokio::time::timeout(Duration::from_secs(30), rx)
            .await
            .map_err(|_| "Timed out downloading file from remote host".to_owned())?
            .map_err(|_| "Remote session closed during file download".to_owned())?
    }

    pub fn close(&self) {
        let _ = self.outbound_tx.send(SessionMessage::SessionClose);
        self.connected.store(false, Ordering::Relaxed);
    }
}

impl Drop for RemoteClientSession {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_crypto::generate_identity_keypair;
    use omnidesk_input::RecordedInputSink;
    use omnidesk_media::SyntheticFrameSource;
    use omnidesk_privacy::SystemPrivacyAdapter;
    use omnidesk_proto::MouseButtonWire;

    #[tokio::test]
    async fn tcp_e2ee_session_enforces_auth_streams_frames_inputs_and_transfers_files() {
        let temp_host = tempfile::tempdir().expect("host dir");
        let temp_client = tempfile::tempdir().expect("client dir");

        let host_sample_file = temp_host.path().join("host_notes.txt");
        std::fs::write(&host_sample_file, b"hello from remote host filesystem!\n").unwrap();

        let client_upload_file = temp_client.path().join("controller_report.txt");
        std::fs::write(
            &client_upload_file,
            b"uploaded via E2EE chunked transfer!\n",
        )
        .unwrap();

        let (host_sk, _) = generate_identity_keypair();
        let (client_sk, _) = generate_identity_keypair();
        let recorded = Arc::new(RecordedInputSink::new());
        let recorded_for_factory = recorded.clone();

        let policy = Arc::new(RwLock::new(HostAccessPolicy {
            one_time_code: "k9x4m2".to_owned(),
            permanent_password: None,
            require_2fa: false,
            totp_secret: None,
            allow_remote_input: true,
            allow_clipboard_sync: false,
            allow_file_transfer: true,
            server_issued_cert: None,
            download_dir: temp_host.path().to_path_buf(),
        }));
        let audit = Arc::new(AuditLogRing::new(64));
        let privacy = Arc::new(PrivacyManager::new(
            Box::new(SystemPrivacyAdapter::new()),
            5_000,
        ));

        let deps = HostRuntimeDeps {
            device_id: derive_device_id(host_sk.verifying_key().as_bytes()),
            host_sk,
            policy,
            audit: audit.clone(),
            privacy,
            host_chat_log: Arc::new(Mutex::new(Vec::new())),
            frame_factory: Arc::new(|| Box::new(SyntheticFrameSource::new(320, 180))),
            input_factory: Arc::new(move |_| (recorded_for_factory.clone(), None)),
            enable_host_clipboard_watcher: false,
            on_audit_persisted: None,
            on_session_closed: None,
        };
        let host_id = deps.device_id.clone();

        let mut server = HostSessionServer::bind("127.0.0.1:0".parse().unwrap(), deps)
            .await
            .expect("bind host");
        let addr = server.local_addr();

        // 1. Wrong access code MUST be rejected!
        let bad_res = RemoteClientSession::connect(ClientConnectConfig {
            addr,
            expected_host_id: Some(host_id.clone()),
            root_vk: None,
            client_sk: client_sk.clone(),
            access_code: "wrong1".to_owned(),
            use_permanent_password: false,
            totp_code: None,
            trusted_device_token: None,
            enable_clipboard_sync: false,
        })
        .await;
        assert!(bad_res.is_err());

        // 2. Correct access code establishes E2EE session!
        let client = RemoteClientSession::connect(ClientConnectConfig {
            addr,
            expected_host_id: Some(host_id.clone()),
            root_vk: None,
            client_sk,
            access_code: "k9x4m2".to_owned(),
            use_permanent_password: false,
            totp_code: None,
            trusted_device_token: None,
            enable_clipboard_sync: false,
        })
        .await
        .expect("authenticated connect");

        assert_eq!(client.host_device_id(), host_id);

        // Wait up to 1s for first decoded frame
        let mut got_frame = false;
        for _ in 0..25 {
            if let Some((rgba, stats)) = client.latest_frame() {
                assert_eq!(rgba.len(), 320 * 180 * 4);
                assert_eq!(stats.width, 320);
                got_frame = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(got_frame, "expected live E2EE video frame from host");

        // Dispatch mouse button event
        client
            .send_message(SessionMessage::PointerButton {
                button: MouseButtonWire::Left,
                pressed: true,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(recorded.take_events().len(), 1);

        // Browse remote directory
        let (remote_dir, entries) = client
            .list_remote_directory(Some(temp_host.path().to_string_lossy().into_owned()))
            .await
            .expect("list remote dir");
        assert!(!remote_dir.is_empty());
        assert!(entries.iter().any(|e| e.name == "host_notes.txt"));

        // Upload file Client -> Host
        let saved_remote = client
            .upload_file(&client_upload_file)
            .await
            .expect("upload file");
        assert!(Path::new(&saved_remote).exists());
        assert_eq!(
            std::fs::read(&saved_remote).unwrap(),
            b"uploaded via E2EE chunked transfer!\n"
        );

        // Download file Host -> Client
        let downloaded_local = client
            .download_file(&host_sample_file.to_string_lossy(), temp_client.path())
            .await
            .expect("download file");
        assert_eq!(
            std::fs::read(downloaded_local).unwrap(),
            b"hello from remote host filesystem!\n"
        );

        client.close();
        server.shutdown();

        let recent_audit = audit.list_recent();
        assert!(
            recent_audit
                .iter()
                .any(|a| a.kind == AuditKind::SessionRejected)
        );
        assert!(
            recent_audit
                .iter()
                .any(|a| a.kind == AuditKind::SessionAccepted)
        );
        assert!(
            recent_audit
                .iter()
                .any(|a| a.kind == AuditKind::FileTransferCompleted)
        );
    }
}
