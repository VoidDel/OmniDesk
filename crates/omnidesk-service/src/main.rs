//! Privileged OS service daemon & unattended P2P host/controller/RDP-tunnel binary for OmniDesk.

use clap::Parser;
use omnidesk_fs::list_local_directory;
use omnidesk_input::{InputSink, RecordedInputSink};
use omnidesk_media::{FrameSource, SyntheticFrameSource, TileDeltaDecoder, TileDeltaEncoder};
use omnidesk_net::{
    ConsoleNetClient, DEFAULT_CONSOLE_URL, EncryptedUdpPeerSession, HostAuthPolicy,
    P2pTransportPath, accept_incoming_p2p_session, authenticate_client_session,
    authenticate_host_session, connect_to_remote_host, load_or_generate_access_code,
    load_or_generate_device_identity, register_with_signal_server,
};
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, RemoteDirEntryWire, SessionMessage,
};
use omnidesk_service::{
    ServiceSupervisor, generate_macos_launch_agent, generate_macos_launch_daemon,
    generate_systemd_unit,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-service",
    about = "OmniDesk privileged background daemon, X11 GUI host & P2P RDP tunnel"
)]
struct Cli {
    /// Print service status JSON and exit.
    #[arg(long)]
    status: bool,

    /// Print systemd unit file for Linux installation and exit.
    #[arg(long)]
    print_systemd: bool,

    /// Print macOS LaunchDaemon and LaunchAgent plists and exit.
    #[arg(long)]
    print_launchd: bool,

    /// Run as an unattended P2P Host (captures real X11 desktop, injects input, serves RDP tunnel & files).
    #[arg(long)]
    host: bool,

    /// Connect as a P2P Controller to a remote 9-digit Device ID and test E2EE GUI screen + input + dir.
    #[arg(long)]
    connect: Option<String>,

    /// Open a local TCP RDP tunnel (`127.0.0.1:<local_port>`) forwarded over E2EE P2P UDP to remote `<TARGET_ID>:3389`.
    #[arg(long)]
    rdp_tunnel: Option<String>,

    /// Local TCP port for `--rdp-tunnel`.
    #[arg(long, default_value_t = 13389)]
    local_port: u16,

    /// Remote localhost TCP port on host for `--rdp-tunnel` (default 3389 for XRDP/RDP).
    #[arg(long, default_value_t = 3389)]
    remote_port: u16,

    /// Built-in Console control-plane URL (servers are discovered dynamically via SignedNetMap).
    #[arg(long, env = "OMNIDESK_CONSOLE_URL", default_value = DEFAULT_CONSOLE_URL)]
    console_url: String,

    /// Console account username/email (used to fetch account SignedNetMap).
    #[arg(long, env = "OMNIDESK_USERNAME")]
    username: Option<String>,

    /// Console account password.
    #[arg(long, env = "OMNIDESK_PASSWORD")]
    password: Option<String>,

    /// Unattended access password / verification code required for incoming sessions (or supplied when connecting).
    #[arg(long, env = "OMNIDESK_ACCESS_PASSWORD")]
    access_password: Option<String>,

    /// Whether this host allows incoming remote control (if false, even same-account peers are rejected).
    #[arg(long, env = "OMNIDESK_ALLOW_CONTROL", default_value_t = true, action = clap::ArgAction::Set)]
    allow_control: bool,

    /// Whether controllers signed into the same Console account can connect directly without entering a password.
    #[arg(long, env = "OMNIDESK_ALLOW_SAME_ACCOUNT_DIRECT", default_value_t = true, action = clap::ArgAction::Set)]
    allow_same_account_direct: bool,

    /// Persistent data directory for storing the Ed25519 device identity keypair.
    #[arg(long, env = "OMNIDESK_DATA_DIR", default_value = "./omnidesk-data")]
    data_dir: PathBuf,

    /// Optional remote directory path to list when running `--connect`.
    #[arg(long)]
    list_dir: Option<String>,

    /// Optional path to save the captured remote XFCE frame as PPM image when running `--connect`.
    #[arg(long)]
    save_ppm: Option<PathBuf>,

    /// Exit `--rdp-tunnel` after handling one TCP connection (useful for automated verification).
    #[arg(long)]
    once: bool,
}

async fn resolve_console_node(
    cli: &Cli,
    device_name: &str,
) -> Result<(omnidesk_net::DiscoveredSignalNode, Option<[u8; 32]>), String> {
    let client = ConsoleNetClient::new(&cli.console_url)?;
    if let (Some(user), Some(pass)) = (&cli.username, &cli.password) {
        let auth = client.login(user, pass, device_name).await?;
        let netmap = client.fetch_account_netmap(&auth.access_token).await?;
        let node = ConsoleNetClient::select_online_node(&netmap)?;
        Ok((node, auth.group_hash))
    } else {
        let netmap = client.fetch_public_netmap().await?;
        let node = ConsoleNetClient::select_online_node(&netmap)?;
        Ok((node, None))
    }
}

fn open_host_capture_and_input() -> (Box<dyn FrameSource>, Box<dyn InputSink>, u32, u32, bool) {
    #[cfg(target_os = "linux")]
    {
        // Pass 0 to default to the host's native X11 resolution.
        if let Ok(x11_src) = omnidesk_media::X11FrameSource::open(0) {
            let (w, h) = x11_src.output_dimensions();
            let (nw, nh) = x11_src.native_dimensions();
            tracing::info!(native_w = nw, native_h = nh, stream_w = w, stream_h = h, "Opened live X11 desktop capture (native resolution)");
            let input: Box<dyn InputSink> = match omnidesk_input::X11InputSink::open(w, h) {
                Ok(sink) => Box::new(sink),
                Err(e) => {
                    tracing::warn!(error = %e, "X11 input sink unavailable; using recorded fallback");
                    Box::new(RecordedInputSink::new())
                }
            };
            return (Box::new(x11_src), input, w, h, true);
        }
    }
    let src = SyntheticFrameSource::new(1280, 720);
    (Box::new(src), Box::new(RecordedInputSink::new()), 1280, 720, false)
}

async fn bridge_tcp_over_session(
    session: &mut EncryptedUdpPeerSession,
    channel_id: u32,
    mut stream: TcpStream,
) -> Result<(), String> {
    let mut tcp_buf = vec![0u8; 4096];
    let mut seq: u32 = 0;
    loop {
        tokio::select! {
            read_res = stream.read(&mut tcp_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = session.send_message(&SessionMessage::TunnelClose { channel_id }).await;
                        break;
                    }
                    Ok(n) => {
                        seq = seq.wrapping_add(1);
                        session.send_message(&SessionMessage::TunnelData {
                            channel_id,
                            seq,
                            payload: tcp_buf[..n].to_vec(),
                        }).await?;
                    }
                    Err(e) => {
                        let _ = session.send_message(&SessionMessage::TunnelClose { channel_id }).await;
                        return Err(format!("TCP read error: {e}"));
                    }
                }
            }
            peer_res = session.recv_message(Duration::from_secs(60)) => {
                match peer_res? {
                    SessionMessage::TunnelData { channel_id: cid, payload, .. } if cid == channel_id => {
                        stream.write_all(&payload).await.map_err(|e| format!("TCP write error: {e}"))?;
                    }
                    SessionMessage::TunnelClose { channel_id: cid } if cid == channel_id => {
                        break;
                    }
                    SessionMessage::SessionClose => break,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

async fn run_host(cli: &Cli) -> Result<(), String> {
    let (sk, _vk, device_id) = load_or_generate_device_identity(&cli.data_dir)?;
    let (access_password, password_source) = match cli
        .access_password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => (explicit.to_owned(), "configured".to_owned()),
        None => {
            let generated = load_or_generate_access_code(&cli.data_dir)?;
            let code_file = cli.data_dir.join("access_code").display().to_string();
            (generated, format!("file:{code_file}"))
        }
    };
    let (node, group_hash) = resolve_console_node(cli, &format!("omnidesk-host-{device_id}")).await?;
    tracing::info!(
        device_id = %device_id,
        console = %cli.console_url,
        signal_node = %node.node_id,
        signal_addr = %node.addr,
        auth_mode = %password_source,
        "Resolved signal node from Console SignedNetMap (access password authentication enforced)"
    );

    let mut failed_auth: HashMap<String, (u32, Instant)> = HashMap::new();

    loop {
        let socket = Arc::new(
            UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| e.to_string())?,
        );
        let (obs_addr, host_cert) =
            register_with_signal_server(&socket, node.addr, &sk, &device_id, group_hash).await?;
        tracing::info!(
            device_id = %device_id,
            observed_public_addr = %obs_addr,
            signal_addr = %node.addr,
            "Host registered and ready for incoming authenticated P2P sessions"
        );
        println!(
            "OMNIDESK_HOST_READY device_id={device_id} public_addr={obs_addr} server={} auth=required",
            node.addr
        );

        match accept_incoming_p2p_session(
            Arc::clone(&socket),
            node.addr,
            &sk,
            &device_id,
            host_cert,
        )
        .await
        {
            Ok(mut session) => {
                // Enforce per-peer failed authentication cooldown (5 failures -> 60s block)
                if let Some((fails, last_at)) = failed_auth.get(&session.peer_device_id) {
                    if *fails >= 5 && last_at.elapsed() < Duration::from_secs(60) {
                        tracing::warn!(
                            peer = %session.peer_device_id,
                            "Rejecting peer due to repeated failed auth attempts"
                        );
                        let _ = session
                            .send_message(&SessionMessage::AuthResult {
                                accepted: false,
                                reason: Some("密码错误次数过多，请 60 秒后再试".to_owned()),
                                displays: vec![],
                                negotiated_codec: CodecFormat::TileLz4,
                                new_trusted_device_token: None,
                            })
                            .await;
                        continue;
                    } else if last_at.elapsed() >= Duration::from_secs(300) {
                        failed_auth.remove(&session.peer_device_id);
                    }
                }

                let (mut source, input_sink, cap_w, cap_h, is_real_x11) =
                    open_host_capture_and_input();
                let displays = vec![DisplayInfoWire {
                    id: 0,
                    name: if is_real_x11 {
                        "X11 Desktop".to_owned()
                    } else {
                        "Virtual Display".to_owned()
                    },
                    x: 0,
                    y: 0,
                    width: cap_w,
                    height: cap_h,
                    scale: 1.0,
                    primary: true,
                }];

                let auth_policy = HostAuthPolicy {
                    allow_incoming_control: cli.allow_control,
                    allow_same_account_direct: cli.allow_same_account_direct,
                    host_group_hash: group_hash,
                    expected_codes: &[access_password.as_str()],
                };

                if let Err(err) =
                    authenticate_host_session(&mut session, &auth_policy, displays).await
                {
                    if cli.allow_control {
                        let entry = failed_auth
                            .entry(session.peer_device_id.clone())
                            .or_insert((0, Instant::now()));
                        entry.0 = entry.0.saturating_add(1);
                        entry.1 = Instant::now();
                    }
                    tracing::warn!(
                        session_id = %session.session_id,
                        peer = %session.peer_device_id,
                        allow_control = cli.allow_control,
                        allow_same_account_direct = cli.allow_same_account_direct,
                        error = %err,
                        "Rejected remote session"
                    );
                    continue;
                }
                failed_auth.remove(&session.peer_device_id);

                let mut enc_w = cap_w;
                let mut enc_h = cap_h;
                let mut encoder = TileDeltaEncoder::new(enc_w, enc_h);
                let mut frame_seq: u64 = 0;

                tracing::info!(
                    session_id = %session.session_id,
                    peer = %session.peer_device_id,
                    path = ?session.path,
                    x11_live = is_real_x11,
                    capture = format!("{enc_w}x{enc_h}"),
                    "Authenticated and established E2EE P2P remote session"
                );

                loop {
                    match session.recv_message(Duration::from_secs(60)).await {
                        Ok(SessionMessage::SetDisplayResolution { width, height, .. }) => {
                            match source.set_target_resolution(width, height) {
                                Ok((new_w, new_h)) => {
                                    enc_w = new_w;
                                    enc_h = new_h;
                                    input_sink.set_capture_dimensions(new_w, new_h);
                                    encoder = TileDeltaEncoder::new(new_w, new_h);
                                    frame_seq = 0;
                                    tracing::info!(
                                        session_id = %session.session_id,
                                        width = new_w,
                                        height = new_h,
                                        "Adjusted remote capture resolution"
                                    );
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "Failed to adjust remote resolution");
                                }
                            }
                        }
                        Ok(SessionMessage::RequestFrame { keyframe }) => {
                            match source.capture_rgba(0) {
                                Ok((w, h, rgba)) => {
                                    if w != enc_w || h != enc_h {
                                        enc_w = w;
                                        enc_h = h;
                                        input_sink.set_capture_dimensions(w, h);
                                        encoder = TileDeltaEncoder::new(w, h);
                                        frame_seq = 0;
                                    }
                                    let is_kf = keyframe || frame_seq == 0;
                                    match encoder.encode_rgba(&rgba, is_kf, ChromaSubsampling::Yuv420)
                                    {
                                        Ok(tiles) => {
                                            let msg = SessionMessage::VideoFrame {
                                                seq: frame_seq,
                                                pts_us: frame_seq * 33_333,
                                                display_id: 0,
                                                width: w,
                                                height: h,
                                                codec: CodecFormat::TileLz4,
                                                chroma: ChromaSubsampling::Yuv420,
                                                keyframe: is_kf,
                                                tiles,
                                                bitstream: Vec::new(),
                                            };
                                            frame_seq += 1;
                                            if let Err(e) = session.send_message(&msg).await {
                                                tracing::warn!(error = %e, "Failed to send VideoFrame");
                                                break;
                                            }
                                        }
                                        Err(e) => tracing::warn!(error = %e, "Tile encode failed"),
                                    }
                                }
                                Err(e) => tracing::warn!(error = %e, "Frame capture failed"),
                            }
                        }
                        Ok(
                            ev @ (SessionMessage::PointerMove { .. }
                            | SessionMessage::PointerButton { .. }
                            | SessionMessage::PointerWheel { .. }
                            | SessionMessage::KeyEvent { .. }),
                        ) => {
                            if let Err(e) = input_sink.dispatch(&ev) {
                                tracing::warn!(error = %e, "Input dispatch failed");
                            }
                        }
                        Ok(SessionMessage::TunnelOpen {
                            channel_id,
                            remote_port,
                        }) => {
                            let target = format!("127.0.0.1:{remote_port}");
                            tracing::info!(channel_id, target = %target, "Opening localhost P2P TCP tunnel");
                            match TcpStream::connect(&target).await {
                                Ok(tcp) => {
                                    let _ = tcp.set_nodelay(true);
                                    if let Err(e) =
                                        bridge_tcp_over_session(&mut session, channel_id, tcp).await
                                    {
                                        tracing::warn!(error = %e, "Tunnel bridge ended");
                                    }
                                    break;
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, target = %target, "Localhost tunnel connect failed");
                                    let _ = session
                                        .send_message(&SessionMessage::TunnelClose { channel_id })
                                        .await;
                                }
                            }
                        }
                        Ok(SessionMessage::DirectoryListRequest { request_id, path }) => {
                            let target = path.unwrap_or_else(|| ".".to_owned());
                            let resp = match list_local_directory(std::path::Path::new(&target)) {
                                Ok(entries) => SessionMessage::DirectoryListResponse {
                                    request_id,
                                    current_path: target,
                                    entries: entries
                                        .into_iter()
                                        .take(64)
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
                                    current_path: target,
                                    entries: vec![],
                                    error: Some(err.to_string()),
                                },
                            };
                            if let Err(e) = session.send_message(&resp).await {
                                tracing::warn!(error = %e, "Failed to send DirectoryListResponse");
                                break;
                            }
                        }
                        Ok(SessionMessage::ChatMessage {
                            sender,
                            text,
                            sent_at_ms,
                        }) => {
                            let reply = SessionMessage::ChatMessage {
                                sender: device_id.clone(),
                                text: format!(
                                    "ACK from host {device_id} (x11_live={is_real_x11}, {cap_w}x{cap_h}, from {sender}): {text}"
                                ),
                                sent_at_ms,
                            };
                            if let Err(e) = session.send_message(&reply).await {
                                tracing::warn!(error = %e, "Failed to send ChatMessage reply");
                                break;
                            }
                        }
                        Ok(SessionMessage::FrameTimingProbe {
                            probe_id,
                            sent_at_us,
                            ..
                        }) => {
                            let ack = SessionMessage::FrameTimingAck {
                                probe_id,
                                sent_at_us,
                                host_to_client_oneway_us: 1000,
                            };
                            let _ = session.send_message(&ack).await;
                        }
                        Ok(SessionMessage::ClipboardText { text }) => {
                            #[cfg(target_os = "linux")]
                            {
                                use std::io::Write;
                                use std::process::{Command, Stdio};
                                if let Ok(mut child) = Command::new("xclip")
                                    .args(["-selection", "clipboard"])
                                    .stdin(Stdio::piped())
                                    .spawn()
                                {
                                    if let Some(mut stdin) = child.stdin.take() {
                                        let _ = stdin.write_all(text.as_bytes());
                                    }
                                    let _ = child.wait();
                                }
                            }
                            tracing::debug!(bytes = text.len(), "Received remote clipboard sync");
                        }
                        Ok(SessionMessage::SessionClose) => {
                            tracing::info!(session_id = %session.session_id, "Peer closed E2EE session cleanly");
                            break;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::info!(session_id = %session.session_id, reason = %e, "Session ended");
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Incoming session attempt failed; re-registering");
            }
        }
    }
}

async fn run_connect(cli: &Cli, target_device_id: &str) -> Result<(), String> {
    let (sk, _vk, my_id) = load_or_generate_device_identity(&cli.data_dir)?;
    let (node, group_hash) = resolve_console_node(cli, &format!("omnidesk-ctrl-{my_id}")).await?;
    println!(
        "[CTRL] Console {} -> SignedNetMap node {} ({})",
        cli.console_url, node.node_id, node.addr
    );

    let mut session = connect_to_remote_host(&node, &sk, target_device_id, group_hash).await?;
    let _displays =
        authenticate_client_session(&mut session, cli.access_password.as_deref(), group_hash)
            .await?;
    let path_label = match &session.path {
        P2pTransportPath::DirectUdp(addr) => format!("DIRECT_P2P_UDP({addr})"),
        P2pTransportPath::BlindRelay { relay_addr, .. } => {
            format!("E2EE_BLIND_RELAY({relay_addr})")
        }
    };
    println!(
        "[CTRL] E2EE Session Established! local_id={} peer_id={} path={} handshake_ms={}",
        session.local_device_id, session.peer_device_id, path_label, session.handshake_rtt_ms
    );

    // 1. Encrypted Chat / Ping roundtrip
    let t0 = Instant::now();
    session
        .send_message(&SessionMessage::ChatMessage {
            sender: my_id.clone(),
            text: "Hello over ChaCha20-Poly1305 P2P UDP!".into(),
            sent_at_ms: 0,
        })
        .await?;
    let chat_reply = session.recv_message(Duration::from_secs(5)).await?;
    println!(
        "[CTRL] Encrypted Chat RTT={}ms -> {:?}",
        t0.elapsed().as_millis(),
        chat_reply
    );

    // 2. Real GUI Screen Capture over E2EE P2P UDP + Input Injection
    let tf = Instant::now();
    session
        .send_message(&SessionMessage::RequestFrame { keyframe: true })
        .await?;
    if let SessionMessage::VideoFrame {
        width,
        height,
        tiles,
        ..
    } = session.recv_message(Duration::from_secs(10)).await?
    {
        let mut decoder = TileDeltaDecoder::new(width, height);
        let tile_count = tiles.len();
        let rgba = decoder
            .apply_tiles(&tiles)
            .map_err(|e| format!("tile decode failed: {e}"))?;
        let non_black = rgba
            .chunks_exact(4)
            .filter(|px| px[0] > 10 || px[1] > 10 || px[2] > 10)
            .count();
        println!(
            "[CTRL] Real GUI Keyframe RTT={}ms -> {}x{}, {} tiles, non_black_pixels={}/{}",
            tf.elapsed().as_millis(),
            width,
            height,
            tile_count,
            non_black,
            (width * height) as usize
        );
        if let Some(ppm_path) = &cli.save_ppm {
            let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
            for px in rgba.chunks_exact(4) {
                ppm.push(px[0]);
                ppm.push(px[1]);
                ppm.push(px[2]);
            }
            std::fs::write(ppm_path, &ppm).map_err(|e| e.to_string())?;
            println!("[CTRL] Saved remote XFCE screenshot to {}", ppm_path.display());
        }

        // Inject a real pointer move into remote XFCE desktop and request delta frame
        session
            .send_message(&SessionMessage::PointerMove {
                x: (width / 3) as i32,
                y: (height / 3) as i32,
                relative: false,
            })
            .await?;
        let td = Instant::now();
        session
            .send_message(&SessionMessage::RequestFrame { keyframe: false })
            .await?;
        if let SessionMessage::VideoFrame { tiles: dtiles, .. } =
            session.recv_message(Duration::from_secs(5)).await?
        {
            println!(
                "[CTRL] PointerMove injected + Delta Frame RTT={}ms -> {} dirty tiles",
                td.elapsed().as_millis(),
                dtiles.len()
            );
        }
    }

    // 3. Optional Remote Directory Listing
    if let Some(dir_target) = &cli.list_dir {
        let t1 = Instant::now();
        session
            .send_message(&SessionMessage::DirectoryListRequest {
                request_id: 1,
                path: Some(dir_target.clone()),
            })
            .await?;
        if let SessionMessage::DirectoryListResponse {
            current_path,
            entries,
            error,
            ..
        } = session.recv_message(Duration::from_secs(5)).await?
        {
            println!(
                "[CTRL] Encrypted Remote Dir `{current_path}` RTT={}ms -> {} entries (err={error:?}): {:?}",
                t1.elapsed().as_millis(),
                entries.len(),
                entries.iter().take(8).map(|e| &e.name).collect::<Vec<_>>()
            );
        }
    }

    let _ = session.send_message(&SessionMessage::SessionClose).await;
    Ok(())
}

async fn run_rdp_tunnel(cli: &Cli, target_device_id: &str) -> Result<(), String> {
    let (sk, _vk, my_id) = load_or_generate_device_identity(&cli.data_dir)?;
    let (node, group_hash) = resolve_console_node(cli, &format!("omnidesk-rdp-{my_id}")).await?;
    let listener = TcpListener::bind(("127.0.0.1", cli.local_port))
        .await
        .map_err(|e| format!("bind 127.0.0.1:{} failed: {e}", cli.local_port))?;
    println!(
        "OMNIDESK_RDP_TUNNEL_READY listen=127.0.0.1:{} target={}:{} console={}",
        cli.local_port, target_device_id, cli.remote_port, cli.console_url
    );

    loop {
        let (tcp, peer) = listener.accept().await.map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        println!(
            "[RDP-TUNNEL] Accepted local RDP client {peer} -> punching E2EE P2P UDP to {target_device_id}..."
        );
        let mut session = connect_to_remote_host(&node, &sk, target_device_id, group_hash).await?;
        let _displays =
            authenticate_client_session(&mut session, cli.access_password.as_deref(), group_hash)
                .await?;
        println!(
            "[RDP-TUNNEL] E2EE P2P Tunnel Active! path={:?} handshake_ms={}",
            session.path, session.handshake_rtt_ms
        );
        session
            .send_message(&SessionMessage::TunnelOpen {
                channel_id: 1,
                remote_port: cli.remote_port,
            })
            .await?;
        if let Err(e) = bridge_tcp_over_session(&mut session, 1, tcp).await {
            eprintln!("[RDP-TUNNEL] Session ended: {e}");
        } else {
            println!("[RDP-TUNNEL] RDP session closed cleanly");
        }
        let _ = session.send_message(&SessionMessage::SessionClose).await;
        if cli.once {
            break;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    let supervisor = ServiceSupervisor::new();

    if cli.print_systemd {
        print!(
            "{}",
            generate_systemd_unit("/usr/local/bin/omnidesk-service")
        );
        return;
    }

    if cli.print_launchd {
        println!(
            "{}",
            generate_macos_launch_daemon("/usr/local/bin/omnidesk-service")
        );
        println!(
            "{}",
            generate_macos_launch_agent("/usr/local/bin/omnidesk-service")
        );
        return;
    }

    if cli.status {
        let json = serde_json::to_string(&supervisor.snapshot()).unwrap_or_default();
        println!("{json}");
        return;
    }

    if cli.host {
        if let Err(e) = run_host(&cli).await {
            eprintln!("Host daemon failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Some(target) = cli.rdp_tunnel.as_deref() {
        if let Err(e) = run_rdp_tunnel(&cli, target).await {
            eprintln!("RDP tunnel failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Some(target) = cli.connect.as_deref() {
        if let Err(e) = run_connect(&cli, target).await {
            eprintln!("Connect failed: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_status_and_manifest_flags() {
        let cli = Cli::parse_from(["omnidesk-service", "--status", "--print-systemd"]);
        assert!(cli.status);
        assert!(cli.print_systemd);
        assert_eq!(cli.console_url, DEFAULT_CONSOLE_URL);
    }
}
