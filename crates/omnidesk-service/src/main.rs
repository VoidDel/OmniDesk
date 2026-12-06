//! Privileged OS service daemon & unattended P2P host/controller/RDP-tunnel binary for OmniDesk.

use clap::Parser;
use omnidesk_crypto::generate_one_time_code;
use omnidesk_fs::{
    FileTransferManifest, ResumableReceiver, TransferChunkWire, build_chunks_for_bytes,
    get_system_clipboard_text, list_local_directory, set_system_clipboard_text,
};
use omnidesk_input::{InputSink, RecordedInputSink};
use omnidesk_media::{
    CursorShapeCache, FrameSource, SyntheticFrameSource, SystemAudioCapture, TileDeltaDecoder,
    TileDeltaEncoder, UnifiedVideoEncoder,
};
#[cfg(not(unix))]
use omnidesk_net::DEFAULT_WINDOWS_IPC_ADDR;
use omnidesk_net::{
    BlindPeerRelayNode, BulkUdpLane, ConsoleNetClient, DEFAULT_CONSOLE_URL, DaemonControllerInfo,
    DaemonIpcEnvelope, DaemonIpcRequest, DaemonIpcResponse, DaemonPendingConsent,
    DaemonStatusSnapshot, DaemonTransferInfo, EncryptedUdpPeerSession, HostAuthPolicy,
    NodeScheduler, P2pTransportPath, accept_incoming_p2p_session_with_relay,
    authenticate_client_session, authenticate_host_session, connect_to_remote_host,
    load_or_generate_access_code, load_or_generate_device_identity, load_or_generate_ipc_token,
    probe_nat_profile, register_with_signal_server_with_options, verify_ipc_token,
};
#[cfg(unix)]
use omnidesk_net::{DEFAULT_UNIX_IPC_SOCKET, FALLBACK_UNIX_IPC_SOCKET};
use omnidesk_privacy::PrivacyManager;
use omnidesk_proto::{
    ChromaSubsampling, CodecFormat, DisplayInfoWire, RemoteDirEntryWire, SessionMessage,
};
use omnidesk_rdp::{INITIAL_CHANNEL_CREDITS, MuxFrame, PortForwardMux};
use omnidesk_service::{
    ServiceSupervisor, generate_macos_launch_agent, generate_macos_launch_daemon,
    generate_systemd_unit,
};
use omnidesk_ssh::PersistentPtyManager;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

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

    /// Request an 8-character pairing code from OmniDesk-Console and bind this host to your account.
    #[arg(long)]
    pair: bool,

    /// Run as the interactive user-session agent (paired with system service / LaunchAgent).
    #[arg(long)]
    session_agent: bool,

    /// Install OmniDesk as an OS background service (Windows SCM / systemd / launchd) and exit.
    #[arg(long)]
    install_service: bool,

    /// Uninstall the OmniDesk OS background service and exit.
    #[arg(long)]
    uninstall_service: bool,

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

    /// Automatically lock the local OS workstation (`LockWorkStation` / `loginctl`) when an active remote session disconnects.
    #[arg(
        long,
        env = "OMNIDESK_AUTO_LOCK_ON_DISCONNECT",
        default_value_t = false
    )]
    auto_lock_on_disconnect: bool,
}

struct ResolvedConsoleContext {
    node: omnidesk_net::DiscoveredSignalNode,
    backup_node: Option<omnidesk_net::DiscoveredSignalNode>,
    group_hash: Option<[u8; 32]>,
    auth_session: Option<omnidesk_net::ConsoleAuthSession>,
    root_vk: Option<ed25519_dalek::VerifyingKey>,
}

async fn resolve_console_node(
    cli: &Cli,
    device_name: &str,
) -> Result<ResolvedConsoleContext, String> {
    let client = ConsoleNetClient::new(&cli.console_url)?;
    let mut scheduler = NodeScheduler::default();
    let cache_path = cli.data_dir.join("netmap.cache.bin");
    let root_vk = client.fetch_or_pin_root_vk(&cli.data_dir).await;

    let (auth_session, mut group_hash) = if let (Some(user), Some(pass)) =
        (&cli.username, &cli.password)
    {
        match client.login(user, pass, device_name).await {
            Ok(auth) => {
                let gh = auth.group_hash;
                (Some(auth), gh)
            }
            Err(err) => {
                tracing::warn!(error = %err, "Console login failed; attempting L3 offline netmap cache");
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    // Load persisted group hash from `--pair` if no account login was provided.
    if group_hash.is_none()
        && let Ok(hex_str) = std::fs::read_to_string(cli.data_dir.join("account_group_hash.txt"))
        && let Ok(raw) = hex::decode(hex_str.trim())
        && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
    {
        group_hash = Some(arr);
    }

    let netmap = if let Some(auth) = &auth_session {
        match client.fetch_account_netmap(&auth.access_token).await {
            Ok(nm) => nm,
            Err(err) => {
                tracing::warn!(error = %err, "Account SignedNetMap fetch failed; falling back to L3 cache");
                ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref()).ok_or(err)?
            }
        }
    } else {
        match client.fetch_public_netmap().await {
            Ok(nm) => nm,
            Err(err) => {
                tracing::warn!(error = %err, "Public SignedNetMap fetch failed; falling back to L3 cache");
                ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref()).ok_or(err)?
            }
        }
    };

    let (node, backup_node, _) = ConsoleNetClient::probe_and_select_nodes(
        &netmap,
        root_vk.as_ref(),
        Some(&cache_path),
        &mut scheduler,
    )
    .await?;
    Ok(ResolvedConsoleContext {
        node,
        backup_node,
        group_hash,
        auth_session,
        root_vk,
    })
}

/// Subscribes `omnidesk-service` to Console's real-time `/api/v1/console/ws` channel so this host
/// acts as a LAN Proxy Wake-on-LAN forwarder (`wake_on_lan_dispatched`) and receives L1
/// `account_netmap_updated` signed topology pushes without restarts.
fn spawn_console_ws_agent(
    console_url: String,
    access_token: Arc<RwLock<String>>,
    local_device_id: String,
    data_dir: PathBuf,
    root_vk: Option<ed25519_dalek::VerifyingKey>,
) {
    tokio::spawn(async move {
        use futures_util::StreamExt as _;
        let base = console_url.trim_end_matches('/');
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            format!("wss://{base}")
        };

        loop {
            let current_tok = access_token.read().clone();
            let ws_url = format!("{ws_base}/api/v1/console/ws?token={current_tok}");
            if let Ok((mut ws_stream, _)) = tokio_tungstenite::connect_async(&ws_url).await {
                tracing::info!(device_id = %local_device_id, "Connected host Console WS agent (Proxy WoL + L1 NetMap)");
                while let Some(Ok(msg)) = ws_stream.next().await {
                    let Ok(txt) = msg.into_text() else {
                        continue;
                    };
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else {
                        continue;
                    };
                    match val.get("type").and_then(|v| v.as_str()) {
                        Some("wake_on_lan_dispatched") => {
                            let via = val
                                .get("via_peer_device_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let mac_str = val
                                .get("mac_address")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let target = val
                                .get("target_device_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if (via.is_empty() || via == local_device_id)
                                && let Ok(mac) = omnidesk_core::parse_mac_address(mac_str)
                            {
                                match omnidesk_core::send_wol_magic_packet(
                                    mac,
                                    SocketAddr::from(([255, 255, 255, 255], 9)),
                                )
                                .await
                                {
                                    Ok(_) => {
                                        let _ = omnidesk_core::send_wol_magic_packet(
                                            mac,
                                            SocketAddr::from(([255, 255, 255, 255], 7)),
                                        )
                                        .await;
                                        tracing::info!(
                                            target_device_id = target,
                                            mac = mac_str,
                                            "Broadcast Proxy Wake-on-LAN magic packet onto local LAN"
                                        );
                                    }
                                    Err(err) => {
                                        tracing::warn!(error = %err, mac = mac_str, "Proxy WoL broadcast failed");
                                    }
                                }
                            }
                        }
                        Some("account_netmap_updated") => {
                            if let Some(nm_val) = val.get("netmap")
                                && let Ok(signed) = serde_json::from_value::<
                                    omnidesk_proto::SignedNetMap,
                                >(nm_val.clone())
                            {
                                let cache_path = data_dir.join("netmap.cache.bin");
                                if let Some(vk) = root_vk {
                                    let store = omnidesk_net::NetMapStore::new(vk);
                                    let now = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map_or(0, |d| d.as_secs() as i64);
                                    if store.apply_update(signed.clone(), now).is_ok() {
                                        let _ = store.save_cache(&cache_path);
                                        tracing::debug!(
                                            revision = signed.payload.revision,
                                            "Verified and saved L1 SignedNetMap cache"
                                        );
                                    } else {
                                        tracing::warn!("Rejected unverified L1 SignedNetMap push");
                                    }
                                } else if let Ok(raw) = bincode::serialize(&signed) {
                                    let _ = std::fs::create_dir_all(&data_dir);
                                    let _ = std::fs::write(&cache_path, raw);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });
}

/// Registers this host in Console Fleet, sends 30s hardware/presence heartbeats, applies
/// `sameAccountOnly` policy directives, and rotates the Console access token every 10 minutes.
#[allow(clippy::too_many_arguments)]
fn spawn_console_device_agent(
    console_url: String,
    access_token: Arc<RwLock<String>>,
    initial_refresh_token: Option<String>,
    runtime: Arc<HostRuntimeState>,
    identity_pubkey_hex: String,
    node_id: String,
    nat_kind_shared: Arc<RwLock<String>>,
) {
    tokio::spawn(async move {
        let Ok(client) = ConsoleNetClient::new(&console_url) else {
            return;
        };
        let mut refresh_tok = initial_refresh_token;
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| format!("omnidesk-{}", runtime.device_id));
        let platform = std::env::consts::OS.to_owned();
        let arch = std::env::consts::ARCH.to_owned();
        let lan_ip = omnidesk_net::gather_lan_candidates(36588)
            .into_iter()
            .next()
            .map(|a| a.ip().to_string());
        let lan_subnet_hint = lan_ip.as_deref().and_then(|ip| {
            let parts: Vec<&str> = ip.split('.').collect();
            (parts.len() == 4).then(|| format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]))
        });

        let reg_payload = serde_json::json!({
            "deviceId": runtime.device_id,
            "identityPubkeyHex": identity_pubkey_hex,
            "alias": hostname,
            "hostname": hostname,
            "platform": platform,
            "osVersion": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
            "arch": arch,
            "clientVersion": env!("CARGO_PKG_VERSION"),
            "lanIp": lan_ip,
            "lanSubnetHint": lan_subnet_hint,
        });
        let tok0 = access_token.read().clone();
        if let Err(e) = client.register_device(&tok0, &reg_payload).await {
            tracing::debug!(error = %e, "Console device register skipped or already registered");
        }

        let mut last_refresh = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            if let Some(rt) = refresh_tok.clone()
                && last_refresh.elapsed() >= Duration::from_secs(10 * 60)
                && let Ok(refreshed) = client.refresh_session(&rt).await
            {
                *access_token.write() = refreshed.access_token;
                if let Some(next_rt) = refreshed.refresh_token {
                    refresh_tok = Some(next_rt);
                }
                last_refresh = Instant::now();
            }

            let active_sessions = runtime.controllers.read().len() as u32;
            let public_ip = runtime
                .observed_public_addr
                .read()
                .as_deref()
                .and_then(|s| s.split(':').next())
                .map(ToOwned::to_owned);
            let nat_kind = nat_kind_shared.read().clone();
            let hb = serde_json::json!({
                "deviceId": runtime.device_id,
                "hostname": hostname,
                "platform": platform,
                "arch": arch,
                "clientVersion": env!("CARGO_PKG_VERSION"),
                "lanIp": lan_ip,
                "lanSubnetHint": lan_subnet_hint,
                "publicIp": public_ip,
                "connectedNodeId": node_id,
                "natKind": nat_kind,
                "activeSessions": active_sessions,
                "unattendedActive": true,
                "peerRelayAssist": runtime.policy.read().peer_relay_assist,
            });
            let tok = access_token.read().clone();
            match client.send_device_heartbeat(&tok, &hb).await {
                Ok(Some(same_acct_only)) => {
                    runtime.policy.write().allow_same_account_direct = same_acct_only;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::debug!(error = %e, "Console device heartbeat failed");
                }
            }
        }
    });
}

async fn run_pair(cli: &Cli) -> Result<(), String> {
    let (_sk, vk, device_id) = load_or_generate_device_identity(&cli.data_dir)?;
    let pubkey_hex = hex::encode(vk.as_bytes());
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| format!("omnidesk-{device_id}"));
    let client = ConsoleNetClient::new(&cli.console_url)?;
    let code = client
        .request_device_pair(
            &device_id,
            &pubkey_hex,
            &hostname,
            std::env::consts::OS,
            std::env::consts::ARCH,
        )
        .await?;
    println!("============================================================");
    println!("OmniDesk Device Pairing");
    println!("  Device ID : {device_id}");
    println!("  Pair Code : {code}");
    println!("  Console   : {}", cli.console_url);
    println!("Enter this 8-character code in OmniDesk Console -> Overview.");
    println!("Waiting up to 180 seconds for approval...");
    println!("============================================================");
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        if let Ok(Some(group_hash_hex)) = client.poll_device_pair(&code).await {
            let _ = std::fs::create_dir_all(&cli.data_dir);
            let _ = std::fs::write(cli.data_dir.join("account_group_hash.txt"), &group_hash_hex);
            println!("Device {device_id} paired successfully! Group hash persisted.");
            return Ok(());
        }
    }
    Err("Pairing timed out after 180 seconds".into())
}

fn open_host_capture_and_input() -> (Box<dyn FrameSource>, Box<dyn InputSink>, u32, u32, bool) {
    #[cfg(target_os = "windows")]
    {
        if let Ok(win_src) = omnidesk_media::WindowsFrameSource::open() {
            let displays = win_src.displays();
            let (w, h) = displays
                .first()
                .map_or((1920, 1080), |d| (d.width, d.height));
            let dxgi_active = win_src.is_dxgi_active();
            tracing::info!(
                width = w,
                height = h,
                displays = displays.len(),
                dxgi = dxgi_active,
                "Opened live Windows desktop capture (DXGI Desktop Duplication + GDI fallback)"
            );
            let input: Box<dyn InputSink> = Box::new(omnidesk_input::WindowsInputSink::open(w, h));
            return (Box::new(win_src), input, w, h, true);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(mac_src) = omnidesk_media::MacOsFrameSource::open() {
            let displays = mac_src.displays();
            let (w, h) = displays
                .first()
                .map_or((1920, 1080), |d| (d.width, d.height));
            tracing::info!(
                width = w,
                height = h,
                displays = displays.len(),
                "Opened live macOS CoreGraphics desktop capture + CGEvent input sink"
            );
            let input: Box<dyn InputSink> = Box::new(omnidesk_input::MacOsInputSink::open(w, h));
            return (Box::new(mac_src), input, w, h, true);
        }
    }
    #[cfg(target_os = "linux")]
    {
        // Pass 0 to default to the host's native X11 resolution.
        if let Ok(x11_src) = omnidesk_media::X11FrameSource::open(0) {
            let (w, h) = x11_src.output_dimensions();
            let (nw, nh) = x11_src.native_dimensions();
            tracing::info!(
                native_w = nw,
                native_h = nh,
                stream_w = w,
                stream_h = h,
                "Opened live X11 desktop capture (native resolution)"
            );
            let input: Box<dyn InputSink> = match omnidesk_input::X11InputSink::open(w, h) {
                Ok(sink) => Box::new(sink),
                Err(_) => match omnidesk_input::LinuxUinputSink::open(w, h) {
                    Ok(uinput) => Box::new(uinput),
                    Err(e) => {
                        tracing::warn!(error = %e, "X11 & uinput sinks unavailable; using recorded fallback");
                        Box::new(RecordedInputSink::new())
                    }
                },
            };
            return (Box::new(x11_src), input, w, h, true);
        }
        // Pure Wayland session fallback (`grim` capture + kernel `/dev/uinput` virtual HID)
        if let Ok(wl_src) = omnidesk_media::WaylandFrameSource::open() {
            let displays = wl_src.displays();
            let (w, h) = displays
                .first()
                .map_or((1920, 1080), |d| (d.width, d.height));
            let input: Box<dyn InputSink> = match omnidesk_input::LinuxUinputSink::open(w, h) {
                Ok(uinput) => Box::new(uinput),
                Err(e) => {
                    tracing::warn!(error = %e, "Wayland /dev/uinput unavailable; using recorded fallback");
                    Box::new(RecordedInputSink::new())
                }
            };
            return (Box::new(wl_src), input, w, h, true);
        }
    }
    let src = SyntheticFrameSource::new(1280, 720);
    (
        Box::new(src),
        Box::new(RecordedInputSink::new()),
        1280,
        720,
        false,
    )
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

async fn recv_bulk_lane_opt(lane: Option<&BulkUdpLane>) -> Result<SessionMessage, String> {
    match lane {
        Some(l) => l.recv_message(Duration::from_secs(3600)).await,
        None => std::future::pending().await,
    }
}

async fn send_file_plane_message(
    session: &mut EncryptedUdpPeerSession,
    bulk_lane: Option<&BulkUdpLane>,
    msg: &SessionMessage,
) {
    if let Some(lane) = bulk_lane
        && lane.peer_addr().is_some()
        && lane.send_message(msg).await.is_ok()
    {
        return;
    }
    let _ = session.send_message(msg).await;
}

#[allow(clippy::too_many_arguments)]
fn spawn_host_mux_tunnel(
    channel_id: u32,
    target_host: String,
    target_port: u16,
    initial_credits: u32,
    mux: Arc<PortForwardMux>,
    tunnel_writers: &mut HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>,
    out_tx: mpsc::Sender<SessionMessage>,
    emit_open_ack: bool,
) {
    let open_frame = MuxFrame::Open {
        channel_id,
        target_host: target_host.clone(),
        target_port,
        initial_credits,
    };
    let accepted = matches!(
        mux.accept_remote_open(&open_frame),
        Ok(MuxFrame::OpenAck { accepted: true, .. })
    );
    if !accepted {
        tokio::spawn(async move {
            if emit_open_ack {
                let _ = out_tx
                    .send(SessionMessage::TunnelOpenAck {
                        channel_id,
                        accepted: false,
                        error: Some("PortForwardMux channel limit reached".to_owned()),
                    })
                    .await;
            }
            let _ = out_tx
                .send(SessionMessage::TunnelClose { channel_id })
                .await;
        });
        return;
    }

    let (wr_tx, mut wr_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tunnel_writers.insert(channel_id, wr_tx);

    tokio::spawn(async move {
        let endpoint = format!("{target_host}:{target_port}");
        let tcp = match tokio::time::timeout(
            Duration::from_secs(6),
            TcpStream::connect((target_host.as_str(), target_port)),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                mux.close_channel(channel_id);
                if emit_open_ack {
                    let _ = out_tx
                        .send(SessionMessage::TunnelOpenAck {
                            channel_id,
                            accepted: false,
                            error: Some(format!("TCP connect to {endpoint} failed: {e}")),
                        })
                        .await;
                }
                let _ = out_tx
                    .send(SessionMessage::TunnelClose { channel_id })
                    .await;
                return;
            }
            Err(_) => {
                mux.close_channel(channel_id);
                if emit_open_ack {
                    let _ = out_tx
                        .send(SessionMessage::TunnelOpenAck {
                            channel_id,
                            accepted: false,
                            error: Some(format!("TCP connect to {endpoint} timed out")),
                        })
                        .await;
                }
                let _ = out_tx
                    .send(SessionMessage::TunnelClose { channel_id })
                    .await;
                return;
            }
        };

        let _ = tcp.set_nodelay(true);
        if emit_open_ack {
            let _ = out_tx
                .send(SessionMessage::TunnelOpenAck {
                    channel_id,
                    accepted: true,
                    error: None,
                })
                .await;
        }

        let (mut rd, mut wr) = tcp.into_split();
        let mux_wr = Arc::clone(&mux);
        let out_wr = out_tx.clone();
        let writer_task = tokio::spawn(async move {
            while let Some(chunk) = wr_rx.recv().await {
                let len = u32::try_from(chunk.len()).unwrap_or(0);
                if wr.write_all(&chunk).await.is_err() {
                    break;
                }
                if let Ok(Some(MuxFrame::WindowUpdate { delta_credits, .. })) =
                    mux_wr.on_rx_drained(channel_id, len)
                {
                    let _ = out_wr
                        .send(SessionMessage::TunnelAck {
                            channel_id,
                            ack_seq: delta_credits,
                        })
                        .await;
                }
            }
            let _ = wr.shutdown().await;
        });

        let mut buf = vec![0u8; 8192];
        let mut seq: u32 = 0;
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    seq = seq.wrapping_add(1);
                    if out_tx
                        .send(SessionMessage::TunnelData {
                            channel_id,
                            seq,
                            payload: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }

        writer_task.abort();
        mux.close_channel(channel_id);
        let _ = out_tx
            .send(SessionMessage::TunnelClose { channel_id })
            .await;
    });
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostRuntimePolicy {
    allow_incoming_control: bool,
    allow_same_account_direct: bool,
    allow_remote_input: bool,
    allow_clipboard_sync: bool,
    allow_file_transfer: bool,
    #[serde(default)]
    auto_lock_on_disconnect: bool,
    #[serde(default)]
    require_2fa: bool,
    #[serde(default)]
    require_manual_consent: bool,
    #[serde(default = "default_true")]
    peer_relay_assist: bool,
    #[serde(default = "default_max_peer_relay_mbps")]
    max_peer_relay_mbps: u32,
}

fn default_true() -> bool {
    true
}

fn default_max_peer_relay_mbps() -> u32 {
    4
}

impl HostRuntimePolicy {
    fn load_or_default(data_dir: &std::path::Path, cli: &Cli) -> Self {
        let path = data_dir.join("host_policy.json");
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(mut parsed) = serde_json::from_str::<Self>(&raw)
        {
            if cli.auto_lock_on_disconnect {
                parsed.auto_lock_on_disconnect = true;
            }
            return parsed;
        }
        Self {
            allow_incoming_control: cli.allow_control,
            allow_same_account_direct: cli.allow_same_account_direct,
            allow_remote_input: true,
            allow_clipboard_sync: true,
            allow_file_transfer: true,
            auto_lock_on_disconnect: cli.auto_lock_on_disconnect,
            require_2fa: false,
            require_manual_consent: false,
            peer_relay_assist: true,
            max_peer_relay_mbps: 4,
        }
    }

    fn save(&self, data_dir: &std::path::Path) {
        let _ = std::fs::create_dir_all(data_dir);
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(data_dir.join("host_policy.json"), json);
        }
    }
}

struct ConsentDecision {
    accepted: bool,
    allow_input: bool,
    allow_clipboard: bool,
    allow_file_transfer: bool,
}

fn decode_base32_rfc4648(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u8;
    for ch in input.trim().chars() {
        if ch == '=' || ch.is_whitespace() || ch == '-' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    (!out.is_empty()).then_some(out)
}

struct HostRuntimeState {
    device_id: String,
    data_dir: PathBuf,
    ipc_token: String,
    started_at: Instant,
    signal_server: String,
    observed_public_addr: RwLock<Option<String>>,
    access_code: RwLock<String>,
    permanent_password: RwLock<Option<String>>,
    totp_secret: RwLock<Option<Vec<u8>>>,
    policy: RwLock<HostRuntimePolicy>,
    controllers: RwLock<Vec<DaemonControllerInfo>>,
    transfers: RwLock<Vec<DaemonTransferInfo>>,
    pending_consent: RwLock<Option<DaemonPendingConsent>>,
    consent_responder: RwLock<Option<(String, tokio::sync::oneshot::Sender<ConsentDecision>)>>,
    pty_manager: PersistentPtyManager,
    disconnect_tx: watch::Sender<u64>,
}

impl HostRuntimeState {
    fn snapshot(&self) -> DaemonStatusSnapshot {
        let policy = self.policy.read().clone();
        DaemonStatusSnapshot {
            device_id: self.device_id.clone(),
            access_code: self.access_code.read().clone(),
            allow_incoming_control: policy.allow_incoming_control,
            allow_same_account_direct: policy.allow_same_account_direct,
            allow_remote_input: policy.allow_remote_input,
            allow_clipboard_sync: policy.allow_clipboard_sync,
            allow_file_transfer: policy.allow_file_transfer,
            signal_server: self.signal_server.clone(),
            observed_public_addr: self.observed_public_addr.read().clone(),
            controllers: self.controllers.read().clone(),
            transfers: self.transfers.read().clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            pending_consent: self.pending_consent.read().clone(),
            has_permanent_password: self
                .permanent_password
                .read()
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            require_2fa: policy.require_2fa && self.totp_secret.read().is_some(),
        }
    }

    fn handle_ipc(&self, req: DaemonIpcRequest) -> DaemonIpcResponse {
        match req {
            DaemonIpcRequest::GetStatus => DaemonIpcResponse::Status {
                snapshot: self.snapshot(),
            },
            DaemonIpcRequest::RotateAccessCode => {
                let next = generate_one_time_code();
                *self.access_code.write() = next.clone();
                let code_path = self.data_dir.join("access_code");
                let _ = std::fs::create_dir_all(&self.data_dir);
                let _ = std::fs::write(&code_path, format!("{next}\n"));
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &code_path,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
                tracing::info!(device_id = %self.device_id, "Rotated host access code via local IPC");
                DaemonIpcResponse::AccessCode { code: next }
            }
            DaemonIpcRequest::UpdatePolicy {
                allow_incoming_control,
                allow_same_account_direct,
                allow_remote_input,
                allow_clipboard_sync,
                allow_file_transfer,
                auto_lock_on_disconnect,
                require_2fa,
                peer_relay_assist,
                max_peer_relay_mbps,
                require_manual_consent,
            } => {
                let mut kick_all = false;
                {
                    let mut p = self.policy.write();
                    if let Some(v) = allow_incoming_control {
                        p.allow_incoming_control = v;
                        if !v {
                            kick_all = true;
                        }
                    }
                    if let Some(v) = allow_same_account_direct {
                        p.allow_same_account_direct = v;
                    }
                    if let Some(v) = allow_remote_input {
                        p.allow_remote_input = v;
                    }
                    if let Some(v) = allow_clipboard_sync {
                        p.allow_clipboard_sync = v;
                    }
                    if let Some(v) = allow_file_transfer {
                        p.allow_file_transfer = v;
                    }
                    if let Some(v) = auto_lock_on_disconnect {
                        p.auto_lock_on_disconnect = v;
                    }
                    if let Some(v) = require_2fa {
                        p.require_2fa = v;
                    }
                    if let Some(v) = require_manual_consent {
                        p.require_manual_consent = v;
                    }
                    if let Some(v) = peer_relay_assist {
                        p.peer_relay_assist = v;
                    }
                    if let Some(v) = max_peer_relay_mbps {
                        p.max_peer_relay_mbps = v.clamp(1, 1000);
                    }
                    p.save(&self.data_dir);
                }
                if kick_all {
                    let next_gen = self.disconnect_tx.borrow().wrapping_add(1);
                    let _ = self.disconnect_tx.send(next_gen);
                }
                tracing::info!(device_id = %self.device_id, "Updated host security policy via local IPC");
                DaemonIpcResponse::PolicyUpdated {
                    snapshot: self.snapshot(),
                }
            }
            DaemonIpcRequest::RespondConsent {
                request_id,
                accepted,
                allow_input,
                allow_clipboard,
                allow_file_transfer,
            } => {
                *self.pending_consent.write() = None;
                if let Some((pending_id, tx)) = self.consent_responder.write().take()
                    && pending_id == request_id
                {
                    let _ = tx.send(ConsentDecision {
                        accepted,
                        allow_input,
                        allow_clipboard,
                        allow_file_transfer,
                    });
                }
                DaemonIpcResponse::PolicyUpdated {
                    snapshot: self.snapshot(),
                }
            }
            DaemonIpcRequest::SetPermanentPassword { password } => {
                let cleaned = password
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                let path = self.data_dir.join("unattended_password");
                let _ = std::fs::create_dir_all(&self.data_dir);
                if let Some(pw) = &cleaned {
                    let _ = std::fs::write(&path, format!("{pw}\n"));
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                    }
                } else {
                    let _ = std::fs::remove_file(&path);
                }
                *self.permanent_password.write() = cleaned;
                DaemonIpcResponse::PolicyUpdated {
                    snapshot: self.snapshot(),
                }
            }
            DaemonIpcRequest::ConfigureTotp {
                secret_b32,
                enabled,
            } => {
                let path = self.data_dir.join("totp_secret.b32");
                if let Some(b32) = secret_b32.filter(|s| !s.trim().is_empty()) {
                    if let Some(raw) = decode_base32_rfc4648(&b32) {
                        let _ = std::fs::create_dir_all(&self.data_dir);
                        let _ = std::fs::write(&path, format!("{}\n", b32.trim()));
                        *self.totp_secret.write() = Some(raw);
                    }
                } else if !enabled {
                    let _ = std::fs::remove_file(&path);
                    *self.totp_secret.write() = None;
                }
                {
                    let mut p = self.policy.write();
                    p.require_2fa = enabled;
                    p.save(&self.data_dir);
                }
                DaemonIpcResponse::PolicyUpdated {
                    snapshot: self.snapshot(),
                }
            }
            DaemonIpcRequest::DisconnectSession { session_id } => {
                let matched = self
                    .controllers
                    .read()
                    .iter()
                    .any(|c| c.session_id == session_id);
                if matched {
                    let next_gen = self.disconnect_tx.borrow().wrapping_add(1);
                    let _ = self.disconnect_tx.send(next_gen);
                    DaemonIpcResponse::Disconnected { count: 1 }
                } else {
                    DaemonIpcResponse::Disconnected { count: 0 }
                }
            }
            DaemonIpcRequest::DisconnectAll => {
                let count = self.controllers.read().len();
                let next_gen = self.disconnect_tx.borrow().wrapping_add(1);
                let _ = self.disconnect_tx.send(next_gen);
                DaemonIpcResponse::Disconnected { count }
            }
        }
    }
}

async fn handle_ipc_stream<S>(stream: S, runtime: Arc<HostRuntimeState>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if let Ok(n) = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await
        && n.unwrap_or(0) > 0
    {
        let resp = match serde_json::from_str::<DaemonIpcEnvelope>(line.trim()) {
            Ok(env) => {
                if verify_ipc_token(&env.auth_token, &runtime.ipc_token) {
                    runtime.handle_ipc(env.request)
                } else {
                    DaemonIpcResponse::Error {
                        message: "unauthorized local IPC token".to_owned(),
                    }
                }
            }
            Err(e) => DaemonIpcResponse::Error {
                message: format!("invalid IPC request envelope: {e}"),
            },
        };
        if let Ok(out) = serde_json::to_string(&resp) {
            let mut stream = reader.into_inner();
            let _ = stream.write_all(format!("{out}\n").as_bytes()).await;
        }
    }
}

fn spawn_daemon_ipc_server(runtime: Arc<HostRuntimeState>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use tokio::net::UnixListener;

            let preferred = std::env::var("OMNIDESK_IPC_SOCKET")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_UNIX_IPC_SOCKET.to_owned());

            let bind_socket = |path_str: &str| -> std::io::Result<(UnixListener, PathBuf)> {
                let path = PathBuf::from(path_str);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
                let _ = std::fs::remove_file(&path);
                let listener = UnixListener::bind(&path)?;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                Ok((listener, path))
            };

            let (listener, sock_path) = match bind_socket(&preferred) {
                Ok(v) => v,
                Err(_) => match bind_socket(FALLBACK_UNIX_IPC_SOCKET) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "Failed to bind local daemon Unix IPC socket");
                        return;
                    }
                },
            };
            tracing::info!(socket = %sock_path.display(), "Shared daemon local IPC listening");
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    let rt = Arc::clone(&runtime);
                    tokio::spawn(async move {
                        handle_ipc_stream(stream, rt).await;
                    });
                }
            }
        }

        #[cfg(not(unix))]
        {
            let addr = std::env::var("OMNIDESK_IPC_ADDR")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_WINDOWS_IPC_ADDR.to_owned());
            match TcpListener::bind(&addr).await {
                Ok(listener) => {
                    tracing::info!(addr = %addr, "Shared daemon local IPC listening");
                    loop {
                        if let Ok((stream, _)) = listener.accept().await {
                            let rt = Arc::clone(&runtime);
                            tokio::spawn(async move {
                                handle_ipc_stream(stream, rt).await;
                            });
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(addr = %addr, error = %e, "Failed to bind local daemon TCP IPC");
                }
            }
        }
    });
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
    let resolved = resolve_console_node(cli, &format!("omnidesk-host-{device_id}")).await?;
    let node = resolved.node;
    let backup_node = resolved.backup_node;
    let group_hash = resolved.group_hash;
    let ipc_token = load_or_generate_ipc_token()?;
    let initial_policy = HostRuntimePolicy::load_or_default(&cli.data_dir, cli);
    let (disconnect_tx, mut disconnect_rx) = watch::channel(0u64);
    let persisted_perm_pw = std::fs::read_to_string(cli.data_dir.join("unattended_password"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let persisted_totp = std::fs::read_to_string(cli.data_dir.join("totp_secret.b32"))
        .ok()
        .and_then(|s| decode_base32_rfc4648(&s));
    let runtime = Arc::new(HostRuntimeState {
        device_id: device_id.clone(),
        data_dir: cli.data_dir.clone(),
        ipc_token,
        started_at: Instant::now(),
        signal_server: node.addr.to_string(),
        observed_public_addr: RwLock::new(None),
        access_code: RwLock::new(access_password),
        permanent_password: RwLock::new(persisted_perm_pw),
        totp_secret: RwLock::new(persisted_totp),
        policy: RwLock::new(initial_policy),
        controllers: RwLock::new(Vec::new()),
        transfers: RwLock::new(Vec::new()),
        pending_consent: RwLock::new(None),
        consent_responder: RwLock::new(None),
        pty_manager: PersistentPtyManager::new(),
        disconnect_tx,
    });
    let nat_kind_shared = Arc::new(RwLock::new("unknown".to_owned()));
    let shared_console_token = resolved
        .auth_session
        .as_ref()
        .map(|a| Arc::new(RwLock::new(a.access_token.clone())));
    if let (Some(auth), Some(tok_arc)) = (&resolved.auth_session, &shared_console_token) {
        spawn_console_ws_agent(
            cli.console_url.clone(),
            Arc::clone(tok_arc),
            device_id.clone(),
            cli.data_dir.clone(),
            resolved.root_vk,
        );
        spawn_console_device_agent(
            cli.console_url.clone(),
            Arc::clone(tok_arc),
            auth.refresh_token.clone(),
            Arc::clone(&runtime),
            hex::encode(_vk.as_bytes()),
            node.node_id.clone(),
            Arc::clone(&nat_kind_shared),
        );
    }
    spawn_daemon_ipc_server(Arc::clone(&runtime));
    let peer_relay = BlindPeerRelayNode::from_pubkey_bytes(&node.node_pubkey, 8)
        .ok()
        .map(Arc::new);
    let privacy = PrivacyManager::with_system_adapter();
    let recv_dir = cli.data_dir.join("received-files");

    tracing::info!(
        device_id = %device_id,
        console = %cli.console_url,
        signal_node = %node.node_id,
        signal_addr = %node.addr,
        auth_mode = %password_source,
        peer_relay_ready = peer_relay.is_some(),
        "Resolved signal node from Console SignedNetMap (access password authentication enforced, authenticated IPC & PeerRelay active)"
    );

    let mut failed_auth: HashMap<String, (u32, Instant)> = HashMap::new();

    loop {
        let socket = Arc::new(
            UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| e.to_string())?,
        );
        let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
        let stun_alt = node
            .stun_alt_addr()
            .or_else(|| backup_node.as_ref().map(|b| b.addr));
        let (nat_profile, _) = probe_nat_profile(&socket, node.addr, stun_alt, local_port).await;
        *nat_kind_shared.write() = format!("{:?}", nat_profile.mapping);
        let (obs_addr, host_cert) = register_with_signal_server_with_options(
            &socket,
            node.addr,
            &sk,
            &device_id,
            group_hash,
            Some(nat_profile),
            peer_relay.is_some(),
        )
        .await?;
        *runtime.observed_public_addr.write() = Some(obs_addr.to_string());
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

        match accept_incoming_p2p_session_with_relay(
            Arc::clone(&socket),
            node.addr,
            &sk,
            &device_id,
            host_cert,
            peer_relay.clone(),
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

                let (mut source, input_sink, cap_w, cap_h, is_real_capture) =
                    open_host_capture_and_input();
                let mut displays = source.displays();
                if displays.is_empty() {
                    displays.push(DisplayInfoWire {
                        id: 0,
                        name: if is_real_capture {
                            "Primary Desktop".to_owned()
                        } else {
                            "Virtual Display".to_owned()
                        },
                        x: 0,
                        y: 0,
                        width: cap_w,
                        height: cap_h,
                        scale: 1.0,
                        primary: true,
                    });
                }

                let live_policy = runtime.policy.read().clone();
                let live_code = runtime.access_code.read().clone();
                let live_perm = runtime.permanent_password.read().clone();
                let live_totp = runtime.totp_secret.read().clone();
                let auth_policy = HostAuthPolicy {
                    allow_incoming_control: live_policy.allow_incoming_control,
                    allow_same_account_direct: live_policy.allow_same_account_direct,
                    host_group_hash: group_hash,
                    expected_codes: &[live_code.as_str()],
                    permanent_password: live_perm.as_deref(),
                    require_2fa: live_policy.require_2fa,
                    totp_secret: live_totp.as_deref(),
                };

                let auth_method =
                    match authenticate_host_session(&mut session, &auth_policy, displays).await {
                        Ok(method) => method,
                        Err(err) => {
                            if live_policy.allow_incoming_control {
                                let entry = failed_auth
                                    .entry(session.peer_device_id.clone())
                                    .or_insert((0, Instant::now()));
                                entry.0 = entry.0.saturating_add(1);
                                entry.1 = Instant::now();
                            }
                            tracing::warn!(
                                session_id = %session.session_id,
                                peer = %session.peer_device_id,
                                allow_control = live_policy.allow_incoming_control,
                                allow_same_account_direct = live_policy.allow_same_account_direct,
                                error = %err,
                                "Rejected remote session"
                            );
                            continue;
                        }
                    };
                failed_auth.remove(&session.peer_device_id);

                // Manual incoming consent gate (`.mini` popup on desktop, 30s auto-reject timeout)
                if live_policy.require_manual_consent && auth_method != "same_account" {
                    let req_id = session.session_id.to_string();
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    *runtime.pending_consent.write() = Some(DaemonPendingConsent {
                        request_id: req_id.clone(),
                        peer_device_id: session.peer_device_id.clone(),
                        auth_method: auth_method.to_owned(),
                        requested_at_ms: now_epoch_ms(),
                    });
                    *runtime.consent_responder.write() = Some((req_id, tx));
                    let decision = tokio::time::timeout(Duration::from_secs(30), rx)
                        .await
                        .ok()
                        .and_then(|r| r.ok());
                    *runtime.pending_consent.write() = None;
                    *runtime.consent_responder.write() = None;
                    match decision {
                        Some(d) if d.accepted => {
                            let mut p = runtime.policy.write();
                            p.allow_remote_input = d.allow_input;
                            p.allow_clipboard_sync = d.allow_clipboard;
                            p.allow_file_transfer = d.allow_file_transfer;
                        }
                        _ => {
                            let _ = session.send_message(&SessionMessage::SessionClose).await;
                            tracing::info!(
                                peer = %session.peer_device_id,
                                "Incoming session rejected or timed out waiting for manual consent"
                            );
                            continue;
                        }
                    }
                }

                let mut active_display_id: u32 = 0;
                let mut enc_w = cap_w;
                let mut enc_h = cap_h;
                let mut active_codec = CodecFormat::H264;
                let mut active_chroma = ChromaSubsampling::Yuv420;
                let mut encoder = TileDeltaEncoder::new(enc_w, enc_h);
                let mut video_encoder = UnifiedVideoEncoder::new(active_codec, 4_000);
                let audio_capture = match SystemAudioCapture::start(96) {
                    Ok(cap) => {
                        tracing::info!(session_id = %session.session_id, "Opus 48kHz stereo system audio capture started");
                        Some(cap)
                    }
                    Err(e) => {
                        tracing::debug!(session_id = %session.session_id, error = %e, "System audio capture unavailable (headless or no audio device)");
                        None
                    }
                };
                let mut frame_seq: u64 = 0;
                let mut cursor_cache = CursorShapeCache::default();
                let mut last_cursor_state: Option<(u64, i32, i32, bool)> = None;
                let mut resolution_modified = false;
                let mut sas_ctrl_down = false;
                let mut sas_alt_down = false;
                let mut last_host_clipboard: Option<String> = get_system_clipboard_text().ok();
                let mut last_clipboard_poll = Instant::now();

                if let Some(tok_arc) = &shared_console_token
                    && let Ok(c) = ConsoleNetClient::new(&cli.console_url)
                {
                    let tok = tok_arc.read().clone();
                    let peer_id = session.peer_device_id.clone();
                    let transport_str = match &session.path {
                        P2pTransportPath::DirectUdp(_) => "direct_udp",
                        P2pTransportPath::BlindRelay { .. } => "blind_relay",
                    };
                    let _ = c
                        .report_session_event(
                            &tok,
                            &device_id,
                            "session.started",
                            Some(transport_str),
                            &format!("Controller {peer_id} authenticated ({auth_method})"),
                        )
                        .await;
                }

                let session_id_str = session.session_id.to_string();
                let path_desc = format!("{:?}", session.path);
                runtime.controllers.write().push(DaemonControllerInfo {
                    session_id: session_id_str.clone(),
                    peer_device_id: session.peer_device_id.clone(),
                    transport_path: path_desc,
                    auth_method: auth_method.to_owned(),
                    width: enc_w,
                    height: enc_h,
                    rtt_ms: session.handshake_rtt_ms as f64,
                    connected_at_ms: now_epoch_ms(),
                    privacy_active: false,
                });
                // Clear any pending disconnect trigger before entering active session loop.
                let _ = disconnect_rx.borrow_and_update();
                let mut active_receivers: HashMap<String, ResumableReceiver> = HashMap::new();
                let privacy_session_tag = (session.session_id.as_u128() as u64).max(1);
                let mux = Arc::new(PortForwardMux::new());
                let mut tunnel_writers: HashMap<u32, mpsc::UnboundedSender<Vec<u8>>> =
                    HashMap::new();
                let (session_out_tx, mut session_out_rx) = mpsc::channel::<SessionMessage>(256);

                let bulk_lane = if let Some((bulk_token, bulk_cipher)) = session.take_bulk_cipher()
                {
                    let hint = match session.path {
                        P2pTransportPath::DirectUdp(addr) => addr,
                        P2pTransportPath::BlindRelay { relay_addr, .. } => relay_addr,
                    };
                    BulkUdpLane::bind_for_peer(hint, bulk_token, bulk_cipher, None)
                        .await
                        .ok()
                } else {
                    None
                };

                tracing::info!(
                    session_id = %session.session_id,
                    peer = %session.peer_device_id,
                    auth_method = %auth_method,
                    path = ?session.path,
                    live_capture = is_real_capture,
                    capture = format!("{enc_w}x{enc_h}"),
                    bulk_udp_ready = bulk_lane.is_some(),
                    "Authenticated and established E2EE P2P remote session"
                );

                let mut watchdog_tick = tokio::time::interval(Duration::from_secs(1));
                watchdog_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                loop {
                    let msg_res = tokio::select! {
                        _ = disconnect_rx.changed() => {
                            tracing::info!(session_id = %session.session_id, "Session terminated via local GUI/IPC");
                            let _ = session.send_message(&SessionMessage::SessionClose).await;
                            break;
                        }
                        _ = watchdog_tick.tick() => {
                            if privacy.poll_watchdog(now_epoch_ms()) {
                                if let Some(c) = runtime
                                    .controllers
                                    .write()
                                    .iter_mut()
                                    .find(|c| c.session_id == session_id_str)
                                {
                                    c.privacy_active = false;
                                }
                                let _ = session
                                    .send_message(&SessionMessage::PrivacyModeStatus {
                                        enabled: false,
                                        backend: privacy.backend_name().to_owned(),
                                        detail: Some(
                                            "Privacy shield dismissed by local Ctrl+Alt+P or watchdog"
                                                .to_owned(),
                                        ),
                                    })
                                    .await;
                            }
                            continue;
                        }
                        Some(out_msg) = session_out_rx.recv() => {
                            if let Err(e) = session.send_message(&out_msg).await {
                                tracing::warn!(error = %e, "Failed sending multiplexed tunnel message");
                                break;
                            }
                            continue;
                        }
                        Ok(bulk_msg) = recv_bulk_lane_opt(bulk_lane.as_ref()) => Ok(bulk_msg),
                        res = session.recv_message(Duration::from_secs(60)) => res,
                    };
                    match msg_res {
                        Ok(SessionMessage::SetDisplayResolution { width, height, .. }) => {
                            match source.set_target_resolution(width, height) {
                                Ok((new_w, new_h)) => {
                                    resolution_modified = width > 0 && height > 0;
                                    enc_w = new_w;
                                    enc_h = new_h;
                                    input_sink.set_capture_dimensions(new_w, new_h);
                                    encoder = TileDeltaEncoder::new(new_w, new_h);
                                    frame_seq = 0;
                                    if let Some(c) = runtime
                                        .controllers
                                        .write()
                                        .iter_mut()
                                        .find(|c| c.session_id == session_id_str)
                                    {
                                        c.width = new_w;
                                        c.height = new_h;
                                    }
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
                        Ok(SessionMessage::SelectDisplay { display_id }) => {
                            let all_displays = source.displays();
                            if let Some(d) = all_displays.iter().find(|d| d.id == display_id) {
                                active_display_id = display_id;
                                enc_w = d.width;
                                enc_h = d.height;
                                input_sink.set_capture_dimensions(enc_w, enc_h);
                                input_sink.set_monitor_origin(d.x, d.y);
                                encoder = TileDeltaEncoder::new(enc_w, enc_h);
                                frame_seq = 0;
                                tracing::info!(
                                    session_id = %session.session_id,
                                    display_id,
                                    origin_x = d.x,
                                    origin_y = d.y,
                                    width = enc_w,
                                    height = enc_h,
                                    "Switched active host display"
                                );
                            }
                        }
                        Ok(SessionMessage::SetVideoCodec {
                            codec,
                            chroma,
                            target_bitrate_kbps,
                        }) => {
                            active_codec = codec;
                            active_chroma = chroma;
                            if codec != CodecFormat::TileLz4 {
                                video_encoder.reconfigure_with_chroma(
                                    codec,
                                    chroma,
                                    target_bitrate_kbps,
                                );
                            }
                            frame_seq = 0;
                            tracing::info!(
                                session_id = %session.session_id,
                                ?codec,
                                ?chroma,
                                target_bitrate_kbps,
                                "Switched active remote video codec"
                            );
                        }
                        Ok(SessionMessage::AudioControl { enabled, .. }) => {
                            if let Some(cap) = &audio_capture {
                                cap.set_enabled(enabled);
                            }
                        }
                        Ok(SessionMessage::RequestFrame { keyframe }) => {
                            // Bidirectional clipboard sync: push host clipboard updates to controller (~1s interval)
                            if runtime.policy.read().allow_clipboard_sync
                                && last_clipboard_poll.elapsed() >= Duration::from_millis(1000)
                            {
                                last_clipboard_poll = Instant::now();
                                if let Ok(cur_cb) = get_system_clipboard_text()
                                    && !cur_cb.is_empty()
                                    && cur_cb.len() <= 64 * 1024
                                    && last_host_clipboard.as_deref() != Some(cur_cb.as_str())
                                {
                                    last_host_clipboard = Some(cur_cb.clone());
                                    let _ = session
                                        .send_message(&SessionMessage::ClipboardText {
                                            text: cur_cb,
                                        })
                                        .await;
                                }
                            }
                            if let Some(cap) = &audio_capture {
                                for pkt in cap.drain_packets(8) {
                                    let audio_msg = SessionMessage::AudioFrame {
                                        seq: pkt.seq,
                                        pts_us: pkt.pts_us,
                                        sample_rate: pkt.sample_rate,
                                        channels: pkt.channels,
                                        opus_packet: pkt.opus_packet,
                                    };
                                    if let Err(e) = session.send_message(&audio_msg).await {
                                        tracing::debug!(error = %e, "Failed to send AudioFrame");
                                        break;
                                    }
                                }
                            }
                            let all_displays = source.displays();
                            let (cur_w, cur_h) = all_displays
                                .iter()
                                .find(|d| d.id == active_display_id)
                                .or_else(|| all_displays.first())
                                .map_or((enc_w, enc_h), |d| (d.width, d.height));
                            if cur_w != enc_w || cur_h != enc_h {
                                enc_w = cur_w;
                                enc_h = cur_h;
                                input_sink.set_capture_dimensions(cur_w, cur_h);
                                encoder = TileDeltaEncoder::new(cur_w, cur_h);
                                frame_seq = 0;
                            }
                            let is_kf = keyframe || frame_seq == 0;
                            if let Some(cur) = source.capture_cursor(active_display_id) {
                                if !cur.visible {
                                    if last_cursor_state.is_none_or(|(_, _, _, vis)| vis) {
                                        let _ = session
                                            .send_message(&SessionMessage::CursorMove {
                                                cursor_id: 0,
                                                x: cur.x,
                                                y: cur.y,
                                            })
                                            .await;
                                        last_cursor_state = Some((0, cur.x, cur.y, false));
                                    }
                                } else if let Some(shape) = cur.shape {
                                    let (cid, is_new) = cursor_cache.observe_shape(&shape.rgba);
                                    if is_new || is_kf {
                                        let _ = session
                                            .send_message(&SessionMessage::CursorShape {
                                                cursor_id: cid,
                                                hot_x: shape.hot_x,
                                                hot_y: shape.hot_y,
                                                width: shape.width,
                                                height: shape.height,
                                                rgba: shape.rgba,
                                            })
                                            .await;
                                    }
                                    if last_cursor_state != Some((cid, cur.x, cur.y, true)) {
                                        let _ = session
                                            .send_message(&SessionMessage::CursorMove {
                                                cursor_id: cid,
                                                x: cur.x,
                                                y: cur.y,
                                            })
                                            .await;
                                        last_cursor_state = Some((cid, cur.x, cur.y, true));
                                    }
                                }
                            }
                            if active_codec == CodecFormat::TileLz4 {
                                match source.capture_dirty_tiles(
                                    active_display_id,
                                    &mut encoder,
                                    is_kf,
                                    active_chroma,
                                ) {
                                    Ok((w, h, tiles)) => {
                                        let msg = SessionMessage::VideoFrame {
                                            seq: frame_seq,
                                            pts_us: frame_seq * 33_333,
                                            display_id: active_display_id,
                                            width: w,
                                            height: h,
                                            codec: CodecFormat::TileLz4,
                                            chroma: active_chroma,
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
                                    Err(e) => {
                                        tracing::warn!(error = %e, "Frame capture/encode failed")
                                    }
                                }
                            } else {
                                match source.capture_rgba(active_display_id) {
                                    Ok((w, h, rgba)) => {
                                        match video_encoder.encode_rgba_with_chroma(
                                            &rgba,
                                            w,
                                            h,
                                            active_chroma,
                                            is_kf,
                                        ) {
                                            Ok(pkt) => {
                                                let msg = SessionMessage::VideoFrame {
                                                    seq: frame_seq,
                                                    pts_us: frame_seq * 33_333,
                                                    display_id: active_display_id,
                                                    width: pkt.width,
                                                    height: pkt.height,
                                                    codec: pkt.codec,
                                                    chroma: active_chroma,
                                                    keyframe: pkt.keyframe,
                                                    tiles: Vec::new(),
                                                    bitstream: pkt.bitstream,
                                                };
                                                frame_seq += 1;
                                                if let Err(e) = session.send_message(&msg).await {
                                                    tracing::warn!(error = %e, "Failed to send encoded VideoFrame");
                                                    break;
                                                }
                                            }
                                            Err(e) => {
                                                tracing::warn!(codec = ?active_codec, error = %e, "Video bitstream encode failed, falling back to TileLz4 for this frame");
                                                if let Ok(tiles) =
                                                    encoder.encode_rgba(&rgba, true, active_chroma)
                                                {
                                                    let msg = SessionMessage::VideoFrame {
                                                        seq: frame_seq,
                                                        pts_us: frame_seq * 33_333,
                                                        display_id: active_display_id,
                                                        width: w,
                                                        height: h,
                                                        codec: CodecFormat::TileLz4,
                                                        chroma: active_chroma,
                                                        keyframe: true,
                                                        tiles,
                                                        bitstream: Vec::new(),
                                                    };
                                                    frame_seq += 1;
                                                    let _ = session.send_message(&msg).await;
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(error = %e, "RGBA frame capture failed")
                                    }
                                }
                            }
                        }
                        Ok(
                            ev @ (SessionMessage::PointerMove { .. }
                            | SessionMessage::PointerButton { .. }
                            | SessionMessage::PointerWheel { .. }
                            | SessionMessage::KeyEvent { .. }),
                        ) => {
                            if runtime.policy.read().allow_remote_input {
                                if let SessionMessage::KeyEvent {
                                    scancode, pressed, ..
                                } = &ev
                                {
                                    match *scancode {
                                        0x1D | 0xE01D => sas_ctrl_down = *pressed,
                                        0x38 | 0xE038 => sas_alt_down = *pressed,
                                        0x53 | 0xE053
                                            if *pressed && sas_ctrl_down && sas_alt_down =>
                                        {
                                            if let Err(e) = input_sink.send_sas() {
                                                tracing::warn!(error = %e, "SendSAS Ctrl+Alt+Del failed");
                                            }
                                            continue;
                                        }
                                        _ => {}
                                    }
                                }
                                if let Err(e) = input_sink.dispatch(&ev) {
                                    tracing::warn!(error = %e, "Input dispatch failed");
                                }
                            }
                        }
                        Ok(SessionMessage::TunnelOpen {
                            channel_id,
                            remote_port,
                        }) => {
                            if !runtime.policy.read().allow_remote_input {
                                let _ = session
                                    .send_message(&SessionMessage::TunnelClose { channel_id })
                                    .await;
                                continue;
                            }
                            tracing::info!(
                                channel_id,
                                remote_port,
                                "Opening multiplexed localhost P2P TCP tunnel"
                            );
                            spawn_host_mux_tunnel(
                                channel_id,
                                "127.0.0.1".to_owned(),
                                remote_port,
                                INITIAL_CHANNEL_CREDITS,
                                Arc::clone(&mux),
                                &mut tunnel_writers,
                                session_out_tx.clone(),
                                false,
                            );
                        }
                        Ok(SessionMessage::TunnelOpenHost {
                            channel_id,
                            target_host,
                            target_port,
                            initial_credits,
                        }) => {
                            if !runtime.policy.read().allow_remote_input {
                                let _ = session
                                    .send_message(&SessionMessage::TunnelOpenAck {
                                        channel_id,
                                        accepted: false,
                                        error: Some(
                                            "Remote port forwarding disabled by host policy"
                                                .to_owned(),
                                        ),
                                    })
                                    .await;
                                continue;
                            }
                            tracing::info!(
                                channel_id,
                                target_host = %target_host,
                                target_port,
                                "Opening multiplexed host/LAN P2P TCP tunnel"
                            );
                            spawn_host_mux_tunnel(
                                channel_id,
                                target_host,
                                target_port,
                                initial_credits.max(65_536),
                                Arc::clone(&mux),
                                &mut tunnel_writers,
                                session_out_tx.clone(),
                                true,
                            );
                        }
                        Ok(SessionMessage::TunnelData {
                            channel_id,
                            payload,
                            ..
                        }) => {
                            if let Some(tx) = tunnel_writers.get(&channel_id)
                                && tx.send(payload).is_err()
                            {
                                tunnel_writers.remove(&channel_id);
                            }
                        }
                        Ok(SessionMessage::TunnelAck {
                            channel_id,
                            ack_seq,
                        }) => {
                            let _ = mux.apply_window_update(channel_id, ack_seq.max(65_536));
                        }
                        Ok(SessionMessage::TunnelClose { channel_id }) => {
                            mux.close_channel(channel_id);
                            tunnel_writers.remove(&channel_id);
                        }
                        Ok(SessionMessage::PtyOpen {
                            terminal_id,
                            cols,
                            rows,
                            shell,
                        }) => {
                            if !runtime.policy.read().allow_remote_input {
                                let _ = session
                                    .send_message(&SessionMessage::PtyOpened {
                                        terminal_id,
                                        shell: String::new(),
                                        error: Some(
                                            "Remote terminal disabled by host policy".to_owned(),
                                        ),
                                    })
                                    .await;
                                continue;
                            }
                            let custom = shell
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(|prog| (prog, &[][..]));
                            match runtime.pty_manager.open_or_attach_shell(
                                Some(&terminal_id),
                                cols,
                                rows,
                                custom,
                            ) {
                                Ok((actual_id, shell_name, _reattached)) => {
                                    let _ = session
                                        .send_message(&SessionMessage::PtyOpened {
                                            terminal_id: actual_id.clone(),
                                            shell: shell_name,
                                            error: None,
                                        })
                                        .await;
                                    if let Ok((initial_bytes, next_cursor)) =
                                        runtime.pty_manager.read_output(&actual_id, 0)
                                        && !initial_bytes.is_empty()
                                    {
                                        let active = runtime.pty_manager.is_active(&actual_id);
                                        let _ = session
                                            .send_message(&SessionMessage::PtyOutput {
                                                terminal_id: actual_id,
                                                data: initial_bytes,
                                                next_cursor,
                                                active,
                                            })
                                            .await;
                                    }
                                }
                                Err(err) => {
                                    let _ = session
                                        .send_message(&SessionMessage::PtyOpened {
                                            terminal_id,
                                            shell: String::new(),
                                            error: Some(err.to_string()),
                                        })
                                        .await;
                                }
                            }
                        }
                        Ok(SessionMessage::PtyInput { terminal_id, data }) => {
                            if runtime.policy.read().allow_remote_input {
                                let _ = runtime.pty_manager.write_input(&terminal_id, &data);
                            }
                        }
                        Ok(SessionMessage::PtyRead {
                            terminal_id,
                            cursor,
                        }) => match runtime.pty_manager.read_output(&terminal_id, cursor) {
                            Ok((data, next_cursor)) => {
                                let active = runtime.pty_manager.is_active(&terminal_id);
                                let _ = session
                                    .send_message(&SessionMessage::PtyOutput {
                                        terminal_id,
                                        data,
                                        next_cursor,
                                        active,
                                    })
                                    .await;
                            }
                            Err(_) => {
                                let _ = session
                                    .send_message(&SessionMessage::PtyOutput {
                                        terminal_id,
                                        data: Vec::new(),
                                        next_cursor: cursor,
                                        active: false,
                                    })
                                    .await;
                            }
                        },
                        Ok(SessionMessage::PtyResize {
                            terminal_id,
                            cols,
                            rows,
                        }) => {
                            let _ =
                                runtime
                                    .pty_manager
                                    .resize_with_redraw(&terminal_id, cols, rows);
                        }
                        Ok(SessionMessage::PtyClose { terminal_id }) => {
                            runtime.pty_manager.close_session(&terminal_id);
                        }
                        Ok(SessionMessage::BulkPlaneBind {
                            bulk_token,
                            client_bulk_addr,
                        }) => {
                            if bulk_token == session.bulk_channel_token
                                && let Some(lane) = &bulk_lane
                                && let Ok(local_bulk) = lane.local_addr()
                            {
                                if let Some(caddr) = client_bulk_addr {
                                    lane.set_peer_addr(caddr);
                                }
                                let advertised_ip = match session.path {
                                    P2pTransportPath::DirectUdp(peer)
                                        if peer.ip().is_loopback() =>
                                    {
                                        peer.ip()
                                    }
                                    _ => obs_addr.ip(),
                                };
                                let host_bulk_addr =
                                    SocketAddr::new(advertised_ip, local_bulk.port());
                                let _ = session
                                    .send_message(&SessionMessage::BulkPlaneReady {
                                        bulk_token,
                                        host_bulk_addr,
                                    })
                                    .await;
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
                                    "ACK from host {device_id} (live_capture={is_real_capture}, {cap_w}x{cap_h}, from {sender}): {text}"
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
                            target_bitrate_kbps,
                        }) => {
                            if active_codec != CodecFormat::TileLz4 && target_bitrate_kbps > 0 {
                                video_encoder.reconfigure(active_codec, target_bitrate_kbps);
                            }
                            let ack = SessionMessage::FrameTimingAck {
                                probe_id,
                                sent_at_us,
                                host_to_client_oneway_us: 1000,
                            };
                            let _ = session.send_message(&ack).await;
                        }
                        Ok(SessionMessage::ClipboardText { text }) => {
                            if runtime.policy.read().allow_clipboard_sync {
                                last_host_clipboard = Some(text.clone());
                                if let Err(err) = set_system_clipboard_text(&text) {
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
                                    tracing::debug!(
                                        error = %err,
                                        bytes = text.len(),
                                        "Clipboard sync fallback invoked"
                                    );
                                } else {
                                    tracing::debug!(
                                        bytes = text.len(),
                                        "Synced remote clipboard to OS clipboard"
                                    );
                                }
                            }
                        }
                        Ok(SessionMessage::PrivacyModeToggle { enable }) => {
                            // Anti-silent control compliance guard (doc/07 §3.2.1):
                            // temporary one-time verification code sessions cannot black out host screen.
                            if enable && auth_method == "access_code" {
                                let _ = session
                                    .send_message(&SessionMessage::PrivacyModeStatus {
                                        enabled: false,
                                        backend: privacy.backend_name().to_owned(),
                                        detail: Some(
                                            "Anti-silent control policy: privacy curtain requires same-account trust or unattended permanent password"
                                                .to_owned(),
                                        ),
                                    })
                                    .await;
                                continue;
                            }
                            let now_ms = now_epoch_ms();
                            let res = if enable {
                                privacy.activate(privacy_session_tag, now_ms)
                            } else {
                                privacy.deactivate(privacy_session_tag)
                            };
                            let (actual_enabled, detail) = match res {
                                Ok(_) => {
                                    if let Some(c) = runtime
                                        .controllers
                                        .write()
                                        .iter_mut()
                                        .find(|c| c.session_id == session_id_str)
                                    {
                                        c.privacy_active = enable;
                                    }
                                    (enable, None)
                                }
                                Err(err) => (false, Some(err.to_string())),
                            };
                            let _ = session
                                .send_message(&SessionMessage::PrivacyModeStatus {
                                    enabled: actual_enabled,
                                    backend: privacy.backend_name().to_owned(),
                                    detail,
                                })
                                .await;
                        }
                        Ok(SessionMessage::FileTransferOffer {
                            transfer_id,
                            relative_path,
                            total_bytes,
                            chunk_size,
                            total_chunks,
                            mtime_unix,
                            file_blake3_hex,
                            compressed,
                        }) => {
                            if !runtime.policy.read().allow_file_transfer {
                                send_file_plane_message(
                                    &mut session,
                                    bulk_lane.as_ref(),
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(
                                            "File transfer disabled by host policy".into(),
                                        ),
                                    },
                                )
                                .await;
                                continue;
                            }
                            let manifest = FileTransferManifest {
                                transfer_id: transfer_id.clone(),
                                relative_path: relative_path.clone(),
                                total_bytes,
                                chunk_size,
                                total_chunks,
                                mtime_unix,
                                file_blake3_hex,
                                compressed,
                            };
                            match ResumableReceiver::open(&recv_dir, manifest) {
                                Ok(rx) => {
                                    active_receivers.insert(transfer_id.clone(), rx);
                                    let mut transfers = runtime.transfers.write();
                                    transfers.insert(
                                        0,
                                        DaemonTransferInfo {
                                            transfer_id,
                                            session_id: session_id_str.clone(),
                                            peer_device_id: session.peer_device_id.clone(),
                                            direction: "upload".to_owned(),
                                            file_name: relative_path.clone(),
                                            source_path: "remote".to_owned(),
                                            target_path: recv_dir
                                                .join(&relative_path)
                                                .display()
                                                .to_string(),
                                            bytes_total: total_bytes,
                                            bytes_transferred: 0,
                                            status: "in_progress".to_owned(),
                                            started_at_ms: now_epoch_ms(),
                                        },
                                    );
                                    transfers.truncate(64);
                                }
                                Err(err) => {
                                    send_file_plane_message(
                                        &mut session,
                                        bulk_lane.as_ref(),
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
                        Ok(SessionMessage::FileTransferChunk {
                            transfer_id,
                            chunk_index,
                            uncompressed_len,
                            chunk_blake3,
                            compressed,
                            payload,
                        }) => {
                            if let Some(rx) = active_receivers.get_mut(&transfer_id) {
                                let wire = TransferChunkWire {
                                    chunk_index,
                                    uncompressed_len,
                                    chunk_blake3,
                                    compressed,
                                    payload,
                                };
                                match rx.write_chunk(&wire) {
                                    Ok(()) => {
                                        if let Some(t) = runtime
                                            .transfers
                                            .write()
                                            .iter_mut()
                                            .find(|t| t.transfer_id == transfer_id)
                                        {
                                            t.bytes_transferred = t
                                                .bytes_transferred
                                                .saturating_add(u64::from(uncompressed_len))
                                                .min(t.bytes_total);
                                        }
                                    }
                                    Err(err) => {
                                        tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed writing incoming file chunk");
                                    }
                                }
                            }
                        }
                        Ok(SessionMessage::FileTransferComplete { transfer_id, .. }) => {
                            if let Some(rx) = active_receivers.remove(&transfer_id) {
                                let (ok, msg) = match rx.finalize() {
                                    Ok(final_path) => {
                                        (true, Some(final_path.display().to_string()))
                                    }
                                    Err(err) => (false, Some(err.to_string())),
                                };
                                if let Some(t) = runtime
                                    .transfers
                                    .write()
                                    .iter_mut()
                                    .find(|t| t.transfer_id == transfer_id)
                                {
                                    t.status = if ok { "completed" } else { "failed" }.to_owned();
                                    if ok {
                                        t.bytes_transferred = t.bytes_total;
                                    }
                                }
                                send_file_plane_message(
                                    &mut session,
                                    bulk_lane.as_ref(),
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: ok,
                                        message: msg,
                                    },
                                )
                                .await;
                            }
                        }
                        Ok(SessionMessage::FileDownloadRequest {
                            request_id,
                            remote_path,
                        }) => {
                            let transfer_id = format!("dl-{request_id}");
                            if !runtime.policy.read().allow_file_transfer {
                                send_file_plane_message(
                                    &mut session,
                                    bulk_lane.as_ref(),
                                    &SessionMessage::FileTransferComplete {
                                        transfer_id,
                                        success: false,
                                        message: Some(
                                            "File transfer disabled by host policy".into(),
                                        ),
                                    },
                                )
                                .await;
                                continue;
                            }
                            let path = std::path::Path::new(&remote_path);
                            let file_name = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("download.bin")
                                .to_owned();
                            match std::fs::read(path) {
                                Ok(bytes) => {
                                    let mtime_unix = std::fs::metadata(path)
                                        .and_then(|m| m.modified())
                                        .ok()
                                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                        .map_or(0, |d| d.as_secs() as i64);
                                    match build_chunks_for_bytes(
                                        &transfer_id,
                                        &file_name,
                                        &bytes,
                                        mtime_unix,
                                        24 * 1024,
                                    ) {
                                        Ok((manifest, chunks)) => {
                                            send_file_plane_message(
                                                &mut session,
                                                bulk_lane.as_ref(),
                                                &SessionMessage::FileTransferOffer {
                                                    transfer_id: manifest.transfer_id.clone(),
                                                    relative_path: manifest.relative_path.clone(),
                                                    total_bytes: manifest.total_bytes,
                                                    chunk_size: manifest.chunk_size,
                                                    total_chunks: manifest.total_chunks,
                                                    mtime_unix: manifest.mtime_unix,
                                                    file_blake3_hex: manifest.file_blake3_hex,
                                                    compressed: manifest.compressed,
                                                },
                                            )
                                            .await;
                                            for (idx, ch) in chunks.into_iter().enumerate() {
                                                send_file_plane_message(
                                                    &mut session,
                                                    bulk_lane.as_ref(),
                                                    &SessionMessage::FileTransferChunk {
                                                        transfer_id: manifest.transfer_id.clone(),
                                                        chunk_index: ch.chunk_index,
                                                        uncompressed_len: ch.uncompressed_len,
                                                        chunk_blake3: ch.chunk_blake3,
                                                        compressed: ch.compressed,
                                                        payload: ch.payload,
                                                    },
                                                )
                                                .await;
                                                if idx % 4 == 3 {
                                                    let delay_ms =
                                                        if bulk_lane.is_some() { 2 } else { 4 };
                                                    tokio::time::sleep(Duration::from_millis(
                                                        delay_ms,
                                                    ))
                                                    .await;
                                                }
                                            }
                                            send_file_plane_message(
                                                &mut session,
                                                bulk_lane.as_ref(),
                                                &SessionMessage::FileTransferComplete {
                                                    transfer_id: manifest.transfer_id,
                                                    success: true,
                                                    message: Some(format!(
                                                        "Sent {} bytes",
                                                        manifest.total_bytes
                                                    )),
                                                },
                                            )
                                            .await;
                                        }
                                        Err(err) => {
                                            send_file_plane_message(
                                                &mut session,
                                                bulk_lane.as_ref(),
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
                                Err(err) => {
                                    send_file_plane_message(
                                        &mut session,
                                        bulk_lane.as_ref(),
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
                        Ok(SessionMessage::SessionClose) => {
                            tracing::info!(session_id = %session.session_id, "Peer closed E2EE session cleanly");
                            break;
                        }
                        Ok(_) => {
                            let _ = privacy.poll_watchdog(now_epoch_ms());
                        }
                        Err(e) => {
                            tracing::info!(session_id = %session.session_id, reason = %e, "Session ended");
                            break;
                        }
                    }
                    let _ = privacy.heartbeat(privacy_session_tag, now_epoch_ms());
                }
                if resolution_modified {
                    let _ = source.set_target_resolution(0, 0);
                }
                let _ = privacy.deactivate(privacy_session_tag);
                if runtime.policy.read().auto_lock_on_disconnect
                    && let Err(e) = omnidesk_privacy::lock_local_workstation()
                {
                    tracing::warn!(error = %e, "Auto-lock on disconnect failed");
                }
                runtime
                    .controllers
                    .write()
                    .retain(|c| c.session_id != session_id_str);
                if let Some(tok_arc) = &shared_console_token
                    && let Ok(c) = ConsoleNetClient::new(&cli.console_url)
                {
                    let tok = tok_arc.read().clone();
                    let peer_id = session.peer_device_id.clone();
                    let transport_str = match &session.path {
                        P2pTransportPath::DirectUdp(_) => "direct_udp",
                        P2pTransportPath::BlindRelay { .. } => "blind_relay",
                    };
                    let _ = c
                        .report_session_event(
                            &tok,
                            &device_id,
                            "session.ended",
                            Some(transport_str),
                            &format!("Controller {peer_id} disconnected from host {device_id}"),
                        )
                        .await;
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
    let resolved = resolve_console_node(cli, &format!("omnidesk-ctrl-{my_id}")).await?;
    let node = resolved.node;
    let group_hash = resolved.group_hash;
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
            .as_chunks::<4>()
            .0
            .iter()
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
            for px in rgba.as_chunks::<4>().0 {
                ppm.push(px[0]);
                ppm.push(px[1]);
                ppm.push(px[2]);
            }
            std::fs::write(ppm_path, &ppm).map_err(|e| e.to_string())?;
            println!(
                "[CTRL] Saved remote XFCE screenshot to {}",
                ppm_path.display()
            );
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
    let resolved = resolve_console_node(cli, &format!("omnidesk-rdp-{my_id}")).await?;
    let node = resolved.node;
    let group_hash = resolved.group_hash;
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

    if cli.install_service {
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "omnidesk-service".to_owned());
        #[cfg(target_os = "windows")]
        {
            let bin_arg = format!("binPath= \"\\\"{exe}\\\" --host\"");
            let status = std::process::Command::new("sc.exe")
                .args([
                    "create",
                    "OmniDeskService",
                    &bin_arg,
                    "start=",
                    "auto",
                    "DisplayName=",
                    "OmniDesk Unattended Remote Service",
                ])
                .status();
            println!("Windows SCM install result: {status:?}");
        }
        #[cfg(target_os = "linux")]
        {
            let unit = generate_systemd_unit(&exe);
            let _ = std::fs::write("/etc/systemd/system/omnidesk.service", unit);
            let _ = std::process::Command::new("systemctl")
                .args(["daemon-reload"])
                .status();
            let status = std::process::Command::new("systemctl")
                .args(["enable", "--now", "omnidesk.service"])
                .status();
            println!("systemd install result: {status:?}");
        }
        #[cfg(target_os = "macos")]
        {
            let plist = generate_macos_launch_daemon(&exe);
            let path = "/Library/LaunchDaemons/io.omnidesk.service.plist";
            let _ = std::fs::write(path, plist);
            let status = std::process::Command::new("launchctl")
                .args(["load", "-w", path])
                .status();
            println!("launchd install result: {status:?}");
        }
        return;
    }

    if cli.uninstall_service {
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("sc.exe")
                .args(["stop", "OmniDeskService"])
                .status();
            let status = std::process::Command::new("sc.exe")
                .args(["delete", "OmniDeskService"])
                .status();
            println!("Windows SCM uninstall result: {status:?}");
        }
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("systemctl")
                .args(["disable", "--now", "omnidesk.service"])
                .status();
            let _ = std::fs::remove_file("/etc/systemd/system/omnidesk.service");
            println!("Removed /etc/systemd/system/omnidesk.service");
        }
        #[cfg(target_os = "macos")]
        {
            let path = "/Library/LaunchDaemons/io.omnidesk.service.plist";
            let _ = std::process::Command::new("launchctl")
                .args(["unload", "-w", path])
                .status();
            let _ = std::fs::remove_file(path);
            println!("Removed {path}");
        }
        return;
    }

    if cli.pair {
        if let Err(e) = run_pair(&cli).await {
            eprintln!("Device pairing failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    if cli.host || cli.session_agent {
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

    if let Some(target) = cli.connect.as_deref()
        && let Err(e) = run_connect(&cli, target).await
    {
        eprintln!("Connect failed: {e}");
        std::process::exit(1);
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
