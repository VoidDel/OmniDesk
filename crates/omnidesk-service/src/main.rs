//! Privileged OS service daemon & unattended P2P host/controller binary for OmniDesk.

use clap::Parser;
use omnidesk_fs::list_local_directory;
use omnidesk_net::{
    ConsoleNetClient, DEFAULT_CONSOLE_URL, P2pTransportPath, accept_incoming_p2p_session,
    connect_to_remote_host, load_or_generate_device_identity, register_with_signal_server,
};
use omnidesk_proto::{RemoteDirEntryWire, SessionMessage};
use omnidesk_service::{
    ServiceSupervisor, generate_macos_launch_agent, generate_macos_launch_daemon,
    generate_systemd_unit,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-service",
    about = "OmniDesk privileged background daemon & P2P remote host"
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

    /// Run as an unattended P2P Host (fetches SignedNetMap from Console, registers with Server, accepts E2EE UDP sessions).
    #[arg(long)]
    host: bool,

    /// Connect as a P2P Controller to a remote 9-digit Device ID and verify E2EE remote directory + chat.
    #[arg(long)]
    connect: Option<String>,

    /// Built-in Console control-plane URL (servers are discovered dynamically via SignedNetMap).
    #[arg(long, env = "OMNIDESK_CONSOLE_URL", default_value = DEFAULT_CONSOLE_URL)]
    console_url: String,

    /// Console account username/email (used to fetch account SignedNetMap).
    #[arg(long, env = "OMNIDESK_USERNAME")]
    username: Option<String>,

    /// Console account password.
    #[arg(long, env = "OMNIDESK_PASSWORD")]
    password: Option<String>,

    /// Persistent data directory for storing the Ed25519 device identity keypair.
    #[arg(long, env = "OMNIDESK_DATA_DIR", default_value = "./omnidesk-data")]
    data_dir: PathBuf,

    /// Optional remote directory path to list when running `--connect`.
    #[arg(long)]
    list_dir: Option<String>,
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

async fn run_host(cli: &Cli) -> Result<(), String> {
    let (sk, _vk, device_id) = load_or_generate_device_identity(&cli.data_dir)?;
    let (node, group_hash) = resolve_console_node(cli, &format!("omnidesk-host-{device_id}")).await?;
    tracing::info!(
        device_id = %device_id,
        console = %cli.console_url,
        signal_node = %node.node_id,
        signal_addr = %node.addr,
        "Resolved signal node from Console SignedNetMap"
    );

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
            "Host registered and ready for incoming P2P sessions"
        );
        println!("OMNIDESK_HOST_READY device_id={device_id} public_addr={obs_addr} server={}", node.addr);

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
                tracing::info!(
                    session_id = %session.session_id,
                    peer = %session.peer_device_id,
                    path = ?session.path,
                    handshake_rtt_ms = session.handshake_rtt_ms,
                    "Established E2EE P2P remote session"
                );
                loop {
                    match session.recv_message(Duration::from_secs(60)).await {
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
                        Ok(SessionMessage::ChatMessage { sender, text, sent_at_ms }) => {
                            let reply = SessionMessage::ChatMessage {
                                sender: device_id.clone(),
                                text: format!("ACK from host {device_id} (received from {sender}): {text}"),
                                sent_at_ms,
                            };
                            if let Err(e) = session.send_message(&reply).await {
                                tracing::warn!(error = %e, "Failed to send ChatMessage reply");
                                break;
                            }
                        }
                        Ok(SessionMessage::FrameTimingProbe { probe_id, sent_at_us, .. }) => {
                            let ack = SessionMessage::FrameTimingAck {
                                probe_id,
                                sent_at_us,
                                host_to_client_oneway_us: 1000,
                            };
                            let _ = session.send_message(&ack).await;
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
    let path_label = match &session.path {
        P2pTransportPath::DirectUdp(addr) => format!("DIRECT_P2P_UDP({addr})"),
        P2pTransportPath::BlindRelay { relay_addr, .. } => format!("E2EE_BLIND_RELAY({relay_addr})"),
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

    // 2. Real Remote Directory Listing over E2EE UDP
    let dir_target = cli.list_dir.clone().unwrap_or_else(|| "/home/debian".into());
    let t1 = Instant::now();
    session
        .send_message(&SessionMessage::DirectoryListRequest {
            request_id: 1,
            path: Some(dir_target.clone()),
        })
        .await?;
    let dir_reply = session.recv_message(Duration::from_secs(5)).await?;
    if let SessionMessage::DirectoryListResponse {
        current_path,
        entries,
        error,
        ..
    } = dir_reply
    {
        println!(
            "[CTRL] Encrypted Remote Dir `{current_path}` RTT={}ms -> {} entries (err={error:?}): {:?}",
            t1.elapsed().as_millis(),
            entries.len(),
            entries.iter().take(8).map(|e| &e.name).collect::<Vec<_>>()
        );
    }

    let _ = session.send_message(&SessionMessage::SessionClose).await;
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
