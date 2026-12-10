//! Privileged OS service daemon & unattended P2P host/controller/RDP-tunnel binary for OmniDesk.

use clap::Parser;
use omnidesk_media::TileDeltaDecoder;
use omnidesk_net::{
    ConsoleNetClient, DEFAULT_CONSOLE_URL, P2pTransportPath, authenticate_client_session,
    connect_to_remote_host_across_nodes, load_or_generate_device_identity,
};
use omnidesk_proto::{ConnectionMode, SessionMessage};
use omnidesk_service::host_runtime::{
    HostDaemonConfig, bridge_tcp_over_session, now_unix, resolve_console_node, run_host_daemon,
};
use omnidesk_service::{
    ServiceSupervisor, generate_macos_launch_agent, generate_macos_launch_daemon,
    generate_systemd_unit,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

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

impl Cli {
    fn to_host_config(&self) -> HostDaemonConfig {
        HostDaemonConfig {
            console_url: self.console_url.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            access_token: None,
            shared_access_token: None,
            group_hash: None,
            access_password: self.access_password.clone(),
            allow_control: self.allow_control,
            allow_same_account_direct: self.allow_same_account_direct,
            auto_lock_on_disconnect: self.auto_lock_on_disconnect,
            data_dir: self.data_dir.clone(),
        }
    }
}

/// Name of the inbound Windows Firewall rule for the service's LAN traffic.
#[cfg(target_os = "windows")]
const LAN_FIREWALL_RULE: &str = "OmniDesk Service LAN";

/// Adds (or removes) the inbound UDP rule that lets LAN discovery beacons and LAN-direct
/// connections reach the service, limited to the local subnet. Needs an elevated shell, which
/// `--install-service` already requires.
#[cfg(target_os = "windows")]
fn set_lan_firewall_rule(exe: &str, add: bool) {
    use std::os::windows::process::CommandExt as _;
    // netsh wants `key="value with spaces"`; `raw_arg` keeps those quotes as written.
    let name = format!("name=\"{LAN_FIREWALL_RULE}\"");
    let _ = std::process::Command::new("netsh")
        .args(["advfirewall", "firewall", "delete", "rule"])
        .raw_arg(&name)
        .output();
    if !add {
        return;
    }
    let status = std::process::Command::new("netsh")
        .args(["advfirewall", "firewall", "add", "rule"])
        .raw_arg(&name)
        .args([
            "dir=in",
            "action=allow",
            "protocol=UDP",
            "remoteip=localsubnet",
            "profile=any",
        ])
        .raw_arg(format!("program=\"{exe}\""))
        .arg("enable=yes")
        .status();
    println!("Windows Firewall LAN rule result: {status:?}");
}

async fn run_pair(cli: &Cli) -> Result<(), String> {
    let (sk, vk, device_id) = load_or_generate_device_identity(&cli.data_dir)?;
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
            &omnidesk_crypto::sign_device_token(&sk, now_unix()),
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

async fn run_connect(cli: &Cli, target_device_id: &str) -> Result<(), String> {
    let (sk, _vk, my_id) = load_or_generate_device_identity(&cli.data_dir)?;
    let resolved =
        resolve_console_node(&cli.to_host_config(), &format!("omnidesk-ctrl-{my_id}")).await?;
    let node = resolved.node;
    let group_hash = resolved.group_hash;
    println!(
        "[CTRL] Console {} -> SignedNetMap node {} ({})",
        cli.console_url, node.node_id, node.addr
    );

    let (mut session, used_node) = connect_to_remote_host_across_nodes(
        &resolved.candidate_nodes,
        &sk,
        target_device_id,
        group_hash,
        ConnectionMode::Auto,
    )
    .await?;
    if used_node.node_id != node.node_id {
        println!(
            "[CTRL] Failover routed session via signal node {} ({})",
            used_node.node_id, used_node.addr
        );
    }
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
    let resolved =
        resolve_console_node(&cli.to_host_config(), &format!("omnidesk-rdp-{my_id}")).await?;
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
        let (mut session, _) = connect_to_remote_host_across_nodes(
            &resolved.candidate_nodes,
            &sk,
            target_device_id,
            group_hash,
            ConnectionMode::Auto,
        )
        .await?;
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
    omnidesk_net::enable_high_resolution_timer();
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
            set_lan_firewall_rule(&exe, true);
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
            set_lan_firewall_rule("", false);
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
        if let Err(e) = run_host_daemon(&cli.to_host_config()).await {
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
