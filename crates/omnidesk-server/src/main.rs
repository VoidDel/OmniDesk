use clap::Parser;
use omnidesk_proto::{NodeLifecycle, NodeTelemetry, SignalNodeInfo};
use omnidesk_server::{
    DEFAULT_HTTP_WS_PORT, DEFAULT_SIGNAL_PORT, DEFAULT_STUN_ALT_PORT, ServerClusterState,
    build_http_router, run_udp_loop,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-server",
    about = "OmniDesk signaling, dual-port STUN, and NetMap server"
)]
struct Cli {
    #[arg(long, default_value = "sig-node-01")]
    node_id: String,
    #[arg(long, default_value = "default")]
    region: String,
    #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_SIGNAL_PORT)))]
    listen: SocketAddr,
    #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_STUN_ALT_PORT)))]
    stun_alt: SocketAddr,
    #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_HTTP_WS_PORT)))]
    http_ws: SocketAddr,
    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    if cli.check {
        println!(
            "omnidesk-server configuration valid (udp={}, stun_alt={}, http_ws={})",
            cli.listen, cli.stun_alt, cli.http_ws
        );
        return Ok(());
    }

    let state = ServerClusterState::new(&cli.node_id, vec![]);
    state.upsert_node(SignalNodeInfo {
        node_id: cli.node_id.clone(),
        region_id: cli.region.clone(),
        host_domain: "localhost".to_owned(),
        ipv4_addrs: vec![cli.listen],
        ipv6_addrs: vec![],
        stun_alt_port: cli.stun_alt.port(),
        ws_port: cli.http_ws.port(),
        node_pubkey: state.root_vk.to_bytes(),
        status: NodeLifecycle::Online,
        weight: 100,
        telemetry: NodeTelemetry::default(),
    });

    let primary_udp = Arc::new(UdpSocket::bind(cli.listen).await?);
    let alt_udp = Arc::new(UdpSocket::bind(cli.stun_alt).await?);
    let tcp_listener = TcpListener::bind(cli.http_ws).await?;

    tracing::info!(
        "omnidesk-server {} listening on UDP {}, alt STUN {}, HTTP/WS {}",
        cli.node_id,
        cli.listen,
        cli.stun_alt,
        cli.http_ws
    );

    let s1 = Arc::clone(&state);
    tokio::spawn(async move {
        run_udp_loop(s1, primary_udp).await;
    });
    let s2 = Arc::clone(&state);
    tokio::spawn(async move {
        run_udp_loop(s2, alt_udp).await;
    });

    axum::serve(tcp_listener, build_http_router(state)).await?;
    Ok(())
}
