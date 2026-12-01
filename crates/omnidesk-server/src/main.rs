use clap::Parser;
use omnidesk_server::DEFAULT_SIGNAL_PORT;
use std::net::SocketAddr;

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-server",
    about = "OmniDesk signaling, STUN, and NetMap server"
)]
struct Cli {
    #[arg(long, default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_SIGNAL_PORT)))]
    listen: SocketAddr,
    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    if cli.check {
        println!("omnidesk-server configuration valid on {}", cli.listen);
    }
}
