//! Privileged OS service daemon for OmniDesk unattended access.

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-service",
    about = "OmniDesk privileged background daemon"
)]
struct Cli {
    /// Print service status JSON and exit.
    #[arg(long)]
    status: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    if cli.status {
        println!(r#"{{"service":"omnidesk-service","ready":true}}"#);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_status_flag() {
        let cli = Cli::parse_from(["omnidesk-service", "--status"]);
        assert!(cli.status);
    }
}
