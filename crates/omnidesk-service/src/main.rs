//! Privileged OS service daemon binary for OmniDesk unattended access.

use clap::Parser;
use omnidesk_service::{
    ServiceSupervisor, generate_macos_launch_agent, generate_macos_launch_daemon,
    generate_systemd_unit,
};

#[derive(Debug, Parser)]
#[command(
    name = "omnidesk-service",
    about = "OmniDesk privileged background daemon"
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
    }
}
