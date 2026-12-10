//! The session agent: the remote-control host, running as SYSTEM on the user's desktop.

use super::{process, service, service_data_dir, shell};
use std::io::{Read as _, Write as _};
use std::time::Duration;
use tokio::sync::watch;

pub fn run() -> Result<(), String> {
    if !process::is_system() {
        return Err("only the OmniDesk service starts the agent".to_owned());
    }
    let data_dir = service_data_dir()?;
    crate::logging::init(&data_dir.join("logs"), "agent");
    tracing::info!(
        session = process::current_session(),
        "Session agent running"
    );

    omnidesk_net::enable_high_resolution_timer();
    process::become_agent();
    omnidesk_fs::set_access_scope(process::enter_user);
    omnidesk_ssh::pty_service::set_shell_spawner(shell::spawn_as_user);
    omnidesk_input::set_sas_handler(|| {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{}", service::SAS_REQUEST)
            .and_then(|()| out.flush())
            .map_err(|e| format!("the service does not answer: {e}"))
    });

    // The service closes our input to stop us. If the service dies, Windows closes it.
    let (stop_tx, stop_rx) = watch::channel(false);
    std::thread::spawn(move || {
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        let _ = stop_tx.send(true);
    });

    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let mut stop = stop_rx.clone();
        let stopped = async {
            let _ = stop.wait_for(|stop| *stop).await;
            // Connected controllers are told in the meantime.
            tokio::time::sleep(Duration::from_millis(1500)).await;
        };
        tokio::select! {
            () = crate::agent_host::run(data_dir, stop_rx.clone()) => {}
            () = stopped => {}
        }
    });
    tracing::info!("Session agent stopped");
    // Capture threads may still be busy; they need no further cleanup.
    std::process::exit(0);
}
