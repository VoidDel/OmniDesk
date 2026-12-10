//! The session agent: the remote-control host, running as SYSTEM on the user's desktop.

use super::{process, service, service_data_dir, shell};
use crate::host_runtime::{
    AgentHooks, HOST_ACCOUNT_FILE, HostDaemonConfig, run_host_daemon_with_reload,
};
use omnidesk_net::secret_store::read_secret;
use omnidesk_net::{HostAccount, WINDOWS_AGENT_PIPE};
use parking_lot::RwLock;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
            () = host(data_dir, stop_rx.clone()) => {}
            () = stopped => {}
        }
    });
    tracing::info!("Session agent stopped");
    // Capture threads may still be busy; they need no further cleanup.
    std::process::exit(0);
}

async fn host(data_dir: PathBuf, shutdown: watch::Receiver<bool>) {
    let (reload, mut changes) = watch::channel(0u64);
    loop {
        changes.borrow_and_update();
        let account = load_account(&data_dir);
        let group_hash = account
            .group_hash_hex
            .as_deref()
            .and_then(|text| hex::decode(text).ok())
            .and_then(|raw| raw.try_into().ok());
        let cfg = HostDaemonConfig {
            console_url: account.console_url.clone(),
            username: None,
            password: None,
            access_token: None,
            shared_access_token: None,
            group_hash,
            access_password: None,
            allow_control: true,
            allow_same_account_direct: true,
            auto_lock_on_disconnect: false,
            data_dir: data_dir.clone(),
            agent: Some(AgentHooks {
                pipe: WINDOWS_AGENT_PIPE.to_owned(),
                account: Arc::new(RwLock::new(account)),
                reload: reload.clone(),
                shutdown: shutdown.clone(),
            }),
        };
        let pause = match run_host_daemon_with_reload(&cfg, changes.clone()).await {
            Ok(()) => Duration::from_millis(200),
            Err(e) => {
                tracing::warn!(error = %e, "Host runtime ended; restarting");
                Duration::from_secs(5)
            }
        };
        tokio::time::sleep(pause).await;
    }
}

fn load_account(data_dir: &Path) -> HostAccount {
    match read_secret(&data_dir.join(HOST_ACCOUNT_FILE)) {
        Ok(Some(raw)) => serde_json::from_slice(&raw).unwrap_or_else(|e| {
            tracing::error!(error = %e, "The stored account is damaged");
            HostAccount::default()
        }),
        Ok(None) => HostAccount::default(),
        Err(e) => {
            tracing::error!(error = %e, "The stored account cannot be read");
            HostAccount::default()
        }
    }
}
