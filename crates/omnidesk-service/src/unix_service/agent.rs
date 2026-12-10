//! The session agent: the remote-control host in the owner's desktop session, or at the login
//! screen.

use super::control::{ARG_HOST_STATE, Owner, current_uid, own_program};
use super::system;
use omnidesk_net::{DaemonIpcRequest, DaemonIpcResponse, HostStateBundle, send_daemon_ipc_request};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::sync::watch;

pub fn run(owner: &Owner) -> Result<(), String> {
    let uid = current_uid();
    let at_login_screen = uid == 0;
    let data_dir = if at_login_screen {
        crate::logging::init(Path::new(system::LOG_DIR), "agent");
        prepare_login_screen(owner)?
    } else if uid == owner.user.uid {
        crate::logging::init(&owner.data_dir.join("logs"), "agent");
        owner.data_dir.clone()
    } else {
        // launchd starts the agent for everybody who logs in.
        return Ok(());
    };
    tracing::info!(at_login_screen, "Session agent running");

    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let (stop, stopping) = watch::channel(false);
        tokio::spawn(async move {
            wait_for_stop().await;
            let _ = stop.send(true);
        });
        if !at_login_screen {
            wait_for_embedded_host().await;
        }
        while !*stopping.borrow() {
            host_while_on_screen(&data_dir, stopping.clone()).await;
        }
    });
    tracing::info!("Session agent stopped");
    // Capture threads may still be busy; they need no further cleanup.
    std::process::exit(0);
}

/// Runs the host until its desktop leaves the screen (fast user switching) or the agent stops.
async fn host_while_on_screen(data_dir: &Path, mut stopping: watch::Receiver<bool>) {
    while !system::session_on_screen() {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = stopping.wait_for(|stop| *stop) => return,
        }
    }
    let (shutdown, ending) = watch::channel(false);
    let off_screen = async {
        while system::session_on_screen() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let ended = async {
        tokio::select! {
            _ = stopping.wait_for(|stop| *stop) => {}
            () = off_screen => {}
        }
        let _ = shutdown.send(true);
        // Connected controllers are told in the meantime.
        tokio::time::sleep(Duration::from_millis(1500)).await;
    };
    tokio::select! {
        () = crate::agent_host::run(data_dir.to_owned(), ending) => {}
        () = ended => {}
    }
}

async fn wait_for_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            terminate.recv().await;
        }
        Err(e) => {
            tracing::warn!(error = %e, "The agent will end without telling its controllers");
            std::future::pending::<()>().await;
        }
    }
}

/// Right after the service was turned on, the host inside the desktop app still has to notice
/// and leave. Two hosts with one identity would push each other off the server.
async fn wait_for_embedded_host() {
    for _ in 0..20 {
        let status = send_daemon_ipc_request(&DaemonIpcRequest::GetStatus).await;
        if !matches!(status, Ok(DaemonIpcResponse::Status { .. })) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Copies the owner's host state to a folder only root can read and takes away what must not be
/// reachable while nobody is logged in.
fn prepare_login_screen(owner: &Owner) -> Result<PathBuf, String> {
    let dir = PathBuf::from(system::LOGIN_STATE_DIR);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let state = read_host_state(owner)?;
    crate::host_state::store(&dir, &crate::host_state::for_login_screen(state))?;
    // SAFETY: the process still has a single thread.
    unsafe {
        std::env::set_var("OMNIDESK_IPC_TOKEN_FILE", dir.join("ipc.token"));
    }
    omnidesk_fs::set_access_scope(|| Err("nobody is logged in".to_owned()));
    omnidesk_ssh::pty_service::set_shell_spawner(|_, _, _| Err("nobody is logged in".to_owned()));
    Ok(dir)
}

/// Reads the owner's files as the owner. Root would follow links the owner could put there.
fn read_host_state(owner: &Owner) -> Result<HostStateBundle, String> {
    let mut command = Command::new(own_program()?);
    command
        .arg(ARG_HOST_STATE)
        .arg(&owner.data_dir)
        .current_dir("/")
        .stdin(Stdio::null());
    owner.user.run_as(&mut command);
    let output = command.output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "the host state of {} cannot be read: {}",
            owner.user.name,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())
}
