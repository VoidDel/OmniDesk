//! The desktop app's side of the Windows system service: turning it on and off, binding it to
//! an account, and asking for administrator rights when a change needs them.

use crate::AppState;
use crate::settings::Settings;
use omnidesk_net::{DaemonIpcRequest, DaemonIpcResponse, send_daemon_ipc_request};
use serde::Serialize;
use std::sync::Arc;
use tauri::State;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostServiceStatus {
    /// `unsupported` (no such service on this system), `off`, `stopped` or `running`.
    state: &'static str,
    /// The service is of another version than this app and can be updated.
    outdated: bool,
    /// The account the service works for.
    account: Option<String>,
}

/// What the Console needs to register the service's device in the user's account.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRegistration {
    device_id: String,
    identity_pubkey_hex: String,
    device_proof: String,
}

#[tauri::command]
pub async fn host_service_status() -> HostServiceStatus {
    let mut status = HostServiceStatus {
        state: installed_state(),
        outdated: false,
        account: None,
    };
    if matches!(status.state, "unsupported" | "off") {
        return status;
    }
    if let Ok(DaemonIpcResponse::Status { snapshot }) =
        send_daemon_ipc_request(&DaemonIpcRequest::GetStatus).await
        && let Some(service) = snapshot.service
    {
        status.outdated = service.version != env!("CARGO_PKG_VERSION");
        status.account = service.account;
    }
    status
}

/// Installs or updates the service and starts it. Returns what to register at the Console when
/// the service took over this app's account.
#[tauri::command]
pub async fn enable_host_service(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<DeviceRegistration>, String> {
    enable(&state).await
}

/// Removes the service. The host embedded in this app takes over again.
#[tauri::command]
pub async fn disable_host_service(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    disable(&state).await
}

/// Binds the service to the account signed in here, or unbinds it.
#[tauri::command]
pub async fn bind_host_service(
    state: State<'_, Arc<AppState>>,
    bind: bool,
) -> Result<Option<DeviceRegistration>, String> {
    let mut account = crate::signed_in_host_account(&state);
    if bind && account.group_hash_hex.is_none() {
        return Err("NOT_SIGNED_IN".to_owned());
    }
    if !bind {
        account.account = None;
        account.group_hash_hex = None;
    }
    let response = send_privileged(&DaemonIpcRequest::SetHostAccount { account }).await?;
    Ok(registration(response).filter(|_| bind))
}

fn registration(response: DaemonIpcResponse) -> Option<DeviceRegistration> {
    match response {
        DaemonIpcResponse::HostAccountSet {
            device_id,
            identity_pubkey_hex,
            device_proof,
        } => Some(DeviceRegistration {
            device_id,
            identity_pubkey_hex,
            device_proof,
        }),
        _ => None,
    }
}

/// Sends a request that may need administrator rights; Windows asks the user for them once per
/// run of this app. An answer of `Error` is an error.
pub async fn send_privileged(req: &DaemonIpcRequest) -> Result<DaemonIpcResponse, String> {
    let response = send_daemon_ipc_request(req).await?;
    #[cfg(windows)]
    let response = if matches!(&response, DaemonIpcResponse::Error { message }
        if message == omnidesk_net::IPC_ELEVATION_REQUIRED)
    {
        elevated(omnidesk_service::win_service::ARG_GRANT_ADMIN).await?;
        send_daemon_ipc_request(req).await?
    } else {
        response
    };
    match response {
        DaemonIpcResponse::Error { message } => Err(message),
        response => Ok(response),
    }
}

/// The settings the host enforces. With `before`, only those that differ from it; `None` when
/// there are none.
pub fn policy_update(before: Option<&Settings>, now: &Settings) -> Option<DaemonIpcRequest> {
    let mut changed = false;
    macro_rules! field {
        ($group:ident . $name:ident) => {
            match before {
                Some(before) if before.$group.$name == now.$group.$name => None,
                _ => {
                    changed = true;
                    Some(now.$group.$name.clone())
                }
            }
        };
    }
    let req = DaemonIpcRequest::UpdatePolicy {
        allow_incoming_control: field!(security.allow_incoming_control),
        allow_same_account_direct: field!(security.allow_same_account_direct),
        allow_remote_input: field!(security.allow_remote_input),
        allow_clipboard_sync: field!(security.allow_clipboard_sync),
        allow_file_transfer: field!(security.allow_file_transfer),
        auto_lock_on_disconnect: field!(security.auto_lock_on_disconnect),
        require_2fa: field!(security.require_2fa),
        peer_relay_assist: field!(network.peer_relay_assist),
        max_peer_relay_mbps: field!(network.max_peer_relay_mbps),
        require_manual_consent: None,
        access_code_mode: field!(security.access_code_mode),
        temp_code_rotation: field!(security.temp_code_rotation),
        enable_ipv6: field!(network.enable_ipv6),
        enable_upnp: field!(network.enable_upnp),
    };
    changed.then_some(req)
}

/// Passes changed settings on to the host. Fails only when the user did not allow a protected
/// change; a host that is not running reads the settings when it starts.
pub async fn push_settings(before: &Settings, now: &Settings) -> Result<(), String> {
    // The service has its own settings, shared by all Windows users. Sending only what was
    // changed here keeps this user's other settings out of it.
    let before = service_active().then_some(before);
    let Some(req) = policy_update(before, now) else {
        return Ok(());
    };
    match send_privileged(&req).await {
        Err(e) if before.is_some() => Err(e),
        _ => Ok(()),
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub(super) fn installed_state() -> &'static str {
        "unsupported"
    }

    pub fn service_active() -> bool {
        false
    }

    pub(super) async fn enable(_: &Arc<AppState>) -> Result<Option<DeviceRegistration>, String> {
        Err("SERVICE_UNSUPPORTED".to_owned())
    }

    pub(super) async fn disable(_: &Arc<AppState>) -> Result<(), String> {
        Err("SERVICE_UNSUPPORTED".to_owned())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::desktop_data_dir;
    use omnidesk_net::secret_store::read_secret;
    use omnidesk_net::{
        FixedPassword, HostStateBundle, WINDOWS_AGENT_PIPE, load_or_generate_device_identity,
        send_agent_ipc_request,
    };
    use omnidesk_service::win_service::{
        ARG_INSTALL, ARG_UNINSTALL, InstallState, install_state, run_elevated,
    };
    use std::time::Duration;

    pub(super) fn installed_state() -> &'static str {
        match install_state() {
            InstallState::NotInstalled => "off",
            InstallState::Stopped => "stopped",
            InstallState::Running => "running",
        }
    }

    /// Whether the service is, or is about to be, this computer's host.
    pub fn service_active() -> bool {
        install_state() == InstallState::Running
    }

    /// Runs this program with administrator rights, passing on our process ID.
    pub(super) async fn elevated(role: &'static str) -> Result<(), String> {
        let pid = std::process::id().to_string();
        tokio::task::spawn_blocking(move || run_elevated(&[role, &pid]))
            .await
            .map_err(|e| e.to_string())?
    }

    pub(super) async fn enable(
        state: &Arc<AppState>,
    ) -> Result<Option<DeviceRegistration>, String> {
        elevated(ARG_INSTALL).await?;
        let status = ask_service(&DaemonIpcRequest::GetStatus).await?;
        let set_up = matches!(&status, DaemonIpcResponse::Status { snapshot }
            if snapshot.service.as_ref().is_some_and(|service| service.set_up));
        if set_up {
            return Ok(None);
        }
        let bundle = collect_state(state)?;
        let signed_in = bundle.account.group_hash_hex.is_some();
        let response = ask_service(&DaemonIpcRequest::ImportHostState {
            state: Box::new(bundle),
        })
        .await?;
        // The service owns these now. Left here, an old password would be valid again once the
        // service is removed.
        let dir = desktop_data_dir();
        let _ = FixedPassword::save(&dir, None);
        for file in ["totp_secret.b32", "host_policy.json"] {
            let _ = std::fs::remove_file(dir.join(file));
        }
        Ok(registration(response).filter(|_| signed_in))
    }

    pub(super) async fn disable(state: &Arc<AppState>) -> Result<(), String> {
        elevated(ARG_UNINSTALL).await?;
        // The embedded host starts with defaults; give it the settings the user sees.
        let state = Arc::clone(state);
        tauri::async_runtime::spawn(async move {
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let settings = state.settings.read().clone();
                let Some(req) = policy_update(None, &settings) else {
                    return;
                };
                if matches!(
                    send_daemon_ipc_request(&req).await,
                    Ok(DaemonIpcResponse::PolicyUpdated { .. })
                ) {
                    return;
                }
            }
            tracing::warn!("The embedded host did not take over the settings");
        });
        Ok(())
    }

    /// Asks the service itself, never the embedded host, and waits while it restarts.
    async fn ask_service(req: &DaemonIpcRequest) -> Result<DaemonIpcResponse, String> {
        let mut problem = String::new();
        for _ in 0..40 {
            match send_agent_ipc_request(WINDOWS_AGENT_PIPE, req, false).await {
                Ok(Some(DaemonIpcResponse::Error { message })) => return Err(message),
                Ok(Some(response)) => return Ok(response),
                Ok(None) => "SERVICE_COMMAND_FAILED".clone_into(&mut problem),
                Err(e) => problem = e,
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Err(problem)
    }

    /// Everything the embedded host keeps on disk, so the service continues as the same device.
    fn collect_state(state: &AppState) -> Result<HostStateBundle, String> {
        let dir = desktop_data_dir();
        let (key, _, _) = load_or_generate_device_identity(&dir)?;
        let text = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
        Ok(HostStateBundle {
            identity_seed_hex: key.to_bytes().iter().map(|b| format!("{b:02x}")).collect(),
            access_code: text("access_code"),
            fixed_password: FixedPassword::load(&dir)?,
            totp_secret_b32: read_secret(&dir.join("totp_secret.b32"))
                .map_err(|e| e.to_string())?
                .and_then(|raw| String::from_utf8(raw).ok()),
            policy_json: text("host_policy.json"),
            account: crate::signed_in_host_account(state),
        })
    }
}

#[cfg(windows)]
use platform::elevated;
pub use platform::service_active;
use platform::{disable, enable, installed_state};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_is_told_only_what_changed() {
        let before = Settings::default();
        assert!(policy_update(Some(&before), &before).is_none());

        let mut now = before.clone();
        now.language = "ja-JP".to_owned();
        assert!(policy_update(Some(&before), &now).is_none());

        now.security.allow_file_transfer = !before.security.allow_file_transfer;
        let Some(DaemonIpcRequest::UpdatePolicy {
            allow_file_transfer,
            allow_remote_input,
            access_code_mode,
            ..
        }) = policy_update(Some(&before), &now)
        else {
            panic!("a security setting changed");
        };
        assert_eq!(allow_file_transfer, Some(now.security.allow_file_transfer));
        assert_eq!(allow_remote_input, None);
        assert_eq!(access_code_mode, None);

        // The embedded host gets everything.
        let Some(DaemonIpcRequest::UpdatePolicy {
            allow_remote_input, ..
        }) = policy_update(None, &now)
        else {
            panic!("all settings");
        };
        assert!(allow_remote_input.is_some());
    }
}
