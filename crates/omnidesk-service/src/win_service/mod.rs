//! Windows system service.
//!
//! The service (`--service`, LocalSystem, session 0) opens no network connection. It keeps one
//! session agent (`--agent`, also SYSTEM) running in the Windows session a person is looking
//! at. The agent is the remote-control host: as SYSTEM it can show and operate the login
//! screen, the lock screen and UAC prompts. It touches files and starts shells only as the
//! logged-in user.
//!
//! All of it is in this library, so the desktop app's own executable serves as the service
//! binary and nothing extra has to be shipped.

mod agent;
mod indicator;
mod install;
mod pipe;
mod process;
mod service;
mod shell;

use std::path::PathBuf;

pub use install::{ELEVATION_CANCELLED, InstallState, install_state, run_elevated};
pub(crate) use pipe::serve as serve_pipe;
pub(crate) use process::user_receive_dir;

pub const SERVICE_NAME: &str = "OmniDeskService";
const SERVICE_DISPLAY_NAME: &str = "OmniDesk Unattended Access";
const SERVICE_DESCRIPTION: &str =
    "Lets this computer be controlled before anyone has logged in, and while it is locked.";

pub const ARG_SERVICE: &str = "--service";
pub const ARG_AGENT: &str = "--agent";
pub const ARG_USER_SHELL: &str = "--user-shell";
/// Starts the desktop app without showing its main window.
pub const ARG_BACKGROUND: &str = "--background";
pub const ARG_INSTALL: &str = "--install-service";
pub const ARG_UNINSTALL: &str = "--uninstall-service";
pub const ARG_GRANT_ADMIN: &str = "--grant-admin";

/// Runs the service role named on the command line and returns its exit code, or `None` when
/// the arguments are not for this module. Call it first thing in `main`.
pub fn run_from_args() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    let role = args.next()?;
    let rest: Vec<String> = args.collect();
    let result = match role.as_str() {
        ARG_SERVICE => service::run(),
        ARG_AGENT => agent::run(),
        ARG_USER_SHELL => shell::run_host(&rest),
        ARG_INSTALL => install::install(rest.first().and_then(|pid| pid.parse().ok())),
        ARG_UNINSTALL => install::uninstall(),
        ARG_GRANT_ADMIN => match rest.first().and_then(|pid| pid.parse().ok()) {
            Some(pid) => install::grant_admin(pid),
            None => Err("missing process ID".to_owned()),
        },
        _ => return None,
    };
    Some(match result {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(error = %e, role, "Service command failed");
            eprintln!("{role}: {e}");
            1
        }
    })
}

/// `%ProgramData%\OmniDesk`, readable only by SYSTEM and administrators.
fn service_data_dir() -> Result<PathBuf, String> {
    process::known_folder(&windows::Win32::UI::Shell::FOLDERID_ProgramData, None)
        .map(|dir| dir.join("OmniDesk"))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
