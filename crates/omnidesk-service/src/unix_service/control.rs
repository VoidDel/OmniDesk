//! The command line roles, and what the desktop app calls to turn the service on and off.

use super::users::User;
use super::{agent, system};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
pub const ARG_SERVICE: &str = "--service";
/// Starts the desktop app without showing its main window.
pub const ARG_BACKGROUND: &str = "--background";
pub const ARG_AGENT: &str = "--agent";
pub const ARG_INSTALL: &str = "--install-service";
pub const ARG_UNINSTALL: &str = "--uninstall-service";
/// Prints the host state in a data folder, read as that folder's owner.
pub const ARG_HOST_STATE: &str = "--host-state";

/// The user did not confirm with an administrator password.
pub const ELEVATION_CANCELLED: &str = "ELEVATION_CANCELLED";
pub const SERVICE_COMMAND_FAILED: &str = "SERVICE_COMMAND_FAILED";
/// The service on this computer belongs to somebody else.
pub const SERVICE_OTHER_OWNER: &str = "SERVICE_OTHER_OWNER";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallState {
    NotInstalled,
    /// Installed by another user of this computer.
    OtherOwner,
    Stopped,
    Running,
}

/// The state of the service as the current user sees it.
pub fn install_state() -> InstallState {
    match system::installed_owner() {
        None => InstallState::NotInstalled,
        Some(owner) if owner != current_uid() => InstallState::OtherOwner,
        Some(owner) if system::is_running(owner) => InstallState::Running,
        Some(_) => InstallState::Stopped,
    }
}

/// Asks for an administrator password and installs or updates the service for the current user,
/// whose host state is in `data_dir`.
pub fn install_elevated(data_dir: &Path) -> Result<(), String> {
    let uid = current_uid().to_string();
    let dir = data_dir
        .to_str()
        .ok_or("the data folder has no valid name")?;
    system::run_elevated(&[ARG_INSTALL, &uid, dir])
}

/// Asks for an administrator password and removes the service.
pub fn uninstall_elevated() -> Result<(), String> {
    system::run_elevated(&[ARG_UNINSTALL])
}

/// Runs the role named on the command line and returns its exit code, or `None` when the
/// arguments are not for this module. Call it first thing in `main`.
pub fn run_from_args() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    let role = args.next()?;
    let rest: Vec<String> = args.collect();
    let result = match role.as_str() {
        #[cfg(target_os = "linux")]
        ARG_SERVICE => Owner::from_args(&rest).and_then(|owner| system::supervise(&owner)),
        ARG_AGENT => Owner::from_args(&rest).and_then(|owner| agent::run(&owner)),
        ARG_HOST_STATE => print_host_state(&rest),
        ARG_INSTALL => install(&rest),
        ARG_UNINSTALL => require_root().and_then(|()| system::uninstall()),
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

/// Who the service works for, and where that user's host keeps its state.
pub struct Owner {
    pub user: User,
    pub data_dir: PathBuf,
}

impl Owner {
    fn from_args(args: &[String]) -> Result<Self, String> {
        let [uid, data_dir] = args else {
            return Err("expected a user ID and a data folder".to_owned());
        };
        let uid: u32 = uid.parse().map_err(|_| "invalid user ID".to_owned())?;
        // Root's host would hand out files and terminals without any limit.
        if uid == 0 {
            return Err("the service cannot belong to root".to_owned());
        }
        let data_dir = PathBuf::from(data_dir);
        if !data_dir.is_absolute() {
            return Err("the data folder needs a full path".to_owned());
        }
        Ok(Self {
            user: User::by_id(uid)?,
            data_dir,
        })
    }
}

fn install(args: &[String]) -> Result<(), String> {
    require_root()?;
    let owner = if args.is_empty() {
        let uid = std::env::var("SUDO_UID")
            .map_err(|_| "run this with sudo as the user the service is for".to_owned())?;
        let home = User::by_id(uid.parse().map_err(|_| "invalid SUDO_UID".to_owned())?)?.home;
        let data_dir = home.join(system::DATA_DIR_IN_HOME);
        Owner::from_args(&[uid, data_dir.display().to_string()])?
    } else {
        Owner::from_args(args)?
    };
    if system::installed_owner().is_some_and(|uid| uid != owner.user.uid) {
        return Err(SERVICE_OTHER_OWNER.to_owned());
    }
    system::install(&owner)
}

fn print_host_state(args: &[String]) -> Result<(), String> {
    let [data_dir] = args else {
        return Err("expected a data folder".to_owned());
    };
    let data_dir = Path::new(data_dir);
    let account = crate::agent_host::load_account(data_dir);
    let state = crate::host_state::collect(data_dir, account)?;
    let text = serde_json::to_string(&state).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn require_root() -> Result<(), String> {
    if current_uid() == 0 {
        Ok(())
    } else {
        Err("this needs administrator rights".to_owned())
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: always succeeds and has no preconditions.
    unsafe { libc::geteuid() }
}

/// This program as somebody else can start it. The files inside a running AppImage are visible
/// only to the user who started it; the image itself is an ordinary file.
pub fn own_program() -> Result<PathBuf, String> {
    match std::env::var_os("APPIMAGE") {
        Some(image) if !image.is_empty() => Ok(PathBuf::from(image)),
        _ => std::env::current_exe().map_err(|e| e.to_string()),
    }
}

/// Starts the desktop app for [`crate::indicator`].
pub(crate) fn start_app() -> Result<bool, String> {
    // Root's agent shows the login screen, and the command line program has no window.
    let has_window = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.file_name()?.to_string_lossy().contains("desktop")))
        .unwrap_or_default();
    if current_uid() == 0 || !has_window {
        return Ok(false);
    }
    run(&mut system::start_app_command(&own_program()?)).map(|()| true)
}

pub fn run_tool(program: &str, args: &[&str]) -> Result<(), String> {
    run(Command::new(program).args(args))
}

/// Runs a command to its end and turns a failure into text.
fn run(command: &mut Command) -> Result<(), String> {
    let name = command.get_program().to_string_lossy().into_owned();
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{name}: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{name}: {} {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}
