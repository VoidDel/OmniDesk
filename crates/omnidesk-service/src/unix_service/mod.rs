//! Unattended access on Linux and macOS.
//!
//! The service belongs to the person who turned it on, its owner. In the owner's desktop session
//! a session agent (`--agent`) runs as the owner, with the desktop app's own data folder: the
//! same device, passwords and settings. While the login screen is shown, an agent runs as root
//! with a temporary copy of that state; it offers the screen, mouse and keyboard, but no files
//! and no terminals. The desktops of other users are never shown.
//!
//! On Linux a systemd service (`--service`, root, without network access of its own) follows
//! the active session and starts the agents. On macOS launchd does both.
//!
//! As on Windows, the desktop app's own executable takes all these roles.

#[cfg(any(target_os = "macos", test))]
mod launchd;
#[cfg(any(target_os = "linux", test))]
mod sessions;
#[cfg(any(target_os = "linux", test))]
mod unit;

#[cfg(unix)]
mod agent;
#[cfg(unix)]
mod control;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod users;

#[cfg(target_os = "linux")]
use linux as system;
#[cfg(target_os = "macos")]
use macos as system;

#[cfg(unix)]
pub(crate) use control::start_app;
#[cfg(unix)]
pub use control::{
    ELEVATION_CANCELLED, InstallState, SERVICE_COMMAND_FAILED, SERVICE_OTHER_OWNER,
    install_elevated, install_state, run_from_args, uninstall_elevated,
};
#[cfg(target_os = "macos")]
pub use macos::restart_agent;
#[cfg(target_os = "linux")]
pub use unit::headless_unit;
