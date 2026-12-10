//! Whether the operating system lets this host see the screen and use mouse and keyboard.
//!
//! macOS and Wayland desktops grant both per program, so the process that will capture has to
//! ask, not the window the user sees.

use omnidesk_net::DaemonCaptureAccess;

/// Nothing to ask for: Windows, X11 and wlroots compositors.
#[cfg(not(target_os = "macos"))]
const NONE: &str = "none";

/// What the system allows right now.
#[cfg(target_os = "macos")]
pub fn current() -> DaemonCaptureAccess {
    DaemonCaptureAccess {
        kind: "macos".to_owned(),
        screen: omnidesk_media::screen_permission(),
        control: omnidesk_input::accessibility_permission(false),
        problem: None,
    }
}

/// Puts this program on both lists in System Settings and lets macOS ask for what is missing.
#[cfg(target_os = "macos")]
pub fn request() -> DaemonCaptureAccess {
    DaemonCaptureAccess {
        kind: "macos".to_owned(),
        screen: omnidesk_media::request_screen_permission(),
        control: omnidesk_input::accessibility_permission(true),
        problem: None,
    }
}

#[cfg(target_os = "linux")]
mod portal {
    use super::*;
    use omnidesk_media::portal_capture::{self, PortalDesktop};
    use std::sync::OnceLock;
    use std::time::Duration;

    /// The desktop shares the screen but asks again every time.
    const ASKS_EVERY_TIME: &str = "ASKS_EVERY_TIME";

    fn needed() -> bool {
        static NEEDED: OnceLock<bool> = OnceLock::new();
        *NEEDED.get_or_init(|| {
            omnidesk_media::is_wayland_session()
                && omnidesk_media::WaylandFrameSource::open().is_err()
        })
    }

    pub fn current() -> DaemonCaptureAccess {
        if !needed() {
            return none();
        }
        let saved = portal_capture::permission_saved();
        DaemonCaptureAccess {
            kind: "portal".to_owned(),
            screen: saved,
            control: saved
                && (!portal_capture::control_denied()
                    || omnidesk_media::wayland_capture::uinput_writable()),
            problem: if !portal_capture::tools_installed() {
                Some(portal_capture::GSTREAMER_MISSING.to_owned())
            } else if portal_capture::asks_every_time() {
                Some(ASKS_EVERY_TIME.to_owned())
            } else {
                None
            },
        }
    }

    /// Opens the dialog of the desktop. The answer shows up in [`current`].
    pub fn request() -> DaemonCaptureAccess {
        let access = current();
        if needed() && access.problem.as_deref() != Some(portal_capture::GSTREAMER_MISSING) {
            if access.screen && !access.control {
                portal_capture::forget_permission();
            }
            let asked = std::thread::Builder::new()
                .name("omnidesk-permission".to_owned())
                .spawn(|| {
                    if let Err(e) = PortalDesktop::open(Duration::from_secs(180)) {
                        tracing::warn!(error = %e, "Screen sharing was not allowed");
                    }
                });
            if let Err(e) = asked {
                tracing::warn!(error = %e, "Could not ask for screen sharing");
            }
        }
        access
    }
}

#[cfg(target_os = "linux")]
pub use portal::{current, request};

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn current() -> DaemonCaptureAccess {
    none()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn request() -> DaemonCaptureAccess {
    none()
}

#[cfg(not(target_os = "macos"))]
fn none() -> DaemonCaptureAccess {
    DaemonCaptureAccess {
        kind: NONE.to_owned(),
        screen: true,
        control: true,
        problem: None,
    }
}
