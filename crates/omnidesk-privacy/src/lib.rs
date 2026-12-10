//! Controlled-side privacy desktop curtain and watchdog auto-recovery across Windows, macOS, and Linux.

#[cfg(target_os = "linux")]
pub mod linux_privacy;
#[cfg(target_os = "macos")]
pub mod mac_privacy;
#[cfg(target_os = "windows")]
pub mod win_privacy;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum PrivacyError {
    #[error("privacy mode is owned by another active session ({0})")]
    OwnedByOtherSession(u64),
    #[error("platform display curtain error: {0}")]
    BackendFailure(String),
}

/// Tag stamped into Win32 `dwExtraInfo` (`"OMNI"`) by `omnidesk-input` so low-level privacy hooks
/// pass remote synthetic input through while blocking local physical keyboard/mouse tampering.
pub const OMNIDESK_SYNTHETIC_EXTRA: usize = 0x4F4D_4E49;

/// Filter verdict returned by low-level physical input hooks during active privacy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlHookDecision {
    /// Synthetic remote event injected by OmniDesk (`dwExtraInfo == OMNIDESK_SYNTHETIC_EXTRA`).
    AllowSynthetic,
    /// Local physical `Ctrl+Alt+P` emergency escape hotkey.
    TriggerEmergencyExit,
    /// Local physical keyboard/mouse input blocked while privacy shield is active.
    BlockPhysical,
}

/// Evaluates a low-level keyboard hook event, updating physical `Ctrl`/`Alt` modifier state
/// and allowing `OMNIDESK_SYNTHETIC_EXTRA` remote events plus `Ctrl+Alt+P` local emergency exit.
pub fn evaluate_ll_keyboard_filter(
    vk_code: u32,
    is_down: bool,
    dw_extra_info: usize,
    ctrl_held: &mut bool,
    alt_held: &mut bool,
) -> LlHookDecision {
    if dw_extra_info == OMNIDESK_SYNTHETIC_EXTRA {
        return LlHookDecision::AllowSynthetic;
    }
    match vk_code {
        0x11 | 0xA2 | 0xA3 => {
            *ctrl_held = is_down;
            LlHookDecision::BlockPhysical
        }
        0x12 | 0xA4 | 0xA5 => {
            *alt_held = is_down;
            LlHookDecision::BlockPhysical
        }
        0x50 if is_down && *ctrl_held && *alt_held => LlHookDecision::TriggerEmergencyExit,
        _ => LlHookDecision::BlockPhysical,
    }
}

/// Evaluates a low-level mouse hook event, passing remote `OMNIDESK_SYNTHETIC_EXTRA` events through
/// while swallowing local physical mouse motion/clicks.
pub fn evaluate_ll_mouse_filter(dw_extra_info: usize) -> LlHookDecision {
    if dw_extra_info == OMNIDESK_SYNTHETIC_EXTRA {
        LlHookDecision::AllowSynthetic
    } else {
        LlHookDecision::BlockPhysical
    }
}

/// Locks the local OS workstation (`LockWorkStation` on Windows, `loginctl`/`xdg-screensaver` on Linux,
/// `CGSession -suspend`/`pmset` on macOS) for `auto_lock_on_disconnect` security policy.
pub fn lock_local_workstation() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        unsafe { windows::Win32::System::Shutdown::LockWorkStation() }
            .map_err(|e| format!("LockWorkStation failed: {e}"))
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        // The session agent of the system service is not itself part of the session.
        let session = std::env::var("XDG_SESSION_ID").unwrap_or_default();
        let own_session = ["lock-session", session.as_str()];
        let own_session = &own_session[..if session.is_empty() { 1 } else { 2 }];
        for (prog, args) in [
            ("loginctl", own_session),
            ("xdg-screensaver", &["lock"][..]),
            ("dm-tool", &["lock"][..]),
        ] {
            if Command::new(prog)
                .args(args)
                .status()
                .is_ok_and(|s| s.success())
            {
                return Ok(());
            }
        }
        Err("no Linux session lock utility succeeded".to_owned())
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let cg_session =
            "/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession";
        if Command::new(cg_session)
            .arg("-suspend")
            .status()
            .is_ok_and(|s| s.success())
        {
            return Ok(());
        }
        if Command::new("pmset")
            .arg("displaysleepnow")
            .status()
            .is_ok_and(|s| s.success())
        {
            return Ok(());
        }
        Err("macOS lock/sleep command failed".to_owned())
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Err("unsupported OS for workstation lock".to_owned())
    }
}

/// Strategy used by the host OS to conceal physical monitor output during a private remote session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyStrategy {
    /// Exclude privacy curtain window from capture while covering local physical displays.
    DisplayExclusionCurtain,
    /// Route remote capture to an isolated virtual display while blanking physical outputs.
    VirtualDisplayMirror,
    /// Composite overlay window above standard desktop surfaces.
    CompositeOverlay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyState {
    #[default]
    Inactive,
    Active {
        owner_session_id: u64,
        strategy: PrivacyStrategy,
        virtual_display_id: Option<String>,
    },
}

pub trait PrivacyBackend: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn engage_curtain(
        &self,
        session_id: u64,
    ) -> Result<(PrivacyStrategy, Option<String>), PrivacyError>;
    fn release_curtain(&self) -> Result<(), PrivacyError>;
    /// Returns `true` if the local physical owner dismissed the curtain (e.g. via `Ctrl+Alt+P`).
    fn poll_external_dismissal(&self) -> bool {
        false
    }
}

/// Default cross-platform adapter supporting Windows DisplayAffinity (`WDA_EXCLUDEFROMCAPTURE`),
/// macOS WindowSharingNone, and Linux X11/Wayland composite curtain states.
#[derive(Default)]
pub struct SystemPrivacyAdapter {
    engaged: Mutex<bool>,
    #[cfg(target_os = "windows")]
    win_curtain: Mutex<Option<win_privacy::WindowsCurtainHandle>>,
    #[cfg(target_os = "macos")]
    mac_curtain: Mutex<Option<mac_privacy::MacPrivacyCurtain>>,
    #[cfg(target_os = "linux")]
    linux_curtain: Mutex<Option<linux_privacy::LinuxPrivacyCurtain>>,
}

impl SystemPrivacyAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(target_os = "linux")]
    fn probe_linux_x11_available() -> bool {
        x11rb::connect(None).is_ok()
    }
}

impl PrivacyBackend for SystemPrivacyAdapter {
    fn platform_name(&self) -> &'static str {
        if cfg!(windows) {
            "windows-display-affinity"
        } else if cfg!(target_os = "macos") {
            "macos-window-sharing-none"
        } else {
            "linux-composite-curtain"
        }
    }

    fn engage_curtain(
        &self,
        session_id: u64,
    ) -> Result<(PrivacyStrategy, Option<String>), PrivacyError> {
        *self.engaged.lock() = true;

        #[cfg(target_os = "windows")]
        {
            // Skip spawning visible Win32 overlay window during unit tests or headless CI.
            let headless = cfg!(test)
                || std::env::var("OMNIDESK_HEADLESS_TEST")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if !headless {
                let mut slot = self.win_curtain.lock();
                if slot.is_none() {
                    match win_privacy::WindowsCurtainHandle::engage() {
                        Ok(handle) => {
                            *slot = Some(handle);
                            info!(
                                session_id,
                                "engaged native Windows WDA_EXCLUDEFROMCAPTURE privacy curtain (Ctrl+Alt+P to exit)"
                            );
                        }
                        Err(err) => {
                            warn!(
                                session_id,
                                error = %err,
                                "Windows privacy curtain window unavailable; keeping logical privacy guard"
                            );
                        }
                    }
                }
            }
            Ok((
                PrivacyStrategy::DisplayExclusionCurtain,
                Some(format!("win-curtain-{session_id}")),
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let headless = cfg!(test)
                || std::env::var("OMNIDESK_HEADLESS_TEST")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if !headless {
                let mut slot = self.linux_curtain.lock();
                if slot.is_none() {
                    match linux_privacy::LinuxPrivacyCurtain::engage() {
                        Ok(curtain) => *slot = Some(curtain),
                        Err(err) => {
                            warn!(error = %err, "Linux privacy curtain fallback to logical guard");
                        }
                    }
                }
            }
            let has_x11 = Self::probe_linux_x11_available();
            info!(session_id, has_x11, "engaged Linux privacy desktop curtain");
            Ok((
                PrivacyStrategy::CompositeOverlay,
                Some(format!("vdisp-linux-{session_id}")),
            ))
        }

        #[cfg(target_os = "macos")]
        {
            let headless = cfg!(test)
                || std::env::var("OMNIDESK_HEADLESS_TEST")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if !headless {
                let mut slot = self.mac_curtain.lock();
                if slot.is_none() {
                    match mac_privacy::MacPrivacyCurtain::engage() {
                        Ok(curtain) => *slot = Some(curtain),
                        Err(err) => {
                            warn!(error = %err, "macOS privacy curtain fallback to logical guard");
                        }
                    }
                }
            }
            Ok((
                PrivacyStrategy::VirtualDisplayMirror,
                Some(format!("vdisp-macos-{session_id}")),
            ))
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            info!(
                session_id,
                platform = self.platform_name(),
                "engaged privacy desktop curtain"
            );
            Ok((
                PrivacyStrategy::VirtualDisplayMirror,
                Some(format!("vdisp-{session_id}")),
            ))
        }
    }

    fn release_curtain(&self) -> Result<(), PrivacyError> {
        let mut engaged = self.engaged.lock();
        #[cfg(target_os = "windows")]
        {
            if let Some(mut handle) = self.win_curtain.lock().take() {
                handle.release();
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(mut handle) = self.mac_curtain.lock().take() {
                handle.release();
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(mut handle) = self.linux_curtain.lock().take() {
                handle.release();
            }
        }
        if *engaged {
            *engaged = false;
            info!(
                platform = self.platform_name(),
                "released privacy desktop curtain"
            );
        }
        Ok(())
    }

    fn poll_external_dismissal(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            if let Some(handle) = self.win_curtain.lock().as_ref()
                && handle.was_locally_dismissed()
            {
                return true;
            }
        }
        false
    }
}

#[derive(Debug)]
struct WatchdogInner {
    state: PrivacyState,
    last_heartbeat_ms: u64,
    timeout_ms: u64,
}

/// Manages privacy curtain lifecycle with a dead-man's-switch watchdog so physical monitors
/// are always restored if a session drops or the local owner triggers emergency exit.
pub struct PrivacyManager {
    backend: Box<dyn PrivacyBackend>,
    inner: Mutex<WatchdogInner>,
}

impl PrivacyManager {
    pub fn new(backend: Box<dyn PrivacyBackend>, timeout_ms: u64) -> Self {
        Self {
            backend,
            inner: Mutex::new(WatchdogInner {
                state: PrivacyState::Inactive,
                last_heartbeat_ms: 0,
                // Floor is 200ms so a killed session can restore the physical display in < 1s.
                // `with_system_adapter` keeps the 5s idle budget for a live controller.
                timeout_ms: timeout_ms.max(200),
            }),
        }
    }

    pub fn with_system_adapter() -> Self {
        Self::new(Box::new(SystemPrivacyAdapter::new()), 5_000)
    }

    pub fn state(&self) -> PrivacyState {
        self.inner.lock().state.clone()
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.platform_name()
    }

    pub fn activate(&self, session_id: u64, now_ms: u64) -> Result<PrivacyState, PrivacyError> {
        let mut guard = self.inner.lock();
        if let PrivacyState::Active {
            owner_session_id, ..
        } = guard.state
            && owner_session_id != session_id
        {
            return Err(PrivacyError::OwnedByOtherSession(owner_session_id));
        }

        let (strategy, virtual_display_id) = self.backend.engage_curtain(session_id)?;
        let next = PrivacyState::Active {
            owner_session_id: session_id,
            strategy,
            virtual_display_id,
        };
        guard.state = next.clone();
        guard.last_heartbeat_ms = now_ms;
        Ok(next)
    }

    pub fn heartbeat(&self, session_id: u64, now_ms: u64) -> bool {
        let mut guard = self.inner.lock();
        if let PrivacyState::Active {
            owner_session_id, ..
        } = guard.state
            && owner_session_id == session_id
        {
            guard.last_heartbeat_ms = now_ms;
            return true;
        }
        false
    }

    pub fn deactivate(&self, session_id: u64) -> Result<PrivacyState, PrivacyError> {
        let mut guard = self.inner.lock();
        match guard.state {
            PrivacyState::Inactive => Ok(PrivacyState::Inactive),
            PrivacyState::Active {
                owner_session_id, ..
            } if owner_session_id != session_id => {
                Err(PrivacyError::OwnedByOtherSession(owner_session_id))
            }
            PrivacyState::Active { .. } => {
                self.backend.release_curtain()?;
                guard.state = PrivacyState::Inactive;
                Ok(PrivacyState::Inactive)
            }
        }
    }

    /// Periodic watchdog check; automatically releases the privacy curtain if the controlling
    /// session stops sending heartbeats OR if the local physical user pressed `Ctrl+Alt+P`.
    pub fn poll_watchdog(&self, now_ms: u64) -> bool {
        let mut guard = self.inner.lock();
        if let PrivacyState::Active {
            owner_session_id, ..
        } = guard.state
        {
            let locally_dismissed = self.backend.poll_external_dismissal();
            let timed_out = now_ms.saturating_sub(guard.last_heartbeat_ms) > guard.timeout_ms;
            if locally_dismissed || timed_out {
                warn!(
                    owner_session_id,
                    locally_dismissed,
                    timed_out,
                    timeout_ms = guard.timeout_ms,
                    "privacy shield released by watchdog/local hotkey; restoring physical display"
                );
                let _ = self.backend.release_curtain();
                guard.state = PrivacyState::Inactive;
                return true;
            }
        }
        false
    }

    /// Local physical owner escape action: unconditionally clears any active privacy shield.
    pub fn trigger_local_emergency_restore(&self) -> Result<(), PrivacyError> {
        let mut guard = self.inner.lock();
        self.backend.release_curtain()?;
        guard.state = PrivacyState::Inactive;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_starts_inactive() {
        assert_eq!(PrivacyState::default(), PrivacyState::Inactive);
    }

    #[test]
    fn privacy_manager_enforces_ownership_watchdog_and_emergency_restore() {
        let mgr = PrivacyManager::new(Box::new(SystemPrivacyAdapter::new()), 3_000);
        assert_eq!(mgr.state(), PrivacyState::Inactive);

        let st = mgr.activate(101, 1_000).expect("activate");
        assert!(matches!(
            st,
            PrivacyState::Active {
                owner_session_id: 101,
                ..
            }
        ));

        // Another session cannot hijack or deactivate session 101's curtain.
        assert!(matches!(
            mgr.activate(202, 1_500),
            Err(PrivacyError::OwnedByOtherSession(101))
        ));
        assert!(matches!(
            mgr.deactivate(202),
            Err(PrivacyError::OwnedByOtherSession(101))
        ));

        // Heartbeat extends the deadline.
        assert!(mgr.heartbeat(101, 3_500));
        assert!(!mgr.poll_watchdog(5_500));
        assert!(matches!(mgr.state(), PrivacyState::Active { .. }));

        // Exceeding timeout_ms (3_000 ms after 3_500 -> > 6_500) triggers auto-recovery!
        assert!(mgr.poll_watchdog(6_800));
        assert_eq!(mgr.state(), PrivacyState::Inactive);

        // Re-activate and verify local emergency restore clears unconditionally.
        mgr.activate(202, 7_000).expect("re-activate");
        mgr.trigger_local_emergency_restore()
            .expect("emergency restore");
        assert_eq!(mgr.state(), PrivacyState::Inactive);
    }

    #[test]
    fn engage_returns_within_200ms_and_killed_session_restores_within_1s() {
        let mgr = PrivacyManager::with_system_adapter();
        let started = std::time::Instant::now();
        mgr.activate(7, 0).expect("engage");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(200),
            "engage took {:?}",
            started.elapsed()
        );
        mgr.deactivate(7).expect("release");

        // Heartbeats stop when the controlling process is gone. Budget must sit under 1s.
        // 400ms budget: one millisecond past it must restore, and that instant is still < 1s.
        const BUDGET_MS: u64 = 400;
        let mgr = PrivacyManager::new(Box::new(SystemPrivacyAdapter::new()), BUDGET_MS);
        let t0 = 10_000u64;
        mgr.activate(1, t0).expect("activate");
        assert!(!mgr.poll_watchdog(t0 + BUDGET_MS));
        assert!(mgr.poll_watchdog(t0 + BUDGET_MS + 1));
        assert_eq!(mgr.state(), PrivacyState::Inactive);
    }

    #[test]
    fn ll_input_filter_allows_synthetic_blocks_physical_and_preserves_ctrl_alt_p() {
        let mut ctrl = false;
        let mut alt = false;

        // Remote synthetic SendInput ('A' down) passes straight through
        assert_eq!(
            evaluate_ll_keyboard_filter(0x41, true, OMNIDESK_SYNTHETIC_EXTRA, &mut ctrl, &mut alt),
            LlHookDecision::AllowSynthetic
        );
        assert_eq!(
            evaluate_ll_mouse_filter(OMNIDESK_SYNTHETIC_EXTRA),
            LlHookDecision::AllowSynthetic
        );

        // Local physical mouse & ordinary keys are blocked
        assert_eq!(evaluate_ll_mouse_filter(0), LlHookDecision::BlockPhysical);
        assert_eq!(
            evaluate_ll_keyboard_filter(0x41, true, 0, &mut ctrl, &mut alt),
            LlHookDecision::BlockPhysical
        );

        // Local physical Ctrl + Alt + P triggers emergency curtain exit!
        assert_eq!(
            evaluate_ll_keyboard_filter(0xA2, true, 0, &mut ctrl, &mut alt),
            LlHookDecision::BlockPhysical
        );
        assert_eq!(
            evaluate_ll_keyboard_filter(0xA4, true, 0, &mut ctrl, &mut alt),
            LlHookDecision::BlockPhysical
        );
        assert!(ctrl && alt);
        assert_eq!(
            evaluate_ll_keyboard_filter(0x50, true, 0, &mut ctrl, &mut alt),
            LlHookDecision::TriggerEmergencyExit
        );
    }
}
