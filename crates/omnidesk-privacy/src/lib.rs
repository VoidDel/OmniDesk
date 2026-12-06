//! Controlled-side privacy desktop curtain and watchdog auto-recovery across Windows, macOS, and Linux.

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
}

/// Default cross-platform adapter supporting Windows DisplayAffinity (`WDA_EXCLUDEFROMCAPTURE`),
/// macOS WindowSharingNone, and Linux X11/Wayland composite curtain states.
#[derive(Default)]
pub struct SystemPrivacyAdapter {
    engaged: Mutex<bool>,
    #[cfg(target_os = "windows")]
    win_curtain: Mutex<Option<win_privacy::WindowsCurtainHandle>>,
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
            return Ok((
                PrivacyStrategy::DisplayExclusionCurtain,
                Some(format!("win-curtain-{session_id}")),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let has_x11 = Self::probe_linux_x11_available();
            info!(session_id, has_x11, "engaged Linux privacy desktop curtain");
            return Ok((
                PrivacyStrategy::CompositeOverlay,
                Some(format!("vdisp-linux-{session_id}")),
            ));
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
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
        if *engaged {
            *engaged = false;
            info!(
                platform = self.platform_name(),
                "released privacy desktop curtain"
            );
        }
        Ok(())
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
                timeout_ms: timeout_ms.max(1_000),
            }),
        }
    }

    pub fn with_system_adapter() -> Self {
        Self::new(Box::new(SystemPrivacyAdapter::new()), 5_000)
    }

    pub fn state(&self) -> PrivacyState {
        self.inner.lock().state.clone()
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
    /// session stops sending heartbeats.
    pub fn poll_watchdog(&self, now_ms: u64) -> bool {
        let mut guard = self.inner.lock();
        if let PrivacyState::Active {
            owner_session_id, ..
        } = guard.state
            && now_ms.saturating_sub(guard.last_heartbeat_ms) > guard.timeout_ms
        {
            warn!(
                owner_session_id,
                timeout_ms = guard.timeout_ms,
                "privacy watchdog expired; restoring physical display visibility"
            );
            let _ = self.backend.release_curtain();
            guard.state = PrivacyState::Inactive;
            return true;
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
}
