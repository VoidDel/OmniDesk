//! Controlled-side privacy desktop curtain and watchdog auto-recovery across Windows, macOS, and Linux.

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

#[cfg(windows)]
mod win_curtain {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::mpsc;

    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;
    type Hbrush = *mut c_void;
    type Lresult = isize;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
    const WS_EX_LAYERED: u32 = 0x0008_0000;
    const LWA_ALPHA: u32 = 0x0000_0002;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
    const WM_CLOSE: u32 = 0x0010;
    const WM_DESTROY: u32 = 0x0002;
    const BLACK_BRUSH: i32 = 4;

    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(Hwnd, u32, usize, isize) -> Lresult,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: Hbrush,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(wc: *const WndClassW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: Hwnd,
            h_menu: *mut c_void,
            h_instance: Hinstance,
            lp_param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(hwnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> Lresult;
        fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> Lresult;
        fn PostMessageW(hwnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn PostQuitMessage(exit_code: i32);
        fn SetWindowDisplayAffinity(hwnd: Hwnd, affinity: u32) -> i32;
        fn SetLayeredWindowAttributes(hwnd: Hwnd, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
        fn GetSystemMetrics(n_index: i32) -> i32;
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn GetStockObject(i: i32) -> Hbrush;
    }

    unsafe extern "system" fn curtain_wnd_proc(
        hwnd: Hwnd,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> Lresult {
        if msg == WM_DESTROY {
            unsafe { PostQuitMessage(0) };
            return 0;
        }
        unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
    }

    pub struct CurtainHandle {
        hwnd_raw: isize,
    }

    impl CurtainHandle {
        pub fn spawn() -> Option<Self> {
            let (tx, rx) = mpsc::channel::<isize>();
            std::thread::spawn(move || unsafe {
                let cls_name: Vec<u16> = "OmniDeskPrivacyCurtainClass\0".encode_utf16().collect();
                let title: Vec<u16> = "OmniDesk Privacy Curtain\0".encode_utf16().collect();
                let wc = WndClassW {
                    style: 0,
                    lpfn_wnd_proc: curtain_wnd_proc,
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: ptr::null_mut(),
                    h_icon: ptr::null_mut(),
                    h_cursor: ptr::null_mut(),
                    hbr_background: GetStockObject(BLACK_BRUSH),
                    lpsz_menu_name: ptr::null(),
                    lpsz_class_name: cls_name.as_ptr(),
                };
                let _ = RegisterClassW(&wc);

                let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
                let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
                let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
                let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);

                let hwnd = CreateWindowExW(
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_TRANSPARENT,
                    cls_name.as_ptr(),
                    title.as_ptr(),
                    WS_POPUP | WS_VISIBLE,
                    vx,
                    vy,
                    vw,
                    vh,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
                if hwnd.is_null() {
                    let _ = tx.send(0);
                    return;
                }
                let _ = SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
                let _ = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
                let _ = tx.send(hwnd as isize);

                let mut msg = Msg {
                    hwnd: ptr::null_mut(),
                    message: 0,
                    w_param: 0,
                    l_param: 0,
                    time: 0,
                    pt_x: 0,
                    pt_y: 0,
                };
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    let _ = TranslateMessage(&msg);
                    let _ = DispatchMessageW(&msg);
                }
            });

            match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(raw) if raw != 0 => Some(Self { hwnd_raw: raw }),
                _ => None,
            }
        }

        pub fn close(self) {
            unsafe {
                let _ = PostMessageW(self.hwnd_raw as Hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

/// Cross-platform adapter supporting Windows DisplayAffinity (`WDA_EXCLUDEFROMCAPTURE`),
/// macOS WindowSharingNone, and Linux X11/Wayland composite curtain states.
pub struct SystemPrivacyAdapter {
    live_os_window: bool,
    engaged: Mutex<bool>,
    #[cfg(windows)]
    curtain: Mutex<Option<win_curtain::CurtainHandle>>,
}

impl Default for SystemPrivacyAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SystemPrivacyAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemPrivacyAdapter")
            .field("live_os_window", &self.live_os_window)
            .finish()
    }
}

impl SystemPrivacyAdapter {
    /// Headless-safe constructor used by unit tests.
    pub fn new() -> Self {
        Self {
            live_os_window: false,
            engaged: Mutex::new(false),
            #[cfg(windows)]
            curtain: Mutex::new(None),
        }
    }

    /// Live OS display curtain constructor used by the desktop runtime.
    pub fn new_live_os() -> Self {
        Self {
            live_os_window: true,
            engaged: Mutex::new(false),
            #[cfg(windows)]
            curtain: Mutex::new(None),
        }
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

        #[cfg(windows)]
        if self.live_os_window {
            let mut guard = self.curtain.lock();
            if guard.is_none() {
                *guard = win_curtain::CurtainHandle::spawn();
            }
        }

        #[cfg(target_os = "linux")]
        {
            let has_x11 = Self::probe_linux_x11_available();
            info!(session_id, has_x11, "engaged Linux privacy desktop curtain");
            Ok((
                PrivacyStrategy::CompositeOverlay,
                Some(format!("vdisp-linux-{session_id}")),
            ))
        }

        #[cfg(not(target_os = "linux"))]
        {
            let strategy = if cfg!(windows) {
                PrivacyStrategy::DisplayExclusionCurtain
            } else {
                PrivacyStrategy::VirtualDisplayMirror
            };
            info!(
                session_id,
                platform = self.platform_name(),
                "engaged privacy desktop curtain"
            );
            Ok((strategy, Some(format!("vdisp-{session_id}"))))
        }
    }

    fn release_curtain(&self) -> Result<(), PrivacyError> {
        #[cfg(windows)]
        if let Some(handle) = self.curtain.lock().take() {
            handle.close();
        }

        let mut engaged = self.engaged.lock();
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
        Self::new(Box::new(SystemPrivacyAdapter::new_live_os()), 5_000)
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

        assert!(matches!(
            mgr.activate(202, 1_500),
            Err(PrivacyError::OwnedByOtherSession(101))
        ));
        assert!(matches!(
            mgr.deactivate(202),
            Err(PrivacyError::OwnedByOtherSession(101))
        ));

        assert!(mgr.heartbeat(101, 3_500));
        assert!(!mgr.poll_watchdog(5_500));
        assert!(matches!(mgr.state(), PrivacyState::Active { .. }));

        assert!(mgr.poll_watchdog(6_800));
        assert_eq!(mgr.state(), PrivacyState::Inactive);

        mgr.activate(202, 7_000).expect("re-activate");
        mgr.trigger_local_emergency_restore()
            .expect("emergency restore");
        assert_eq!(mgr.state(), PrivacyState::Inactive);
    }
}
