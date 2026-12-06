//! Native Windows privacy desktop curtain using `WS_EX_TOPMOST` fullscreen blackout window +
//! `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so physical monitors go dark while DXGI/DWM
//! continues capturing the underlying desktop cleanly for the remote controller, plus
//! `WH_KEYBOARD_LL` & `WH_MOUSE_LL` physical input blocking (allowing `OMNIDESK_SYNTHETIC_EXTRA`
//! remote input and `Ctrl+Alt+P` local physical emergency exit).

use crate::{LlHookDecision, evaluate_ll_keyboard_filter, evaluate_ll_mouse_filter};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use tracing::{info, warn};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{BLACK_BRUSH, GetStockObject, HBRUSH};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    MOD_ALT, MOD_CONTROL, RegisterHotKey, UnregisterHotKey,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CS_HREDRAW, CS_VREDRAW, CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, GetMessageW, GetSystemMetrics, KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT,
    PostMessageW, PostQuitMessage, RegisterClassW, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_SHOWNA, SetWindowDisplayAffinity, SetWindowsHookExW,
    ShowWindow, TranslateMessage, UnhookWindowsHookEx, WDA_EXCLUDEFROMCAPTURE, WH_KEYBOARD_LL,
    WH_MOUSE_LL, WM_CLOSE, WM_DESTROY, WM_HOTKEY, WM_KEYDOWN, WM_SYSKEYDOWN, WNDCLASSW,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
};
use windows::core::w;

const HOTKEY_EMERGENCY_EXIT: i32 = 0x4F50; // "OP" (Ctrl+Alt+P)
const VK_P: u32 = 0x50;

static ACTIVE_CURTAIN_HWND: AtomicIsize = AtomicIsize::new(0);
static PHYS_CTRL_HELD: AtomicBool = AtomicBool::new(false);
static PHYS_ALT_HELD: AtomicBool = AtomicBool::new(false);
static LOCAL_DISMISSED_FLAG: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn privacy_kbd_ll_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code >= 0 && lparam.0 != 0 {
        let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        let msg = wparam.0 as u32;
        let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
        let mut ctrl = PHYS_CTRL_HELD.load(Ordering::Relaxed);
        let mut alt = PHYS_ALT_HELD.load(Ordering::Relaxed);
        let decision =
            evaluate_ll_keyboard_filter(kb.vkCode, is_down, kb.dwExtraInfo, &mut ctrl, &mut alt);
        PHYS_CTRL_HELD.store(ctrl, Ordering::Relaxed);
        PHYS_ALT_HELD.store(alt, Ordering::Relaxed);

        match decision {
            LlHookDecision::AllowSynthetic => {
                return unsafe { CallNextHookEx(None, code, wparam, lparam) };
            }
            LlHookDecision::TriggerEmergencyExit => {
                info!("Local Ctrl+Alt+P detected in WH_KEYBOARD_LL; dismissing privacy curtain");
                LOCAL_DISMISSED_FLAG.store(true, Ordering::SeqCst);
                let raw = ACTIVE_CURTAIN_HWND.load(Ordering::SeqCst);
                if raw != 0 {
                    let _ = unsafe {
                        PostMessageW(Some(HWND(raw as *mut _)), WM_CLOSE, WPARAM(0), LPARAM(0))
                    };
                }
                return LRESULT(1);
            }
            LlHookDecision::BlockPhysical => {
                return LRESULT(1);
            }
        }
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

unsafe extern "system" fn privacy_mouse_ll_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code >= 0 && lparam.0 != 0 {
        let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
        if evaluate_ll_mouse_filter(ms.dwExtraInfo) == LlHookDecision::AllowSynthetic {
            return unsafe { CallNextHookEx(None, code, wparam, lparam) };
        }
        return LRESULT(1);
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

unsafe extern "system" fn curtain_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_HOTKEY if wparam.0 as i32 == HOTKEY_EMERGENCY_EXIT => {
            info!("Local Ctrl+Alt+P emergency exit triggered; dismissing Windows privacy curtain");
            LOCAL_DISMISSED_FLAG.store(true, Ordering::SeqCst);
            let _ = unsafe { DestroyWindow(hwnd) };
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = unsafe { DestroyWindow(hwnd) };
            LRESULT(0)
        }
        WM_DESTROY => {
            let _ = unsafe { UnregisterHotKey(Some(hwnd), HOTKEY_EMERGENCY_EXIT) };
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Active native Windows `WDA_EXCLUDEFROMCAPTURE` curtain + physical input lock handle.
pub struct WindowsCurtainHandle {
    hwnd_raw: isize,
    dismissed: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl WindowsCurtainHandle {
    pub fn engage() -> Result<Self, String> {
        LOCAL_DISMISSED_FLAG.store(false, Ordering::SeqCst);
        PHYS_CTRL_HELD.store(false, Ordering::Relaxed);
        PHYS_ALT_HELD.store(false, Ordering::Relaxed);

        let dismissed = Arc::new(AtomicBool::new(false));
        let dismissed_worker = Arc::clone(&dismissed);
        let (tx, rx) = mpsc::channel::<Result<isize, String>>();
        let thread = thread::Builder::new()
            .name("omnidesk-win-privacy".to_owned())
            .spawn(move || {
                let hinstance = match unsafe { GetModuleHandleW(None) } {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = tx.send(Err(format!("GetModuleHandleW: {e}")));
                        return;
                    }
                };
                let class_name = w!("OmniDeskPrivacyCurtain");
                let black_brush = HBRUSH(unsafe { GetStockObject(BLACK_BRUSH) }.0);
                let wc = WNDCLASSW {
                    style: CS_HREDRAW | CS_VREDRAW,
                    lpfnWndProc: Some(curtain_wnd_proc),
                    hInstance: hinstance.into(),
                    hbrBackground: black_brush,
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = unsafe { RegisterClassW(&wc) };

                let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
                let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
                let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1);
                let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1);

                let hwnd = match unsafe {
                    CreateWindowExW(
                        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                        class_name,
                        w!("OmniDesk Privacy Shield"),
                        WS_POPUP | WS_VISIBLE,
                        vx,
                        vy,
                        vw,
                        vh,
                        None,
                        None,
                        Some(hinstance.into()),
                        None,
                    )
                } {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = tx.send(Err(format!("CreateWindowExW: {e}")));
                        return;
                    }
                };

                ACTIVE_CURTAIN_HWND.store(hwnd.0 as isize, Ordering::SeqCst);

                if let Err(e) = unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) } {
                    warn!(error = %e, "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) failed");
                }
                let _ = unsafe {
                    RegisterHotKey(
                        Some(hwnd),
                        HOTKEY_EMERGENCY_EXIT,
                        MOD_CONTROL | MOD_ALT,
                        VK_P,
                    )
                };

                // Install low-level physical keyboard & mouse hooks on this message-pump thread
                let kbd_hook = unsafe {
                    SetWindowsHookExW(
                        WH_KEYBOARD_LL,
                        Some(privacy_kbd_ll_proc),
                        Some(hinstance.into()),
                        0,
                    )
                }
                .ok();
                let mouse_hook = unsafe {
                    SetWindowsHookExW(
                        WH_MOUSE_LL,
                        Some(privacy_mouse_ll_proc),
                        Some(hinstance.into()),
                        0,
                    )
                }
                .ok();

                let _ = unsafe { ShowWindow(hwnd, SW_SHOWNA) };
                let _ = tx.send(Ok(hwnd.0 as isize));

                let mut msg = MSG::default();
                while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
                    let _ = unsafe { TranslateMessage(&msg) };
                    unsafe { DispatchMessageW(&msg) };
                }

                if let Some(hk) = kbd_hook {
                    let _ = unsafe { UnhookWindowsHookEx(hk) };
                }
                if let Some(hm) = mouse_hook {
                    let _ = unsafe { UnhookWindowsHookEx(hm) };
                }
                ACTIVE_CURTAIN_HWND.store(0, Ordering::SeqCst);
                if LOCAL_DISMISSED_FLAG.load(Ordering::SeqCst) {
                    dismissed_worker.store(true, Ordering::SeqCst);
                }
            })
            .map_err(|e| format!("failed to spawn Windows privacy thread: {e}"))?;

        match rx.recv() {
            Ok(Ok(hwnd_raw)) => Ok(Self {
                hwnd_raw,
                dismissed,
                thread: Some(thread),
            }),
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(err)
            }
            Err(err) => {
                let _ = thread.join();
                Err(format!("privacy thread startup failed: {err}"))
            }
        }
    }

    pub fn was_locally_dismissed(&self) -> bool {
        self.dismissed.load(Ordering::SeqCst) || LOCAL_DISMISSED_FLAG.load(Ordering::SeqCst)
    }

    pub fn release(&mut self) {
        if self.hwnd_raw != 0 {
            let hwnd = HWND(self.hwnd_raw as *mut _);
            let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
            self.hwnd_raw = 0;
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WindowsCurtainHandle {
    fn drop(&mut self) {
        self.release();
    }
}
