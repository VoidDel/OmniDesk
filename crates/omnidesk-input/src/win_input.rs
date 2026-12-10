//! Native Windows mouse & keyboard injection via Win32 `SendInput` (with `OMNIDESK_SYNTHETIC_EXTRA`
//! tagging, virtual-desktop multi-monitor coordinate mapping, Unicode text injection, and `SendSAS`).

use crate::InputSink;
use omnidesk_proto::{MouseButtonWire, SessionMessage};
use parking_lot::Mutex;
use std::mem::size_of;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, GetThreadDesktop,
    GetUserObjectInformationW, HDESK, OpenInputDesktop, SetThreadDesktop, UOI_NAME,
};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT,
    SendInput, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    WHEEL_DELTA,
};
use windows::core::{s, w};

/// Tag stamped into `dwExtraInfo` of all synthetic Win32 input events so local physical input
/// hooks (e.g. privacy desktop lock) can allow remote controller input through while blocking local HID.
pub const OMNIDESK_SYNTHETIC_EXTRA: usize = 0x4F4D_4E49;

const XBUTTON1_DATA: u32 = 0x0001;
const XBUTTON2_DATA: u32 = 0x0002;

#[derive(Debug, Clone, Copy)]
struct WinCaptureRect {
    origin_x: i32,
    origin_y: i32,
    capture_w: u32,
    capture_h: u32,
}

/// Real Windows pointer/keyboard injector backed by Win32 `SendInput`.
pub struct WindowsInputSink {
    rect: Mutex<WinCaptureRect>,
}

impl WindowsInputSink {
    pub fn open(capture_w: u32, capture_h: u32) -> Self {
        Self {
            rect: Mutex::new(WinCaptureRect {
                origin_x: 0,
                origin_y: 0,
                capture_w: capture_w.max(1),
                capture_h: capture_h.max(1),
            }),
        }
    }

    pub fn set_monitor_origin(&self, origin_x: i32, origin_y: i32) {
        let mut r = self.rect.lock();
        r.origin_x = origin_x;
        r.origin_y = origin_y;
    }

    /// Maps a capture-space pixel `(x, y)` into Win32 `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`
    /// normalized `[0..=65535]` coordinates.
    pub fn map_to_virtual_desktop(&self, x: i32, y: i32) -> (i32, i32) {
        let r = *self.rect.lock();
        let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
        let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
        let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1);
        let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1);

        let abs_px_x = r.origin_x.saturating_add(x.clamp(0, r.capture_w as i32));
        let abs_px_y = r.origin_y.saturating_add(y.clamp(0, r.capture_h as i32));

        let nx = (((i64::from(abs_px_x - vx) * 65_535) + i64::from(vw / 2)) / i64::from(vw))
            .clamp(0, 65_535) as i32;
        let ny = (((i64::from(abs_px_y - vy) * 65_535) + i64::from(vh / 2)) / i64::from(vh))
            .clamp(0, 65_535) as i32;
        (nx, ny)
    }
}

static SAS_HANDLER: std::sync::OnceLock<fn() -> Result<(), String>> = std::sync::OnceLock::new();

/// Lets the session agent pass Ctrl+Alt+Del on to the system service, which is the only process
/// Windows accepts it from.
pub fn set_sas_handler(handler: fn() -> Result<(), String>) {
    let _ = SAS_HANDLER.set(handler);
}

/// Triggers Windows Secure Attention Sequence (`Ctrl+Alt+Del`).
pub fn send_sas_ctrl_alt_del() -> Result<(), String> {
    match SAS_HANDLER.get() {
        Some(handler) => handler(),
        None => send_sas_from_service(),
    }
}

/// Calls `sas.dll!SendSAS`. Windows ignores it unless the caller is a LocalSystem service and
/// the `SoftwareSASGeneration` policy allows services.
pub fn send_sas_from_service() -> Result<(), String> {
    type SendSasFn = unsafe extern "system" fn(as_user: i32);
    let module = unsafe { LoadLibraryW(w!("sas.dll")) }
        .map_err(|e| format!("LoadLibraryW(sas.dll) failed: {e}"))?;
    let proc = unsafe { GetProcAddress(module, s!("SendSAS")) }
        .ok_or_else(|| "SendSAS export not found in sas.dll".to_owned())?;
    let func: SendSasFn = unsafe { std::mem::transmute(proc) };
    unsafe {
        func(0); // FALSE = called from service/system context
    }
    Ok(())
}

fn desktop_name(desktop: HDESK) -> Option<Vec<u16>> {
    let mut buf = [0u16; 64];
    // SAFETY: `buf` is valid for the stated number of bytes.
    unsafe {
        GetUserObjectInformationW(
            HANDLE(desktop.0),
            UOI_NAME,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 2) as u32,
            None,
        )
    }
    .ok()?;
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(buf[..len].to_vec())
}

thread_local! {
    /// The desktop this thread switched to. It has to stay open while the thread uses it.
    static CURRENT_DESKTOP: std::cell::Cell<Option<HDESK>> = const { std::cell::Cell::new(None) };
    static LAST_DESKTOP_CHECK: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// Switches the calling thread onto the currently active Windows input desktop
/// (`Default`, `Winlogon` lock screen, or UAC Secure Desktop) so `SendInput` succeeds
/// across lock-screen and UAC transitions. Returns whether the thread changed desktop.
/// Only SYSTEM can open the secure desktop.
pub fn sync_thread_to_input_desktop() -> bool {
    // SAFETY: plain Win32 calls; every opened handle is either kept in `CURRENT_DESKTOP` or closed.
    unsafe {
        let Ok(input) = OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(0x01FF),
        ) else {
            return false;
        };
        let here = GetThreadDesktop(GetCurrentThreadId())
            .ok()
            .and_then(desktop_name);
        if here == desktop_name(input) || SetThreadDesktop(input).is_err() {
            let _ = CloseDesktop(input);
            return false;
        }
        if let Some(previous) = CURRENT_DESKTOP.replace(Some(input)) {
            let _ = CloseDesktop(previous);
        }
        true
    }
}

/// `SendInput` reports success even when the thread's desktop is no longer the visible one, so
/// look for a switch a few times per second.
fn follow_input_desktop() {
    let now = Instant::now();
    let due = LAST_DESKTOP_CHECK
        .get()
        .is_none_or(|at| now.duration_since(at) >= Duration::from_millis(200));
    if due {
        LAST_DESKTOP_CHECK.set(Some(now));
        sync_thread_to_input_desktop();
    }
}

fn send_inputs(inputs: &[INPUT]) -> Result<(), String> {
    if inputs.is_empty() {
        return Ok(());
    }
    follow_input_desktop();
    let mut sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
    if sent == 0 && sync_thread_to_input_desktop() {
        sent = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
    }
    if sent == 0 {
        return Err("Win32 SendInput returned 0 (blocked by UIPI or desktop switch)".to_owned());
    }
    Ok(())
}

impl InputSink for WindowsInputSink {
    fn set_capture_dimensions(&self, capture_w: u32, capture_h: u32) {
        let mut r = self.rect.lock();
        r.capture_w = capture_w.max(1);
        r.capture_h = capture_h.max(1);
    }

    fn set_monitor_origin(&self, origin_x: i32, origin_y: i32) {
        WindowsInputSink::set_monitor_origin(self, origin_x, origin_y);
    }

    fn send_sas(&self) -> Result<(), String> {
        send_sas_ctrl_alt_del()
    }

    fn dispatch(&self, event: &SessionMessage) -> Result<(), String> {
        match event {
            SessionMessage::PointerMove { x, y, relative } => {
                let (dx, dy, flags) = if *relative {
                    (*x, *y, MOUSEEVENTF_MOVE)
                } else {
                    let (nx, ny) = self.map_to_virtual_desktop(*x, *y);
                    (
                        nx,
                        ny,
                        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    )
                };
                let inp = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx,
                            dy,
                            mouseData: 0,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: OMNIDESK_SYNTHETIC_EXTRA,
                        },
                    },
                };
                send_inputs(&[inp])
            }
            SessionMessage::PointerButton { button, pressed } => {
                let (flags, data) = match (button, *pressed) {
                    (MouseButtonWire::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                    (MouseButtonWire::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButtonWire::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButtonWire::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButtonWire::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButtonWire::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButtonWire::Back, true) => (MOUSEEVENTF_XDOWN, XBUTTON1_DATA),
                    (MouseButtonWire::Back, false) => (MOUSEEVENTF_XUP, XBUTTON1_DATA),
                    (MouseButtonWire::Forward, true) => (MOUSEEVENTF_XDOWN, XBUTTON2_DATA),
                    (MouseButtonWire::Forward, false) => (MOUSEEVENTF_XUP, XBUTTON2_DATA),
                };
                let inp = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: data,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: OMNIDESK_SYNTHETIC_EXTRA,
                        },
                    },
                };
                send_inputs(&[inp])
            }
            SessionMessage::PointerWheel { delta_x, delta_y } => {
                let mut batch = Vec::with_capacity(2);
                if *delta_y != 0 {
                    let notches = wheel_mouse_data(*delta_y, true);
                    batch.push(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: notches as u32,
                                dwFlags: MOUSEEVENTF_WHEEL,
                                time: 0,
                                dwExtraInfo: OMNIDESK_SYNTHETIC_EXTRA,
                            },
                        },
                    });
                }
                if *delta_x != 0 {
                    let notches = wheel_mouse_data(*delta_x, false);
                    batch.push(INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: notches as u32,
                                dwFlags: MOUSEEVENTF_HWHEEL,
                                time: 0,
                                dwExtraInfo: OMNIDESK_SYNTHETIC_EXTRA,
                            },
                        },
                    });
                }
                send_inputs(&batch)
            }
            SessionMessage::KeyEvent {
                scancode,
                text,
                pressed,
                ..
            } => {
                if *scancode > 0 {
                    let extended = (*scancode & 0xE000) == 0xE000 || (*scancode & 0xFF00) == 0xE000;
                    let scan = (*scancode & 0xFF) as u16;
                    let mut flags = KEYEVENTF_SCANCODE;
                    if extended {
                        flags |= KEYEVENTF_EXTENDEDKEY;
                    }
                    if !*pressed {
                        flags |= KEYEVENTF_KEYUP;
                    }
                    let inp = INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(0),
                                wScan: scan,
                                dwFlags: flags,
                                time: 0,
                                dwExtraInfo: OMNIDESK_SYNTHETIC_EXTRA,
                            },
                        },
                    };
                    send_inputs(&[inp])
                } else if let Some(s) = text {
                    let mut batch = Vec::new();
                    for unit in s.encode_utf16() {
                        let mut flags = KEYEVENTF_UNICODE;
                        if !*pressed {
                            flags |= KEYEVENTF_KEYUP;
                        }
                        batch.push(INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: VIRTUAL_KEY(0),
                                    wScan: unit,
                                    dwFlags: flags,
                                    time: 0,
                                    dwExtraInfo: OMNIDESK_SYNTHETIC_EXTRA,
                                },
                            },
                        });
                    }
                    send_inputs(&batch)
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }
}

/// `mouseData` for `MOUSEEVENTF_WHEEL` / `MOUSEEVENTF_HWHEEL` from a wire wheel delta.
///
/// The wire uses DOM orientation (positive `delta_y` = scroll down), while Windows treats a
/// positive vertical wheel value as rotation away from the user (scroll up); horizontal agrees.
fn wheel_mouse_data(delta: i32, vertical: bool) -> i32 {
    let notches = delta.clamp(-10, 10) * (WHEEL_DELTA as i32);
    if vertical { -notches } else { notches }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wheel_down_on_the_wire_scrolls_down_on_windows() {
        // DOM wheel down (deltaY > 0) must become a negative WHEEL value (toward the user).
        assert_eq!(wheel_mouse_data(1, true), -(WHEEL_DELTA as i32));
        assert_eq!(wheel_mouse_data(-1, true), WHEEL_DELTA as i32);
        // Horizontal: DOM right and Windows HWHEEL right are both positive.
        assert_eq!(wheel_mouse_data(1, false), WHEEL_DELTA as i32);
        assert_eq!(wheel_mouse_data(50, true), -10 * (WHEEL_DELTA as i32));
    }

    #[test]
    fn virtual_desktop_mapping_stays_within_normalized_bounds() {
        let sink = WindowsInputSink::open(1920, 1080);
        let (x0, y0) = sink.map_to_virtual_desktop(0, 0);
        let (x1, y1) = sink.map_to_virtual_desktop(1920, 1080);
        assert!((0..=65_535).contains(&x0));
        assert!((0..=65_535).contains(&y0));
        assert!((0..=65_535).contains(&x1));
        assert!((0..=65_535).contains(&y1));
        assert!(x1 >= x0 && y1 >= y0);
    }
}
