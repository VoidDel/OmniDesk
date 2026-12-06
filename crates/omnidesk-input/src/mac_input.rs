//! macOS native keyboard, mouse, and scroll wheel input injection via `ApplicationServices` /
//! `CoreGraphics` (`CGEventCreateMouseEvent`, `CGEventCreateKeyboardEvent`, `CGEventPost`),
//! plus cross-platform PC XT Set 1 scancode -> Apple `CGKeyCode` (`kVK_*`) translation.

#[cfg(target_os = "macos")]
use crate::InputSink;
#[cfg(target_os = "macos")]
use omnidesk_proto::{MouseButtonWire, SessionMessage};
#[cfg(target_os = "macos")]
use parking_lot::Mutex;

/// Translates a PC XT Set 1 hardware scancode (including `0xE0xx` extended scancodes)
/// into a macOS `CGKeyCode` (`Events.h` `kVK_*` virtual keycode).
pub fn xt_scancode_to_macos_keycode(scancode: u32) -> Option<u16> {
    match scancode {
        0x01 => Some(0x35),          // Escape
        0x02 => Some(0x12),          // 1
        0x03 => Some(0x13),          // 2
        0x04 => Some(0x14),          // 3
        0x05 => Some(0x15),          // 4
        0x06 => Some(0x17),          // 5
        0x07 => Some(0x16),          // 6
        0x08 => Some(0x1A),          // 7
        0x09 => Some(0x1C),          // 8
        0x0A => Some(0x19),          // 9
        0x0B => Some(0x1D),          // 0
        0x0C => Some(0x1B),          // Minus
        0x0D => Some(0x18),          // Equal
        0x0E => Some(0x33),          // Backspace (Delete)
        0x0F => Some(0x30),          // Tab
        0x10 => Some(0x0C),          // Q
        0x11 => Some(0x0D),          // W
        0x12 => Some(0x0E),          // E
        0x13 => Some(0x0F),          // R
        0x14 => Some(0x11),          // T
        0x15 => Some(0x10),          // Y
        0x16 => Some(0x20),          // U
        0x17 => Some(0x22),          // I
        0x18 => Some(0x1F),          // O
        0x19 => Some(0x23),          // P
        0x1A => Some(0x21),          // LeftBracket
        0x1B => Some(0x1E),          // RightBracket
        0x1C | 0xE01C => Some(0x24), // Return
        0x1D => Some(0x3B),          // LeftControl
        0xE01D => Some(0x3E),        // RightControl
        0x1E => Some(0x00),          // A
        0x1F => Some(0x01),          // S
        0x20 => Some(0x02),          // D
        0x21 => Some(0x03),          // F
        0x22 => Some(0x05),          // G
        0x23 => Some(0x04),          // H
        0x24 => Some(0x26),          // J
        0x25 => Some(0x28),          // K
        0x26 => Some(0x25),          // L
        0x27 => Some(0x29),          // Semicolon
        0x28 => Some(0x27),          // Quote
        0x29 => Some(0x32),          // Grave
        0x2A => Some(0x38),          // LeftShift
        0x2B => Some(0x2A),          // Backslash
        0x2C => Some(0x06),          // Z
        0x2D => Some(0x07),          // X
        0x2E => Some(0x08),          // C
        0x2F => Some(0x09),          // V
        0x30 => Some(0x0B),          // B
        0x31 => Some(0x2D),          // N
        0x32 => Some(0x2E),          // M
        0x33 => Some(0x2B),          // Comma
        0x34 => Some(0x2F),          // Period
        0x35 => Some(0x2C),          // Slash
        0x36 => Some(0x3C),          // RightShift
        0x38 => Some(0x3A),          // LeftOption (Alt)
        0xE038 => Some(0x3D),        // RightOption (AltGr)
        0x39 => Some(0x31),          // Space
        0x3A => Some(0x39),          // CapsLock
        0x3B => Some(0x7A),          // F1
        0x3C => Some(0x78),          // F2
        0x3D => Some(0x63),          // F3
        0x3E => Some(0x76),          // F4
        0x3F => Some(0x60),          // F5
        0x40 => Some(0x61),          // F6
        0x41 => Some(0x62),          // F7
        0x42 => Some(0x64),          // F8
        0x43 => Some(0x65),          // F9
        0x44 => Some(0x6D),          // F10
        0x57 => Some(0x67),          // F11
        0x58 => Some(0x6F),          // F12
        0xE047 => Some(0x73),        // Home
        0xE048 => Some(0x7E),        // UpArrow
        0xE049 => Some(0x74),        // PageUp
        0xE04B => Some(0x7B),        // LeftArrow
        0xE04D => Some(0x7C),        // RightArrow
        0xE04F => Some(0x77),        // End
        0xE050 => Some(0x7D),        // DownArrow
        0xE051 => Some(0x79),        // PageDown
        0xE053 => Some(0x75),        // ForwardDelete
        0xE05B => Some(0x37),        // LeftCommand (Meta)
        0xE05C => Some(0x36),        // RightCommand
        _ => None,
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    const K_CG_HID_EVENT_TAP: u32 = 0;
    const K_CG_SCROLL_EVENT_UNIT_LINE: u32 = 1;

    const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
    const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
    const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
    const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
    const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
    const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
    const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;

    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayPixelsWide(display: u32) -> usize;
        fn CGDisplayPixelsHigh(display: u32) -> usize;
        fn CGEventCreateMouseEvent(
            source: *const c_void,
            mouse_type: u32,
            mouse_cursor_position: CGPoint,
            mouse_button: u32,
        ) -> *mut c_void;
        fn CGEventCreateKeyboardEvent(
            source: *const c_void,
            virtual_key: u16,
            key_down: bool,
        ) -> *mut c_void;
        fn CGEventKeyboardSetUnicodeString(
            event: *mut c_void,
            string_length: usize,
            unicode_string: *const u16,
        );
        fn CGEventCreateScrollWheelEvent2(
            source: *const c_void,
            units: u32,
            wheel_count: u32,
            wheel1: i32,
            wheel2: i32,
            wheel3: i32,
        ) -> *mut c_void;
        fn CGEventPost(tap: u32, event: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    struct MacInputState {
        capture_w: u32,
        capture_h: u32,
        last_pt: CGPoint,
    }

    /// Native macOS input injector backed by `CGEventPost(kCGHIDEventTap, ...)`.
    pub struct MacOsInputSink {
        state: Mutex<MacInputState>,
    }

    impl MacOsInputSink {
        pub fn open(capture_w: u32, capture_h: u32) -> Self {
            Self {
                state: Mutex::new(MacInputState {
                    capture_w: capture_w.max(1),
                    capture_h: capture_h.max(1),
                    last_pt: CGPoint { x: 0.0, y: 0.0 },
                }),
            }
        }
    }

    impl InputSink for MacOsInputSink {
        fn set_capture_dimensions(&self, capture_w: u32, capture_h: u32) {
            let mut st = self.state.lock();
            st.capture_w = capture_w.max(1);
            st.capture_h = capture_h.max(1);
        }

        fn dispatch(&self, event: &SessionMessage) -> Result<(), String> {
            match event {
                SessionMessage::PointerMove { x, y, relative } => {
                    let pt = {
                        let mut st = self.state.lock();
                        let main = unsafe { CGMainDisplayID() };
                        let sw = (unsafe { CGDisplayPixelsWide(main) } as f64).max(1.0);
                        let sh = (unsafe { CGDisplayPixelsHigh(main) } as f64).max(1.0);
                        let next = if *relative {
                            CGPoint {
                                x: (st.last_pt.x + f64::from(*x)).clamp(0.0, sw - 1.0),
                                y: (st.last_pt.y + f64::from(*y)).clamp(0.0, sh - 1.0),
                            }
                        } else {
                            CGPoint {
                                x: (f64::from(*x) * sw / f64::from(st.capture_w))
                                    .clamp(0.0, sw - 1.0),
                                y: (f64::from(*y) * sh / f64::from(st.capture_h))
                                    .clamp(0.0, sh - 1.0),
                            }
                        };
                        st.last_pt = next;
                        next
                    };
                    let ev = unsafe {
                        CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_MOUSE_MOVED, pt, 0)
                    };
                    if ev.is_null() {
                        return Err("CGEventCreateMouseEvent failed".to_owned());
                    }
                    unsafe {
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev);
                    }
                }
                SessionMessage::PointerButton { button, pressed } => {
                    let pt = self.state.lock().last_pt;
                    let (ev_type, cg_btn) = match (button, *pressed) {
                        (MouseButtonWire::Left, true) => (K_CG_EVENT_LEFT_MOUSE_DOWN, 0),
                        (MouseButtonWire::Left, false) => (K_CG_EVENT_LEFT_MOUSE_UP, 0),
                        (MouseButtonWire::Right, true) => (K_CG_EVENT_RIGHT_MOUSE_DOWN, 1),
                        (MouseButtonWire::Right, false) => (K_CG_EVENT_RIGHT_MOUSE_UP, 1),
                        (MouseButtonWire::Middle, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 2),
                        (MouseButtonWire::Middle, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 2),
                        (MouseButtonWire::Back, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 3),
                        (MouseButtonWire::Back, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 3),
                        (MouseButtonWire::Forward, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 4),
                        (MouseButtonWire::Forward, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 4),
                    };
                    let ev =
                        unsafe { CGEventCreateMouseEvent(std::ptr::null(), ev_type, pt, cg_btn) };
                    if ev.is_null() {
                        return Err("CGEventCreateMouseEvent(button) failed".to_owned());
                    }
                    unsafe {
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev);
                    }
                }
                SessionMessage::PointerWheel { delta_x, delta_y } => {
                    let ev = unsafe {
                        CGEventCreateScrollWheelEvent2(
                            std::ptr::null(),
                            K_CG_SCROLL_EVENT_UNIT_LINE,
                            2,
                            -*delta_y,
                            -*delta_x,
                            0,
                        )
                    };
                    if !ev.is_null() {
                        unsafe {
                            CGEventPost(K_CG_HID_EVENT_TAP, ev);
                            CFRelease(ev);
                        }
                    }
                }
                SessionMessage::KeyEvent {
                    scancode,
                    text,
                    pressed,
                    ..
                } => {
                    if let Some(vk) = xt_scancode_to_macos_keycode(*scancode) {
                        let ev =
                            unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), vk, *pressed) };
                        if !ev.is_null() {
                            unsafe {
                                CGEventPost(K_CG_HID_EVENT_TAP, ev);
                                CFRelease(ev);
                            }
                        }
                    } else if let Some(t) = text.as_deref().filter(|s| !s.is_empty()) {
                        let utf16: Vec<u16> = t.encode_utf16().collect();
                        let ev =
                            unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), 0, *pressed) };
                        if !ev.is_null() {
                            unsafe {
                                CGEventKeyboardSetUnicodeString(ev, utf16.len(), utf16.as_ptr());
                                CGEventPost(K_CG_HID_EVENT_TAP, ev);
                                CFRelease(ev);
                            }
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
pub use imp::MacOsInputSink;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xt_scancode_to_macos_vk_maps_modifiers_letters_and_arrows() {
        assert_eq!(xt_scancode_to_macos_keycode(0x1E), Some(0x00)); // 'A' -> kVK_ANSI_A
        assert_eq!(xt_scancode_to_macos_keycode(0x1C), Some(0x24)); // Enter -> kVK_Return
        assert_eq!(xt_scancode_to_macos_keycode(0xE048), Some(0x7E)); // Up -> kVK_UpArrow
        assert_eq!(xt_scancode_to_macos_keycode(0xE05B), Some(0x37)); // Meta -> kVK_Command
        assert_eq!(xt_scancode_to_macos_keycode(0xFFFF), None);
    }
}
