//! Linux kernel `/dev/uinput` virtual HID pointer & keyboard injector (`LinuxUinputSink`)
//! supporting Wayland (GNOME / KDE / Sway / Hyprland), X11, and KMS/DRM consoles, plus
//! cross-platform PC XT Set 1 -> Linux `evdev` (`input-event-codes.h`) scancode mapping.

#[cfg(target_os = "linux")]
use crate::InputSink;
#[cfg(target_os = "linux")]
use omnidesk_proto::{MouseButtonWire, SessionMessage};
#[cfg(target_os = "linux")]
use parking_lot::Mutex;

/// Translates a PC XT Set 1 scancode (including `0xE0xx` extended scancodes)
/// into a Linux `evdev` keycode (`linux/input-event-codes.h`).
pub fn xt_scancode_to_linux_evdev(scancode: u32) -> Option<u16> {
    // Standard XT Set 1 scancodes 0x01..=0x58 map 1:1 to Linux KEY_ESC(1)..=KEY_F12(88)!
    if (0x01..=0x58).contains(&scancode) {
        return Some(scancode as u16);
    }
    match scancode {
        0xE01C => Some(96),  // KEY_KPENTER
        0xE01D => Some(97),  // KEY_RIGHTCTRL
        0xE035 => Some(98),  // KEY_KPSLASH
        0xE038 => Some(100), // KEY_RIGHTALT
        0xE047 => Some(102), // KEY_HOME
        0xE048 => Some(103), // KEY_UP
        0xE049 => Some(104), // KEY_PAGEUP
        0xE04B => Some(105), // KEY_LEFT
        0xE04D => Some(106), // KEY_RIGHT
        0xE04F => Some(107), // KEY_END
        0xE050 => Some(108), // KEY_DOWN
        0xE051 => Some(109), // KEY_PAGEDOWN
        0xE052 => Some(110), // KEY_INSERT
        0xE053 => Some(111), // KEY_DELETE
        0xE05B => Some(125), // KEY_LEFTMETA
        0xE05C => Some(126), // KEY_RIGHTMETA
        _ => None,
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::fd::AsRawFd;

    const EV_SYN: u16 = 0x00;
    const EV_KEY: u16 = 0x01;
    const EV_REL: u16 = 0x02;
    const EV_ABS: u16 = 0x03;

    const SYN_REPORT: u16 = 0;
    const REL_X: u16 = 0x00;
    const REL_Y: u16 = 0x01;
    const REL_HWHEEL: u16 = 0x06;
    const REL_WHEEL: u16 = 0x08;
    const ABS_X: u16 = 0x00;
    const ABS_Y: u16 = 0x01;

    const BTN_LEFT: u16 = 0x110;
    const BTN_RIGHT: u16 = 0x111;
    const BTN_MIDDLE: u16 = 0x112;
    const BTN_SIDE: u16 = 0x113;
    const BTN_EXTRA: u16 = 0x114;

    const UI_DEV_CREATE: libc::c_ulong = 0x5501;
    const UI_DEV_DESTROY: libc::c_ulong = 0x5502;
    const UI_SET_EVBIT: libc::c_ulong = 0x4004_5564;
    const UI_SET_KEYBIT: libc::c_ulong = 0x4004_5565;
    const UI_SET_RELBIT: libc::c_ulong = 0x4004_5566;
    const UI_SET_ABSBIT: libc::c_ulong = 0x4004_5567;
    // _IOW('U', 3, struct uinput_setup [92 bytes]) = 0x405c5503
    const UI_DEV_SETUP: libc::c_ulong = 0x405c_5503;
    // _IOW('U', 4, struct uinput_abs_setup [28 bytes]) = 0x401c5504
    const UI_ABS_SETUP: libc::c_ulong = 0x401c_5504;

    const ABS_MAX_COORD: i32 = 32767;

    #[repr(C)]
    struct InputId {
        bustype: u16,
        vendor: u16,
        product: u16,
        version: u16,
    }

    #[repr(C)]
    struct UinputSetup {
        id: InputId,
        name: [u8; 80],
        ff_effects_max: u32,
    }

    #[repr(C)]
    struct InputAbsInfo {
        value: i32,
        minimum: i32,
        maximum: i32,
        fuzz: i32,
        flat: i32,
        resolution: i32,
    }

    #[repr(C)]
    struct UinputAbsSetup {
        code: u16,
        absinfo: InputAbsInfo,
    }

    #[repr(C)]
    struct InputEvent {
        tv_sec: libc::time_t,
        tv_usec: libc::suseconds_t,
        type_: u16,
        code: u16,
        value: i32,
    }

    struct UinputInner {
        file: File,
        capture_w: u32,
        capture_h: u32,
    }

    /// Kernel-level virtual mouse/tablet/keyboard injector via `/dev/uinput` (Wayland + X11 native).
    pub struct LinuxUinputSink {
        inner: Mutex<UinputInner>,
    }

    impl LinuxUinputSink {
        pub fn open(capture_w: u32, capture_h: u32) -> Result<Self, String> {
            let file = OpenOptions::new()
                .write(true)
                .open("/dev/uinput")
                .or_else(|_| OpenOptions::new().write(true).open("/dev/input/uinput"))
                .map_err(|e| format!("open /dev/uinput failed: {e}"))?;
            let fd = file.as_raw_fd();

            unsafe {
                if libc::ioctl(fd, UI_SET_EVBIT, libc::c_int::from(EV_KEY)) < 0
                    || libc::ioctl(fd, UI_SET_EVBIT, libc::c_int::from(EV_REL)) < 0
                    || libc::ioctl(fd, UI_SET_EVBIT, libc::c_int::from(EV_ABS)) < 0
                    || libc::ioctl(fd, UI_SET_EVBIT, libc::c_int::from(EV_SYN)) < 0
                {
                    return Err("uinput UI_SET_EVBIT failed".to_owned());
                }

                for key in 1..=127i32 {
                    let _ = libc::ioctl(fd, UI_SET_KEYBIT, key);
                }
                for btn in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA] {
                    let _ = libc::ioctl(fd, UI_SET_KEYBIT, libc::c_int::from(btn));
                }
                for rel in [REL_X, REL_Y, REL_WHEEL, REL_HWHEEL] {
                    let _ = libc::ioctl(fd, UI_SET_RELBIT, libc::c_int::from(rel));
                }
                for axis in [ABS_X, ABS_Y] {
                    let _ = libc::ioctl(fd, UI_SET_ABSBIT, libc::c_int::from(axis));
                    let abs_setup = UinputAbsSetup {
                        code: axis,
                        absinfo: InputAbsInfo {
                            value: 0,
                            minimum: 0,
                            maximum: ABS_MAX_COORD,
                            fuzz: 0,
                            flat: 0,
                            resolution: 0,
                        },
                    };
                    let _ = libc::ioctl(fd, UI_ABS_SETUP, &abs_setup);
                }

                let mut name = [0u8; 80];
                let label = b"OmniDesk Virtual HID";
                name[..label.len()].copy_from_slice(label);
                let setup = UinputSetup {
                    id: InputId {
                        bustype: 0x03, // BUS_USB
                        vendor: 0x1D6B,
                        product: 0x0104,
                        version: 1,
                    },
                    name,
                    ff_effects_max: 0,
                };
                if libc::ioctl(fd, UI_DEV_SETUP, &setup) < 0 {
                    return Err("uinput UI_DEV_SETUP failed".to_owned());
                }
                if libc::ioctl(fd, UI_DEV_CREATE) < 0 {
                    return Err("uinput UI_DEV_CREATE failed".to_owned());
                }
            }

            Ok(Self {
                inner: Mutex::new(UinputInner {
                    file,
                    capture_w: capture_w.max(1),
                    capture_h: capture_h.max(1),
                }),
            })
        }

        fn emit(file: &mut File, events: &[(u16, u16, i32)]) -> Result<(), String> {
            for &(type_, code, value) in events {
                let ev = InputEvent {
                    tv_sec: 0,
                    tv_usec: 0,
                    type_,
                    code,
                    value,
                };
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&ev as *const InputEvent).cast::<u8>(),
                        std::mem::size_of::<InputEvent>(),
                    )
                };
                file.write_all(bytes)
                    .map_err(|e| format!("uinput write failed: {e}"))?;
            }
            Ok(())
        }
    }

    impl Drop for LinuxUinputSink {
        fn drop(&mut self) {
            let fd = self.inner.lock().file.as_raw_fd();
            unsafe {
                let _ = libc::ioctl(fd, UI_DEV_DESTROY);
            }
        }
    }

    impl InputSink for LinuxUinputSink {
        fn set_capture_dimensions(&self, capture_w: u32, capture_h: u32) {
            let mut g = self.inner.lock();
            g.capture_w = capture_w.max(1);
            g.capture_h = capture_h.max(1);
        }

        fn dispatch(&self, event: &SessionMessage) -> Result<(), String> {
            let mut g = self.inner.lock();
            match event {
                SessionMessage::PointerMove { x, y, relative } => {
                    if *relative {
                        Self::emit(
                            &mut g.file,
                            &[
                                (EV_REL, REL_X, *x),
                                (EV_REL, REL_Y, *y),
                                (EV_SYN, SYN_REPORT, 0),
                            ],
                        )?;
                    } else {
                        let ax = ((i64::from((*x).max(0)) * i64::from(ABS_MAX_COORD))
                            / i64::from(g.capture_w.saturating_sub(1).max(1)))
                        .clamp(0, i64::from(ABS_MAX_COORD)) as i32;
                        let ay = ((i64::from((*y).max(0)) * i64::from(ABS_MAX_COORD))
                            / i64::from(g.capture_h.saturating_sub(1).max(1)))
                        .clamp(0, i64::from(ABS_MAX_COORD)) as i32;
                        Self::emit(
                            &mut g.file,
                            &[
                                (EV_ABS, ABS_X, ax),
                                (EV_ABS, ABS_Y, ay),
                                (EV_SYN, SYN_REPORT, 0),
                            ],
                        )?;
                    }
                }
                SessionMessage::PointerButton { button, pressed } => {
                    let code = match button {
                        MouseButtonWire::Left => BTN_LEFT,
                        MouseButtonWire::Right => BTN_RIGHT,
                        MouseButtonWire::Middle => BTN_MIDDLE,
                        MouseButtonWire::Back => BTN_SIDE,
                        MouseButtonWire::Forward => BTN_EXTRA,
                    };
                    Self::emit(
                        &mut g.file,
                        &[(EV_KEY, code, i32::from(*pressed)), (EV_SYN, SYN_REPORT, 0)],
                    )?;
                }
                SessionMessage::PointerWheel { delta_x, delta_y } => {
                    let mut batch = Vec::with_capacity(3);
                    if *delta_y != 0 {
                        batch.push((EV_REL, REL_WHEEL, -*delta_y));
                    }
                    if *delta_x != 0 {
                        batch.push((EV_REL, REL_HWHEEL, *delta_x));
                    }
                    if !batch.is_empty() {
                        batch.push((EV_SYN, SYN_REPORT, 0));
                        Self::emit(&mut g.file, &batch)?;
                    }
                }
                SessionMessage::KeyEvent {
                    scancode,
                    keysym,
                    text,
                    pressed,
                    ..
                } => {
                    if let Some(ev_code) = xt_scancode_to_linux_evdev(*scancode) {
                        Self::emit(
                            &mut g.file,
                            &[
                                (EV_KEY, ev_code, i32::from(*pressed)),
                                (EV_SYN, SYN_REPORT, 0),
                            ],
                        )?;
                    } else if let Some((ev_code, needs_shift)) =
                        resolve_translate_evdev(*keysym, text.as_deref())
                    {
                        let mut batch = Vec::with_capacity(4);
                        if needs_shift && *pressed {
                            batch.push((EV_KEY, 42, 1)); // KEY_LEFTSHIFT down
                        }
                        batch.push((EV_KEY, ev_code, i32::from(*pressed)));
                        if needs_shift && *pressed {
                            batch.push((EV_KEY, 42, 0)); // KEY_LEFTSHIFT up
                        }
                        batch.push((EV_SYN, SYN_REPORT, 0));
                        Self::emit(&mut g.file, &batch)?;
                    }
                }
                _ => {}
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::LinuxUinputSink;

/// Maps a printable ASCII character to `(linux_evdev_keycode, requires_shift)` for
/// `KeyboardMode::Translate` / Unicode fallback injection.
pub fn ascii_char_to_linux_evdev(ch: char) -> Option<(u16, bool)> {
    match ch {
        'a' => Some((30, false)),
        'b' => Some((48, false)),
        'c' => Some((46, false)),
        'd' => Some((32, false)),
        'e' => Some((18, false)),
        'f' => Some((33, false)),
        'g' => Some((34, false)),
        'h' => Some((35, false)),
        'i' => Some((23, false)),
        'j' => Some((36, false)),
        'k' => Some((37, false)),
        'l' => Some((38, false)),
        'm' => Some((50, false)),
        'n' => Some((49, false)),
        'o' => Some((24, false)),
        'p' => Some((25, false)),
        'q' => Some((16, false)),
        'r' => Some((19, false)),
        's' => Some((31, false)),
        't' => Some((20, false)),
        'u' => Some((22, false)),
        'v' => Some((47, false)),
        'w' => Some((17, false)),
        'x' => Some((45, false)),
        'y' => Some((21, false)),
        'z' => Some((44, false)),
        'A'..='Z' => ascii_char_to_linux_evdev(ch.to_ascii_lowercase()).map(|(k, _)| (k, true)),
        '1' => Some((2, false)),
        '2' => Some((3, false)),
        '3' => Some((4, false)),
        '4' => Some((5, false)),
        '5' => Some((6, false)),
        '6' => Some((7, false)),
        '7' => Some((8, false)),
        '8' => Some((9, false)),
        '9' => Some((10, false)),
        '0' => Some((11, false)),
        '!' => Some((2, true)),
        '@' => Some((3, true)),
        '#' => Some((4, true)),
        '$' => Some((5, true)),
        '%' => Some((6, true)),
        '^' => Some((7, true)),
        '&' => Some((8, true)),
        '*' => Some((9, true)),
        '(' => Some((10, true)),
        ')' => Some((11, true)),
        '-' => Some((12, false)),
        '_' => Some((12, true)),
        '=' => Some((13, false)),
        '+' => Some((13, true)),
        '[' => Some((26, false)),
        '{' => Some((26, true)),
        ']' => Some((27, false)),
        '}' => Some((27, true)),
        ';' => Some((39, false)),
        ':' => Some((39, true)),
        '\'' => Some((40, false)),
        '"' => Some((40, true)),
        '`' => Some((41, false)),
        '~' => Some((41, true)),
        '\\' => Some((43, false)),
        '|' => Some((43, true)),
        ',' => Some((51, false)),
        '<' => Some((51, true)),
        '.' => Some((52, false)),
        '>' => Some((52, true)),
        '/' => Some((53, false)),
        '?' => Some((53, true)),
        ' ' => Some((57, false)),
        '\n' | '\r' => Some((28, false)),
        '\t' => Some((15, false)),
        '\x08' => Some((14, false)),
        '\x1b' => Some((1, false)),
        _ => None,
    }
}

/// Maps an X11 keysym (`0x0020..=0x007E` or `0xFF00..`) to `(linux_evdev_keycode, requires_shift)`.
pub fn keysym_to_linux_evdev(keysym: u32) -> Option<(u16, bool)> {
    if (0x20..=0x7E).contains(&keysym)
        && let Some(ch) = char::from_u32(keysym)
    {
        return ascii_char_to_linux_evdev(ch);
    }
    match keysym {
        0xFF08 => Some((14, false)),  // BackSpace
        0xFF09 => Some((15, false)),  // Tab
        0xFF0D => Some((28, false)),  // Return
        0xFF1B => Some((1, false)),   // Escape
        0xFF50 => Some((102, false)), // Home
        0xFF51 => Some((105, false)), // Left
        0xFF52 => Some((103, false)), // Up
        0xFF53 => Some((106, false)), // Right
        0xFF54 => Some((108, false)), // Down
        0xFF55 => Some((104, false)), // Page_Up
        0xFF56 => Some((109, false)), // Page_Down
        0xFF57 => Some((107, false)), // End
        0xFF63 => Some((110, false)), // Insert
        0xFFFF => Some((111, false)), // Delete
        0xFFBE => Some((59, false)),  // F1
        0xFFBF => Some((60, false)),  // F2
        0xFFC0 => Some((61, false)),  // F3
        0xFFC1 => Some((62, false)),  // F4
        0xFFC2 => Some((63, false)),  // F5
        0xFFC3 => Some((64, false)),  // F6
        0xFFC4 => Some((65, false)),  // F7
        0xFFC5 => Some((66, false)),  // F8
        0xFFC6 => Some((67, false)),  // F9
        0xFFC7 => Some((68, false)),  // F10
        0xFFC8 => Some((87, false)),  // F11
        0xFFC9 => Some((88, false)),  // F12
        0xFFE1 => Some((42, false)),  // Shift_L
        0xFFE2 => Some((54, false)),  // Shift_R
        0xFFE3 => Some((29, false)),  // Control_L
        0xFFE4 => Some((97, false)),  // Control_R
        0xFFE9 => Some((56, false)),  // Alt_L
        0xFFEA => Some((100, false)), // Alt_R
        _ => None,
    }
}

pub fn resolve_translate_evdev(keysym: Option<u32>, text: Option<&str>) -> Option<(u16, bool)> {
    if let Some(ks) = keysym
        && let Some(res) = keysym_to_linux_evdev(ks)
    {
        return Some(res);
    }
    text.and_then(|t| t.chars().next())
        .and_then(ascii_char_to_linux_evdev)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xt_scancode_to_linux_evdev_maps_standard_and_extended_keys() {
        assert_eq!(xt_scancode_to_linux_evdev(0x01), Some(1)); // KEY_ESC
        assert_eq!(xt_scancode_to_linux_evdev(0x1E), Some(30)); // KEY_A
        assert_eq!(xt_scancode_to_linux_evdev(0xE048), Some(103)); // KEY_UP
        assert_eq!(xt_scancode_to_linux_evdev(0xE053), Some(111)); // KEY_DELETE
        assert_eq!(xt_scancode_to_linux_evdev(0x00), None);
    }

    #[test]
    fn translate_keysym_and_unicode_ascii_map_to_evdev() {
        assert_eq!(
            resolve_translate_evdev(Some(0x0041), None),
            Some((30, true))
        ); // 'A'
        assert_eq!(resolve_translate_evdev(None, Some("?")), Some((53, true)));
        assert_eq!(
            resolve_translate_evdev(Some(0xFF0D), None),
            Some((28, false))
        ); // Return
        assert_eq!(
            resolve_translate_evdev(Some(0xFFFF), None),
            Some((111, false))
        ); // Delete
    }
}
