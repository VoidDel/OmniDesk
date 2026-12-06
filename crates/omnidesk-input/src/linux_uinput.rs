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
                    scancode, pressed, ..
                } => {
                    if let Some(ev_code) = xt_scancode_to_linux_evdev(*scancode) {
                        Self::emit(
                            &mut g.file,
                            &[
                                (EV_KEY, ev_code, i32::from(*pressed)),
                                (EV_SYN, SYN_REPORT, 0),
                            ],
                        )?;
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
}
