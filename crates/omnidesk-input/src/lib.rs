//! Keyboard mapping modes, pointer coordinate scaling, touch-to-pointer translation,
//! and native OS input injection (Windows Win32 `SendInput` & Linux X11 `XTest`).

use omnidesk_proto::{MouseButtonWire, SessionMessage};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardMode {
    #[default]
    Auto,
    /// Positional physical scancode mapping (ideal for cross-OS shortcuts).
    Map,
    /// Character/layout-aware translation.
    Translate,
    Legacy,
}

/// Normalizes client viewport coordinates `(client_x, client_y)` to remote display pixel coordinates.
pub fn map_viewport_to_display(
    client_x: f64,
    client_y: f64,
    viewport_w: f64,
    viewport_h: f64,
    display_w: u32,
    display_h: u32,
) -> (i32, i32) {
    if viewport_w <= 1.0 || viewport_h <= 1.0 {
        return (0, 0);
    }
    let nx = (client_x / viewport_w).clamp(0.0, 1.0);
    let ny = (client_y / viewport_h).clamp(0.0, 1.0);
    let rx = (nx * f64::from(display_w.saturating_sub(1))).round() as i32;
    let ry = (ny * f64::from(display_h.saturating_sub(1))).round() as i32;
    (rx, ry)
}

/// Translates normalized DOM/UI key events into wire `SessionMessage::KeyEvent` according to `KeyboardMode`.
pub fn build_key_message(
    mode: KeyboardMode,
    scancode: u32,
    keysym: Option<u32>,
    text: Option<String>,
    pressed: bool,
) -> SessionMessage {
    match mode {
        KeyboardMode::Map => SessionMessage::KeyEvent {
            scancode,
            keysym: None,
            text: None,
            pressed,
        },
        KeyboardMode::Translate => SessionMessage::KeyEvent {
            scancode: 0,
            keysym,
            text,
            pressed,
        },
        KeyboardMode::Auto | KeyboardMode::Legacy => SessionMessage::KeyEvent {
            scancode,
            keysym,
            text,
            pressed,
        },
    }
}

/// Trait implemented by platform event sinks.
pub trait InputSink: Send + Sync {
    fn dispatch(&self, event: &SessionMessage) -> Result<(), String>;
}

/// In-memory event sink used for loopback sessions and automated tests.
#[derive(Default)]
pub struct RecordedInputSink {
    events: Mutex<Vec<SessionMessage>>,
}

impl RecordedInputSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn take_events(&self) -> Vec<SessionMessage> {
        std::mem::take(&mut *self.events.lock())
    }
}

impl InputSink for RecordedInputSink {
    fn dispatch(&self, event: &SessionMessage) -> Result<(), String> {
        let _ = MouseButtonWire::Left;
        self.events.lock().push(event.clone());
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) mod win_input {
    use omnidesk_proto::{MouseButtonWire, SessionMessage};

    const INPUT_MOUSE: u32 = 0;
    const INPUT_KEYBOARD: u32 = 1;

    const MOUSEEVENTF_MOVE: u32 = 0x0001;
    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
    const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
    const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
    const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
    const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
    const MOUSEEVENTF_XDOWN: u32 = 0x0080;
    const MOUSEEVENTF_XUP: u32 = 0x0100;
    const MOUSEEVENTF_WHEEL: u32 = 0x0800;
    const MOUSEEVENTF_HWHEEL: u32 = 0x01000;
    const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
    const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

    const XBUTTON1: u32 = 0x0001;
    const XBUTTON2: u32 = 0x0002;

    const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;
    const KEYEVENTF_SCANCODE: u32 = 0x0008;

    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct MouseInput {
        pub dx: i32,
        pub dy: i32,
        pub mouse_data: u32,
        pub dw_flags: u32,
        pub time: u32,
        pub dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct KeybdInput {
        pub w_vk: u16,
        pub w_scan: u16,
        pub dw_flags: u32,
        pub time: u32,
        pub dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) union InputUnion {
        pub mi: MouseInput,
        pub ki: KeybdInput,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Input {
        pub type_: u32,
        pub u: InputUnion,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendInput(c_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
        fn GetSystemMetrics(n_index: i32) -> i32;
    }

    fn send_one(inp: Input) -> Result<(), String> {
        let sent = unsafe { SendInput(1, &inp, std::mem::size_of::<Input>() as i32) };
        if sent == 0 {
            Err("Win32 SendInput returned 0".to_owned())
        } else {
            Ok(())
        }
    }

    pub fn inject(
        event: &SessionMessage,
        display_bounds: (i32, i32, u32, u32),
        frame_size: (u32, u32),
    ) -> Result<(), String> {
        match event {
            SessionMessage::PointerMove { x, y, relative } => {
                if *relative {
                    send_one(Input {
                        type_: INPUT_MOUSE,
                        u: InputUnion {
                            mi: MouseInput {
                                dx: *x,
                                dy: *y,
                                mouse_data: 0,
                                dw_flags: MOUSEEVENTF_MOVE,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    })
                } else {
                    let (mon_x, mon_y, mon_w, mon_h) = display_bounds;
                    let (fw, fh) = (frame_size.0.max(1), frame_size.1.max(1));
                    let desk_x = mon_x
                        + ((*x as i64 * i64::from(mon_w.max(1))) / i64::from(fw)) as i32;
                    let desk_y = mon_y
                        + ((*y as i64 * i64::from(mon_h.max(1))) / i64::from(fh)) as i32;

                    let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
                    let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
                    let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1);
                    let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1);

                    let abs_x = (((desk_x - vx) as i64 * 65535) / i64::from((vw - 1).max(1)))
                        .clamp(0, 65535) as i32;
                    let abs_y = (((desk_y - vy) as i64 * 65535) / i64::from((vh - 1).max(1)))
                        .clamp(0, 65535) as i32;

                    send_one(Input {
                        type_: INPUT_MOUSE,
                        u: InputUnion {
                            mi: MouseInput {
                                dx: abs_x,
                                dy: abs_y,
                                mouse_data: 0,
                                dw_flags: MOUSEEVENTF_MOVE
                                    | MOUSEEVENTF_ABSOLUTE
                                    | MOUSEEVENTF_VIRTUALDESK,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    })
                }
            }
            SessionMessage::PointerButton { button, pressed } => {
                let (flags, data) = match (button, *pressed) {
                    (MouseButtonWire::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                    (MouseButtonWire::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButtonWire::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButtonWire::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButtonWire::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButtonWire::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButtonWire::Back, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
                    (MouseButtonWire::Back, false) => (MOUSEEVENTF_XUP, XBUTTON1),
                    (MouseButtonWire::Forward, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
                    (MouseButtonWire::Forward, false) => (MOUSEEVENTF_XUP, XBUTTON2),
                };
                send_one(Input {
                    type_: INPUT_MOUSE,
                    u: InputUnion {
                        mi: MouseInput {
                            dx: 0,
                            dy: 0,
                            mouse_data: data,
                            dw_flags: flags,
                            time: 0,
                            dw_extra_info: 0,
                        },
                    },
                })
            }
            SessionMessage::PointerWheel { delta_x, delta_y } => {
                if *delta_y != 0 {
                    let wheel = (-delta_y).clamp(-10, 10) * 120;
                    send_one(Input {
                        type_: INPUT_MOUSE,
                        u: InputUnion {
                            mi: MouseInput {
                                dx: 0,
                                dy: 0,
                                mouse_data: wheel as u32,
                                dw_flags: MOUSEEVENTF_WHEEL,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    })?;
                }
                if *delta_x != 0 {
                    let hwheel = (*delta_x).clamp(-10, 10) * 120;
                    send_one(Input {
                        type_: INPUT_MOUSE,
                        u: InputUnion {
                            mi: MouseInput {
                                dx: 0,
                                dy: 0,
                                mouse_data: hwheel as u32,
                                dw_flags: MOUSEEVENTF_HWHEEL,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    })?;
                }
                Ok(())
            }
            SessionMessage::KeyEvent {
                scancode,
                keysym,
                text,
                pressed,
            } => {
                let up_flag = if *pressed { 0 } else { KEYEVENTF_KEYUP };
                if let Some(vk) = keysym
                    && (0x08..=0xFE).contains(vk)
                {
                    return send_one(Input {
                        type_: INPUT_KEYBOARD,
                        u: InputUnion {
                            ki: KeybdInput {
                                w_vk: *vk as u16,
                                w_scan: 0,
                                dw_flags: up_flag,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    });
                }
                if *scancode > 0 {
                    let ext = if (*scancode & 0xE000) != 0 {
                        KEYEVENTF_EXTENDEDKEY
                    } else {
                        0
                    };
                    return send_one(Input {
                        type_: INPUT_KEYBOARD,
                        u: InputUnion {
                            ki: KeybdInput {
                                w_vk: 0,
                                w_scan: (*scancode & 0xFF) as u16,
                                dw_flags: KEYEVENTF_SCANCODE | ext | up_flag,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    });
                }
                if let Some(s) = text {
                    for unit in s.encode_utf16() {
                        send_one(Input {
                            type_: INPUT_KEYBOARD,
                            u: InputUnion {
                                ki: KeybdInput {
                                    w_vk: 0,
                                    w_scan: unit,
                                    dw_flags: KEYEVENTF_UNICODE | up_flag,
                                    time: 0,
                                    dw_extra_info: 0,
                                },
                            },
                        })?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// Native OS input injector (Win32 `SendInput` / Linux X11 `XTest`) gated by host permission toggle.
pub struct SystemInputSink {
    allow_input: Arc<AtomicBool>,
    display_bounds: Mutex<(i32, i32, u32, u32)>,
    frame_size: Mutex<(u32, u32)>,
}

impl SystemInputSink {
    pub fn new(allow_input: Arc<AtomicBool>) -> Self {
        Self {
            allow_input,
            display_bounds: Mutex::new((0, 0, 1920, 1080)),
            frame_size: Mutex::new((1280, 720)),
        }
    }

    pub fn update_geometry(&self, display_bounds: (i32, i32, u32, u32), frame_size: (u32, u32)) {
        *self.display_bounds.lock() = display_bounds;
        *self.frame_size.lock() = frame_size;
    }
}

impl InputSink for SystemInputSink {
    fn dispatch(&self, event: &SessionMessage) -> Result<(), String> {
        if !self.allow_input.load(Ordering::Relaxed) {
            return Ok(());
        }

        #[cfg(windows)]
        {
            let bounds = *self.display_bounds.lock();
            let fsize = *self.frame_size.lock();
            win_input::inject(event, bounds, fsize)
        }

        #[cfg(target_os = "linux")]
        {
            use x11rb::connection::Connection as _;
            use x11rb::protocol::xtest::ConnectionExt as _;
            if let Ok((conn, screen_num)) = x11rb::connect(None)
                && let Some(screen) = conn.setup().roots.get(screen_num)
            {
                let bounds = *self.display_bounds.lock();
                let fsize = *self.frame_size.lock();
                match event {
                    SessionMessage::PointerMove { x, y, relative } => {
                        let (tx, ty) = if *relative {
                            (*x as i16, *y as i16)
                        } else {
                            let sx = ((*x as i64 * i64::from(bounds.2.max(1)))
                                / i64::from(fsize.0.max(1)))
                                as i16;
                            let sy = ((*y as i64 * i64::from(bounds.3.max(1)))
                                / i64::from(fsize.1.max(1)))
                                as i16;
                            (sx, sy)
                        };
                        let _ = conn.xtest_fake_input(
                            6,
                            u8::from(*relative),
                            0,
                            screen.root,
                            tx,
                            ty,
                            0,
                        );
                        let _ = conn.flush();
                    }
                    SessionMessage::PointerButton { button, pressed } => {
                        let detail = match button {
                            MouseButtonWire::Left => 1,
                            MouseButtonWire::Middle => 2,
                            MouseButtonWire::Right => 3,
                            MouseButtonWire::Back => 8,
                            MouseButtonWire::Forward => 9,
                        };
                        let ty = if *pressed { 4 } else { 5 };
                        let _ = conn.xtest_fake_input(ty, detail, 0, screen.root, 0, 0, 0);
                        let _ = conn.flush();
                    }
                    SessionMessage::KeyEvent {
                        scancode, pressed, ..
                    } if *scancode > 0 => {
                        let ty = if *pressed { 2 } else { 3 };
                        let keycode = ((*scancode & 0xFF) + 8).min(255) as u8;
                        let _ = conn.xtest_fake_input(ty, keycode, 0, screen.root, 0, 0, 0);
                        let _ = conn.flush();
                    }
                    _ => {}
                }
            }
            Ok(())
        }

        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = event;
            Ok(())
        }
    }
}

/// Virtual trackpad accumulator reserved for touch surfaces (converts pan deltas to relative pointer motion).
#[derive(Debug, Default)]
pub struct VirtualTrackpadState {
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub max_w: i32,
    pub max_h: i32,
}

impl VirtualTrackpadState {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            cursor_x: (width / 2) as i32,
            cursor_y: (height / 2) as i32,
            max_w: width.saturating_sub(1) as i32,
            max_h: height.saturating_sub(1) as i32,
        }
    }

    pub fn apply_pan_delta(&mut self, dx: i32, dy: i32) -> (i32, i32) {
        self.cursor_x = (self.cursor_x + dx).clamp(0, self.max_w);
        self.cursor_y = (self.cursor_y + dy).clamp(0, self.max_h);
        (self.cursor_x, self.cursor_y)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewport_coordinate_mapping_clamps_and_scales() {
        let (x, y) = map_viewport_to_display(500.0, 250.0, 1000.0, 500.0, 1920, 1080);
        assert_eq!(x, 960);
        assert_eq!(y, 540);
    }

    #[test]
    fn keymap_modes_shape_wire_payload_correctly() {
        let mapped = build_key_message(KeyboardMode::Map, 30, Some(97), Some("a".into()), true);
        if let SessionMessage::KeyEvent { text, scancode, .. } = mapped {
            assert_eq!(scancode, 30);
            assert!(text.is_none());
        } else {
            panic!("expected KeyEvent");
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn win64_input_struct_matches_c_abi_size() {
        assert_eq!(std::mem::size_of::<win_input::Input>(), 40);
    }
}
