//! Keyboard mapping modes, pointer coordinate scaling, and touch-to-pointer translation.

pub mod linux_uinput;
pub mod mac_input;
#[cfg(target_os = "windows")]
pub mod win_input;

#[cfg(target_os = "linux")]
pub use linux_uinput::LinuxUinputSink;
pub use linux_uinput::xt_scancode_to_linux_evdev;
pub use mac_input::xt_scancode_to_macos_keycode;
#[cfg(target_os = "macos")]
pub use mac_input::{MacOsInputSink, accessibility_permission};
#[cfg(target_os = "windows")]
pub use win_input::{
    OMNIDESK_SYNTHETIC_EXTRA, WindowsInputSink, send_sas_ctrl_alt_del, send_sas_from_service,
    set_sas_handler,
};

use omnidesk_proto::{MouseButtonWire, SessionMessage};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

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
    /// Updates capture coordinate space when stream or display resolution changes.
    fn set_capture_dimensions(&self, _capture_w: u32, _capture_h: u32) {}
    /// Updates virtual desktop top-left origin when switching to a secondary monitor.
    fn set_monitor_origin(&self, _origin_x: i32, _origin_y: i32) {}
    /// Triggers OS Secure Attention Sequence (`Ctrl+Alt+Del`) where supported.
    fn send_sas(&self) -> Result<(), String> {
        Ok(())
    }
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

#[cfg(target_os = "linux")]
struct X11Dims {
    screen_w: u32,
    screen_h: u32,
    capture_w: u32,
    capture_h: u32,
}

/// Real X11 pointer/keyboard injector for Linux (XFCE/Xorg) using `x11rb::protocol::xtest`.
#[cfg(target_os = "linux")]
pub struct X11InputSink {
    conn: Mutex<x11rb::rust_connection::RustConnection>,
    root: u32,
    dims: Mutex<X11Dims>,
}

#[cfg(target_os = "linux")]
impl X11InputSink {
    pub fn open(capture_w: u32, capture_h: u32) -> Result<Self, String> {
        use x11rb::connection::Connection as _;
        let (conn, screen_num) =
            x11rb::connect(None).map_err(|e| format!("X11 input connect failed: {e}"))?;
        let screen = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| "no X11 root screen".to_owned())?;
        Ok(Self {
            root: screen.root,
            dims: Mutex::new(X11Dims {
                screen_w: u32::from(screen.width_in_pixels).max(1),
                screen_h: u32::from(screen.height_in_pixels).max(1),
                capture_w: capture_w.max(1),
                capture_h: capture_h.max(1),
            }),
            conn: Mutex::new(conn),
        })
    }

    pub fn query_pointer(&self) -> Result<(i16, i16), String> {
        use x11rb::protocol::xproto::ConnectionExt as _;
        let conn = self.conn.lock();
        let reply = conn
            .query_pointer(self.root)
            .map_err(|e| e.to_string())?
            .reply()
            .map_err(|e| e.to_string())?;
        Ok((reply.root_x, reply.root_y))
    }
}

#[cfg(target_os = "linux")]
impl InputSink for X11InputSink {
    fn set_capture_dimensions(&self, capture_w: u32, capture_h: u32) {
        use x11rb::protocol::xproto::ConnectionExt as _;
        let mut dims = self.dims.lock();
        dims.capture_w = capture_w.max(1);
        dims.capture_h = capture_h.max(1);
        if let Ok(cookie) = self.conn.lock().get_geometry(self.root)
            && let Ok(geom) = cookie.reply()
            && geom.width > 0
            && geom.height > 0
        {
            dims.screen_w = u32::from(geom.width);
            dims.screen_h = u32::from(geom.height);
        }
    }

    fn dispatch(&self, event: &SessionMessage) -> Result<(), String> {
        use x11rb::connection::Connection as _;
        use x11rb::protocol::xproto::{
            BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, KEY_PRESS_EVENT, KEY_RELEASE_EVENT,
            MOTION_NOTIFY_EVENT,
        };
        use x11rb::protocol::xtest::ConnectionExt as _;

        let conn = self.conn.lock();
        match event {
            SessionMessage::PointerMove { x, y, relative } => {
                let dims = self.dims.lock();
                let rx = if *relative {
                    *x as i16
                } else {
                    ((*x).max(0) as u64 * u64::from(dims.screen_w) / u64::from(dims.capture_w))
                        .min(u64::from(dims.screen_w - 1)) as i16
                };
                let ry = if *relative {
                    *y as i16
                } else {
                    ((*y).max(0) as u64 * u64::from(dims.screen_h) / u64::from(dims.capture_h))
                        .min(u64::from(dims.screen_h - 1)) as i16
                };
                drop(dims);
                conn.xtest_fake_input(
                    MOTION_NOTIFY_EVENT,
                    u8::from(*relative),
                    0,
                    self.root,
                    rx,
                    ry,
                    0,
                )
                .map_err(|e| e.to_string())?;
                conn.flush().map_err(|e| e.to_string())?;
            }
            SessionMessage::PointerButton { button, pressed } => {
                let detail = match button {
                    MouseButtonWire::Left => 1,
                    MouseButtonWire::Middle => 2,
                    MouseButtonWire::Right => 3,
                    MouseButtonWire::Back => 8,
                    MouseButtonWire::Forward => 9,
                };
                let ev_type = if *pressed {
                    BUTTON_PRESS_EVENT
                } else {
                    BUTTON_RELEASE_EVENT
                };
                conn.xtest_fake_input(ev_type, detail, 0, self.root, 0, 0, 0)
                    .map_err(|e| e.to_string())?;
                conn.flush().map_err(|e| e.to_string())?;
            }
            SessionMessage::PointerWheel { delta_x, delta_y } => {
                // X11 wheel buttons: 4 up, 5 down, 6 left, 7 right. The wire uses DOM
                // orientation, so positive delta_y is down (5) and positive delta_x right (7).
                let clicks = [(*delta_y, 5u8, 4u8), (*delta_x, 7u8, 6u8)];
                for (delta, positive, negative) in clicks {
                    let detail = if delta > 0 { positive } else { negative };
                    for _ in 0..delta.unsigned_abs().min(10) {
                        conn.xtest_fake_input(BUTTON_PRESS_EVENT, detail, 0, self.root, 0, 0, 0)
                            .map_err(|e| e.to_string())?;
                        conn.xtest_fake_input(BUTTON_RELEASE_EVENT, detail, 0, self.root, 0, 0, 0)
                            .map_err(|e| e.to_string())?;
                    }
                }
                conn.flush().map_err(|e| e.to_string())?;
            }
            SessionMessage::KeyEvent {
                scancode,
                keysym,
                text,
                pressed,
                ..
            } => {
                let resolved = if *scancode > 0 {
                    xt_scancode_to_linux_evdev(*scancode).map(|code| (code, false))
                } else {
                    linux_uinput::resolve_translate_evdev(*keysym, text.as_deref())
                };
                if let Some((evdev, needs_shift)) = resolved
                    && evdev > 0
                {
                    let x11_keycode = evdev.saturating_add(8).min(255) as u8;
                    if needs_shift && *pressed {
                        let _ = conn.xtest_fake_input(KEY_PRESS_EVENT, 50, 0, self.root, 0, 0, 0);
                    }
                    let ev_type = if *pressed {
                        KEY_PRESS_EVENT
                    } else {
                        KEY_RELEASE_EVENT
                    };
                    conn.xtest_fake_input(ev_type, x11_keycode, 0, self.root, 0, 0, 0)
                        .map_err(|e| e.to_string())?;
                    if needs_shift && *pressed {
                        let _ = conn.xtest_fake_input(KEY_RELEASE_EVENT, 50, 0, self.root, 0, 0, 0);
                    }
                    conn.flush().map_err(|e| e.to_string())?;
                }
            }
            _ => {}
        }
        Ok(())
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
}
