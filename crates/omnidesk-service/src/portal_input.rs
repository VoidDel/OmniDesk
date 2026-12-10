//! Mouse and keyboard for Wayland desktops, through the desktop portal.

use omnidesk_input::linux_uinput::resolve_translate_evdev;
use omnidesk_input::{InputSink, xt_scancode_to_linux_evdev};
use omnidesk_media::portal_capture::{PortalDesktop, PortalInput};
use omnidesk_proto::{MouseButtonWire, SessionMessage};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

const KEY_LEFTSHIFT: i32 = 42;

pub struct PortalInputSink {
    desktop: Arc<PortalDesktop>,
    width: AtomicU32,
    height: AtomicU32,
}

impl PortalInputSink {
    /// `width` and `height` are those of the captured picture.
    pub fn new(desktop: Arc<PortalDesktop>, width: u32, height: u32) -> Self {
        Self {
            desktop,
            width: AtomicU32::new(width),
            height: AtomicU32::new(height),
        }
    }

    fn key(&self, code: i32, pressed: bool) -> Result<(), String> {
        self.desktop.send(PortalInput::Key { code, pressed })
    }
}

impl InputSink for PortalInputSink {
    fn set_capture_dimensions(&self, width: u32, height: u32) {
        self.width.store(width, Ordering::Relaxed);
        self.height.store(height, Ordering::Relaxed);
    }

    fn dispatch(&self, event: &SessionMessage) -> Result<(), String> {
        match event {
            SessionMessage::PointerMove { x, y, relative } => {
                let (x, y) = (f64::from(*x), f64::from(*y));
                if *relative {
                    return self.desktop.send(PortalInput::MoveBy { dx: x, dy: y });
                }
                let part = |at: f64, size: &AtomicU32| {
                    at / f64::from(size.load(Ordering::Relaxed).saturating_sub(1).max(1))
                };
                self.desktop.send(PortalInput::MoveTo {
                    x: part(x, &self.width),
                    y: part(y, &self.height),
                })
            }
            SessionMessage::PointerButton { button, pressed } => {
                let code = match button {
                    MouseButtonWire::Left => 0x110,
                    MouseButtonWire::Right => 0x111,
                    MouseButtonWire::Middle => 0x112,
                    MouseButtonWire::Back => 0x113,
                    MouseButtonWire::Forward => 0x114,
                };
                self.desktop.send(PortalInput::Button {
                    code,
                    pressed: *pressed,
                })
            }
            SessionMessage::PointerWheel { delta_x, delta_y } => {
                self.desktop.send(PortalInput::Scroll {
                    horizontal: *delta_x,
                    vertical: *delta_y,
                })
            }
            SessionMessage::KeyEvent {
                scancode,
                keysym,
                text,
                pressed,
                ..
            } => {
                if let Some(code) = xt_scancode_to_linux_evdev(*scancode) {
                    return self.key(i32::from(code), *pressed);
                }
                let Some((code, shift)) = resolve_translate_evdev(*keysym, text.as_deref()) else {
                    return Ok(());
                };
                if shift && *pressed {
                    self.key(KEY_LEFTSHIFT, true)?;
                }
                self.key(i32::from(code), *pressed)?;
                if shift && *pressed {
                    self.key(KEY_LEFTSHIFT, false)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
