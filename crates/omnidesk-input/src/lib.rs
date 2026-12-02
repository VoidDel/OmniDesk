//! Keyboard mapping modes, pointer coordinate scaling, and touch-to-pointer translation.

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
