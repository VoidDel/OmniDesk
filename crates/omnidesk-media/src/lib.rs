//! Cross-platform display enumeration, frame capture abstraction, codecs, and VideoQoS.

pub mod codec;
pub mod qos;

use omnidesk_proto::DisplayInfoWire;
use std::collections::HashMap;

pub use codec::{
    MediaCodecError, PeerCodecSupport, TILE_SIZE, TileDeltaDecoder, TileDeltaEncoder,
    negotiate_codec,
};
pub use qos::{VideoQosController, VideoQosSnapshot};

pub trait FrameSource: Send {
    fn displays(&self) -> Vec<DisplayInfoWire>;
    fn capture_rgba(&mut self, display_id: u32) -> Result<(u32, u32, Vec<u8>), String>;
}

/// Deterministic animated frame generator used for headless environments and loopback diagnostics.
pub struct SyntheticFrameSource {
    width: u32,
    height: u32,
    tick: u32,
}

impl SyntheticFrameSource {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            tick: 0,
        }
    }
}

impl FrameSource for SyntheticFrameSource {
    fn displays(&self) -> Vec<DisplayInfoWire> {
        vec![DisplayInfoWire {
            id: 0,
            name: "Primary Virtual Display".to_owned(),
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
            scale: 1.0,
            primary: true,
        }]
    }

    fn capture_rgba(&mut self, _display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
        self.tick = self.tick.wrapping_add(4);
        let mut buf = vec![0u8; (self.width * self.height * 4) as usize];
        let bar_x = self.tick % self.width;
        for y in 0..self.height {
            for x in 0..self.width {
                let idx = ((y * self.width + x) * 4) as usize;
                let highlight = x.abs_diff(bar_x) < 24;
                buf[idx] = if highlight { 76 } else { 24 };
                buf[idx + 1] = if highlight { 134 } else { 32 };
                buf[idx + 2] = if highlight { 245 } else { 48 };
                buf[idx + 3] = 255;
            }
        }
        Ok((self.width, self.height, buf))
    }
}

/// Deduplicates cursor RGBA bitmaps by hash so shape payloads are transmitted only when changed.
#[derive(Default)]
pub struct CursorShapeCache {
    known: HashMap<u64, usize>,
    last_id: Option<u64>,
}

impl CursorShapeCache {
    pub fn observe_shape(&mut self, rgba: &[u8]) -> (u64, bool) {
        let mut h: u64 = 14695981039346656037;
        for &b in rgba {
            h ^= u64::from(b);
            h = h.wrapping_mul(1099511628211);
        }
        let is_new = !self.known.contains_key(&h);
        if is_new {
            self.known.insert(h, rgba.len());
        }
        self.last_id = Some(h);
        (h, is_new)
    }
}

/// Queries X11 RandR displays when an X11 server is reachable, falling back cleanly on headless hosts.
pub fn probe_system_displays() -> Vec<DisplayInfoWire> {
    #[cfg(target_os = "linux")]
    {
        use x11rb::connection::Connection as _;
        if let Ok((conn, screen_num)) = x11rb::connect(None) {
            let setup = conn.setup();
            if let Some(screen) = setup.roots.get(screen_num) {
                return vec![DisplayInfoWire {
                    id: 0,
                    name: "X11 Screen 0".to_owned(),
                    x: 0,
                    y: 0,
                    width: u32::from(screen.width_in_pixels),
                    height: u32::from(screen.height_in_pixels),
                    scale: 1.0,
                    primary: true,
                }];
            }
        }
    }
    SyntheticFrameSource::new(1280, 720).displays()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_cache_emits_shape_once_per_unique_bitmap() {
        let mut cache = CursorShapeCache::default();
        let arrow = vec![255u8; 32 * 32 * 4];
        let (_, first_new) = cache.observe_shape(&arrow);
        let (_, second_new) = cache.observe_shape(&arrow);
        assert!(first_new);
        assert!(!second_new);
    }
}
