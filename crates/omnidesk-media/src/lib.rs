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
    /// Adjusts capture/stream resolution. Passing `(0, 0)` restores the host's native display resolution.
    fn set_target_resolution(&mut self, _width: u32, _height: u32) -> Result<(u32, u32), String> {
        let d = self.displays();
        Ok(d.first().map_or((1280, 720), |x| (x.width, x.height)))
    }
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

    fn set_target_resolution(&mut self, width: u32, height: u32) -> Result<(u32, u32), String> {
        if width == 0 || height == 0 {
            self.width = 1280;
            self.height = 720;
        } else {
            self.width = width.clamp(320, 3840);
            self.height = height.clamp(200, 2160);
        }
        Ok((self.width, self.height))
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

/// Real X11 desktop frame capturer for Linux (XFCE/Xorg/xrdp) using `x11rb::xproto::get_image`.
#[cfg(target_os = "linux")]
pub struct X11FrameSource {
    conn: x11rb::rust_connection::RustConnection,
    root: u32,
    native_w: u16,
    native_h: u16,
    out_w: u32,
    out_h: u32,
}

#[cfg(target_os = "linux")]
impl X11FrameSource {
    /// Opens X11 root capture. Pass `max_width == 0` to follow the host's full native resolution.
    pub fn open(max_width: u32) -> Result<Self, String> {
        use x11rb::connection::Connection as _;
        let (conn, screen_num) =
            x11rb::connect(None).map_err(|e| format!("X11 connect failed: {e}"))?;
        let screen = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| "no X11 root screen".to_owned())?;
        let root = screen.root;
        let native_w = screen.width_in_pixels;
        let native_h = screen.height_in_pixels;
        let (out_w, out_h) = if max_width >= 320 && u32::from(native_w) > max_width {
            let scale = f64::from(max_width) / f64::from(native_w);
            let h = ((f64::from(native_h) * scale).round() as u32).max(180);
            (max_width, h)
        } else {
            (u32::from(native_w), u32::from(native_h))
        };
        Ok(Self {
            conn,
            root,
            native_w,
            native_h,
            out_w,
            out_h,
        })
    }

    fn refresh_native_geometry(&mut self) {
        use x11rb::protocol::xproto::ConnectionExt as _;
        if let Ok(cookie) = self.conn.get_geometry(self.root)
            && let Ok(geom) = cookie.reply()
            && geom.width >= 320
            && geom.height >= 200
        {
            self.native_w = geom.width;
            self.native_h = geom.height;
        }
    }

    pub fn native_dimensions(&self) -> (u32, u32) {
        (u32::from(self.native_w), u32::from(self.native_h))
    }

    pub fn output_dimensions(&self) -> (u32, u32) {
        (self.out_w, self.out_h)
    }
}

#[cfg(target_os = "linux")]
impl FrameSource for X11FrameSource {
    fn displays(&self) -> Vec<DisplayInfoWire> {
        vec![DisplayInfoWire {
            id: 0,
            name: "X11 Desktop".to_owned(),
            x: 0,
            y: 0,
            width: self.out_w,
            height: self.out_h,
            scale: 1.0,
            primary: true,
        }]
    }

    fn set_target_resolution(&mut self, width: u32, height: u32) -> Result<(u32, u32), String> {
        if width == 0 || height == 0 {
            self.refresh_native_geometry();
            self.out_w = u32::from(self.native_w);
            self.out_h = u32::from(self.native_h);
            return Ok((self.out_w, self.out_h));
        }

        let target_w = width.clamp(320, 3840);
        let target_h = height.clamp(200, 2160);

        // Best-effort XRandR resize for virtual/XRDP desktops; falls back seamlessly to stream scaling.
        let _ = std::process::Command::new("xrandr")
            .args(["--fb", &format!("{target_w}x{target_h}")])
            .status();
        self.refresh_native_geometry();

        self.out_w = target_w;
        self.out_h = target_h;
        Ok((self.out_w, self.out_h))
    }

    fn capture_rgba(&mut self, _display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
        use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};
        let reply = match self
            .conn
            .get_image(
                ImageFormat::Z_PIXMAP,
                self.root,
                0,
                0,
                self.native_w,
                self.native_h,
                !0,
            )
            .map_err(|e| e.to_string())
            .and_then(|c| c.reply().map_err(|e| e.to_string()))
        {
            Ok(r) => r,
            Err(_) => {
                // Root window may have been resized via xrandr; refresh geometry and retry once.
                let was_native =
                    self.out_w == u32::from(self.native_w) && self.out_h == u32::from(self.native_h);
                self.refresh_native_geometry();
                if was_native {
                    self.out_w = u32::from(self.native_w);
                    self.out_h = u32::from(self.native_h);
                }
                self.conn
                    .get_image(
                        ImageFormat::Z_PIXMAP,
                        self.root,
                        0,
                        0,
                        self.native_w,
                        self.native_h,
                        !0,
                    )
                    .map_err(|e| format!("X11 get_image request failed: {e}"))?
                    .reply()
                    .map_err(|e| format!("X11 get_image reply failed: {e}"))?
            }
        };

        let src = &reply.data;
        let sw = usize::from(self.native_w);
        let sh = usize::from(self.native_h);
        let dw = self.out_w as usize;
        let dh = self.out_h as usize;
        let bpp = if src.len() >= sw * sh * 4 {
            4
        } else if src.len() >= sw * sh * 3 {
            3
        } else {
            return Err(format!(
                "unexpected X11 image byte length {} for {}x{}",
                src.len(),
                sw,
                sh
            ));
        };

        let mut rgba = vec![0u8; dw * dh * 4];
        for dy in 0..dh {
            let sy = (dy * sh) / dh;
            for dx in 0..dw {
                let sx = (dx * sw) / dw;
                let si = (sy * sw + sx) * bpp;
                let di = (dy * dw + dx) * 4;
                // X11 ZPixmap is BGRX/BGRA on little-endian hosts
                rgba[di] = src[si + 2];
                rgba[di + 1] = src[si + 1];
                rgba[di + 2] = src[si];
                rgba[di + 3] = 255;
            }
        }
        Ok((self.out_w, self.out_h, rgba))
    }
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
