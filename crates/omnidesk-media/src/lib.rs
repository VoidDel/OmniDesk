//! Cross-platform display enumeration, native frame capture (Win32 GDI / Linux X11), codecs, and VideoQoS.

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
    /// Desktop rectangle `(x, y, width, height)` in OS virtual-screen coordinates for pointer mapping.
    fn display_bounds(&self, display_id: u32) -> (i32, i32, u32, u32) {
        let list = self.displays();
        if let Some(d) = list
            .iter()
            .find(|d| d.id == display_id)
            .or_else(|| list.first())
        {
            (d.x, d.y, d.width, d.height)
        } else {
            (0, 0, 1280, 720)
        }
    }
}

/// Deterministic animated frame generator used for headless CI environments and unit tests.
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

#[cfg(windows)]
mod win_capture {
    use super::DisplayInfoWire;
    use std::ffi::c_void;
    use std::ptr;

    type Hdc = *mut c_void;
    type Hwnd = *mut c_void;
    type Hbitmap = *mut c_void;
    type Hgdiojb = *mut c_void;
    type Hmonitor = *mut c_void;
    type Bool = i32;

    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const MONITORINFOF_PRIMARY: u32 = 1;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;
    const SRCCOPY: u32 = 0x00CC_0020;
    const HALFTONE: i32 = 4;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct MonitorInfoExW {
        cb_size: u32,
        rc_monitor: Rect,
        rc_work: Rect,
        dw_flags: u32,
        sz_device: [u16; 32],
    }

    #[repr(C)]
    #[derive(Default)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    type MonitorEnumProc = unsafe extern "system" fn(Hmonitor, Hdc, *mut Rect, isize) -> Bool;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetDC(hwnd: Hwnd) -> Hdc;
        fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
        fn GetSystemMetrics(index: i32) -> i32;
        fn EnumDisplayMonitors(
            hdc: Hdc,
            clip: *const Rect,
            proc_fn: MonitorEnumProc,
            lparam: isize,
        ) -> Bool;
        fn GetMonitorInfoW(hmon: Hmonitor, info: *mut MonitorInfoExW) -> Bool;
        fn GetCursorPos(pt: *mut Point) -> Bool;
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateCompatibleDC(hdc: Hdc) -> Hdc;
        fn DeleteDC(hdc: Hdc) -> Bool;
        fn SelectObject(hdc: Hdc, obj: Hgdiojb) -> Hgdiojb;
        fn DeleteObject(obj: Hgdiojb) -> Bool;
        fn CreateDIBSection(
            hdc: Hdc,
            pbmi: *const BitmapInfo,
            usage: u32,
            ppv_bits: *mut *mut u8,
            h_section: *mut c_void,
            offset: u32,
        ) -> Hbitmap;
        fn BitBlt(
            hdc_dest: Hdc,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            hdc_src: Hdc,
            x1: i32,
            y1: i32,
            rop: u32,
        ) -> Bool;
        fn SetStretchBltMode(hdc: Hdc, mode: i32) -> i32;
        fn StretchBlt(
            hdc_dest: Hdc,
            x_dest: i32,
            y_dest: i32,
            w_dest: i32,
            h_dest: i32,
            hdc_src: Hdc,
            x_src: i32,
            y_src: i32,
            w_src: i32,
            h_src: i32,
            rop: u32,
        ) -> Bool;
    }

    unsafe extern "system" fn enum_monitor_cb(
        hmon: Hmonitor,
        _hdc: Hdc,
        _rect: *mut Rect,
        lparam: isize,
    ) -> Bool {
        let out = unsafe { &mut *(lparam as *mut Vec<DisplayInfoWire>) };
        let mut info = MonitorInfoExW {
            cb_size: std::mem::size_of::<MonitorInfoExW>() as u32,
            rc_monitor: Rect::default(),
            rc_work: Rect::default(),
            dw_flags: 0,
            sz_device: [0; 32],
        };
        if unsafe { GetMonitorInfoW(hmon, &mut info) } != 0 {
            let w = (info.rc_monitor.right - info.rc_monitor.left).max(1) as u32;
            let h = (info.rc_monitor.bottom - info.rc_monitor.top).max(1) as u32;
            let len = info
                .sz_device
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.sz_device.len());
            let raw_name = String::from_utf16_lossy(&info.sz_device[..len]);
            let primary = (info.dw_flags & MONITORINFOF_PRIMARY) != 0;
            out.push(DisplayInfoWire {
                id: out.len() as u32,
                name: if raw_name.is_empty() {
                    format!("Display {}", out.len() + 1)
                } else {
                    raw_name
                },
                x: info.rc_monitor.left,
                y: info.rc_monitor.top,
                width: w,
                height: h,
                scale: 1.0,
                primary,
            });
        }
        1
    }

    pub fn enumerate_displays() -> Vec<DisplayInfoWire> {
        let mut list: Vec<DisplayInfoWire> = Vec::new();
        unsafe {
            let _ = EnumDisplayMonitors(
                ptr::null_mut(),
                ptr::null(),
                enum_monitor_cb,
                (&mut list as *mut Vec<DisplayInfoWire>) as isize,
            );
        }
        list.sort_by_key(|d| (!d.primary, d.x, d.y));
        for (idx, d) in list.iter_mut().enumerate() {
            d.id = idx as u32;
        }
        if list.is_empty() {
            let w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
            let h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
            if w > 0 && h > 0 {
                list.push(DisplayInfoWire {
                    id: 0,
                    name: "Windows Primary Display".to_owned(),
                    x: 0,
                    y: 0,
                    width: w as u32,
                    height: h as u32,
                    scale: 1.0,
                    primary: true,
                });
            }
        }
        list
    }

    pub fn capture_rect_rgba(
        src_x: i32,
        src_y: i32,
        src_w: u32,
        src_h: u32,
        max_width: u32,
    ) -> Result<(u32, u32, Vec<u8>), String> {
        if src_w == 0 || src_h == 0 {
            return Err("invalid monitor dimensions".to_owned());
        }
        let cap_max = max_width.max(320);
        let (out_w, out_h) = if src_w > cap_max {
            let scaled_h =
                ((u64::from(src_h) * u64::from(cap_max)) / u64::from(src_w)).max(2) as u32;
            (cap_max & !1, (scaled_h & !1).max(2))
        } else {
            (src_w, src_h)
        };

        unsafe {
            let hdc_screen = GetDC(ptr::null_mut());
            if hdc_screen.is_null() {
                return Err("GetDC(NULL) failed".to_owned());
            }
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            if hdc_mem.is_null() {
                ReleaseDC(ptr::null_mut(), hdc_screen);
                return Err("CreateCompatibleDC failed".to_owned());
            }

            let bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                    bi_width: out_w as i32,
                    bi_height: -(out_h as i32), // top-down DIB
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    ..Default::default()
                },
                bmi_colors: [0],
            };

            let mut bits_ptr: *mut u8 = ptr::null_mut();
            let hbm = CreateDIBSection(
                hdc_mem,
                &bmi,
                DIB_RGB_COLORS,
                &mut bits_ptr,
                ptr::null_mut(),
                0,
            );
            if hbm.is_null() || bits_ptr.is_null() {
                let _ = DeleteDC(hdc_mem);
                ReleaseDC(ptr::null_mut(), hdc_screen);
                return Err("CreateDIBSection failed".to_owned());
            }

            let old_obj = SelectObject(hdc_mem, hbm);
            let ok = if out_w == src_w && out_h == src_h {
                BitBlt(
                    hdc_mem,
                    0,
                    0,
                    out_w as i32,
                    out_h as i32,
                    hdc_screen,
                    src_x,
                    src_y,
                    SRCCOPY,
                )
            } else {
                let _ = SetStretchBltMode(hdc_mem, HALFTONE);
                StretchBlt(
                    hdc_mem,
                    0,
                    0,
                    out_w as i32,
                    out_h as i32,
                    hdc_screen,
                    src_x,
                    src_y,
                    src_w as i32,
                    src_h as i32,
                    SRCCOPY,
                )
            };

            let byte_len = (out_w as usize) * (out_h as usize) * 4;
            let result = if ok != 0 {
                let slice = std::slice::from_raw_parts(bits_ptr, byte_len);
                let mut rgba = Vec::with_capacity(byte_len);
                for px in slice.chunks_exact(4) {
                    rgba.push(px[2]);
                    rgba.push(px[1]);
                    rgba.push(px[0]);
                    rgba.push(255);
                }

                // Overlay host cursor dot if cursor is inside this monitor
                let mut cursor = Point::default();
                if GetCursorPos(&mut cursor) != 0 {
                    let rel_x = cursor.x - src_x;
                    let rel_y = cursor.y - src_y;
                    if rel_x >= 0 && rel_y >= 0 && (rel_x as u32) < src_w && (rel_y as u32) < src_h
                    {
                        let cx = ((rel_x as u64 * u64::from(out_w)) / u64::from(src_w)) as i32;
                        let cy = ((rel_y as u64 * u64::from(out_h)) / u64::from(src_h)) as i32;
                        draw_cursor_marker(&mut rgba, out_w as i32, out_h as i32, cx, cy);
                    }
                }
                Ok((out_w, out_h, rgba))
            } else {
                Err("BitBlt/StretchBlt desktop capture failed".to_owned())
            };

            let _ = SelectObject(hdc_mem, old_obj);
            let _ = DeleteObject(hbm);
            let _ = DeleteDC(hdc_mem);
            ReleaseDC(ptr::null_mut(), hdc_screen);
            result
        }
    }

    fn draw_cursor_marker(rgba: &mut [u8], w: i32, h: i32, cx: i32, cy: i32) {
        for dy in -4..=4i32 {
            for dx in -4..=4i32 {
                let dist2 = dx * dx + dy * dy;
                if dist2 > 20 {
                    continue;
                }
                let px = cx + dx;
                let py = cy + dy;
                if px < 0 || py < 0 || px >= w || py >= h {
                    continue;
                }
                let idx = ((py * w + px) * 4) as usize;
                let border = dist2 >= 11;
                rgba[idx] = if border { 18 } else { 255 };
                rgba[idx + 1] = if border { 24 } else { 255 };
                rgba[idx + 2] = if border { 36 } else { 255 };
                rgba[idx + 3] = 255;
            }
        }
    }
}

/// Native OS screen capturer (Windows GDI / Linux X11) with automatic headless fallback.
pub struct SystemFrameSource {
    max_width: u32,
    fallback: SyntheticFrameSource,
}

impl SystemFrameSource {
    pub fn new(max_width: u32) -> Self {
        let cap_w = max_width.max(320);
        Self {
            max_width: cap_w,
            fallback: SyntheticFrameSource::new(cap_w.min(1280), (cap_w.min(1280) * 9) / 16),
        }
    }
}

impl FrameSource for SystemFrameSource {
    fn displays(&self) -> Vec<DisplayInfoWire> {
        let probed = probe_system_displays();
        if probed.is_empty() {
            self.fallback.displays()
        } else {
            probed
        }
    }

    fn capture_rgba(&mut self, display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
        #[cfg(windows)]
        {
            let displays = win_capture::enumerate_displays();
            if let Some(mon) = displays
                .iter()
                .find(|d| d.id == display_id)
                .or_else(|| displays.first())
                && let Ok(res) = win_capture::capture_rect_rgba(
                    mon.x,
                    mon.y,
                    mon.width,
                    mon.height,
                    self.max_width,
                )
            {
                return Ok(res);
            }
        }

        #[cfg(target_os = "linux")]
        {
            use x11rb::connection::Connection as _;
            use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};
            if let Ok((conn, screen_num)) = x11rb::connect(None)
                && let Some(screen) = conn.setup().roots.get(screen_num)
            {
                let w = u32::from(screen.width_in_pixels);
                let h = u32::from(screen.height_in_pixels);
                if let Ok(cookie) = conn.get_image(
                    ImageFormat::Z_PIXMAP,
                    screen.root,
                    0,
                    0,
                    w as u16,
                    h as u16,
                    !0,
                ) && let Ok(reply) = cookie.reply()
                {
                    let data = &reply.data;
                    if data.len() >= (w as usize) * (h as usize) * 4 {
                        let out_w = w.min(self.max_width).max(2);
                        let out_h =
                            ((u64::from(h) * u64::from(out_w)) / u64::from(w)).max(2) as u32;
                        let mut rgba = Vec::with_capacity((out_w * out_h * 4) as usize);
                        for oy in 0..out_h {
                            let sy = ((u64::from(oy) * u64::from(h)) / u64::from(out_h)) as usize;
                            for ox in 0..out_w {
                                let sx =
                                    ((u64::from(ox) * u64::from(w)) / u64::from(out_w)) as usize;
                                let off = (sy * (w as usize) + sx) * 4;
                                rgba.push(data[off + 2]);
                                rgba.push(data[off + 1]);
                                rgba.push(data[off]);
                                rgba.push(255);
                            }
                        }
                        return Ok((out_w, out_h, rgba));
                    }
                }
            }
        }

        let _ = display_id;
        self.fallback.capture_rgba(0)
    }
}

/// Creates a native OS `FrameSource` capped at `max_width` pixels wide.
pub fn create_system_frame_source(max_width: u32) -> Box<dyn FrameSource> {
    Box::new(SystemFrameSource::new(max_width))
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

/// Queries physical OS displays (Win32 `EnumDisplayMonitors` / Linux X11), falling back cleanly on headless hosts.
pub fn probe_system_displays() -> Vec<DisplayInfoWire> {
    #[cfg(windows)]
    {
        let list = win_capture::enumerate_displays();
        if !list.is_empty() {
            return list;
        }
    }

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

    #[test]
    fn system_frame_source_captures_valid_rgba_frame() {
        let mut src = SystemFrameSource::new(640);
        let displays = src.displays();
        assert!(!displays.is_empty());
        let (w, h, rgba) = src.capture_rgba(0).expect("capture");
        assert!(w > 0 && w <= 640);
        assert!(h > 0);
        assert_eq!(rgba.len(), (w * h * 4) as usize);
    }
}
