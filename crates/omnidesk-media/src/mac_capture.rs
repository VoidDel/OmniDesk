//! macOS multi-display enumeration and desktop frame capture via `CoreGraphics.framework`
//! (`CGGetActiveDisplayList`, `CGDisplayBounds`, `CGDisplayCreateImage`) plus pure-Rust
//! stride-aware BGRA8 -> RGBA8 unpacking shared with cross-platform unit tests.

#[cfg(target_os = "macos")]
use crate::FrameSource;
#[cfg(target_os = "macos")]
use omnidesk_proto::DisplayInfoWire;

/// Unpacks a potentially row-padded `BGRA8` (`kCGBitmapByteOrder32Little | kCGImageAlphaPremultipliedFirst`)
/// buffer from `CGDisplayCreateImage` into tightly packed opaque `RGBA8`.
pub fn unpack_cg_bgra_to_rgba(
    src: &[u8],
    width: u32,
    height: u32,
    bytes_per_row: usize,
) -> Result<Vec<u8>, String> {
    let w = width as usize;
    let h = height as usize;
    let row_min = w
        .checked_mul(4)
        .ok_or_else(|| "width overflow".to_owned())?;
    if width == 0 || height == 0 || bytes_per_row < row_min {
        return Err("invalid CoreGraphics image geometry".to_owned());
    }
    let needed = bytes_per_row
        .saturating_mul(h.saturating_sub(1))
        .saturating_add(row_min);
    if src.len() < needed {
        return Err(format!(
            "CoreGraphics image buffer too short ({} < {})",
            src.len(),
            needed
        ));
    }

    let mut out = vec![255u8; w * h * 4];
    for y in 0..h {
        let s_row = &src[y * bytes_per_row..y * bytes_per_row + row_min];
        let d_row = &mut out[y * row_min..(y + 1) * row_min];
        for (s, d) in s_row
            .as_chunks::<4>()
            .0
            .iter()
            .zip(d_row.as_chunks_mut::<4>().0.iter_mut())
        {
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
            d[3] = 255;
        }
    }
    Ok(out)
}

/// Whether macOS lets this process read the screen. The answer stays the same until the process
/// restarts.
#[cfg(target_os = "macos")]
pub fn screen_permission() -> bool {
    // SAFETY: takes no arguments and has no preconditions.
    unsafe { CGPreflightScreenCaptureAccess() }
}

/// Puts this program on the list in System Settings; the first time macOS also shows a prompt.
#[cfg(target_os = "macos")]
pub fn request_screen_permission() -> bool {
    // SAFETY: takes no arguments and has no preconditions.
    unsafe { CGRequestScreenCaptureAccess() }
}

#[cfg(target_os = "macos")]
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGRequestScreenCaptureAccess() -> bool;
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::ffi::c_void;

    type CGDirectDisplayID = u32;
    type CGError = i32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGMainDisplayID() -> CGDirectDisplayID;
        fn CGGetActiveDisplayList(
            max_displays: u32,
            active_displays: *mut CGDirectDisplayID,
            display_count: *mut u32,
        ) -> CGError;
        fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
        fn CGDisplayPixelsWide(display: CGDirectDisplayID) -> usize;
        fn CGDisplayPixelsHigh(display: CGDirectDisplayID) -> usize;
        fn CGDisplayCreateImage(display: CGDirectDisplayID) -> *mut c_void;
        fn CGImageGetWidth(image: *const c_void) -> usize;
        fn CGImageGetHeight(image: *const c_void) -> usize;
        fn CGImageGetBytesPerRow(image: *const c_void) -> usize;
        fn CGImageGetDataProvider(image: *const c_void) -> *const c_void;
        fn CGDataProviderCopyData(provider: *const c_void) -> *mut c_void;
        fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> *mut c_void;
        fn CGDisplayCopyAllDisplayModes(
            display: CGDirectDisplayID,
            options: *const c_void,
        ) -> *const c_void;
        fn CGDisplaySetDisplayMode(
            display: CGDirectDisplayID,
            mode: *const c_void,
            options: *const c_void,
        ) -> CGError;
        fn CGDisplayModeGetWidth(mode: *const c_void) -> usize;
        fn CGDisplayModeGetHeight(mode: *const c_void) -> usize;
        fn CGDisplayModeGetPixelWidth(mode: *const c_void) -> usize;
        fn CGDisplayModeGetPixelHeight(mode: *const c_void) -> usize;
        fn CGDisplayModeRelease(mode: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
        fn CFDataGetLength(the_data: *const c_void) -> isize;
        fn CFArrayGetCount(the_array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: isize) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    pub fn enumerate_macos_displays() -> Vec<DisplayInfoWire> {
        let mut ids = [0u32; 16];
        let mut count: u32 = 0;
        let err = unsafe { CGGetActiveDisplayList(16, ids.as_mut_ptr(), &mut count) };
        if err != 0 || count == 0 {
            return Vec::new();
        }
        let main_id = unsafe { CGMainDisplayID() };
        let mut out = Vec::with_capacity(count as usize);
        for (idx, &cg_id) in ids[..count as usize].iter().enumerate() {
            let bounds = unsafe { CGDisplayBounds(cg_id) };
            let logical_w = bounds.size.width.max(1.0);
            let pw = (unsafe { CGDisplayPixelsWide(cg_id) } as u32).max(logical_w as u32);
            let ph = (unsafe { CGDisplayPixelsHigh(cg_id) } as u32)
                .max(bounds.size.height.max(1.0) as u32);
            let scale = (f64::from(pw) / logical_w).clamp(1.0, 3.0) as f32;
            out.push(DisplayInfoWire {
                id: cg_id,
                name: format!("macOS Display {}", idx + 1),
                x: bounds.origin.x.round() as i32,
                y: bounds.origin.y.round() as i32,
                width: pw,
                height: ph,
                scale,
                primary: cg_id == main_id,
            });
        }
        out.sort_by_key(|d| (!d.primary, d.x, d.y));
        out
    }

    /// Real macOS desktop frame capturer backed by `CGDisplayCreateImage` (Retina-aware).
    pub struct MacOsFrameSource {
        displays: Vec<DisplayInfoWire>,
        original_mode: Option<(CGDirectDisplayID, *mut c_void)>,
    }

    // SAFETY: `original_mode` is a retained `CGDisplayModeRef` only mutated via `&mut self` / `Drop`.
    unsafe impl Send for MacOsFrameSource {}

    impl MacOsFrameSource {
        pub fn open() -> Result<Self, String> {
            let displays = enumerate_macos_displays();
            if displays.is_empty() {
                return Err("no active macOS CoreGraphics displays found".to_owned());
            }
            // Probe initial capture permission (Screen Recording TCC consent on macOS 10.15+)
            let test_id = displays[0].id;
            let img = unsafe { CGDisplayCreateImage(test_id) };
            if img.is_null() {
                return Err(
                    "macOS Screen Recording permission denied or headless session".to_owned(),
                );
            }
            unsafe { CFRelease(img) };
            Ok(Self {
                displays,
                original_mode: None,
            })
        }

        fn restore_original_mode(&mut self) {
            if let Some((cg_id, mode)) = self.original_mode.take() {
                // SAFETY: Restores saved CoreGraphics display mode and releases our retain count.
                unsafe {
                    let _ = CGDisplaySetDisplayMode(cg_id, mode, std::ptr::null());
                    CGDisplayModeRelease(mode);
                }
            }
        }
    }

    impl Drop for MacOsFrameSource {
        fn drop(&mut self) {
            self.restore_original_mode();
        }
    }

    impl FrameSource for MacOsFrameSource {
        fn displays(&self) -> Vec<DisplayInfoWire> {
            let live = enumerate_macos_displays();
            if live.is_empty() {
                self.displays.clone()
            } else {
                live
            }
        }

        fn capture_rgba(&mut self, display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
            let target_cg_id = self
                .displays
                .iter()
                .find(|d| d.id == display_id)
                .or_else(|| self.displays.first())
                .map_or(unsafe { CGMainDisplayID() }, |d| d.id);

            let image = unsafe { CGDisplayCreateImage(target_cg_id) };
            if image.is_null() {
                return Err("CGDisplayCreateImage returned null".to_owned());
            }

            let res = unsafe {
                let w = CGImageGetWidth(image) as u32;
                let h = CGImageGetHeight(image) as u32;
                let bpr = CGImageGetBytesPerRow(image);
                let provider = CGImageGetDataProvider(image);
                if provider.is_null() {
                    Err("CGImageGetDataProvider returned null".to_owned())
                } else {
                    let cf_data = CGDataProviderCopyData(provider);
                    if cf_data.is_null() {
                        Err("CGDataProviderCopyData returned null".to_owned())
                    } else {
                        let ptr = CFDataGetBytePtr(cf_data);
                        let len = CFDataGetLength(cf_data).max(0) as usize;
                        let slice = if ptr.is_null() || len == 0 {
                            &[][..]
                        } else {
                            std::slice::from_raw_parts(ptr, len)
                        };
                        let unpacked = unpack_cg_bgra_to_rgba(slice, w, h, bpr);
                        CFRelease(cf_data);
                        unpacked.map(|rgba| (w, h, rgba))
                    }
                }
            };

            unsafe { CFRelease(image) };
            res
        }

        fn set_target_resolution(&mut self, width: u32, height: u32) -> Result<(u32, u32), String> {
            if width == 0 || height == 0 {
                self.restore_original_mode();
                self.displays = enumerate_macos_displays();
                let d = self
                    .displays
                    .first()
                    .map_or((1280, 720), |x| (x.width, x.height));
                return Ok(d);
            }
            let target_cg_id = self
                .displays
                .first()
                .map_or(unsafe { CGMainDisplayID() }, |d| d.id);

            let modes = unsafe { CGDisplayCopyAllDisplayModes(target_cg_id, std::ptr::null()) };
            if modes.is_null() {
                return Err("CGDisplayCopyAllDisplayModes returned null".to_owned());
            }

            let mut best_mode: *const c_void = std::ptr::null();
            let mut best_score = u64::MAX;
            let mut best_dims = (width, height);
            let count = unsafe { CFArrayGetCount(modes) };
            for i in 0..count {
                let m = unsafe { CFArrayGetValueAtIndex(modes, i) };
                if m.is_null() {
                    continue;
                }
                let pw = unsafe { CGDisplayModeGetPixelWidth(m) as u32 };
                let ph = unsafe { CGDisplayModeGetPixelHeight(m) as u32 };
                let lw = unsafe { CGDisplayModeGetWidth(m) as u32 };
                let lh = unsafe { CGDisplayModeGetHeight(m) as u32 };
                let (mw, mh) = if pw > 0 && ph > 0 { (pw, ph) } else { (lw, lh) };
                if mw == 0 || mh == 0 {
                    continue;
                }
                let dw = u64::from(mw.abs_diff(width));
                let dh = u64::from(mh.abs_diff(height));
                let score = dw * dw + dh * dh;
                if score < best_score {
                    best_score = score;
                    best_mode = m;
                    best_dims = (mw, mh);
                }
                // Prefer logical match too if pixel dims didn't match exact requested logical size.
                if lw > 0 && lh > 0 {
                    let ldw = u64::from(lw.abs_diff(width));
                    let ldh = u64::from(lh.abs_diff(height));
                    let lscore = ldw * ldw + ldh * ldh + 1;
                    if lscore < best_score {
                        best_score = lscore;
                        best_mode = m;
                        best_dims = (mw, mh);
                    }
                }
            }

            if best_mode.is_null() {
                unsafe { CFRelease(modes) };
                return Err(format!(
                    "no compatible macOS display mode for {width}x{height}"
                ));
            }

            if self.original_mode.is_none() {
                let current = unsafe { CGDisplayCopyDisplayMode(target_cg_id) };
                if !current.is_null() {
                    self.original_mode = Some((target_cg_id, current));
                }
            }

            let err = unsafe { CGDisplaySetDisplayMode(target_cg_id, best_mode, std::ptr::null()) };
            unsafe { CFRelease(modes) };
            if err != 0 {
                return Err(format!("CGDisplaySetDisplayMode failed with CGError {err}"));
            }
            self.displays = enumerate_macos_displays();
            Ok(best_dims)
        }
    }
}

#[cfg(target_os = "macos")]
pub use imp::{MacOsFrameSource, enumerate_macos_displays};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpack_cg_bgra_respects_row_stride_padding() {
        // 2x2 image with 16-byte padded row stride (8 bytes pixels + 8 bytes row padding)
        let mut bgra = vec![0u8; 32];
        // Row 0, pixel 0: B=10, G=20, R=210, A=255
        bgra[0..4].copy_from_slice(&[10, 20, 210, 255]);
        // Row 0, pixel 1: B=200, G=100, R=30, A=255
        bgra[4..8].copy_from_slice(&[200, 100, 30, 255]);
        // Row 1 (offset 16), pixel 0: B=50, G=60, R=70, A=255
        bgra[16..20].copy_from_slice(&[50, 60, 70, 255]);
        bgra[20..24].copy_from_slice(&[80, 90, 100, 255]);

        let rgba = unpack_cg_bgra_to_rgba(&bgra, 2, 2, 16).expect("unpack_cg_bgra_to_rgba");
        assert_eq!(rgba.len(), 16);
        assert_eq!(&rgba[0..4], &[210, 20, 10, 255]);
        assert_eq!(&rgba[4..8], &[30, 100, 200, 255]);
        assert_eq!(&rgba[8..12], &[70, 60, 50, 255]);
        assert_eq!(&rgba[12..16], &[100, 90, 80, 255]);
    }
}
