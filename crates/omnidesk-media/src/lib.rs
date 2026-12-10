//! Cross-platform display enumeration, frame capture abstraction, codecs, and VideoQoS.

pub mod audio;
pub mod codec;
mod hw_gate;
pub mod hw_probe;
pub mod mac_capture;
#[cfg(target_os = "macos")]
pub mod mac_vt;
pub mod placeholder;
pub mod qos;
pub mod video_codec;
pub mod wayland_capture;
#[cfg(target_os = "windows")]
pub mod win_capture;
#[cfg(target_os = "windows")]
pub mod win_mft;
#[cfg(target_os = "windows")]
pub mod win_sessions;
#[cfg(target_os = "windows")]
mod win_virtual_display;
pub mod yuv;

use omnidesk_proto::{ChromaSubsampling, DisplayInfoWire, VideoTileWire};
use std::collections::HashMap;

pub use audio::{
    AvSyncClock, AvSyncTracker, CapturedAudioPacket, OPUS_CHANNELS, OPUS_FRAME_PCM_LEN,
    OPUS_FRAME_SAMPLES_PER_CH, OPUS_SAMPLE_RATE, OpusAudioDecoder, OpusAudioEncoder,
    SystemAudioCapture, SystemAudioPlayer,
};
pub use codec::{
    MediaCodecError, PeerCodecSupport, TILE_SIZE, TileDeltaDecoder, TileDeltaEncoder,
    negotiate_codec,
};
pub use hw_probe::{
    HardwareAccelReport, probe_hardware_acceleration, probe_hardware_acceleration_cached,
    report_to_preferred_codec,
};
#[cfg(target_os = "macos")]
pub use mac_capture::{MacOsFrameSource, enumerate_macos_displays};
pub use qos::{VideoQosController, VideoQosSnapshot, VideoQualityPreset};

/// Raises the process timer resolution to 1 ms on Windows (default 15.6 ms) so the UDP frame
/// pacer's short `tokio::time::sleep`s wake on time instead of stretching keyframe bursts.
/// No-op on other platforms. Safe to call more than once.
pub fn enable_high_resolution_timer() {
    #[cfg(target_os = "windows")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // SAFETY: plain Win32 call with a constant argument; balanced by process exit.
            let _ = unsafe { windows::Win32::Media::timeBeginPeriod(1) };
        });
    }
}
pub use video_codec::{
    DecodedRgbaFrame, DecodedVideoOutput, EncodedVideoPacket, UnifiedVideoDecoder,
    UnifiedVideoEncoder, probe_local_codec_support,
};
#[cfg(target_os = "linux")]
pub use wayland_capture::WaylandFrameSource;
pub use wayland_capture::is_wayland_session;
#[cfg(target_os = "windows")]
pub use win_capture::{WindowsFrameSource, enumerate_windows_displays};
#[cfg(target_os = "windows")]
pub use win_sessions::{
    current_windows_session_id, session_switch_refusal, state_zh, station_zh,
    windows_session_report,
};
#[cfg(not(target_os = "windows"))]
pub fn current_windows_session_id() -> u32 {
    0
}
#[cfg(not(target_os = "windows"))]
pub fn windows_session_report() -> (Vec<omnidesk_proto::WindowsSessionWire>, String) {
    (Vec::new(), String::new())
}
#[cfg(not(target_os = "windows"))]
pub fn session_switch_refusal(_target: u32) -> Option<String> {
    Some("Windows 会话选择只在 Windows 主机上可用。".to_owned())
}
#[cfg(target_os = "windows")]
pub use win_mft::{
    MftHardwareDecoder, MftHardwareEncoder, WindowsMftCapabilities, probe_windows_mft_codecs,
};
pub use yuv::{
    I420Frame, I444Frame, Nv12Frame, bgrx_to_i420, bgrx_to_nv12_into, bgrx_to_rgba_into,
    rgba_to_nv12_into,
};

/// Hardware cursor RGBA8 bitmap and hotspot captured out-of-band from the desktop surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedCursorShape {
    pub hot_x: u16,
    pub hot_y: u16,
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

/// Out-of-band OS hardware cursor snapshot (position + visibility + optional shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedCursor {
    pub x: i32,
    pub y: i32,
    pub visible: bool,
    pub shape: Option<CapturedCursorShape>,
}

/// Borrowed-or-owned RGBA frame returned when desktop pixels changed (`None` when static).
pub type CapturedRgbaFrame<'a> = (u32, u32, Option<std::borrow::Cow<'a, [u8]>>);

/// Structured error distinguishing display capture failure from bitstream video encoder failure.
#[derive(Debug, Clone)]
pub enum CaptureEncodeError {
    Capture(String),
    Encode {
        width: u32,
        height: u32,
        error: String,
    },
}

pub trait FrameSource: Send {
    fn displays(&self) -> Vec<DisplayInfoWire>;
    fn capture_rgba(&mut self, display_id: u32) -> Result<(u32, u32, Vec<u8>), String>;
    /// Captures the desktop RGBA8 buffer, borrowing an internal buffer when supported and returning
    /// `None` when the desktop pixels have not changed since the previous capture (`!force_frame`).
    fn capture_rgba_if_changed(
        &mut self,
        display_id: u32,
        _force_frame: bool,
    ) -> Result<CapturedRgbaFrame<'_>, String> {
        let (w, h, rgba) = self.capture_rgba(display_id)?;
        Ok((w, h, Some(std::borrow::Cow::Owned(rgba))))
    }
    /// Captures and encodes a video frame directly (enabling GPU VRAM zero-copy `DXGI -> D3D11 NV12 -> MFT`
    /// and single-pass `BGRX -> NV12` on Windows without materializing an intermediate `RGBA8` buffer).
    /// Returns `Ok((width, height, None))` when the desktop is static and `!force_keyframe`.
    fn capture_and_encode_video(
        &mut self,
        display_id: u32,
        encoder: &mut UnifiedVideoEncoder,
        chroma: ChromaSubsampling,
        force_keyframe: bool,
    ) -> Result<(u32, u32, Option<EncodedVideoPacket>), CaptureEncodeError> {
        self.capture_and_encode_video_with_options(
            display_id,
            encoder,
            chroma,
            force_keyframe,
            force_keyframe,
        )
    }

    /// Captures and encodes a video frame with independent control over `force_keyframe` (IDR) and
    /// `force_encode` (emitting a P-frame even when the desktop pixels are static for post-motion settling).
    fn capture_and_encode_video_with_options(
        &mut self,
        display_id: u32,
        encoder: &mut UnifiedVideoEncoder,
        chroma: ChromaSubsampling,
        force_keyframe: bool,
        force_encode: bool,
    ) -> Result<(u32, u32, Option<EncodedVideoPacket>), CaptureEncodeError> {
        let (w, h, rgba_opt) = self
            .capture_rgba_if_changed(display_id, force_keyframe || force_encode)
            .map_err(CaptureEncodeError::Capture)?;
        let Some(rgba) = rgba_opt else {
            return Ok((w, h, None));
        };
        let pkt = encoder
            .encode_rgba_with_chroma(&rgba, w, h, chroma, force_keyframe)
            .map_err(|error| CaptureEncodeError::Encode {
                width: w,
                height: h,
                error,
            })?;
        Ok((w, h, Some(pkt)))
    }
    /// Captures current OS hardware cursor position and RGBA bitmap/hotspot out-of-band.
    fn capture_cursor(&mut self, _display_id: u32) -> Option<CapturedCursor> {
        None
    }
    /// Fast zero-copy path: captures and directly encodes dirty tiles without cloning full 4K/5K RGBA frames.
    fn capture_dirty_tiles(
        &mut self,
        display_id: u32,
        encoder: &mut TileDeltaEncoder,
        force_keyframe: bool,
        chroma: ChromaSubsampling,
    ) -> Result<(u32, u32, Vec<VideoTileWire>), String> {
        let (w, h, rgba) = self.capture_rgba(display_id)?;
        let tiles = encoder
            .encode_rgba(&rgba, force_keyframe, chroma)
            .map_err(|e| e.to_string())?;
        Ok((w, h, tiles))
    }
    /// Adjusts capture/stream resolution. Passing `(0, 0)` restores the host's native display resolution.
    fn set_target_resolution(&mut self, _width: u32, _height: u32) -> Result<(u32, u32), String> {
        let d = self.displays();
        Ok(d.first().map_or((1280, 720), |x| (x.width, x.height)))
    }
}

/// "No signal" source used when the host has no desktop to capture (headless hosts, a failed
/// capturer) and for loopback diagnostics. See [`placeholder`] for the picture itself.
pub struct SyntheticFrameSource {
    width: u32,
    height: u32,
    started: std::time::Instant,
    /// Painted frame and the pulse phase it shows; repainted only where the dots are.
    frame: Option<(u32, Vec<u8>)>,
}

impl SyntheticFrameSource {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width: width.max(1),
            height: height.max(1),
            started: std::time::Instant::now(),
            frame: None,
        }
    }

    /// Brings the cached frame up to the current pulse phase; returns whether it changed.
    fn refresh(&mut self) -> bool {
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let phase = placeholder::pulse_phase(elapsed);
        match &mut self.frame {
            Some((shown, _)) if *shown == phase => false,
            Some((shown, buf)) => {
                placeholder::paint_dots(buf, self.width, self.height, phase);
                *shown = phase;
                true
            }
            None => {
                self.frame = Some((phase, placeholder::paint(self.width, self.height, phase)));
                true
            }
        }
    }
}

impl FrameSource for SyntheticFrameSource {
    fn displays(&self) -> Vec<DisplayInfoWire> {
        vec![DisplayInfoWire {
            id: 0,
            // The controller recognises this name and explains that nothing is being captured.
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
        self.refresh();
        let buf = self
            .frame
            .as_ref()
            .map(|(_, b)| b.clone())
            .unwrap_or_default();
        Ok((self.width, self.height, buf))
    }

    fn capture_rgba_if_changed(
        &mut self,
        _display_id: u32,
        force_frame: bool,
    ) -> Result<CapturedRgbaFrame<'_>, String> {
        let changed = self.refresh();
        let (w, h) = (self.width, self.height);
        if !changed && !force_frame {
            return Ok((w, h, None));
        }
        let buf = self
            .frame
            .as_ref()
            .map(|(_, b)| b.as_slice())
            .unwrap_or_default();
        Ok((w, h, Some(std::borrow::Cow::Borrowed(buf))))
    }

    fn set_target_resolution(&mut self, width: u32, height: u32) -> Result<(u32, u32), String> {
        if width == 0 || height == 0 {
            // (0, 0) means "back to native". This source has no display mode to restore;
            // collapsing to 1280x720 made a failed capture look like a 720p desktop.
        } else {
            let (w, h) = (width.clamp(320, 3840), height.clamp(200, 2160));
            if (w, h) != (self.width, self.height) {
                self.width = w;
                self.height = h;
                self.frame = None;
            }
        }
        Ok((self.width, self.height))
    }

    // No cursor: a pointer drifting over a "no signal" picture suggested a live desktop.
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

/// Queries OS displays (Windows `EnumDisplayMonitors`, Linux X11), falling back cleanly on headless hosts.
pub fn probe_system_displays() -> Vec<DisplayInfoWire> {
    #[cfg(target_os = "windows")]
    {
        let displays = win_capture::enumerate_windows_displays();
        if !displays.is_empty() {
            return displays;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let displays = mac_capture::enumerate_macos_displays();
        if !displays.is_empty() {
            return displays;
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
        if let Ok(wl) = wayland_capture::WaylandFrameSource::open() {
            return wl.displays();
        }
    }
    SyntheticFrameSource::new(1280, 720).displays()
}

/// SysV shared memory buffer attached to the X11 MIT-SHM extension for zero-socket-copy capture.
#[cfg(target_os = "linux")]
struct X11ShmBuffer {
    seg: u32,
    ptr: *mut u8,
    len: usize,
    width: u16,
    height: u16,
}

#[cfg(target_os = "linux")]
unsafe impl Send for X11ShmBuffer {}

#[cfg(target_os = "linux")]
impl X11ShmBuffer {
    fn create(
        conn: &x11rb::rust_connection::RustConnection,
        width: u16,
        height: u16,
    ) -> Option<Self> {
        use x11rb::connection::Connection as _;
        use x11rb::protocol::shm::ConnectionExt as _;

        // Check MIT-SHM extension availability first
        if conn.shm_query_version().ok()?.reply().is_err() {
            return None;
        }
        let len = usize::from(width) * usize::from(height) * 4;
        if len == 0 {
            return None;
        }
        // Use 0o666 so a root systemd daemon can share MIT-SHM with a non-root user Xorg/xrdp server.
        let shmid = unsafe { libc::shmget(libc::IPC_PRIVATE, len, libc::IPC_CREAT | 0o666) };
        if shmid < 0 {
            return None;
        }
        let ptr = unsafe { libc::shmat(shmid, std::ptr::null(), 0) };
        // Mark segment for automatic kernel cleanup as soon as both Xorg and we detach/exit.
        unsafe {
            libc::shmctl(shmid, libc::IPC_RMID, std::ptr::null_mut());
        }
        if ptr == (-1isize as *mut libc::c_void) || ptr.is_null() {
            return None;
        }
        let seg = conn.generate_id().ok()?;
        if conn
            .shm_attach(seg, shmid as u32, false)
            .ok()?
            .check()
            .is_err()
        {
            unsafe {
                libc::shmdt(ptr);
            }
            return None;
        }
        Some(Self {
            seg,
            ptr: ptr as *mut u8,
            len,
            width,
            height,
        })
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn detach(self, conn: &x11rb::rust_connection::RustConnection) {
        use x11rb::protocol::shm::ConnectionExt as _;
        let _ = conn.shm_detach(self.seg);
        unsafe {
            libc::shmdt(self.ptr as *const libc::c_void);
        }
    }
}

/// Real X11 desktop frame capturer for Linux (XFCE/Xorg/xrdp) using MIT-SHM zero-copy shared memory
/// with automatic fallback to `x11rb::xproto::get_image`.
#[cfg(target_os = "linux")]
pub struct X11FrameSource {
    conn: x11rb::rust_connection::RustConnection,
    root: u32,
    native_w: u16,
    native_h: u16,
    out_w: u32,
    out_h: u32,
    shm: Option<X11ShmBuffer>,
    rgba_scratch: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl Drop for X11FrameSource {
    fn drop(&mut self) {
        if let Some(shm) = self.shm.take() {
            shm.detach(&self.conn);
        }
    }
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
        let shm = X11ShmBuffer::create(&conn, native_w, native_h);
        tracing::info!(
            native_w,
            native_h,
            out_w,
            out_h,
            mit_shm = shm.is_some(),
            "Initialized X11FrameSource"
        );
        Ok(Self {
            conn,
            root,
            native_w,
            native_h,
            out_w,
            out_h,
            shm,
            rgba_scratch: vec![0u8; (out_w as usize) * (out_h as usize) * 4],
        })
    }

    fn ensure_shm_matches_native(&mut self) {
        let needs_rebuild = match &self.shm {
            Some(s) => s.width != self.native_w || s.height != self.native_h,
            None => false,
        };
        if needs_rebuild {
            if let Some(old) = self.shm.take() {
                old.detach(&self.conn);
            }
            self.shm = X11ShmBuffer::create(&self.conn, self.native_w, self.native_h);
        }
    }

    fn refresh_native_geometry(&mut self) {
        use x11rb::protocol::xproto::ConnectionExt as _;
        let dims = self
            .conn
            .get_geometry(self.root)
            .ok()
            .and_then(|cookie| cookie.reply().ok())
            .filter(|g| g.width >= 320 && g.height >= 200)
            .map(|g| (g.width, g.height));
        if let Some((w, h)) = dims {
            self.native_w = w;
            self.native_h = h;
            self.ensure_shm_matches_native();
        }
    }

    pub fn native_dimensions(&self) -> (u32, u32) {
        (u32::from(self.native_w), u32::from(self.native_h))
    }

    pub fn output_dimensions(&self) -> (u32, u32) {
        (self.out_w, self.out_h)
    }

    fn convert_bgrx_to_rgba(&mut self, src: &[u8]) -> Result<(), String> {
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

        let dst_len = dw * dh * 4;
        if self.rgba_scratch.len() != dst_len {
            self.rgba_scratch.resize(dst_len, 0);
        }

        // Fast SIMD-friendly 1:1 path (no per-pixel divisions!)
        if bpp == 4 && sw == dw && sh == dh {
            let pixels = sw * sh;
            let src_slice = &src[..pixels * 4];
            let dst_slice = &mut self.rgba_scratch[..pixels * 4];
            for (s, d) in src_slice
                .as_chunks::<4>()
                .0
                .iter()
                .zip(dst_slice.as_chunks_mut::<4>().0)
            {
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = 255;
            }
            return Ok(());
        }

        // Precompute X lookup table so inner loop has zero integer divisions.
        let x_map: Vec<usize> = (0..dw).map(|dx| ((dx * sw) / dw) * bpp).collect();
        let row_stride = sw * bpp;
        for dy in 0..dh {
            let sy = (dy * sh) / dh;
            let src_row = &src[sy * row_stride..(sy + 1) * row_stride];
            let dst_row = &mut self.rgba_scratch[dy * dw * 4..(dy + 1) * dw * 4];
            for (dx, &si) in x_map.iter().enumerate() {
                let di = dx * 4;
                dst_row[di] = src_row[si + 2];
                dst_row[di + 1] = src_row[si + 1];
                dst_row[di + 2] = src_row[si];
                dst_row[di + 3] = 255;
            }
        }
        Ok(())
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

    fn capture_dirty_tiles(
        &mut self,
        display_id: u32,
        encoder: &mut TileDeltaEncoder,
        force_keyframe: bool,
        chroma: ChromaSubsampling,
    ) -> Result<(u32, u32, Vec<VideoTileWire>), String> {
        use x11rb::protocol::shm::ConnectionExt as ShmExt;
        use x11rb::protocol::xproto::ImageFormat;

        // Ultra-fast zero-copy MIT-SHM + in-place BGRX tile diff path for native 1:1 resolution!
        if self.out_w == u32::from(self.native_w)
            && self.out_h == u32::from(self.native_h)
            && let Some(shm) = self.shm.take()
        {
            let shm_ok = self
                .conn
                .shm_get_image(
                    self.root,
                    0,
                    0,
                    self.native_w,
                    self.native_h,
                    !0,
                    u8::from(ImageFormat::Z_PIXMAP),
                    shm.seg,
                    0,
                )
                .ok()
                .and_then(|c| c.reply().ok())
                .is_some();
            if shm_ok {
                let w = self.out_w;
                let h = self.out_h;
                let tiles_res = encoder
                    .encode_bgrx(shm.as_slice(), force_keyframe, chroma)
                    .map_err(|e| e.to_string());
                self.shm = Some(shm);
                return Ok((w, h, tiles_res?));
            }
            shm.detach(&self.conn);
            self.refresh_native_geometry();
            self.out_w = u32::from(self.native_w);
            self.out_h = u32::from(self.native_h);
            self.shm = X11ShmBuffer::create(&self.conn, self.native_w, self.native_h);
        }

        // Fallback non-SHM native 1:1 path: still hash BGRX directly without 47MB RGBA conversion/clone!
        if self.out_w == u32::from(self.native_w) && self.out_h == u32::from(self.native_h) {
            use x11rb::protocol::xproto::ConnectionExt as _;
            if let Ok(reply) = self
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
                && reply.data.len() >= usize::from(self.native_w) * usize::from(self.native_h) * 4
            {
                let tiles = encoder
                    .encode_bgrx(&reply.data, force_keyframe, chroma)
                    .map_err(|e| e.to_string())?;
                return Ok((self.out_w, self.out_h, tiles));
            }
        }

        // Scaled resolution fallback
        let (w, h, rgba) = self.capture_rgba(display_id)?;
        let tiles = encoder
            .encode_rgba(&rgba, force_keyframe, chroma)
            .map_err(|e| e.to_string())?;
        Ok((w, h, tiles))
    }

    fn capture_rgba(&mut self, _display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
        use x11rb::protocol::shm::ConnectionExt as ShmExt;
        use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};

        // Zero-socket-copy MIT-SHM fast path
        if let Some(shm) = self.shm.take() {
            let shm_ok = self
                .conn
                .shm_get_image(
                    self.root,
                    0,
                    0,
                    self.native_w,
                    self.native_h,
                    !0,
                    u8::from(ImageFormat::Z_PIXMAP),
                    shm.seg,
                    0,
                )
                .ok()
                .and_then(|c| c.reply().ok())
                .is_some();
            if shm_ok {
                let res = self.convert_bgrx_to_rgba(shm.as_slice());
                self.shm = Some(shm);
                res?;
                return Ok((self.out_w, self.out_h, self.rgba_scratch.clone()));
            }
            // SHM get_image failed (e.g. root resized externally); refresh geometry & rebuild SHM.
            shm.detach(&self.conn);
            let was_native =
                self.out_w == u32::from(self.native_w) && self.out_h == u32::from(self.native_h);
            self.refresh_native_geometry();
            if was_native {
                self.out_w = u32::from(self.native_w);
                self.out_h = u32::from(self.native_h);
            }
            self.shm = X11ShmBuffer::create(&self.conn, self.native_w, self.native_h);
        }

        // Fallback to standard xproto::get_image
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
                let was_native = self.out_w == u32::from(self.native_w)
                    && self.out_h == u32::from(self.native_h);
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

        self.convert_bgrx_to_rgba(&reply.data)?;
        Ok((self.out_w, self.out_h, self.rgba_scratch.clone()))
    }

    fn capture_cursor(&mut self, _display_id: u32) -> Option<CapturedCursor> {
        use x11rb::protocol::xfixes::ConnectionExt as _;
        let _ = self.conn.xfixes_query_version(4, 0).ok()?.reply().ok()?;
        let reply = self.conn.xfixes_get_cursor_image().ok()?.reply().ok()?;
        if reply.width == 0 || reply.height == 0 || reply.width > 256 || reply.height > 256 {
            return Some(CapturedCursor {
                x: i32::from(reply.x),
                y: i32::from(reply.y),
                visible: false,
                shape: None,
            });
        }
        let mut rgba = Vec::with_capacity(reply.cursor_image.len() * 4);
        let mut any_visible = false;
        for &argb in &reply.cursor_image {
            let a = ((argb >> 24) & 0xFF) as u8;
            let r = ((argb >> 16) & 0xFF) as u8;
            let g = ((argb >> 8) & 0xFF) as u8;
            let b = (argb & 0xFF) as u8;
            if a > 0 {
                any_visible = true;
            }
            rgba.extend_from_slice(&[r, g, b, a]);
        }
        if !any_visible {
            return Some(CapturedCursor {
                x: i32::from(reply.x),
                y: i32::from(reply.y),
                visible: false,
                shape: None,
            });
        }
        let sx = if self.native_w > 0 {
            (i64::from(reply.x) * i64::from(self.out_w) / i64::from(self.native_w)) as i32
        } else {
            i32::from(reply.x)
        };
        let sy = if self.native_h > 0 {
            (i64::from(reply.y) * i64::from(self.out_h) / i64::from(self.native_h)) as i32
        } else {
            i32::from(reply.y)
        };
        Some(CapturedCursor {
            x: sx,
            y: sy,
            visible: true,
            shape: Some(CapturedCursorShape {
                hot_x: reply.xhot.min(reply.width.saturating_sub(1)),
                hot_y: reply.yhot.min(reply.height.saturating_sub(1)),
                width: reply.width,
                height: reply.height,
                rgba,
            }),
        })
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
