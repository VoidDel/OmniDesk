//! Native Windows screen capture (`DXGI Desktop Duplication` + automatic `GDI BitBlt` fallback),
//! real multi-monitor enumeration (`EnumDisplayMonitors`), and `ChangeDisplaySettingsExW` resolution control.

use crate::{
    CaptureEncodeError, CapturedCursor, CapturedCursorShape, EncodedVideoPacket, FrameSource,
    TileDeltaEncoder, UnifiedVideoEncoder,
};
use omnidesk_proto::{ChromaSubsampling, DisplayInfoWire, VideoTileWire};
use std::ffi::OsString;
use std::mem::{ManuallyDrop, size_of};
use std::os::windows::ffi::OsStringExt;
use std::sync::Once;
use windows::Win32::Foundation::{GetLastError, HANDLE, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11_BIND_RENDER_TARGET, D3D11_BIND_VIDEO_ENCODER, D3D11_BOX, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEX2D_VPIV, D3D11_TEX2D_VPOV,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
    D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE, D3D11_VIDEO_PROCESSOR_CONTENT_DESC,
    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0,
    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0,
    D3D11_VIDEO_PROCESSOR_STREAM, D3D11_VIDEO_USAGE_OPTIMAL_SPEED, D3D11_VPIV_DIMENSION_TEXTURE2D,
    D3D11_VPOV_DIMENSION_TEXTURE2D, D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext,
    ID3D11Multithread, ID3D11Texture2D, ID3D11VideoContext, ID3D11VideoContext1, ID3D11VideoDevice,
    ID3D11VideoProcessor, ID3D11VideoProcessorInputView, ID3D11VideoProcessorOutputView,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P601,
    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12, DXGI_RATIONAL, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    DXGI_OUTDUPL_MOVE_RECT, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CDS_UPDATEREGISTRY,
    ChangeDisplaySettingsExW, CreateCompatibleBitmap, CreateCompatibleDC, CreateDCW,
    CreateDIBSection, DEVMODEW, DIB_RGB_COLORS, DISP_CHANGE_SUCCESSFUL, DM_PELSHEIGHT,
    DM_PELSWIDTH, DeleteDC, DeleteObject, ENUM_CURRENT_SETTINGS, EnumDisplayMonitors,
    EnumDisplaySettingsW, GetDC, GetDIBits, GetMonitorInfoW, GetObjectW, HDC, HMONITOR,
    MONITORINFOEXW, ReleaseDC, SRCCOPY, SelectObject,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, GetThreadDesktop,
    GetUserObjectInformationW, HDESK, OpenInputDesktop, SetThreadDesktop, UOI_NAME,
};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CURSOR_SHOWING, CURSORINFO, GetCursorInfo, GetIconInfo, GetSystemMetrics, HCURSOR, ICONINFO,
    SM_CXCURSOR,
};
use windows::core::{BOOL, Interface, PCWSTR};

const MONITORINFOF_PRIMARY: u32 = 1;

static DPI_INIT: Once = Once::new();

fn ensure_per_monitor_dpi_aware() {
    DPI_INIT.call_once(|| {
        let _ =
            unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    });
}

thread_local! {
    // The desktop this thread switched to. Closing it makes later BitBlt calls
    // fail with ERROR_INVALID_HANDLE, which is what the RDP display driver does.
    static THREAD_INPUT_DESKTOP: std::cell::Cell<Option<HDESK>> = const { std::cell::Cell::new(None) };
}

/// Moves this thread to the desktop the user sees (the normal one, the lock screen or the UAC
/// prompt) and returns whether it moved. Only SYSTEM can open the secure desktop; for anyone
/// else this keeps the current one.
fn sync_thread_to_active_input_desktop() -> bool {
    unsafe {
        let Ok(hdesk) = OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(0x01FF),
        ) else {
            return false;
        };
        // Already there. Switching again invalidates GDI handles on some RDP display drivers
        // (BitBlt then returns ERROR_INVALID_HANDLE).
        if desktop_name(hdesk).eq_ignore_ascii_case(&thread_desktop_name()) {
            let _ = CloseDesktop(hdesk);
            return false;
        }
        if SetThreadDesktop(hdesk).is_ok() {
            THREAD_INPUT_DESKTOP.with(|slot| {
                if let Some(prev) = slot.replace(Some(hdesk))
                    && prev != hdesk
                {
                    let _ = CloseDesktop(prev);
                }
            });
            true
        } else {
            let _ = CloseDesktop(hdesk);
            false
        }
    }
}

#[derive(Debug, Clone)]
struct WinMonitorRecord {
    info: DisplayInfoWire,
    device_name_wide: Vec<u16>,
    /// `rcMonitor` size, in this process's GDI coordinate space (not DEVMODE physical pixels).
    gdi_width: u32,
    gdi_height: u32,
}

unsafe extern "system" fn enum_monitor_cb(
    hmon: HMONITOR,
    _hdc: HDC,
    _rect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let list = unsafe { &mut *(lparam.0 as *mut Vec<WinMonitorRecord>) };
    let mut mi = MONITORINFOEXW::default();
    mi.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
    if unsafe { GetMonitorInfoW(hmon, &mut mi.monitorInfo as *mut _ as *mut _) }.as_bool() {
        let nul_pos = mi
            .szDevice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(mi.szDevice.len());
        let dev_name = OsString::from_wide(&mi.szDevice[..nul_pos])
            .to_string_lossy()
            .into_owned();
        let mut device_name_wide = mi.szDevice[..nul_pos].to_vec();
        device_name_wide.push(0);

        let r = mi.monitorInfo.rcMonitor;
        let logical_w = (r.right - r.left).max(1) as u32;
        let logical_h = (r.bottom - r.top).max(1) as u32;

        // Query physical pixel mode via EnumDisplaySettingsW for accurate HiDPI scale
        let mut dm = DEVMODEW {
            dmSize: size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        let (phys_w, phys_h) = if unsafe {
            EnumDisplaySettingsW(
                PCWSTR(device_name_wide.as_ptr()),
                ENUM_CURRENT_SETTINGS,
                &mut dm,
            )
        }
        .as_bool()
            && dm.dmPelsWidth > 0
            && dm.dmPelsHeight > 0
        {
            (dm.dmPelsWidth, dm.dmPelsHeight)
        } else {
            (logical_w, logical_h)
        };

        let scale = (f64::from(phys_w) / f64::from(logical_w)).clamp(1.0, 4.0) as f32;
        let id = list.len() as u32;
        let primary = (mi.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0;
        list.push(WinMonitorRecord {
            info: DisplayInfoWire {
                id,
                name: if dev_name.is_empty() {
                    format!("Display {}", id + 1)
                } else {
                    dev_name
                },
                x: r.left,
                y: r.top,
                width: phys_w,
                height: phys_h,
                scale,
                primary,
            },
            device_name_wide,
            gdi_width: logical_w,
            gdi_height: logical_h,
        });
    }
    BOOL(1)
}

fn enumerate_monitor_records() -> Vec<WinMonitorRecord> {
    let mut list: Vec<WinMonitorRecord> = Vec::new();
    let lparam = LPARAM((&mut list as *mut Vec<WinMonitorRecord>) as isize);
    let _ = unsafe { EnumDisplayMonitors(None, None, Some(enum_monitor_cb), lparam) };
    // Sort primary display first while re-indexing IDs cleanly
    list.sort_by_key(|m| (!m.info.primary, m.info.x, m.info.y));
    for (idx, item) in list.iter_mut().enumerate() {
        item.info.id = idx as u32;
    }
    list
}

/// Enumerates all active Windows displays via `EnumDisplayMonitors` + `EnumDisplaySettingsW`.
pub fn enumerate_windows_displays() -> Vec<DisplayInfoWire> {
    enumerate_monitor_records()
        .into_iter()
        .map(|r| r.info)
        .collect()
}

/// Pure-GPU VRAM `BGRA8 -> NV12` color-space converter (`ID3D11VideoProcessor::VideoProcessorBlt`)
/// backed by a 4-slot `DXGI_FORMAT_NV12` texture ring so async hardware MFT encoders never stall or race.
struct D3D11Nv12Converter {
    video_context: ID3D11VideoContext,
    processor: ID3D11VideoProcessor,
    input_view: ID3D11VideoProcessorInputView,
    nv12_ring: Vec<(ID3D11Texture2D, ID3D11VideoProcessorOutputView)>,
    next_slot: usize,
    coded_w: u32,
    coded_h: u32,
}

impl D3D11Nv12Converter {
    fn new(
        device: &ID3D11Device,
        context: &ID3D11DeviceContext,
        gpu_bgra_tex: &ID3D11Texture2D,
        src_w: u32,
        src_h: u32,
        coded_w: u32,
        coded_h: u32,
    ) -> Result<Self, String> {
        let video_device: ID3D11VideoDevice = device
            .cast()
            .map_err(|e| format!("ID3D11VideoDevice cast: {e}"))?;
        let video_context: ID3D11VideoContext = context
            .cast()
            .map_err(|e| format!("ID3D11VideoContext cast: {e}"))?;

        let content_desc = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
            InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            InputFrameRate: DXGI_RATIONAL {
                Numerator: 60,
                Denominator: 1,
            },
            InputWidth: src_w,
            InputHeight: src_h,
            OutputFrameRate: DXGI_RATIONAL {
                Numerator: 60,
                Denominator: 1,
            },
            OutputWidth: coded_w,
            OutputHeight: coded_h,
            Usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
        };
        let enumerator = unsafe { video_device.CreateVideoProcessorEnumerator(&content_desc) }
            .map_err(|e| format!("CreateVideoProcessorEnumerator: {e}"))?;
        let processor = unsafe { video_device.CreateVideoProcessor(&enumerator, 0) }
            .map_err(|e| format!("CreateVideoProcessor: {e}"))?;

        // Configure 1:1 unstretched pixel mapping into top-left `(0..src_w, 0..src_h)` of `(coded_w, coded_h)`
        let src_rect = RECT {
            left: 0,
            top: 0,
            right: src_w as i32,
            bottom: src_h as i32,
        };
        let target_rect = RECT {
            left: 0,
            top: 0,
            right: coded_w as i32,
            bottom: coded_h as i32,
        };
        unsafe {
            video_context.VideoProcessorSetStreamSourceRect(&processor, 0, true, Some(&src_rect));
            video_context.VideoProcessorSetStreamDestRect(&processor, 0, true, Some(&src_rect));
            video_context.VideoProcessorSetOutputTargetRect(&processor, true, Some(&target_rect));
            if let Ok(vc1) = video_context.cast::<ID3D11VideoContext1>() {
                vc1.VideoProcessorSetStreamColorSpace1(
                    &processor,
                    0,
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                );
                vc1.VideoProcessorSetOutputColorSpace1(
                    &processor,
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P601,
                );
            }
        }

        let in_view_desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
            FourCC: 0,
            ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPIV {
                    MipSlice: 0,
                    ArraySlice: 0,
                },
            },
        };
        let mut in_view_opt = None;
        unsafe {
            video_device.CreateVideoProcessorInputView(
                gpu_bgra_tex,
                &enumerator,
                &in_view_desc,
                Some(&mut in_view_opt),
            )
        }
        .map_err(|e| format!("CreateVideoProcessorInputView: {e}"))?;
        let input_view = in_view_opt.ok_or_else(|| "null VideoProcessorInputView".to_owned())?;

        let out_view_desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
            ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
            Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
            },
        };
        let mut nv12_ring = Vec::with_capacity(4);
        for _ in 0..4 {
            let mut tex_opt: Option<ID3D11Texture2D> = None;
            for bind_flags in [
                (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_VIDEO_ENCODER.0) as u32,
                D3D11_BIND_RENDER_TARGET.0 as u32,
            ] {
                let desc = D3D11_TEXTURE2D_DESC {
                    Width: coded_w,
                    Height: coded_h,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: DXGI_FORMAT_NV12,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_DEFAULT,
                    BindFlags: bind_flags,
                    CPUAccessFlags: 0,
                    MiscFlags: 0,
                };
                if unsafe { device.CreateTexture2D(&desc, None, Some(&mut tex_opt)) }.is_ok()
                    && tex_opt.is_some()
                {
                    break;
                }
            }
            let nv12_tex = tex_opt
                .ok_or_else(|| "CreateTexture2D(DXGI_FORMAT_NV12) failed on adapter".to_owned())?;
            let mut out_view_opt = None;
            unsafe {
                video_device.CreateVideoProcessorOutputView(
                    &nv12_tex,
                    &enumerator,
                    &out_view_desc,
                    Some(&mut out_view_opt),
                )
            }
            .map_err(|e| format!("CreateVideoProcessorOutputView(NV12): {e}"))?;
            let out_view =
                out_view_opt.ok_or_else(|| "null VideoProcessorOutputView".to_owned())?;
            nv12_ring.push((nv12_tex, out_view));
        }

        Ok(Self {
            video_context,
            processor,
            input_view,
            nv12_ring,
            next_slot: 0,
            coded_w,
            coded_h,
        })
    }

    fn convert(&mut self, context: &ID3D11DeviceContext) -> Result<ID3D11Texture2D, String> {
        let slot = self.next_slot;
        self.next_slot = (slot + 1) % self.nv12_ring.len();
        let (ref nv12_tex, ref out_view) = self.nv12_ring[slot];
        let mut streams = [D3D11_VIDEO_PROCESSOR_STREAM {
            Enable: BOOL(1),
            OutputIndex: 0,
            InputFrameOrField: 0,
            PastFrames: 0,
            FutureFrames: 0,
            ppPastSurfaces: std::ptr::null_mut(),
            pInputSurface: ManuallyDrop::new(Some(self.input_view.clone())),
            ppFutureSurfaces: std::ptr::null_mut(),
            ..Default::default()
        }];
        let res = unsafe {
            self.video_context
                .VideoProcessorBlt(&self.processor, out_view, 0, &streams)
        };
        let _ = unsafe { ManuallyDrop::take(&mut streams[0].pInputSurface) };
        res.map_err(|e| format!("VideoProcessorBlt(BGRA->NV12): {e}"))?;
        unsafe { context.Flush() };
        Ok(nv12_tex.clone())
    }
}

/// Axis-aligned pixel bounding box tracking dirty VRAM regions awaiting CPU staging readback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DirtyBounds {
    left: u32,
    top: u32,
    right: u32,
    bottom: u32,
}

impl DirtyBounds {
    fn is_empty(&self) -> bool {
        self.right <= self.left || self.bottom <= self.top
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn mark_full(&mut self, width: u32, height: u32) {
        self.left = 0;
        self.top = 0;
        self.right = width;
        self.bottom = height;
    }

    fn union_rect(&mut self, left: u32, top: u32, right: u32, bottom: u32) {
        if right <= left || bottom <= top {
            return;
        }
        if self.is_empty() {
            self.left = left;
            self.top = top;
            self.right = right;
            self.bottom = bottom;
        } else {
            self.left = self.left.min(left);
            self.top = self.top.min(top);
            self.right = self.right.max(right);
            self.bottom = self.bottom.max(bottom);
        }
    }

    fn union_bounds(&mut self, other: Self) {
        self.union_rect(other.left, other.top, other.right, other.bottom);
    }

    fn area_pixels(&self) -> u64 {
        if self.is_empty() {
            0
        } else {
            u64::from(self.right - self.left) * u64::from(self.bottom - self.top)
        }
    }
}

/// Pure-Rust translation-preserving clipper for `DXGI_OUTDUPL_MOVE_RECT`.
/// Ensures off-screen source/destination coordinates advance both endpoints identically so the
/// shifted pixels never skew when a window is dragged partially across a monitor boundary.
fn clip_move_rect(
    src_x: i32,
    src_y: i32,
    dst: RECT,
    screen_w: u32,
    screen_h: u32,
) -> Option<(u32, u32, u32, u32, u32, u32)> {
    let w_i = screen_w as i32;
    let h_i = screen_h as i32;
    let raw_w = dst.right - dst.left;
    let raw_h = dst.bottom - dst.top;
    if raw_w <= 0 || raw_h <= 0 || w_i <= 0 || h_i <= 0 {
        return None;
    }
    let shift_left = (-src_x).max(-dst.left).max(0);
    let shift_top = (-src_y).max(-dst.top).max(0);
    let sx0 = src_x + shift_left;
    let sy0 = src_y + shift_top;
    let dx0 = dst.left + shift_left;
    let dy0 = dst.top + shift_top;
    if sx0 >= w_i || sy0 >= h_i || dx0 >= w_i || dy0 >= h_i {
        return None;
    }
    let max_w = (w_i - sx0).min(w_i - dx0);
    let max_h = (h_i - sy0).min(h_i - dy0);
    let copy_w = (raw_w - shift_left).min(max_w);
    let copy_h = (raw_h - shift_top).min(max_h);
    if copy_w <= 0 || copy_h <= 0 {
        return None;
    }
    Some((
        sx0 as u32,
        sy0 as u32,
        dx0 as u32,
        dy0 as u32,
        copy_w as u32,
        copy_h as u32,
    ))
}

struct DxgiDuplicator {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    gpu_bgra_tex: ID3D11Texture2D,
    move_scratch_tex: Option<ID3D11Texture2D>,
    staging: ID3D11Texture2D,
    nv12_converter: Option<D3D11Nv12Converter>,
    meta_scratch: Vec<u8>,
    gpu_seeded: bool,
    pending_initial_present: bool,
    cpu_staging_seeded: bool,
    cpu_dirty_bounds: DirtyBounds,
    rotation_is_identity: bool,
    adapter_luid: Option<i64>,
    width: u32,
    height: u32,
}

// Safety: `WindowsFrameSource` is used exclusively by a single owning session thread (`&mut self`).
unsafe impl Send for DxgiDuplicator {}

/// Probes whether this duplication delivers a real desktop present (not just pointer metadata)
/// and immediately seeds `dup.gpu_bgra_tex` with Frame #0 so the initial full-screen desktop
/// surface is never discarded before incremental `MoveRects` + `DirtyRects` accumulation begins.
fn probe_and_seed_initial_present(dup: &mut DxgiDuplicator) -> bool {
    for _ in 0..4 {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource_opt = None;
        match unsafe {
            dup.duplication
                .AcquireNextFrame(40, &mut info, &mut resource_opt)
        } {
            Ok(()) => {
                let presented = info.LastPresentTime != 0 || info.AccumulatedFrames > 0;
                let mut copied = false;
                if presented
                    && let Some(resource) = resource_opt
                    && let Ok(desktop_tex) = resource.cast::<ID3D11Texture2D>()
                {
                    unsafe {
                        dup.context.CopyResource(&dup.gpu_bgra_tex, &desktop_tex);
                    }
                    dup.gpu_seeded = true;
                    dup.pending_initial_present = true;
                    dup.cpu_dirty_bounds.mark_full(dup.width, dup.height);
                    copied = true;
                }
                let _ = unsafe { dup.duplication.ReleaseFrame() };
                if copied {
                    return true;
                }
            }
            Err(err) if err.code() == DXGI_ERROR_WAIT_TIMEOUT => {}
            Err(_) => return false,
        }
    }
    false
}

impl DxgiDuplicator {
    fn open(target_device_name: Option<&str>) -> Result<Self, String> {
        let factory: IDXGIFactory1 =
            unsafe { CreateDXGIFactory1() }.map_err(|e| format!("CreateDXGIFactory1: {e}"))?;

        struct Candidate {
            adapter: IDXGIAdapter1,
            output: IDXGIOutput1,
            name: String,
            adapter_name: String,
            adapter_luid: Option<i64>,
            width: u32,
            height: u32,
            preferred: bool,
        }
        let mut candidates = Vec::new();

        let mut adapter_idx = 0u32;
        while let Ok(adapter) = unsafe { factory.EnumAdapters1(adapter_idx) } {
            adapter_idx += 1;
            let (adapter_name, adapter_luid) = unsafe { adapter.GetDesc1() }.map_or_else(
                |_| ("unknown adapter".to_owned(), None),
                |desc| {
                    let n = desc
                        .Description
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(desc.Description.len());
                    let name = OsString::from_wide(&desc.Description[..n])
                        .to_string_lossy()
                        .into_owned();
                    let luid = ((i64::from(desc.AdapterLuid.HighPart)) << 32)
                        | i64::from(desc.AdapterLuid.LowPart);
                    (name, Some(luid))
                },
            );
            let mut output_idx = 0u32;
            while let Ok(output) = unsafe { adapter.EnumOutputs(output_idx) } {
                output_idx += 1;
                let Ok(desc) = (unsafe { output.GetDesc() }) else {
                    continue;
                };
                let nul_pos = desc
                    .DeviceName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(desc.DeviceName.len());
                let name = OsString::from_wide(&desc.DeviceName[..nul_pos])
                    .to_string_lossy()
                    .into_owned();
                let width =
                    (desc.DesktopCoordinates.right - desc.DesktopCoordinates.left).max(1) as u32;
                let height =
                    (desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top).max(1) as u32;
                let Ok(output1) = output.cast::<IDXGIOutput1>() else {
                    continue;
                };
                let preferred = target_device_name.is_none_or(|wanted| wanted == name);
                candidates.push(Candidate {
                    adapter: adapter.clone(),
                    output: output1,
                    name,
                    adapter_name: adapter_name.clone(),
                    adapter_luid,
                    width,
                    height,
                    preferred,
                });
            }
        }
        candidates.sort_by_key(|c| !c.preferred);
        if candidates.is_empty() {
            return Err("no DXGI display outputs available".to_owned());
        }

        let mut errors = Vec::new();
        let mut fallback: Option<Self> = None;
        for cand in candidates {
            let feature_levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
            let mut device_opt: Option<ID3D11Device> = None;
            let mut context_opt: Option<ID3D11DeviceContext> = None;
            let mut create_err = None;
            for flags in [
                D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            ] {
                match unsafe {
                    D3D11CreateDevice(
                        &cand.adapter,
                        D3D_DRIVER_TYPE_UNKNOWN,
                        Default::default(),
                        flags,
                        Some(&feature_levels),
                        D3D11_SDK_VERSION,
                        Some(&mut device_opt),
                        None,
                        Some(&mut context_opt),
                    )
                } {
                    Ok(()) => {
                        create_err = None;
                        break;
                    }
                    Err(err) => create_err = Some(err),
                }
            }
            if let Some(err) = create_err {
                errors.push(format!(
                    "{} [{}]: D3D11CreateDevice: {err}",
                    cand.name, cand.adapter_name
                ));
                continue;
            }
            let Some(device) = device_opt else { continue };
            let Some(context) = context_opt else { continue };
            if let Ok(mt) = device.cast::<ID3D11Multithread>() {
                let _ = unsafe { mt.SetMultithreadProtected(true) };
            }
            match unsafe { cand.output.DuplicateOutput(&device) } {
                Ok(duplication) => {
                    let mut gpu_bgra_opt: Option<ID3D11Texture2D> = None;
                    for bind_flags in [D3D11_BIND_RENDER_TARGET.0 as u32, 0u32] {
                        let gpu_bgra_desc = D3D11_TEXTURE2D_DESC {
                            Width: cand.width,
                            Height: cand.height,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            SampleDesc: DXGI_SAMPLE_DESC {
                                Count: 1,
                                Quality: 0,
                            },
                            Usage: D3D11_USAGE_DEFAULT,
                            BindFlags: bind_flags,
                            CPUAccessFlags: 0,
                            MiscFlags: 0,
                        };
                        if unsafe {
                            device.CreateTexture2D(&gpu_bgra_desc, None, Some(&mut gpu_bgra_opt))
                        }
                        .is_ok()
                            && gpu_bgra_opt.is_some()
                        {
                            break;
                        }
                    }
                    let Some(gpu_bgra_tex) = gpu_bgra_opt else {
                        errors.push(format!(
                            "{} [{}]: CreateTexture2D(gpu_bgra) failed",
                            cand.name, cand.adapter_name
                        ));
                        continue;
                    };

                    let staging_desc = D3D11_TEXTURE2D_DESC {
                        Width: cand.width,
                        Height: cand.height,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: D3D11_USAGE_STAGING,
                        BindFlags: 0,
                        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                        MiscFlags: 0,
                    };
                    let mut staging_opt: Option<ID3D11Texture2D> = None;
                    if let Err(err) = unsafe {
                        device.CreateTexture2D(&staging_desc, None, Some(&mut staging_opt))
                    } {
                        errors.push(format!(
                            "{} [{}]: CreateTexture2D(staging): {err}",
                            cand.name, cand.adapter_name
                        ));
                        continue;
                    }
                    let Some(staging) = staging_opt else {
                        continue;
                    };
                    let dupl_desc = unsafe { duplication.GetDesc() };
                    // DXGI_MODE_ROTATION_UNSPECIFIED (0) or DXGI_MODE_ROTATION_IDENTITY (1)
                    let rotation_is_identity = dupl_desc.Rotation.0 <= 1;
                    let mut built = Self {
                        device,
                        context,
                        duplication,
                        gpu_bgra_tex,
                        move_scratch_tex: None,
                        staging,
                        nv12_converter: None,
                        meta_scratch: Vec::with_capacity(4096),
                        gpu_seeded: false,
                        pending_initial_present: false,
                        cpu_staging_seeded: false,
                        cpu_dirty_bounds: DirtyBounds::default(),
                        rotation_is_identity,
                        adapter_luid: cand.adapter_luid,
                        width: cand.width,
                        height: cand.height,
                    };
                    // A virtual output (GameViewer, a disconnected headless adapter) can
                    // accept DuplicateOutput and then never present. The first output that
                    // actually shows the desktop must win, and we seed `gpu_bgra_tex` directly
                    // from that initial full-screen present so Frame #0 is never discarded!
                    if probe_and_seed_initial_present(&mut built) {
                        return Ok(built);
                    }
                    errors.push(format!(
                        "{} [{}] {}x{}: duplication produced no desktop present",
                        cand.name, cand.adapter_name, cand.width, cand.height
                    ));
                    if fallback.is_none() {
                        fallback = Some(built);
                    }
                }
                Err(err) => errors.push(format!(
                    "{} [{}] {}x{}: DuplicateOutput: {err}",
                    cand.name, cand.adapter_name, cand.width, cand.height
                )),
            }
        }
        if let Some(dup) = fallback {
            tracing::warn!(
                "DXGI outputs accepted duplication but none presented a frame; using the first"
            );
            return Ok(dup);
        }
        Err(if errors.is_empty() {
            "no DXGI display outputs available".to_owned()
        } else {
            errors.join(" | ")
        })
    }

    fn ensure_move_scratch_tex(&mut self) -> Result<ID3D11Texture2D, windows::core::Error> {
        if let Some(ref tex) = self.move_scratch_tex {
            return Ok(tex.clone());
        }
        let desc = D3D11_TEXTURE2D_DESC {
            Width: self.width,
            Height: self.height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: 0,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut tex_opt = None;
        unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut tex_opt)) }?;
        let tex = tex_opt.ok_or_else(|| windows::core::Error::from(DXGI_ERROR_ACCESS_LOST))?;
        self.move_scratch_tex = Some(tex.clone());
        Ok(tex)
    }

    /// Applies one acquired DXGI frame (`desktop_tex` + `frame_info`) onto our persistent
    /// accumulation surface `self.gpu_bgra_tex`, honoring `GetFrameMoveRects` BEFORE
    /// `GetFrameDirtyRects` per the Microsoft Desktop Duplication specification.
    ///
    /// Critical for Windows RDP / Indirect Display (`Microsoft Remote Display Adapter` / `rdpudd`),
    /// whose rotating swapchain surfaces only paint the current frame's `DirtyRects` while encoding
    /// dragged windows via `MoveRects` (leaving stale multi-buffer ghosts and `#000000` uninitialized
    /// borders outside `DirtyRects` if a consumer naively calls `CopyResource`).
    fn apply_acquired_frame_to_gpu(
        &mut self,
        frame_info: &DXGI_OUTDUPL_FRAME_INFO,
        desktop_tex: &ID3D11Texture2D,
    ) -> Result<bool, windows::core::Error> {
        if !self.gpu_seeded || !self.rotation_is_identity || frame_info.TotalMetadataBufferSize == 0
        {
            unsafe {
                self.context.CopyResource(&self.gpu_bgra_tex, desktop_tex);
            }
            self.gpu_seeded = true;
            self.cpu_dirty_bounds.mark_full(self.width, self.height);
            return Ok(true);
        }

        let meta_cap = (frame_info.TotalMetadataBufferSize as usize).max(256);
        if self.meta_scratch.len() < meta_cap {
            self.meta_scratch.resize(meta_cap, 0);
        }

        let mut frame_bounds = DirtyBounds::default();

        // 1. Process all MoveRects FIRST (`self.gpu_bgra_tex -> move_scratch_tex -> self.gpu_bgra_tex`).
        let mut move_bytes_req: u32 = 0;
        let move_res = unsafe {
            self.duplication.GetFrameMoveRects(
                self.meta_scratch.len() as u32,
                self.meta_scratch
                    .as_mut_ptr()
                    .cast::<DXGI_OUTDUPL_MOVE_RECT>(),
                &mut move_bytes_req,
            )
        };
        if move_res.is_err() {
            unsafe {
                self.context.CopyResource(&self.gpu_bgra_tex, desktop_tex);
            }
            self.cpu_dirty_bounds.mark_full(self.width, self.height);
            return Ok(true);
        }
        let move_count = (move_bytes_req as usize) / size_of::<DXGI_OUTDUPL_MOVE_RECT>();
        if move_count > 0 {
            let move_list: Vec<DXGI_OUTDUPL_MOVE_RECT> = unsafe {
                std::slice::from_raw_parts(
                    self.meta_scratch.as_ptr().cast::<DXGI_OUTDUPL_MOVE_RECT>(),
                    move_count,
                )
                .to_vec()
            };
            let scratch = self.ensure_move_scratch_tex()?;
            for mv in move_list {
                if let Some((sx0, sy0, dx0, dy0, cw, ch)) = clip_move_rect(
                    mv.SourcePoint.x,
                    mv.SourcePoint.y,
                    mv.DestinationRect,
                    self.width,
                    self.height,
                ) {
                    let src_box = D3D11_BOX {
                        left: sx0,
                        top: sy0,
                        front: 0,
                        right: sx0 + cw,
                        bottom: sy0 + ch,
                        back: 1,
                    };
                    let scratch_box = D3D11_BOX {
                        left: dx0,
                        top: dy0,
                        front: 0,
                        right: dx0 + cw,
                        bottom: dy0 + ch,
                        back: 1,
                    };
                    unsafe {
                        self.context.CopySubresourceRegion(
                            &scratch,
                            0,
                            dx0,
                            dy0,
                            0,
                            &self.gpu_bgra_tex,
                            0,
                            Some(&src_box),
                        );
                        self.context.CopySubresourceRegion(
                            &self.gpu_bgra_tex,
                            0,
                            dx0,
                            dy0,
                            0,
                            &scratch,
                            0,
                            Some(&scratch_box),
                        );
                    }
                    frame_bounds.union_rect(dx0, dy0, dx0 + cw, dy0 + ch);
                }
            }
        }

        // 2. Process all DirtyRects SECOND (`desktop_tex -> self.gpu_bgra_tex`).
        let mut dirty_bytes_req: u32 = 0;
        let dirty_res = unsafe {
            self.duplication.GetFrameDirtyRects(
                self.meta_scratch.len() as u32,
                self.meta_scratch.as_mut_ptr().cast::<RECT>(),
                &mut dirty_bytes_req,
            )
        };
        if dirty_res.is_err() {
            unsafe {
                self.context.CopyResource(&self.gpu_bgra_tex, desktop_tex);
            }
            self.cpu_dirty_bounds.mark_full(self.width, self.height);
            return Ok(true);
        }
        let dirty_count = (dirty_bytes_req as usize) / size_of::<RECT>();
        if dirty_count > 0 {
            let dirty_slice = unsafe {
                std::slice::from_raw_parts(self.meta_scratch.as_ptr().cast::<RECT>(), dirty_count)
            };
            let w_i = self.width as i32;
            let h_i = self.height as i32;
            for r in dirty_slice {
                let left = r.left.clamp(0, w_i) as u32;
                let top = r.top.clamp(0, h_i) as u32;
                let right = r.right.clamp(r.left.max(0), w_i) as u32;
                let bottom = r.bottom.clamp(r.top.max(0), h_i) as u32;
                if right > left && bottom > top {
                    let dirty_box = D3D11_BOX {
                        left,
                        top,
                        front: 0,
                        right,
                        bottom,
                        back: 1,
                    };
                    unsafe {
                        self.context.CopySubresourceRegion(
                            &self.gpu_bgra_tex,
                            0,
                            left,
                            top,
                            0,
                            desktop_tex,
                            0,
                            Some(&dirty_box),
                        );
                    }
                    frame_bounds.union_rect(left, top, right, bottom);
                }
            }
        }

        if frame_bounds.is_empty() {
            return Ok(false);
        }
        self.cpu_dirty_bounds.union_bounds(frame_bounds);
        Ok(true)
    }

    /// Acquires the next DXGI desktop update into VRAM (`self.gpu_bgra_tex`) using incremental
    /// `MoveRects + DirtyRects` composition and immediately releases DWM's duplication lock.
    fn acquire_gpu_frame(&mut self, timeout_ms: u32) -> Result<bool, windows::core::Error> {
        let had_seeded_initial = if self.pending_initial_present {
            self.pending_initial_present = false;
            true
        } else {
            false
        };
        let eff_timeout = if had_seeded_initial { 0 } else { timeout_ms };

        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource_opt = None;
        let res = unsafe {
            self.duplication
                .AcquireNextFrame(eff_timeout, &mut frame_info, &mut resource_opt)
        };
        if let Err(err) = res {
            if err.code() == DXGI_ERROR_WAIT_TIMEOUT {
                return Ok(had_seeded_initial);
            }
            return Err(err);
        }

        // Per MSDN `DXGI_OUTDUPL_FRAME_INFO`: `LastPresentTime == 0` means ONLY mouse pointer
        // position/shape metadata changed and the desktop image itself was NOT updated.
        // Never copy `ppDesktopResource` on a pointer-only frame!
        if frame_info.LastPresentTime == 0 {
            let _ = unsafe { self.duplication.ReleaseFrame() };
            return Ok(had_seeded_initial);
        }

        let copy_res = (|| -> Result<bool, windows::core::Error> {
            let resource =
                resource_opt.ok_or_else(|| windows::core::Error::from(DXGI_ERROR_ACCESS_LOST))?;
            let desktop_tex: ID3D11Texture2D = resource.cast()?;
            self.apply_acquired_frame_to_gpu(&frame_info, &desktop_tex)
        })();

        let _ = unsafe { self.duplication.ReleaseFrame() };
        Ok(copy_res? || had_seeded_initial)
    }

    /// Reads the latest VRAM desktop texture (`self.gpu_bgra_tex`) into CPU memory (`bgrx_out`),
    /// copying ONLY the accumulated dirty bounding box over PCIe when `< 60%` of the screen changed.
    fn readback_gpu_to_bgrx(&mut self, bgrx_out: &mut Vec<u8>) -> Result<(), windows::core::Error> {
        let row_bytes = (self.width * 4) as usize;
        let total = row_bytes * self.height as usize;
        let full_pixels = u64::from(self.width) * u64::from(self.height);
        let need_full = !self.cpu_staging_seeded
            || bgrx_out.len() != total
            || self.cpu_dirty_bounds.is_empty()
            || self.cpu_dirty_bounds.area_pixels() * 10 >= full_pixels * 6;

        let (x0, y0, x1, y1) = if need_full {
            if bgrx_out.len() != total {
                bgrx_out.resize(total, 0);
            }
            unsafe {
                self.context.CopyResource(&self.staging, &self.gpu_bgra_tex);
            }
            (0u32, 0u32, self.width, self.height)
        } else {
            let b = self.cpu_dirty_bounds;
            let dirty_box = D3D11_BOX {
                left: b.left,
                top: b.top,
                front: 0,
                right: b.right,
                bottom: b.bottom,
                back: 1,
            };
            unsafe {
                self.context.CopySubresourceRegion(
                    &self.staging,
                    0,
                    b.left,
                    b.top,
                    0,
                    &self.gpu_bgra_tex,
                    0,
                    Some(&dirty_box),
                );
            }
            (b.left, b.top, b.right, b.bottom)
        };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe {
            self.context
                .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
        }

        let src_pitch = mapped.RowPitch as usize;
        let src_base = mapped.pData as *const u8;
        let col_byte_off = (x0 as usize) * 4;
        let span_bytes = ((x1 - x0) as usize) * 4;
        for y in (y0 as usize)..(y1 as usize) {
            let src_row = unsafe {
                std::slice::from_raw_parts(src_base.add(y * src_pitch + col_byte_off), span_bytes)
            };
            let dst_start = y * row_bytes + col_byte_off;
            bgrx_out[dst_start..dst_start + span_bytes].copy_from_slice(src_row);
        }
        unsafe {
            self.context.Unmap(&self.staging, 0);
        }
        self.cpu_staging_seeded = true;
        self.cpu_dirty_bounds.clear();
        Ok(())
    }

    /// Converts `self.gpu_bgra_tex` (`BGRA8`) to a `DXGI_FORMAT_NV12` texture (`coded_w x coded_h`)
    /// purely in GPU VRAM using `ID3D11VideoContext::VideoProcessorBlt`.
    fn convert_gpu_bgra_to_nv12(
        &mut self,
        coded_w: u32,
        coded_h: u32,
    ) -> Result<ID3D11Texture2D, String> {
        let need_init = match &self.nv12_converter {
            Some(c) => c.coded_w != coded_w || c.coded_h != coded_h,
            None => true,
        };
        if need_init {
            self.nv12_converter = Some(D3D11Nv12Converter::new(
                &self.device,
                &self.context,
                &self.gpu_bgra_tex,
                self.width,
                self.height,
                coded_w,
                coded_h,
            )?);
        }
        self.nv12_converter
            .as_mut()
            .expect("nv12_converter initialized")
            .convert(&self.context)
    }

    /// Captures the next desktop frame into `bgrx_out`.
    /// Returns `Ok(true)` if a new frame was copied, `Ok(false)` on `WAIT_TIMEOUT` (unchanged desktop).
    fn capture_into(
        &mut self,
        timeout_ms: u32,
        bgrx_out: &mut Vec<u8>,
    ) -> Result<bool, windows::core::Error> {
        let acquired = self.acquire_gpu_frame(timeout_ms)?;
        if acquired {
            self.readback_gpu_to_bgrx(bgrx_out)?;
        }
        let _ = &self.device;
        Ok(acquired)
    }
}

fn thread_desktop_name() -> String {
    unsafe {
        GetThreadDesktop(GetCurrentThreadId()).map_or_else(|_| "none".to_owned(), desktop_name)
    }
}

fn desktop_name(desk: HDESK) -> String {
    unsafe {
        let mut buf = [0u16; 64];
        if GetUserObjectInformationW(
            HANDLE(desk.0),
            UOI_NAME,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 2) as u32,
            None,
        )
        .is_err()
        {
            return "unnamed".to_owned();
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..n])
            .to_string_lossy()
            .into_owned()
    }
}

fn blit_screen(
    hdc_dst: HDC,
    hdc_src: HDC,
    width: u32,
    height: u32,
    src_x: i32,
    src_y: i32,
) -> Result<(), String> {
    // Some virtual/RDP display drivers reject CAPTUREBLT, so fall back to plain SRCCOPY.
    let copied = unsafe {
        BitBlt(
            hdc_dst,
            0,
            0,
            width as i32,
            height as i32,
            Some(hdc_src),
            src_x,
            src_y,
            SRCCOPY | CAPTUREBLT,
        )
    };
    if copied.is_ok() {
        return Ok(());
    }
    let plain = unsafe {
        BitBlt(
            hdc_dst,
            0,
            0,
            width as i32,
            height as i32,
            Some(hdc_src),
            src_x,
            src_y,
            SRCCOPY,
        )
    };
    plain.map_err(|err| {
        format!(
            "BitBlt failed: {err} last={:?} desktop={}",
            unsafe { GetLastError() },
            thread_desktop_name()
        )
    })
}

fn capture_gdi_bgrx(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    device_name_wide: Option<&[u16]>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let capture_from_dc = |hdc_screen: HDC,
                           src_x: i32,
                           src_y: i32,
                           out: &mut Vec<u8>|
     -> Result<(), String> {
        let total = (width * height * 4) as usize;
        if out.len() != total {
            out.resize(total, 0);
        }
        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down BGRX
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                biSizeImage: total as u32,
                ..Default::default()
            },
            ..Default::default()
        };

        // The RDP display driver rejects GetDIBits while the bitmap is still selected,
        // and often rejects it on a compatible bitmap entirely. Draw into a DIB section
        // and read those bits instead.
        let mut dib_bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let dib = unsafe {
            CreateDIBSection(
                Some(hdc_screen),
                &bmi,
                DIB_RGB_COLORS,
                &mut dib_bits,
                None,
                0,
            )
        };
        if let Ok(hbm) = dib
            && !dib_bits.is_null()
        {
            let hdc_mem = unsafe { CreateCompatibleDC(Some(hdc_screen)) };
            if hdc_mem.is_invalid() {
                unsafe {
                    let _ = DeleteObject(hbm.into());
                }
                return Err("CreateCompatibleDC failed".to_owned());
            }
            let old = unsafe { SelectObject(hdc_mem, hbm.into()) };
            let blt_err = blit_screen(hdc_mem, hdc_screen, width, height, src_x, src_y);
            unsafe {
                if !old.is_invalid() {
                    let _ = SelectObject(hdc_mem, old);
                }
                let _ = DeleteDC(hdc_mem);
            }
            if blt_err.is_ok() {
                unsafe {
                    std::ptr::copy_nonoverlapping(dib_bits.cast::<u8>(), out.as_mut_ptr(), total);
                }
                unsafe {
                    let _ = DeleteObject(hbm.into());
                }
                return Ok(());
            }
            unsafe {
                let _ = DeleteObject(hbm.into());
            }
        }

        let hdc_mem = unsafe { CreateCompatibleDC(Some(hdc_screen)) };
        if hdc_mem.is_invalid() {
            return Err("CreateCompatibleDC failed".to_owned());
        }
        let hbm = unsafe { CreateCompatibleBitmap(hdc_screen, width as i32, height as i32) };
        if hbm.is_invalid() {
            unsafe {
                let _ = DeleteDC(hdc_mem);
            }
            return Err("CreateCompatibleBitmap failed".to_owned());
        }

        let old = unsafe { SelectObject(hdc_mem, hbm.into()) };
        let blt_err = blit_screen(hdc_mem, hdc_screen, width, height, src_x, src_y);
        // GetDIBits fails if `hbm` is still selected into a DC.
        unsafe {
            if !old.is_invalid() {
                let _ = SelectObject(hdc_mem, old);
            }
        }
        let lines = if blt_err.is_ok() {
            unsafe {
                GetDIBits(
                    hdc_mem,
                    hbm,
                    0,
                    height,
                    Some(out.as_mut_ptr() as *mut _),
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            }
        } else {
            0
        };
        unsafe {
            let _ = DeleteObject(hbm.into());
            let _ = DeleteDC(hdc_mem);
        }
        if lines == 0 {
            return Err(match blt_err {
                Ok(()) => "GetDIBits captured 0 scanlines".to_owned(),
                Err(err) => err,
            });
        }
        Ok(())
    };

    let mut failure;
    let hdc_screen = unsafe { GetDC(None) };
    if !hdc_screen.is_invalid() {
        let res = capture_from_dc(hdc_screen, x, y, out);
        unsafe { ReleaseDC(None, hdc_screen) };
        match res {
            Ok(()) => return Ok(()),
            Err(err) => failure = format!("screen: {err}"),
        }
    } else {
        failure = "GetDC failed".to_owned();
    }

    // Fallback: open the specific display device DC (e.g. `\\.\DISPLAY1` or RDP display) directly.
    if let Some(dev_wide) = device_name_wide.filter(|w| !w.is_empty()) {
        let hdc_dev = unsafe {
            CreateDCW(
                PCWSTR(dev_wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                None,
            )
        };
        if !hdc_dev.is_invalid() {
            let res = capture_from_dc(hdc_dev, 0, 0, out);
            unsafe {
                let _ = DeleteDC(hdc_dev);
            }
            match res {
                Ok(()) => return Ok(()),
                Err(err) => failure = format!("{failure}; device: {err}"),
            }
        } else {
            failure = format!("{failure}; CreateDCW failed");
        }
    }

    Err(if failure.is_empty() {
        "GDI capture failed".to_owned()
    } else {
        failure
    })
}

/// Real Windows display capturer using `DXGI Desktop Duplication` with automatic `GDI BitBlt` fallback.
pub struct WindowsFrameSource {
    monitors: Vec<WinMonitorRecord>,
    active_display: u32,
    duplicator: Option<DxgiDuplicator>,
    dxgi_note: String,
    dxgi_retry_countdown: u32,
    d3d11_zero_copy_disabled: bool,
    bgrx_valid: bool,
    bgrx_buf: Vec<u8>,
    rgba_buf: Vec<u8>,
    last_gdi_hash: u64,
    has_frame: bool,
    last_desktop_check: Option<std::time::Instant>,
    original_mode: Option<(Vec<u16>, DEVMODEW)>,
    last_hcursor: isize,
    cached_cursor_shape: Option<CapturedCursorShape>,
    /// Cursors whose format was logged, so each is logged once.
    logged_cursors: std::collections::HashSet<isize>,
}

/// Full-pixel zero-blind-spot 64-bit RGB fingerprint to detect unchanged GDI fallback desktops
/// (`~0.22 ms` at 1080p with AVX2). Unlike the old `i += 64` strided sampler (which missed 87.5%
/// of vertical columns on multiple-of-16 widths), this hashes 100% of RGB pixels while masking
/// out undefined `BGRX` alpha bits (`0x00FF_FFFF`).
fn fast_frame_fingerprint(buf: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 support verified at runtime.
        return unsafe { fast_frame_fingerprint_avx2(buf) };
    }
    fast_frame_fingerprint_scalar(buf)
}

fn fast_frame_fingerprint_scalar(buf: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (buf.len() as u64);
    let (chunks, rem) = buf.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk) & 0x00FF_FFFF_00FF_FFFF;
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
    }
    if rem.len() >= 4 {
        let px = u32::from_le_bytes([rem[0], rem[1], rem[2], 0]);
        h = (h.rotate_left(5) ^ u64::from(px)).wrapping_mul(K);
    }
    h
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn fast_frame_fingerprint_avx2(buf: &[u8]) -> u64 {
    use std::arch::x86_64::*;
    let mask = _mm256_set1_epi32(0x00FF_FFFFu32 as i32);
    let prime0 = _mm256_set1_epi32(0x9E37_79B1u32 as i32);
    let prime1 = _mm256_set1_epi32(0x85EB_CA77u32 as i32);
    let mut acc0 = _mm256_set1_epi32(0x243F_6A88);
    let mut acc1 = _mm256_set1_epi32(0x85A3_08D3u32 as i32);
    let mut acc2 = _mm256_set1_epi32(0x1319_8A2E);
    let mut acc3 = _mm256_set1_epi32(0x0370_7344);

    let mut i = 0usize;
    let n = buf.len();
    while i + 128 <= n {
        let p = unsafe { buf.as_ptr().add(i) };
        let v0 = _mm256_and_si256(unsafe { _mm256_loadu_si256(p.cast::<__m256i>()) }, mask);
        let v1 = _mm256_and_si256(
            unsafe { _mm256_loadu_si256(p.add(32).cast::<__m256i>()) },
            mask,
        );
        let v2 = _mm256_and_si256(
            unsafe { _mm256_loadu_si256(p.add(64).cast::<__m256i>()) },
            mask,
        );
        let v3 = _mm256_and_si256(
            unsafe { _mm256_loadu_si256(p.add(96).cast::<__m256i>()) },
            mask,
        );
        acc0 = _mm256_mullo_epi32(_mm256_xor_si256(acc0, v0), prime0);
        acc0 = _mm256_xor_si256(acc0, _mm256_srli_epi64(acc0, 29));
        acc1 = _mm256_mullo_epi32(_mm256_xor_si256(acc1, v1), prime1);
        acc1 = _mm256_xor_si256(acc1, _mm256_srli_epi64(acc1, 29));
        acc2 = _mm256_mullo_epi32(_mm256_xor_si256(acc2, v2), prime0);
        acc2 = _mm256_xor_si256(acc2, _mm256_srli_epi64(acc2, 29));
        acc3 = _mm256_mullo_epi32(_mm256_xor_si256(acc3, v3), prime1);
        acc3 = _mm256_xor_si256(acc3, _mm256_srli_epi64(acc3, 29));
        i += 128;
    }

    let merged01 = _mm256_xor_si256(acc0, _mm256_slli_epi64(acc1, 1));
    let merged23 = _mm256_xor_si256(acc2, _mm256_slli_epi64(acc3, 3));
    let merged = _mm256_xor_si256(merged01, merged23);
    let mut lanes = [0u64; 4];
    unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), merged) };

    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h: u64 = (0xcbf2_9ce4_8422_2325 ^ (n as u64))
        .wrapping_add(lanes[0].rotate_left(7))
        .wrapping_add(lanes[1].rotate_left(19))
        .wrapping_add(lanes[2].rotate_left(31))
        .wrapping_add(lanes[3].rotate_left(47));
    if i < n {
        h ^= fast_frame_fingerprint_scalar(&buf[i..]).wrapping_mul(K);
    }
    h
}

impl WindowsFrameSource {
    pub fn open() -> Result<Self, String> {
        ensure_per_monitor_dpi_aware();
        // An RDP or freshly resumed session often enumerates zero monitors until this
        // thread is attached to the input desktop.
        sync_thread_to_active_input_desktop();
        let mut monitors = enumerate_monitor_records();
        if monitors.is_empty() {
            sync_thread_to_active_input_desktop();
            monitors = enumerate_monitor_records();
        }
        if monitors.is_empty() {
            // No cable and no leftover output. Plug the MIT Virtual Display Driver
            // (Root\MttVDD) so this session still has a desktop to capture.
            match crate::win_virtual_display::ensure_plugged() {
                Ok(()) => monitors = enumerate_monitor_records(),
                Err(err) => {
                    tracing::warn!(error = %err, "Headless virtual display was not plugged");
                    return Err(err);
                }
            }
        }
        if monitors.is_empty() {
            return Err("no active Windows monitors detected".to_owned());
        }
        let target_name = monitors.first().map(|m| m.info.name.as_str());
        let (duplicator, dxgi_note) = match DxgiDuplicator::open(target_name) {
            Ok(d) => {
                let note = format!("dxgi {}x{}", d.width, d.height);
                tracing::info!(
                    width = d.width,
                    height = d.height,
                    "Opened Windows DXGI Desktop Duplication capture"
                );
                (Some(d), note)
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "DXGI Desktop Duplication unavailable; falling back to Win32 GDI BitBlt"
                );
                (None, format!("dxgi-open: {err}"))
            }
        };
        if duplicator.is_none() {
            // GDI BitBlt uses the monitor rect, not DEVMODE physical pixels. Mixing the two
            // makes GetDIBits return 0 lines on a DPI-scaled RDP desktop.
            for monitor in &mut monitors {
                monitor.info.width = monitor.gdi_width.max(1);
                monitor.info.height = monitor.gdi_height.max(1);
            }
        }
        let (w, h) = (monitors[0].info.width, monitors[0].info.height);
        Ok(Self {
            monitors,
            active_display: 0,
            duplicator,
            dxgi_note,
            dxgi_retry_countdown: 0,
            last_desktop_check: None,
            d3d11_zero_copy_disabled: false,
            bgrx_valid: false,
            bgrx_buf: vec![0u8; (w * h * 4) as usize],
            rgba_buf: Vec::with_capacity((w * h * 4) as usize),
            last_gdi_hash: 0,
            has_frame: false,
            original_mode: None,
            last_hcursor: 0,
            cached_cursor_shape: None,
            logged_cursors: std::collections::HashSet::new(),
        })
    }

    pub fn is_dxgi_active(&self) -> bool {
        self.duplicator.is_some()
    }

    pub fn dxgi_note(&self) -> &str {
        &self.dxgi_note
    }

    fn active_monitor(&self, display_id: u32) -> &WinMonitorRecord {
        let idx = (display_id as usize).min(self.monitors.len().saturating_sub(1));
        &self.monitors[idx]
    }

    /// Captures into `self.bgrx_buf`, returning `(width, height, changed)`.
    /// Follows a switch to the lock screen or a UAC prompt and back. Duplication reports that
    /// by itself, but the GDI path would keep copying the hidden desktop.
    fn follow_input_desktop(&mut self) {
        let now = std::time::Instant::now();
        if self
            .last_desktop_check
            .is_some_and(|at| now.duration_since(at) < std::time::Duration::from_millis(250))
        {
            return;
        }
        self.last_desktop_check = Some(now);
        if !sync_thread_to_active_input_desktop() {
            return;
        }
        tracing::info!(desktop = %thread_desktop_name(), "Capture followed the input desktop");
        let monitors = enumerate_monitor_records();
        if !monitors.is_empty() {
            self.monitors = monitors;
        }
        self.duplicator = None;
        self.dxgi_retry_countdown = 0;
        self.has_frame = false;
        self.bgrx_valid = false;
        self.last_gdi_hash = 0;
    }

    fn capture_bgrx_frame(&mut self, display_id: u32) -> Result<(u32, u32, bool), String> {
        self.follow_input_desktop();
        if display_id != self.active_display && (display_id as usize) < self.monitors.len() {
            self.active_display = display_id;
            self.has_frame = false;
            self.bgrx_valid = false;
            self.d3d11_zero_copy_disabled = false;
            self.last_gdi_hash = 0;
            let name = self.monitors[display_id as usize].info.name.clone();
            self.duplicator = DxgiDuplicator::open(Some(&name)).ok();
        }

        if self.duplicator.is_none() {
            if self.dxgi_retry_countdown == 0 {
                let name = self.active_monitor(self.active_display).info.name.clone();
                if let Ok(d) = DxgiDuplicator::open(Some(&name)) {
                    self.duplicator = Some(d);
                    self.d3d11_zero_copy_disabled = false;
                    self.bgrx_valid = false;
                }
                self.dxgi_retry_countdown = 120;
            } else {
                self.dxgi_retry_countdown -= 1;
            }
        }

        let dxgi_pull: Option<Result<(u32, u32, bool), String>> =
            if let Some(dup) = &mut self.duplicator {
                let width = dup.width;
                let height = dup.height;
                let mut lost: Option<String> = None;
                let mut produced = false;
                let mut changed = false;
                // On steady-state (`self.has_frame == true`), poll once with a short 6ms budget so
                // static desktops return immediately without blocking 16ms and without re-encoding.
                let (attempts, wait_ms) = if self.has_frame { (1, 6) } else { (10, 16) };
                for _ in 0..attempts {
                    match dup.capture_into(wait_ms, &mut self.bgrx_buf) {
                        Ok(true) => {
                            produced = true;
                            changed = true;
                            self.bgrx_valid = true;
                            break;
                        }
                        Ok(false) if self.has_frame => {
                            if !self.bgrx_valid
                                && let Err(err) = dup.readback_gpu_to_bgrx(&mut self.bgrx_buf)
                            {
                                lost = Some(err.to_string());
                                break;
                            }
                            self.bgrx_valid = true;
                            produced = true;
                            changed = false;
                            break;
                        }
                        Ok(false) => {}
                        Err(err) => {
                            lost = Some(err.to_string());
                            break;
                        }
                    }
                }
                if produced {
                    Some(Ok((width, height, changed)))
                } else if let Some(err) = lost {
                    Some(Err(format!("dxgi-lost: {err}")))
                } else {
                    Some(Err("dxgi-warmup".to_owned()))
                }
            } else {
                None
            };
        match dxgi_pull {
            Some(Ok((w, h, changed))) => {
                let first = !self.has_frame;
                self.has_frame = true;
                return Ok((w, h, changed || first));
            }
            Some(Err(err)) if err == "dxgi-warmup" => return Err(err),
            Some(Err(err)) => {
                tracing::warn!(
                    error = %err,
                    "DXGI capture lost; syncing active input desktop (UAC/Winlogon) and switching to GDI fallback"
                );
                sync_thread_to_active_input_desktop();
                let fresh_monitors = enumerate_monitor_records();
                if !fresh_monitors.is_empty() {
                    self.monitors = fresh_monitors;
                }
                self.duplicator = None;
                self.dxgi_retry_countdown = 60;
            }
            None => {}
        }

        let had_prev = self.has_frame;
        let mon_rec = self.active_monitor(self.active_display).clone();
        let gdi_w = mon_rec.gdi_width.max(1);
        let gdi_h = mon_rec.gdi_height.max(1);
        if let Err(first_err) = capture_gdi_bgrx(
            mon_rec.info.x,
            mon_rec.info.y,
            gdi_w,
            gdi_h,
            Some(&mon_rec.device_name_wide),
            &mut self.bgrx_buf,
        ) {
            sync_thread_to_active_input_desktop();
            let fresh_monitors = enumerate_monitor_records();
            if !fresh_monitors.is_empty() {
                self.monitors = fresh_monitors;
            }
            let retry_rec = self.active_monitor(self.active_display).clone();
            let rw = retry_rec.gdi_width.max(1);
            let rh = retry_rec.gdi_height.max(1);
            capture_gdi_bgrx(
                retry_rec.info.x,
                retry_rec.info.y,
                rw,
                rh,
                Some(&retry_rec.device_name_wide),
                &mut self.bgrx_buf,
            )
            .map_err(|_| first_err)?;
            self.note_gdi_size(rw, rh);
            let fp = fast_frame_fingerprint(&self.bgrx_buf);
            let changed = !had_prev || fp != self.last_gdi_hash;
            self.last_gdi_hash = fp;
            self.has_frame = true;
            self.bgrx_valid = true;
            return Ok((rw, rh, changed));
        }
        self.note_gdi_size(gdi_w, gdi_h);
        let fp = fast_frame_fingerprint(&self.bgrx_buf);
        let changed = !had_prev || fp != self.last_gdi_hash;
        self.last_gdi_hash = fp;
        self.has_frame = true;
        self.bgrx_valid = true;
        Ok((gdi_w, gdi_h, changed))
    }

    fn note_gdi_size(&mut self, width: u32, height: u32) {
        if let Some(slot) = self.monitors.get_mut(self.active_display as usize) {
            slot.info.width = width;
            slot.info.height = height;
        }
    }

    fn restore_original_mode(&mut self) {
        if let Some((dev_name, orig)) = self.original_mode.take() {
            let _ = unsafe {
                ChangeDisplaySettingsExW(
                    PCWSTR(dev_name.as_ptr()),
                    Some(&orig),
                    None,
                    CDS_UPDATEREGISTRY,
                    None,
                )
            };
        }
    }
}

impl Drop for WindowsFrameSource {
    fn drop(&mut self) {
        self.restore_original_mode();
    }
}

impl FrameSource for WindowsFrameSource {
    fn displays(&self) -> Vec<DisplayInfoWire> {
        self.monitors.iter().map(|m| m.info.clone()).collect()
    }

    fn capture_rgba(&mut self, display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
        let (w, h, _) = self.capture_bgrx_frame(display_id)?;
        crate::yuv::bgrx_to_rgba_into(&self.bgrx_buf, &mut self.rgba_buf);
        Ok((w, h, self.rgba_buf.clone()))
    }

    fn capture_rgba_if_changed(
        &mut self,
        display_id: u32,
        force_frame: bool,
    ) -> Result<crate::CapturedRgbaFrame<'_>, String> {
        let (w, h, changed) = self.capture_bgrx_frame(display_id)?;
        if !changed && !force_frame {
            return Ok((w, h, None));
        }
        crate::yuv::bgrx_to_rgba_into(&self.bgrx_buf, &mut self.rgba_buf);
        Ok((w, h, Some(std::borrow::Cow::Borrowed(&self.rgba_buf))))
    }

    fn capture_and_encode_video_with_options(
        &mut self,
        display_id: u32,
        encoder: &mut UnifiedVideoEncoder,
        chroma: ChromaSubsampling,
        force_keyframe: bool,
        force_encode: bool,
    ) -> Result<(u32, u32, Option<EncodedVideoPacket>), CaptureEncodeError> {
        self.follow_input_desktop();
        if display_id != self.active_display && (display_id as usize) < self.monitors.len() {
            self.active_display = display_id;
            self.has_frame = false;
            self.bgrx_valid = false;
            self.d3d11_zero_copy_disabled = false;
            self.last_gdi_hash = 0;
            let name = self.monitors[display_id as usize].info.name.clone();
            self.duplicator = DxgiDuplicator::open(Some(&name)).ok();
        }
        if self.duplicator.is_none() {
            if self.dxgi_retry_countdown == 0 {
                let name = self.active_monitor(self.active_display).info.name.clone();
                if let Ok(d) = DxgiDuplicator::open(Some(&name)) {
                    self.duplicator = Some(d);
                    self.d3d11_zero_copy_disabled = false;
                    self.bgrx_valid = false;
                }
                self.dxgi_retry_countdown = 120;
            } else {
                self.dxgi_retry_countdown -= 1;
            }
        }

        // Fast Path A: 100% GPU VRAM Zero-Copy (`DXGI Texture -> D3D11 VideoProcessor NV12 -> Hardware MFT`)
        if !self.d3d11_zero_copy_disabled
            && encoder.can_attempt_d3d11_zero_copy(chroma)
            && let Some(dup) = &mut self.duplicator
        {
            let width = dup.width;
            let height = dup.height;
            let mut lost: Option<String> = None;
            let mut produced = false;
            let mut changed = false;
            let (attempts, wait_ms) = if self.has_frame { (1, 6) } else { (10, 16) };
            for _ in 0..attempts {
                match dup.acquire_gpu_frame(wait_ms) {
                    Ok(true) => {
                        produced = true;
                        changed = true;
                        self.bgrx_valid = false;
                        break;
                    }
                    Ok(false) if self.has_frame => {
                        produced = true;
                        changed = false;
                        break;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        lost = Some(err.to_string());
                        break;
                    }
                }
            }

            if produced {
                let first = !self.has_frame;
                self.has_frame = true;
                if !changed && !first && !force_keyframe && !force_encode {
                    return Ok((width, height, None));
                }
                let coded_w = width.div_ceil(16) * 16;
                let coded_h = height.div_ceil(16) * 16;
                let d3d_dev = dup.device.clone();
                let luid = dup.adapter_luid;
                let gpu_res = dup
                    .convert_gpu_bgra_to_nv12(coded_w, coded_h)
                    .and_then(|nv12_tex| {
                        encoder.encode_d3d11_nv12(
                            &d3d_dev,
                            luid,
                            &nv12_tex,
                            width,
                            height,
                            force_keyframe,
                        )
                    });
                match gpu_res {
                    Ok(pkt) => return Ok((width, height, Some(pkt))),
                    Err(err) => {
                        tracing::info!(
                            error = %err,
                            "D3D11 VRAM zero-copy encode unavailable; falling back to single-pass AVX2 BGRX->NV12"
                        );
                        self.d3d11_zero_copy_disabled = true;
                        if let Err(rb_err) = dup.readback_gpu_to_bgrx(&mut self.bgrx_buf) {
                            lost = Some(rb_err.to_string());
                        } else {
                            self.bgrx_valid = true;
                            let pkt = encoder
                                .encode_bgrx_with_chroma(
                                    &self.bgrx_buf,
                                    width,
                                    height,
                                    chroma,
                                    force_keyframe,
                                )
                                .map_err(|error| CaptureEncodeError::Encode {
                                    width,
                                    height,
                                    error,
                                })?;
                            return Ok((width, height, Some(pkt)));
                        }
                    }
                }
            } else if lost.is_none() {
                return Err(CaptureEncodeError::Capture("dxgi-warmup".to_owned()));
            }

            if let Some(err) = lost {
                tracing::warn!(
                    error = %err,
                    "DXGI capture lost during GPU zero-copy; switching to GDI fallback"
                );
                sync_thread_to_active_input_desktop();
                let fresh_monitors = enumerate_monitor_records();
                if !fresh_monitors.is_empty() {
                    self.monitors = fresh_monitors;
                }
                self.duplicator = None;
                self.dxgi_retry_countdown = 60;
            }
        }

        // Fast Path B: Single-pass AVX2 `BGRX -> NV12/I420` (skips `BGRX -> RGBA` 8.3MB pass!)
        let (w, h, changed) = self
            .capture_bgrx_frame(display_id)
            .map_err(CaptureEncodeError::Capture)?;
        if !changed && !force_keyframe && !force_encode {
            return Ok((w, h, None));
        }
        let pkt = encoder
            .encode_bgrx_with_chroma(&self.bgrx_buf, w, h, chroma, force_keyframe)
            .map_err(|error| CaptureEncodeError::Encode {
                width: w,
                height: h,
                error,
            })?;
        Ok((w, h, Some(pkt)))
    }

    fn capture_dirty_tiles(
        &mut self,
        display_id: u32,
        encoder: &mut TileDeltaEncoder,
        force_keyframe: bool,
        chroma: ChromaSubsampling,
    ) -> Result<(u32, u32, Vec<VideoTileWire>), String> {
        let (w, h, changed) = self.capture_bgrx_frame(display_id)?;
        if !changed && !force_keyframe {
            return Ok((w, h, Vec::new()));
        }
        let tiles = encoder
            .encode_bgrx(&self.bgrx_buf, force_keyframe, chroma)
            .map_err(|e| e.to_string())?;
        Ok((w, h, tiles))
    }

    fn set_target_resolution(&mut self, width: u32, height: u32) -> Result<(u32, u32), String> {
        if width == 0 || height == 0 {
            self.restore_original_mode();
            self.monitors = enumerate_monitor_records();
            self.duplicator = None;
            self.has_frame = false;
            let mon = self.active_monitor(self.active_display);
            return Ok((mon.info.width, mon.info.height));
        }

        let mon = self.active_monitor(self.active_display).clone();
        let mut cur_dm = DEVMODEW {
            dmSize: size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        if !unsafe {
            EnumDisplaySettingsW(
                PCWSTR(mon.device_name_wide.as_ptr()),
                ENUM_CURRENT_SETTINGS,
                &mut cur_dm,
            )
        }
        .as_bool()
        {
            return Err("EnumDisplaySettingsW failed for active monitor".to_owned());
        }

        if self.original_mode.is_none() {
            self.original_mode = Some((mon.device_name_wide.clone(), cur_dm));
        }

        let mut next_dm = cur_dm;
        next_dm.dmPelsWidth = width.clamp(640, 7680);
        next_dm.dmPelsHeight = height.clamp(480, 4320);
        next_dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;

        let res = unsafe {
            ChangeDisplaySettingsExW(
                PCWSTR(mon.device_name_wide.as_ptr()),
                Some(&next_dm),
                None,
                CDS_UPDATEREGISTRY,
                None,
            )
        };
        if res == DISP_CHANGE_SUCCESSFUL {
            self.monitors = enumerate_monitor_records();
            self.duplicator = None;
            self.has_frame = false;
        }
        let updated = self.active_monitor(self.active_display);
        Ok((updated.info.width, updated.info.height))
    }

    fn capture_cursor(&mut self, display_id: u32) -> Option<CapturedCursor> {
        let mut ci = CURSORINFO {
            cbSize: size_of::<CURSORINFO>() as u32,
            ..Default::default()
        };
        if unsafe { GetCursorInfo(&mut ci) }.is_err() {
            return None;
        }
        let mon = self.active_monitor(display_id).info.clone();
        let rel_x = (ci.ptScreenPos.x - mon.x).clamp(0, (mon.width as i32).saturating_sub(1));
        let rel_y = (ci.ptScreenPos.y - mon.y).clamp(0, (mon.height as i32).saturating_sub(1));

        if (ci.flags.0 & CURSOR_SHOWING.0) == 0 || ci.hCursor.is_invalid() {
            return Some(CapturedCursor {
                x: rel_x,
                y: rel_y,
                visible: false,
                shape: None,
            });
        }

        let raw_handle = ci.hCursor.0 as isize;
        if raw_handle != self.last_hcursor || self.cached_cursor_shape.is_none() {
            let extracted = extract_win32_cursor(ci.hCursor);
            if self.logged_cursors.insert(raw_handle) {
                let system_size = unsafe { GetSystemMetrics(SM_CXCURSOR) };
                match &extracted {
                    Some((_, f)) => tracing::info!(
                        cursor = format_args!("{raw_handle:#x}"),
                        kind = ?f.kind,
                        bits = f.bits,
                        width = f.width,
                        height = f.height,
                        inverted = f.inverted,
                        visible = f.visible,
                        system_size,
                        "Cursor format"
                    ),
                    None => tracing::warn!(
                        cursor = format_args!("{raw_handle:#x}"),
                        system_size,
                        "Cursor picture could not be read"
                    ),
                }
            }
            if let Some((shape, _)) = extracted {
                self.last_hcursor = raw_handle;
                self.cached_cursor_shape = Some(shape);
            }
        }

        Some(CapturedCursor {
            x: rel_x,
            y: rel_y,
            visible: true,
            shape: self.cached_cursor_shape.clone(),
        })
    }
}

/// RGBA for a monochrome cursor from its AND and XOR masks, `w` x `h`.
fn monochrome_cursor_rgba(and: &[bool], xor: &[bool], w: usize, h: usize) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(w * h * 4);
    let mut invert = vec![false; w * h];
    for i in 0..w * h {
        let px = match (and[i], xor[i]) {
            (false, false) => [0, 0, 0, 255],
            (false, true) => [255, 255, 255, 255],
            (true, true) => {
                invert[i] = true;
                [0, 0, 0, 255]
            }
            (true, false) => [0, 0, 0, 0],
        };
        rgba.extend_from_slice(&px);
    }
    outline_inverted(&mut rgba, w, h, &invert);
    rgba
}

/// Windows draws "invert" pixels by inverting the screen under them, which a cursor picture
/// cannot do; the text I-beam is made only of them. Drawn as black (by the caller), they vanish
/// on dark backgrounds, so each transparent pixel touching one turns white: a black cursor with
/// a white outline, as macOS draws its I-beam, which shows on any background.
fn outline_inverted(rgba: &mut [u8], w: usize, h: usize, invert: &[bool]) {
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if rgba[i * 4 + 3] != 0 {
                continue;
            }
            let touches = (y.saturating_sub(1)..=(y + 1).min(h - 1))
                .any(|ny| (x.saturating_sub(1)..=(x + 1).min(w - 1)).any(|nx| invert[ny * w + nx]));
            if touches {
                rgba[i * 4..i * 4 + 4].copy_from_slice(&[255, 255, 255, 255]);
            }
        }
    }
}

/// What a Windows cursor picture is made of: logged once per cursor, to tell why one does not
/// show on the controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CursorFormat {
    kind: CursorKind,
    /// Bits per pixel of the colour bitmap; 1 for a monochrome cursor.
    bits: u16,
    width: u32,
    height: u32,
    /// Pixels Windows draws by inverting the screen under them.
    inverted: usize,
    /// Pixels not fully transparent in the picture sent to the controller.
    visible: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CursorKind {
    /// AND and XOR masks only, such as the classic text I-beam.
    Monochrome,
    /// A colour bitmap with its own alpha channel.
    ColourAlpha,
    /// A colour bitmap without alpha, shaped by an AND mask.
    ColourMask,
}

fn visible_pixels(rgba: &[u8]) -> usize {
    rgba.as_chunks::<4>().0.iter().filter(|p| p[3] != 0).count()
}

fn extract_win32_cursor(hcursor: HCURSOR) -> Option<(CapturedCursorShape, CursorFormat)> {
    let mut ii = ICONINFO::default();
    if unsafe { GetIconInfo(hcursor.into(), &mut ii) }.is_err() {
        return None;
    }

    let result = (|| -> Option<(CapturedCursorShape, CursorFormat)> {
        let hdc = unsafe { GetDC(None) };
        if hdc.is_invalid() {
            return None;
        }

        let res = if !ii.hbmColor.is_invalid() {
            let mut bm = BITMAP::default();
            let got = unsafe {
                GetObjectW(
                    ii.hbmColor.into(),
                    size_of::<BITMAP>() as i32,
                    Some(&mut bm as *mut _ as *mut _),
                )
            };
            let w = bm.bmWidth.clamp(1, 256) as u32;
            let h = bm.bmHeight.unsigned_abs().clamp(1, 256);
            if got == 0 {
                None
            } else {
                let mut bmi = BITMAPINFO {
                    bmiHeader: BITMAPINFOHEADER {
                        biSize: size_of::<BITMAPINFOHEADER>() as u32,
                        biWidth: w as i32,
                        biHeight: -(h as i32),
                        biPlanes: 1,
                        biBitCount: 32,
                        biCompression: BI_RGB.0,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let mut bgra = vec![0u8; (w * h * 4) as usize];
                let lines = unsafe {
                    GetDIBits(
                        hdc,
                        ii.hbmColor,
                        0,
                        h,
                        Some(bgra.as_mut_ptr() as *mut _),
                        &mut bmi,
                        DIB_RGB_COLORS,
                    )
                };
                if lines == 0 {
                    None
                } else {
                    let has_alpha = bgra.as_chunks::<4>().0.iter().any(|px| px[3] != 0);
                    let mut mask_bgra = vec![0u8; (w * h * 4) as usize];
                    if !has_alpha && !ii.hbmMask.is_invalid() {
                        let _ = unsafe {
                            GetDIBits(
                                hdc,
                                ii.hbmMask,
                                0,
                                h,
                                Some(mask_bgra.as_mut_ptr() as *mut _),
                                &mut bmi,
                                DIB_RGB_COLORS,
                            )
                        };
                    }
                    let mut rgba = Vec::with_capacity(bgra.len());
                    let mut invert = vec![false; (w * h) as usize];
                    for (i, (px, m)) in bgra
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .zip(mask_bgra.as_chunks::<4>().0.iter())
                        .enumerate()
                    {
                        if has_alpha {
                            rgba.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
                        } else if m[0] == 0 {
                            rgba.extend_from_slice(&[px[2], px[1], px[0], 255]);
                        } else if px[..3] != [0, 0, 0] {
                            // Mask set and a colour: Windows XORs the screen with it.
                            invert[i] = true;
                            rgba.extend_from_slice(&[0, 0, 0, 255]);
                        } else {
                            rgba.extend_from_slice(&[0, 0, 0, 0]);
                        }
                    }
                    outline_inverted(&mut rgba, w as usize, h as usize, &invert);
                    let format = CursorFormat {
                        kind: if has_alpha {
                            CursorKind::ColourAlpha
                        } else {
                            CursorKind::ColourMask
                        },
                        bits: bm.bmBitsPixel,
                        width: w,
                        height: h,
                        inverted: invert.iter().filter(|&&b| b).count(),
                        visible: visible_pixels(&rgba),
                    };
                    let shape = CapturedCursorShape {
                        hot_x: (ii.xHotspot as u16).min((w as u16).saturating_sub(1)),
                        hot_y: (ii.yHotspot as u16).min((h as u16).saturating_sub(1)),
                        width: w as u16,
                        height: h as u16,
                        rgba,
                    };
                    Some((shape, format))
                }
            }
        } else if !ii.hbmMask.is_invalid() {
            // Monochrome AND + XOR cursor (e.g. classic Win32 text I-beam)
            let mut bm = BITMAP::default();
            let got = unsafe {
                GetObjectW(
                    ii.hbmMask.into(),
                    size_of::<BITMAP>() as i32,
                    Some(&mut bm as *mut _ as *mut _),
                )
            };
            let w = bm.bmWidth.clamp(1, 256) as u32;
            let total_h = bm.bmHeight.unsigned_abs().clamp(2, 512);
            let h = total_h / 2;
            if got == 0 || h == 0 {
                None
            } else {
                let mut bmi = BITMAPINFO {
                    bmiHeader: BITMAPINFOHEADER {
                        biSize: size_of::<BITMAPINFOHEADER>() as u32,
                        biWidth: w as i32,
                        biHeight: -(total_h as i32),
                        biPlanes: 1,
                        biBitCount: 32,
                        biCompression: BI_RGB.0,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let mut mask_buf = vec![0u8; (w * total_h * 4) as usize];
                let lines = unsafe {
                    GetDIBits(
                        hdc,
                        ii.hbmMask,
                        0,
                        total_h,
                        Some(mask_buf.as_mut_ptr() as *mut _),
                        &mut bmi,
                        DIB_RGB_COLORS,
                    )
                };
                if lines == 0 {
                    None
                } else {
                    let half_px = (w * h) as usize;
                    let all_px = mask_buf.as_chunks::<4>().0;
                    let and: Vec<bool> = (0..half_px).map(|i| all_px[i][0] != 0).collect();
                    let xor: Vec<bool> =
                        (0..half_px).map(|i| all_px[i + half_px][0] != 0).collect();
                    let rgba = monochrome_cursor_rgba(&and, &xor, w as usize, h as usize);
                    let format = CursorFormat {
                        kind: CursorKind::Monochrome,
                        bits: 1,
                        width: w,
                        height: h,
                        inverted: and.iter().zip(&xor).filter(|&(&a, &x)| a && x).count(),
                        visible: visible_pixels(&rgba),
                    };
                    let shape = CapturedCursorShape {
                        hot_x: (ii.xHotspot as u16).min((w as u16).saturating_sub(1)),
                        hot_y: (ii.yHotspot as u16).min((h as u16).saturating_sub(1)),
                        width: w as u16,
                        height: h as u16,
                        rgba,
                    };
                    Some((shape, format))
                }
            }
        } else {
            None
        };

        unsafe { ReleaseDC(None, hdc) };
        res
    })();

    unsafe {
        if !ii.hbmColor.is_invalid() {
            let _ = DeleteObject(ii.hbmColor.into());
        }
        if !ii.hbmMask.is_invalid() {
            let _ = DeleteObject(ii.hbmMask.into());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_display_enumeration_and_frame_capture_work() {
        let displays = enumerate_windows_displays();
        assert!(!displays.is_empty(), "expected at least 1 Windows display");
        assert!(displays[0].width >= 320 && displays[0].height >= 200);
        assert!(displays.iter().any(|d| d.primary));

        if let Ok(mut src) = WindowsFrameSource::open() {
            let mut enc = TileDeltaEncoder::new(displays[0].width, displays[0].height);
            let res = src.capture_dirty_tiles(0, &mut enc, true, ChromaSubsampling::Yuv420);
            if let Ok((w, h, tiles)) = res {
                assert_eq!(w, displays[0].width);
                assert_eq!(h, displays[0].height);
                assert!(!tiles.is_empty());
            }
            let _cursor = src.capture_cursor(0);
        }
    }

    #[test]
    fn inverted_cursor_pixels_turn_black_with_a_white_outline() {
        // A 1-pixel vertical bar of invert pixels in the middle of 3 x 3, as in the I-beam.
        let and = [true; 9];
        let xor = [false, true, false, false, true, false, false, true, false];
        let rgba = monochrome_cursor_rgba(&and, &xor, 3, 3);
        let px: Vec<[u8; 4]> = rgba.as_chunks::<4>().0.to_vec();
        for row in 0..3 {
            assert_eq!(px[row * 3 + 1], [0, 0, 0, 255], "bar, row {row}");
            assert_eq!(px[row * 3], [255, 255, 255, 255], "outline left, row {row}");
            assert_eq!(
                px[row * 3 + 2],
                [255, 255, 255, 255],
                "outline right, row {row}"
            );
        }
        // Screen pixels (AND 1, XOR 0) far from the bar stay transparent.
        let and = [true; 4];
        let xor = [true, false, false, false];
        let rgba = monochrome_cursor_rgba(&and, &xor, 4, 1);
        assert_eq!(&rgba[12..16], &[0, 0, 0, 0]);
    }

    /// A colour cursor without alpha whose stem inverts the screen (mask 1, colour white): the
    /// text cursor as `GetCursorInfo` returns it with display scaling (32 bits, 64 x 64 at
    /// 200 %), not the monochrome one `LoadCursorW` gives. Read as the mask alone, it came out
    /// fully transparent.
    #[test]
    fn colour_cursor_that_inverts_the_screen_shows() {
        use windows::Win32::Graphics::Gdi::CreateBitmap;
        use windows::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, DestroyIcon};
        const W: usize = 16;
        let mut color = vec![0u32; W * W];
        for y in 2..14 {
            color[y * W + 7] = 0x00FF_FFFF;
        }
        let mask = [0xFFu8; W * W / 8];
        let (shape, format) = unsafe {
            let hbm_color = CreateBitmap(W as i32, W as i32, 1, 32, Some(color.as_ptr().cast()));
            let hbm_mask = CreateBitmap(W as i32, W as i32, 1, 1, Some(mask.as_ptr().cast()));
            let icon = CreateIconIndirect(&ICONINFO {
                fIcon: false.into(),
                xHotspot: 7,
                yHotspot: 8,
                hbmMask: hbm_mask,
                hbmColor: hbm_color,
            })
            .expect("create cursor");
            let _ = DeleteObject(hbm_color.into());
            let _ = DeleteObject(hbm_mask.into());
            let extracted = extract_win32_cursor(HCURSOR(icon.0));
            let _ = DestroyIcon(icon);
            extracted.expect("cursor shape")
        };
        let px = shape.rgba.as_chunks::<4>().0;
        assert_eq!(px[5 * W + 7], [0, 0, 0, 255], "stem");
        assert_eq!(px[5 * W + 6], [255, 255, 255, 255], "outline");
        assert_eq!(px[5 * W + 2], [0, 0, 0, 0], "screen");
        // What the log reports: 12 stem pixels, each with an outline pixel on both sides.
        assert_eq!(format.kind, CursorKind::ColourMask);
        assert_eq!((format.bits, format.width, format.height), (32, 16, 16));
        assert_eq!(format.inverted, 12);
        assert!(format.visible > 12);
    }

    #[test]
    fn system_ibeam_shows_on_light_and_dark_backgrounds() {
        use windows::Win32::UI::WindowsAndMessaging::{IDC_IBEAM, LoadCursorW};
        let h = unsafe { LoadCursorW(None, IDC_IBEAM) }.expect("load I-beam");
        let (shape, format) = extract_win32_cursor(h).expect("I-beam shape");
        assert_eq!(format.kind, CursorKind::Monochrome);
        assert!(format.inverted > 0, "the I-beam inverts the screen");
        let px = shape.rgba.as_chunks::<4>().0;
        let dark = px
            .iter()
            .filter(|p| p[3] == 255 && p[..3] == [0, 0, 0])
            .count();
        let light = px
            .iter()
            .filter(|p| p[3] == 255 && p[..3] == [255, 255, 255])
            .count();
        assert!(dark > 0, "no dark pixels to show on light backgrounds");
        assert!(light > 0, "no light pixels to show on dark backgrounds");
        assert!(
            px.iter().all(|p| p[3] == 0 || p[3] == 255),
            "half-transparent pixels"
        );
    }

    #[test]
    fn windows_d3d11_zero_copy_color_fidelity_and_hevc_hw_decode() {
        use crate::{DecodedVideoOutput, UnifiedVideoDecoder};
        use omnidesk_proto::CodecFormat;

        let Ok(src) = WindowsFrameSource::open() else {
            return;
        };
        let Some(dup) = src.duplicator.as_ref() else {
            return;
        };

        // Test 1920x1080 (non-multiple-of-16 height: 1080 -> 1088 coded_h) to verify 1:1 unstretched DestRect + BT.601 color accuracy!
        let (w, h) = (1920u32, 1080u32);
        let coded_w = w.div_ceil(16) * 16;
        let coded_h = h.div_ceil(16) * 16;
        let desc = D3D11_TEXTURE2D_DESC {
            Width: w,
            Height: h,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut tex_opt = None;
        if unsafe { dup.device.CreateTexture2D(&desc, None, Some(&mut tex_opt)) }.is_err() {
            return;
        }
        let Some(bgra_tex) = tex_opt else {
            return;
        };

        let mut bgrx = vec![0u8; (w * h * 4) as usize];
        let mut expected_rgba = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                let r = if x < w / 2 { 210u8 } else { 45u8 };
                let g = if y < h / 2 { 170u8 } else { 60u8 };
                let b = 95u8;
                bgrx[idx] = b;
                bgrx[idx + 1] = g;
                bgrx[idx + 2] = r;
                bgrx[idx + 3] = 255;
                expected_rgba[idx] = r;
                expected_rgba[idx + 1] = g;
                expected_rgba[idx + 2] = b;
                expected_rgba[idx + 3] = 255;
            }
        }
        unsafe {
            dup.context.UpdateSubresource(
                &bgra_tex,
                0,
                None,
                bgrx.as_ptr().cast(),
                w * 4,
                w * h * 4,
            );
        }

        let Ok(mut converter) =
            D3D11Nv12Converter::new(&dup.device, &dup.context, &bgra_tex, w, h, coded_w, coded_h)
        else {
            return;
        };

        for codec in [CodecFormat::H264, CodecFormat::H265] {
            let mut enc = UnifiedVideoEncoder::new(codec, 4_000);
            let mut dec = UnifiedVideoDecoder::new();
            let Ok(nv12_tex) = converter.convert(&dup.context) else {
                continue;
            };
            let Ok(pkt) =
                enc.encode_d3d11_nv12(&dup.device, dup.adapter_luid, &nv12_tex, w, h, true)
            else {
                continue;
            };
            assert!(enc.is_d3d11_zero_copy_active());
            let out = dec
                .decode_native(codec, w, h, pkt.keyframe, &pkt.bitstream)
                .unwrap_or_else(|e| panic!("D3D11 zero-copy {codec:?} decode failed: {e}"));
            assert!(
                matches!(
                    out,
                    DecodedVideoOutput::I420 { .. } | DecodedVideoOutput::Nv12 { .. }
                ),
                "expected planar I420/NV12 output for {codec:?}"
            );
            let rgba_frame = out.into_rgba();
            assert_eq!((rgba_frame.width, rgba_frame.height), (w, h));

            // Check top-left, bottom-right (verifying 1080->1088 vertical unstretched mapping!), and full MAD
            let mut diff_sum = 0u64;
            let mut samples = 0u64;
            for (pa, pb) in expected_rgba
                .as_chunks::<4>()
                .0
                .iter()
                .zip(rgba_frame.rgba.as_chunks::<4>().0.iter())
                .step_by(37)
            {
                diff_sum += u64::from(pa[0].abs_diff(pb[0]));
                diff_sum += u64::from(pa[1].abs_diff(pb[1]));
                diff_sum += u64::from(pa[2].abs_diff(pb[2]));
                samples += 3;
            }
            let mad = (diff_sum as f64) / (samples.max(1) as f64);
            assert!(
                mad < 12.0,
                "D3D11 VRAM zero-copy {codec:?} color/geometry fidelity MAD too high: {mad:.2}"
            );
        }
    }

    #[test]
    #[ignore]
    fn d3d11_vram_zero_copy_speed_bench() {
        use crate::UnifiedVideoDecoder;
        use omnidesk_proto::CodecFormat;

        let Ok(mut src) = WindowsFrameSource::open() else {
            println!("WindowsFrameSource unavailable");
            return;
        };
        let Some(dup) = src.duplicator.as_mut() else {
            println!("DXGI Desktop Duplication inactive: {}", src.dxgi_note);
            return;
        };
        for _ in 0..10 {
            if matches!(dup.acquire_gpu_frame(16), Ok(true)) {
                break;
            }
        }
        let (w, h) = (dup.width, dup.height);
        let coded_w = w.div_ceil(16) * 16;
        let coded_h = h.div_ceil(16) * 16;
        let d3d_dev = dup.device.clone();
        let luid = dup.adapter_luid;

        for codec in [CodecFormat::H264, CodecFormat::H265, CodecFormat::Av1] {
            let mut enc = UnifiedVideoEncoder::new(codec, 3000);
            let mut dec = UnifiedVideoDecoder::new();
            let mut vp_plus_enc_ms = Vec::new();
            let mut dec_ms = Vec::new();
            let mut bytes = Vec::new();
            let mut fallback_bgrx = Vec::new();
            for i in 0..6u32 {
                if i == 2 {
                    enc.reconfigure(codec, 1500);
                } else if i == 4 {
                    enc.reconfigure(codec, 4000);
                }
                let t = std::time::Instant::now();
                let pkt = if enc.can_attempt_d3d11_zero_copy(ChromaSubsampling::Yuv420) {
                    match dup
                        .convert_gpu_bgra_to_nv12(coded_w, coded_h)
                        .and_then(|nv12_tex| {
                            enc.encode_d3d11_nv12(&d3d_dev, luid, &nv12_tex, w, h, i == 0)
                        }) {
                        Ok(p) => p,
                        Err(_) => {
                            dup.readback_gpu_to_bgrx(&mut fallback_bgrx)
                                .expect("readback_gpu_to_bgrx");
                            enc.encode_bgrx(&fallback_bgrx, w, h, i == 0)
                                .expect("hybrid GPU BGRX->NV12 hardware encode fallback")
                        }
                    }
                } else {
                    dup.readback_gpu_to_bgrx(&mut fallback_bgrx)
                        .expect("readback_gpu_to_bgrx");
                    enc.encode_bgrx(&fallback_bgrx, w, h, i == 0)
                        .expect("hybrid GPU BGRX->NV12 hardware encode")
                };
                vp_plus_enc_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                bytes.push(pkt.bitstream.len());

                let td = std::time::Instant::now();
                let out = dec
                    .decode_native(pkt.codec, w, h, pkt.keyframe, &pkt.bitstream)
                    .expect("decode live 4K packet");
                dec_ms.push(td.elapsed().as_secs_f64() * 1000.0);
                assert_eq!(out.dimensions(), (w, h));
            }
            println!(
                "BENCH D3D11_LIVE_4K {codec:?} {w}x{h} hw_enc={} zc_active={} enc_ms={:?} hw_dec={} dec_ms={:?} bytes={:?}",
                enc.is_hardware_active(),
                enc.is_d3d11_zero_copy_active(),
                vp_plus_enc_ms
                    .iter()
                    .map(|v| format!("{v:.2}"))
                    .collect::<Vec<_>>(),
                dec.is_hardware_active(),
                dec_ms.iter().map(|v| format!("{v:.2}")).collect::<Vec<_>>(),
                bytes
            );
        }
    }

    #[test]
    fn clip_move_rect_preserves_translation_vector_when_clamped() {
        let dst = windows::Win32::Foundation::RECT {
            left: -20,
            top: 100,
            right: 280,
            bottom: 400,
        };
        // Window dragged left by dx = -50, dy = +10: source was (30, 90), raw size 300x300.
        let (sx, sy, dl, dt, cw, ch) =
            super::clip_move_rect(30, 90, dst, 1920, 1080).expect("valid clipped move");
        assert_eq!((dl, dt, cw, ch), (0, 100, 280, 300));
        // Translation vector (dst - src) must remain (-50, +10) after left-edge clipping!
        assert_eq!(dl as i32 - sx as i32, -50);
        assert_eq!(dt as i32 - sy as i32, 10);

        // Right/bottom overflow clipping also preserves (dx, dy) = (+40, +30).
        let dst_rb = windows::Win32::Foundation::RECT {
            left: 1800,
            top: 1000,
            right: 2000,
            bottom: 1120,
        };
        let (sx2, sy2, dl2, dt2, cw2, ch2) =
            super::clip_move_rect(1760, 970, dst_rb, 1920, 1080).expect("clipped right/bottom");
        assert_eq!((dl2, dt2, cw2, ch2), (1800, 1000, 120, 80));
        assert_eq!(dl2 as i32 - sx2 as i32, 40);
        assert_eq!(dt2 as i32 - sy2 as i32, 30);

        // Completely off-screen move rect returns None.
        let off = windows::Win32::Foundation::RECT {
            left: 2000,
            top: 0,
            right: 2200,
            bottom: 100,
        };
        assert!(super::clip_move_rect(1950, 0, off, 1920, 1080).is_none());
    }

    #[test]
    fn fast_frame_fingerprint_detects_every_column_and_ignores_bgrx_alpha() {
        // Width 1920 is a multiple of 16 (where the old i += 64 stride missed 14 of 16 columns).
        let w = 1920usize;
        let h = 8usize;
        let mut buf = vec![0x2Au8; w * h * 4];
        let base_fp = super::fast_frame_fingerprint(&buf);
        let base_scalar = super::fast_frame_fingerprint_scalar(&buf);

        // Perturbing the unused BGRX X/alpha byte must never trigger a dirty frame.
        for px in (0..w * h).step_by(7) {
            buf[px * 4 + 3] ^= 0xA5;
        }
        assert_eq!(super::fast_frame_fingerprint(&buf), base_fp);
        assert_eq!(super::fast_frame_fingerprint_scalar(&buf), base_scalar);

        // Perturbing 1 single pixel in ANY column mod 16 (e.g. thin 1px cursor / window border)
        // must always change both the SIMD and scalar fingerprints.
        for col in 0..32usize {
            let idx = (3 * w + col) * 4 + (col % 3);
            buf[idx] ^= 0x01;
            assert_ne!(
                super::fast_frame_fingerprint(&buf),
                base_fp,
                "SIMD fingerprint missed single-pixel change at col={col}"
            );
            assert_ne!(
                super::fast_frame_fingerprint_scalar(&buf),
                base_scalar,
                "scalar fingerprint missed single-pixel change at col={col}"
            );
            buf[idx] ^= 0x01;
        }
    }
}
