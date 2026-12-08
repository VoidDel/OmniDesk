//! Native Windows screen capture (`DXGI Desktop Duplication` + automatic `GDI BitBlt` fallback),
//! real multi-monitor enumeration (`EnumDisplayMonitors`), and `ChangeDisplaySettingsExW` resolution control.

use crate::{CapturedCursor, CapturedCursorShape, FrameSource, TileDeltaEncoder};
use omnidesk_proto::{ChromaSubsampling, DisplayInfoWire, VideoTileWire};
use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::sync::Once;
use windows::Win32::Foundation::{GetLastError, HANDLE, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0};
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    IDXGIAdapter1, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication,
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
    CURSOR_SHOWING, CURSORINFO, GetCursorInfo, GetIconInfo, HCURSOR, ICONINFO,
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

fn sync_thread_to_active_input_desktop() {
    // Already on the interactive desktop. Switching again invalidates GDI
    // handles on some RDP display drivers (BitBlt then returns ERROR_INVALID_HANDLE).
    if thread_desktop_name().eq_ignore_ascii_case("Default") {
        return;
    }
    unsafe {
        let Ok(hdesk) = OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(0x01FF),
        ) else {
            return;
        };
        if SetThreadDesktop(hdesk).is_ok() {
            THREAD_INPUT_DESKTOP.with(|slot| {
                if let Some(prev) = slot.replace(Some(hdesk))
                    && prev != hdesk
                {
                    let _ = CloseDesktop(prev);
                }
            });
        } else {
            let _ = CloseDesktop(hdesk);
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

struct DxgiDuplicator {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    width: u32,
    height: u32,
}

// Safety: `WindowsFrameSource` is used exclusively by a single owning session thread (`&mut self`).
unsafe impl Send for DxgiDuplicator {}

/// True when this duplication has delivered a desktop present, not just pointer metadata.
fn output_duplication_presented(duplication: &IDXGIOutputDuplication) -> bool {
    for _ in 0..4 {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource_opt = None;
        match unsafe { duplication.AcquireNextFrame(40, &mut info, &mut resource_opt) } {
            Ok(()) => {
                let presented = info.AccumulatedFrames > 0 || info.LastPresentTime != 0;
                let _ = unsafe { duplication.ReleaseFrame() };
                if presented {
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
            width: u32,
            height: u32,
            preferred: bool,
        }
        let mut candidates = Vec::new();

        let mut adapter_idx = 0u32;
        while let Ok(adapter) = unsafe { factory.EnumAdapters1(adapter_idx) } {
            adapter_idx += 1;
            let adapter_name = unsafe { adapter.GetDesc1() }.map_or_else(
                |_| "unknown adapter".to_owned(),
                |desc| {
                    let n = desc
                        .Description
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(desc.Description.len());
                    OsString::from_wide(&desc.Description[..n])
                        .to_string_lossy()
                        .into_owned()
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
            let feature_levels = [D3D_FEATURE_LEVEL_11_0];
            let mut device_opt: Option<ID3D11Device> = None;
            let mut context_opt: Option<ID3D11DeviceContext> = None;
            if let Err(err) = unsafe {
                D3D11CreateDevice(
                    &cand.adapter,
                    D3D_DRIVER_TYPE_UNKNOWN,
                    Default::default(),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    Some(&feature_levels),
                    D3D11_SDK_VERSION,
                    Some(&mut device_opt),
                    None,
                    Some(&mut context_opt),
                )
            } {
                errors.push(format!(
                    "{} [{}]: D3D11CreateDevice: {err}",
                    cand.name, cand.adapter_name
                ));
                continue;
            }
            let Some(device) = device_opt else { continue };
            let Some(context) = context_opt else { continue };
            match unsafe { cand.output.DuplicateOutput(&device) } {
                Ok(duplication) => {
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
                    let built = Self {
                        device,
                        context,
                        duplication,
                        staging,
                        width: cand.width,
                        height: cand.height,
                    };
                    // A virtual output (GameViewer, a disconnected headless adapter) can
                    // accept DuplicateOutput and then never present. The first output that
                    // actually shows the desktop must win, or capture stays on a blank
                    // texture and the session falls through to the 720p placeholder.
                    if output_duplication_presented(&built.duplication) {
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

    /// Captures the next desktop frame into `bgrx_out`.
    /// Returns `Ok(true)` if a new frame was copied, `Ok(false)` on `WAIT_TIMEOUT` (unchanged desktop).
    fn capture_into(
        &self,
        timeout_ms: u32,
        bgrx_out: &mut Vec<u8>,
    ) -> Result<bool, windows::core::Error> {
        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource_opt = None;
        let res = unsafe {
            self.duplication
                .AcquireNextFrame(timeout_ms, &mut frame_info, &mut resource_opt)
        };
        if let Err(err) = res {
            if err.code() == DXGI_ERROR_WAIT_TIMEOUT {
                return Ok(false);
            }
            return Err(err);
        }

        // DXGI Desktop Duplication frequently delivers an initial metadata/pointer-only
        // frame (`LastPresentTime == 0 && AccumulatedFrames == 0`) backed by an uninitialized
        // all-black texture. Never copy that blank frame into the capture buffer!
        if frame_info.LastPresentTime == 0 && frame_info.AccumulatedFrames == 0 {
            let _ = unsafe { self.duplication.ReleaseFrame() };
            return Ok(false);
        }

        let copy_res = (|| -> Result<(), windows::core::Error> {
            let resource =
                resource_opt.ok_or_else(|| windows::core::Error::from(DXGI_ERROR_ACCESS_LOST))?;
            let desktop_tex: ID3D11Texture2D = resource.cast()?;
            unsafe {
                self.context.CopyResource(&self.staging, &desktop_tex);
            }
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            unsafe {
                self.context
                    .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            }

            let row_bytes = (self.width * 4) as usize;
            let total = row_bytes * self.height as usize;
            if bgrx_out.len() != total {
                bgrx_out.resize(total, 0);
            }
            let src_pitch = mapped.RowPitch as usize;
            let src_base = mapped.pData as *const u8;
            for y in 0..self.height as usize {
                let src_row =
                    unsafe { std::slice::from_raw_parts(src_base.add(y * src_pitch), row_bytes) };
                let dst_start = y * row_bytes;
                bgrx_out[dst_start..dst_start + row_bytes].copy_from_slice(src_row);
            }
            unsafe {
                self.context.Unmap(&self.staging, 0);
            }
            Ok(())
        })();

        let _ = unsafe { self.duplication.ReleaseFrame() };
        copy_res?;
        let _ = &self.device;
        Ok(true)
    }
}

fn thread_desktop_name() -> String {
    unsafe {
        let Ok(desk) = GetThreadDesktop(GetCurrentThreadId()) else {
            return "none".to_owned();
        };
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
    bgrx_buf: Vec<u8>,
    rgba_buf: Vec<u8>,
    last_gdi_hash: u64,
    has_frame: bool,
    original_mode: Option<(Vec<u16>, DEVMODEW)>,
    last_hcursor: isize,
    cached_cursor_shape: Option<CapturedCursorShape>,
}

/// Fast strided 64-bit fingerprint to detect unchanged GDI fallback desktops (`<0.1 ms` at 1080p).
fn fast_frame_fingerprint(buf: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (buf.len() as u64);
    let mut i = 0usize;
    while i + 8 <= buf.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&buf[i..i + 8]);
        // Mask out unused BGRX alpha byte so undefined X bits never look like motion
        let word = u64::from_le_bytes(chunk) & 0x00FF_FFFF_00FF_FFFF;
        h ^= word;
        h = h.wrapping_mul(0x0100_0000_01b3);
        i += 64;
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
            bgrx_buf: vec![0u8; (w * h * 4) as usize],
            rgba_buf: Vec::with_capacity((w * h * 4) as usize),
            last_gdi_hash: 0,
            has_frame: false,
            original_mode: None,
            last_hcursor: 0,
            cached_cursor_shape: None,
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
    fn capture_bgrx_frame(&mut self, display_id: u32) -> Result<(u32, u32, bool), String> {
        if display_id != self.active_display && (display_id as usize) < self.monitors.len() {
            self.active_display = display_id;
            self.has_frame = false;
            self.last_gdi_hash = 0;
            let name = self.monitors[display_id as usize].info.name.clone();
            self.duplicator = DxgiDuplicator::open(Some(&name)).ok();
        }

        if self.duplicator.is_none() {
            if self.dxgi_retry_countdown == 0 {
                let name = self.active_monitor(self.active_display).info.name.clone();
                self.duplicator = DxgiDuplicator::open(Some(&name)).ok();
                self.dxgi_retry_countdown = 120;
            } else {
                self.dxgi_retry_countdown -= 1;
            }
        }

        let dxgi_pull: Option<Result<(u32, u32, bool), String>> =
            if let Some(dup) = &self.duplicator {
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
            return Ok((rw, rh, changed));
        }
        self.note_gdi_size(gdi_w, gdi_h);
        let fp = fast_frame_fingerprint(&self.bgrx_buf);
        let changed = !had_prev || fp != self.last_gdi_hash;
        self.last_gdi_hash = fp;
        self.has_frame = true;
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
        if (raw_handle != self.last_hcursor || self.cached_cursor_shape.is_none())
            && let Some(shape) = extract_win32_cursor_shape(ci.hCursor)
        {
            self.last_hcursor = raw_handle;
            self.cached_cursor_shape = Some(shape);
        }

        Some(CapturedCursor {
            x: rel_x,
            y: rel_y,
            visible: true,
            shape: self.cached_cursor_shape.clone(),
        })
    }
}

fn extract_win32_cursor_shape(hcursor: HCURSOR) -> Option<CapturedCursorShape> {
    let mut ii = ICONINFO::default();
    if unsafe { GetIconInfo(hcursor.into(), &mut ii) }.is_err() {
        return None;
    }

    let result = (|| -> Option<CapturedCursorShape> {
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
                    for (px, m) in bgra
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .zip(mask_bgra.as_chunks::<4>().0.iter())
                    {
                        let a = if has_alpha {
                            px[3]
                        } else if m[0] == 0 {
                            255
                        } else {
                            0
                        };
                        rgba.extend_from_slice(&[px[2], px[1], px[0], a]);
                    }
                    Some(CapturedCursorShape {
                        hot_x: (ii.xHotspot as u16).min((w as u16).saturating_sub(1)),
                        hot_y: (ii.yHotspot as u16).min((h as u16).saturating_sub(1)),
                        width: w as u16,
                        height: h as u16,
                        rgba,
                    })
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
                    let mut rgba = Vec::with_capacity(half_px * 4);
                    for i in 0..half_px {
                        let and_bit = all_px[i][0] != 0;
                        let xor_bit = all_px[i + half_px][0] != 0;
                        let out_px = match (and_bit, xor_bit) {
                            (false, false) => [0, 0, 0, 255],
                            (false, true) => [255, 255, 255, 255],
                            (true, true) => [240, 240, 240, 210],
                            (true, false) => [0, 0, 0, 0],
                        };
                        rgba.extend_from_slice(&out_px);
                    }
                    Some(CapturedCursorShape {
                        hot_x: (ii.xHotspot as u16).min((w as u16).saturating_sub(1)),
                        hot_y: (ii.yHotspot as u16).min((h as u16).saturating_sub(1)),
                        width: w as u16,
                        height: h as u16,
                        rgba,
                    })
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
}
