//! Plug a virtual monitor when Windows has no active output.
//!
//! This does not ship a driver. It instantiates
//! [Virtual Display Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver)
//! (MIT) by its hardware id `Root\MttVDD`, which that project already signs.
//! Once the monitor is in the topology, the existing DXGI/GDI capture path
//! treats it like a physical panel. The software-device handle is kept for
//! the process lifetime; closing it removes the monitor.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use windows::Win32::Devices::Enumeration::Pnp::{HSWDEVICE, SW_DEVICE_CREATE_INFO, SwDeviceCreate};
use windows::Win32::Foundation::LPARAM;
use windows::Win32::Graphics::Gdi::EnumDisplayMonitors;
use windows::core::{BOOL, HRESULT, PCWSTR};

const DRIVER_DLL: &str = r"C:\Windows\System32\drivers\UMDF\MttVDD.dll";
const PROJECT_URL: &str =
    "https://github.com/VirtualDrivers/Virtual-Display-Driver/releases/latest";

struct HeldDevice(#[allow(dead_code)] HSWDEVICE);
unsafe impl Send for HeldDevice {}

static PLUGGED: Mutex<Option<HeldDevice>> = Mutex::new(None);

struct CreateWait {
    tx: mpsc::Sender<i32>,
}

pub(crate) fn ensure_plugged() -> Result<(), String> {
    if any_active_monitor() {
        return Ok(());
    }
    {
        let guard = PLUGGED.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            drop(guard);
            return wait_for_monitor();
        }
    }

    if !Path::new(DRIVER_DLL).is_file()
        && let Some(inf) = bundled_inf()
    {
        match install_driver(&inf) {
            Ok(output) => {
                tracing::info!(inf = %inf.display(), output = %output, "Installed Virtual Display Driver")
            }
            Err(err) => {
                tracing::warn!(inf = %inf.display(), error = %err, "Virtual Display Driver install failed")
            }
        }
    }

    plug_software_device()?;
    wait_for_monitor()
}

fn plug_software_device() -> Result<(), String> {
    let hardware_ids = wide("Root\\MttVDD\0\0");
    let instance_id = wide("OmniDeskHeadless\0");
    let description = wide("OmniDesk Virtual Display\0");
    let (tx, rx) = mpsc::channel();
    let wait = CreateWait { tx };
    let info = SW_DEVICE_CREATE_INFO {
        cbSize: std::mem::size_of::<SW_DEVICE_CREATE_INFO>() as u32,
        pszInstanceId: PCWSTR(instance_id.as_ptr()),
        pszzHardwareIds: PCWSTR(hardware_ids.as_ptr()),
        pszzCompatibleIds: PCWSTR::null(),
        pContainerId: std::ptr::null(),
        // Removable | SilentInstall | DriverRequired
        CapabilityFlags: 1 | 2 | 8,
        pszDeviceDescription: PCWSTR(description.as_ptr()),
        pszDeviceLocation: PCWSTR::null(),
        pSecurityDescriptor: std::ptr::null(),
    };
    let device = unsafe {
        SwDeviceCreate(
            windows::core::w!("OmniDesk"),
            windows::core::w!("HTREE\\ROOT\\0"),
            &info,
            None,
            Some(on_sw_device),
            Some((&wait as *const CreateWait).cast()),
        )
    }
    .map_err(|err| format!("SwDeviceCreate(Root\\MttVDD) failed: {err}"))?;

    match rx.recv_timeout(Duration::from_secs(15)) {
        Ok(0) => {}
        Ok(code) => {
            return Err(format!(
                "virtual display device was rejected (HRESULT 0x{code:08X}). Install Virtual Display Driver from {PROJECT_URL}"
            ));
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            tracing::warn!(
                "SwDeviceCreate callback timed out; waiting to see if a monitor appears"
            );
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err("virtual display create callback dropped".to_owned());
        }
    }

    let mut guard = PLUGGED.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(HeldDevice(device));
    eprintln!("OMNIDESK_VIRTUAL_DISPLAY status=device_created hwid=Root\\MttVDD");
    Ok(())
}

unsafe extern "system" fn on_sw_device(
    _device: HSWDEVICE,
    result: HRESULT,
    ctx: *const core::ffi::c_void,
    _instance_id: PCWSTR,
) {
    if ctx.is_null() {
        return;
    }
    let wait = unsafe { &*ctx.cast::<CreateWait>() };
    let code = if result.is_ok() { 0 } else { result.0 };
    let _ = wait.tx.send(code);
}

fn wait_for_monitor() -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if any_active_monitor() {
            eprintln!("OMNIDESK_VIRTUAL_DISPLAY status=monitor_ready");
            tracing::info!("Virtual display is active; capturing it as the desktop");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    if Path::new(DRIVER_DLL).is_file() {
        Err(
            "Virtual Display Driver is installed but did not add a monitor. Check C:\\VirtualDisplayDriver\\vdd_settings.xml (<count> must be at least 1) and enable the MttVDD device"
                .to_owned(),
        )
    } else {
        Err(format!(
            "no monitor is attached and Virtual Display Driver is not installed. Install the MIT driver (hardware id Root\\MttVDD) from {PROJECT_URL}, trust its certificate, then reconnect"
        ))
    }
}

fn any_active_monitor() -> bool {
    unsafe extern "system" fn stop_at_first(
        _monitor: windows::Win32::Graphics::Gdi::HMONITOR,
        _hdc: windows::Win32::Graphics::Gdi::HDC,
        _rect: *mut windows::Win32::Foundation::RECT,
        param: LPARAM,
    ) -> BOOL {
        let flag = param.0 as *mut bool;
        if !flag.is_null() {
            unsafe { *flag = true };
        }
        BOOL(0)
    }

    let mut found = false;
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(stop_at_first),
            LPARAM((&mut found as *mut bool) as isize),
        );
    }
    found
}

fn bundled_inf() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("OMNIDESK_VDD_INF") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    let Ok(exe) = std::env::current_exe() else {
        return None;
    };
    for ancestor in exe.ancestors().take(6) {
        let candidate = ancestor
            .join("drivers")
            .join("virtual-display-driver")
            .join("MttVDD.inf");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn install_driver(inf: &Path) -> Result<String, String> {
    let output = std::process::Command::new("pnputil")
        .args(["/add-driver", &inf.display().to_string(), "/install"])
        .output()
        .map_err(|err| format!("failed to run pnputil: {err}"))?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let err_text = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if output.status.success() {
        Ok(if text.is_empty() { err_text } else { text })
    } else {
        Err(format!(
            "pnputil exited {}: {} {}",
            output.status, text, err_text
        ))
    }
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().collect()
}
