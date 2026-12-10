//! Installing and removing the service. All of it runs in an elevated copy of this program,
//! started through UAC by [`run_elevated`].

use super::pipe::{Descriptor, is_admin};
use super::process::known_folder;
use super::{
    ARG_SERVICE, SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME, service_data_dir, wide,
};
use omnidesk_net::{DaemonIpcRequest, DaemonIpcResponse, WINDOWS_AGENT_PIPE};
use std::ffi::OsString;
use std::os::windows::fs::MetadataExt as _;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HLOCAL, LocalFree, WAIT_OBJECT_0};
use windows::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{BOOL, PCWSTR, w};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const LAN_FIREWALL_RULE: &str = "OmniDesk Service LAN";
/// Owned by the administrators; only they and SYSTEM may look inside.
const DATA_DIR_ACCESS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallState {
    NotInstalled,
    Stopped,
    /// Running, or on its way there.
    Running,
}

/// Any user may ask.
pub fn install_state() -> InstallState {
    let state = || -> windows_service::Result<ServiceState> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)?;
        Ok(service.query_status()?.current_state)
    };
    match state() {
        Err(_) => InstallState::NotInstalled,
        Ok(ServiceState::Stopped | ServiceState::StopPending | ServiceState::Paused) => {
            InstallState::Stopped
        }
        Ok(_) => InstallState::Running,
    }
}

/// `%ProgramFiles%\OmniDesk Service`. The desktop app may live in the user's own folder, where
/// any program could replace it; a SYSTEM service must not run from there.
fn program_dir() -> Result<PathBuf, String> {
    known_folder(&FOLDERID_ProgramFiles, None).map(|dir| dir.join("OmniDesk Service"))
}

fn failed(step: &str, e: impl std::fmt::Display) -> String {
    format!("{step} failed: {e}")
}

fn require_admin() -> Result<(), String> {
    if is_admin(None) {
        Ok(())
    } else {
        Err("administrator rights are required".to_owned())
    }
}

pub fn install(grant_pid: Option<u32>) -> Result<(), String> {
    require_admin()?;
    let data_dir = service_data_dir()?;
    prepare_data_dir(&data_dir)?;
    crate::logging::init(&data_dir.join("logs"), "install");

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| failed("opening the service manager", e))?;
    stop_service(&manager)?;

    let source = std::env::current_exe().map_err(|e| e.to_string())?;
    let program_dir = program_dir()?;
    std::fs::create_dir_all(&program_dir).map_err(|e| failed("creating the folder", e))?;
    let exe = program_dir.join("omnidesk-service.exe");
    if source != exe {
        copy_with_retry(&source, &exe)?;
    }

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: vec![OsString::from(ARG_SERVICE)],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS;
    let service = match manager.open_service(SERVICE_NAME, access) {
        Ok(service) => service.change_config(&info).map(|()| service),
        Err(_) => manager.create_service(&info, access),
    }
    .map_err(|e| failed("registering the service", e))?;
    service
        .set_description(SERVICE_DESCRIPTION)
        .map_err(|e| failed("describing the service", e))?;
    let restart = |seconds| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(seconds),
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(5), restart(30), restart(60)]),
        })
        .map_err(|e| failed("setting the restart policy", e))?;
    set_firewall_rule(Some(&exe));
    service
        .start::<OsString>(&[])
        .map_err(|e| failed("starting the service", e))?;
    tracing::info!(exe = %exe.display(), "Service installed");
    wait_for_agent(grant_pid)
}

pub fn uninstall() -> Result<(), String> {
    require_admin()?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| failed("opening the service manager", e))?;
    stop_service(&manager)?;
    if let Ok(service) = manager.open_service(SERVICE_NAME, ServiceAccess::DELETE) {
        service
            .delete()
            .map_err(|e| failed("removing the service", e))?;
    }
    set_firewall_rule(None);
    let _ = std::fs::remove_dir_all(program_dir()?);
    // Holds the device key and the password verifier.
    let data_dir = service_data_dir()?;
    if trusted_dir(&data_dir) {
        std::fs::remove_dir_all(&data_dir).map_err(|e| failed("removing the service data", e))?;
    }
    Ok(())
}

/// Lets the process `pid` change protected settings.
pub fn grant_admin(pid: u32) -> Result<(), String> {
    require_admin()?;
    crate::logging::init(&service_data_dir()?.join("logs"), "install");
    wait_for_agent(Some(pid))
}

/// Waits until the agent answers and passes on the grant.
fn wait_for_agent(grant_pid: Option<u32>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let request = grant_pid.map_or(DaemonIpcRequest::GetStatus, |pid| {
        DaemonIpcRequest::GrantAdmin { pid }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    runtime.block_on(async {
        loop {
            let answer =
                omnidesk_net::send_agent_ipc_request(WINDOWS_AGENT_PIPE, &request, false).await;
            let problem = match answer {
                Ok(Some(DaemonIpcResponse::Error { message })) => message,
                Ok(Some(_)) => return Ok(()),
                Ok(None) => "the agent is not running".to_owned(),
                Err(e) => e.to_string(),
            };
            if Instant::now() >= deadline {
                return Err(format!("the service does not answer: {problem}"));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
}

fn stop_service(manager: &ServiceManager) -> Result<(), String> {
    let access = ServiceAccess::STOP | ServiceAccess::QUERY_STATUS;
    let Ok(service) = manager.open_service(SERVICE_NAME, access) else {
        return Ok(());
    };
    let _ = service.stop();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        match service.query_status() {
            Ok(status) if status.current_state != ServiceState::Stopped => {
                std::thread::sleep(Duration::from_millis(200));
            }
            _ => return Ok(()),
        }
    }
    Err("the running service does not stop".to_owned())
}

/// The old executable stays locked for a moment after its process has ended.
fn copy_with_retry(from: &Path, to: &Path) -> Result<(), String> {
    let mut last = String::new();
    for _ in 0..25 {
        match std::fs::copy(from, to) {
            Ok(_) => return Ok(()),
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(failed("copying the program", last))
}

/// Makes sure that only SYSTEM and administrators ever wrote to the data folder. Any user may
/// create folders in `%ProgramData%`, so one that somebody else prepared is moved away.
fn prepare_data_dir(dir: &Path) -> Result<(), String> {
    let access = Descriptor::parse(DATA_DIR_ACCESS)?;
    let path = wide(&dir.to_string_lossy());
    if std::fs::symlink_metadata(dir).is_ok() && !trusted_dir(dir) {
        let aside = dir.with_file_name(format!(
            "OmniDesk.untrusted-{}",
            crate::host_runtime::now_unix()
        ));
        std::fs::rename(dir, aside).map_err(|e| failed("moving a foreign data folder", e))?;
    }
    if std::fs::symlink_metadata(dir).is_err() {
        // SAFETY: `path` is zero-terminated; the descriptor lives until the call returns.
        return unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&access.attributes())) }
            .map_err(|e| failed("creating the data folder", e));
    }
    let mut acl: *mut ACL = std::ptr::null_mut();
    let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
    // SAFETY: `acl` points into `access`, which outlives both calls.
    unsafe {
        GetSecurityDescriptorDacl(access.as_raw(), &mut present, &mut acl, &mut defaulted)
            .map_err(|e| failed("reading the access list", e))?;
        SetNamedSecurityInfoW(
            PCWSTR(path.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl),
            None,
        )
        .ok()
        .map_err(|e| failed("protecting the data folder", e))
    }
}

/// Whether `dir` is a real folder that belongs to SYSTEM or the administrators.
fn trusted_dir(dir: &Path) -> bool {
    // A link or junction would redirect everything below it, whoever owns its target.
    let real = std::fs::symlink_metadata(dir).is_ok_and(|meta| {
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
    });
    if !real {
        return false;
    }
    let path = wide(&dir.to_string_lossy());
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `owner` points into `descriptor`, which is freed after its last use.
    unsafe {
        let status = GetNamedSecurityInfoW(
            PCWSTR(path.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut descriptor,
        );
        let trusted = status.is_ok()
            && !owner.is_invalid()
            && (IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool());
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        trusted
    }
}

/// Allows LAN discovery and LAN-direct connections from the local subnet to `exe`, or removes
/// the rule.
fn set_firewall_rule(exe: Option<&Path>) {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // netsh wants `key="value with spaces"`; `raw_arg` keeps those quotes as written.
    let name = format!("name=\"{LAN_FIREWALL_RULE}\"");
    let netsh = |verb: &str| {
        let mut command = Command::new("netsh");
        command
            .creation_flags(CREATE_NO_WINDOW)
            .args(["advfirewall", "firewall", verb, "rule"])
            .raw_arg(&name);
        command
    };
    let _ = netsh("delete").output();
    if let Some(exe) = exe {
        let added = netsh("add")
            .args(["dir=in", "action=allow", "protocol=UDP"])
            .args(["remoteip=localsubnet", "profile=any"])
            .raw_arg(format!("program=\"{}\"", exe.display()))
            .arg("enable=yes")
            .output();
        if !added.is_ok_and(|out| out.status.success()) {
            tracing::warn!("The firewall rule for LAN connections could not be added");
        }
    }
}

/// The user closed the UAC prompt.
pub const ELEVATION_CANCELLED: &str = "ELEVATION_CANCELLED";

/// Runs this program again with administrator rights and waits for it. Windows asks the user
/// first. Blocks, so keep it off async threads.
pub fn run_elevated(args: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let file = wide(&exe.to_string_lossy());
    // Only flags and numbers are passed, so nothing needs quoting.
    let parameters = wide(&args.join(" "));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: the strings outlive the call. COM is released only if this call initialised it.
    unsafe {
        let com = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let started = ShellExecuteExW(&mut info);
        if com {
            CoUninitialize();
        }
        if let Err(e) = started {
            return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
                ELEVATION_CANCELLED.to_owned()
            } else {
                failed("asking for administrator rights", e)
            });
        }
        let done = WaitForSingleObject(info.hProcess, 120_000) == WAIT_OBJECT_0;
        let mut code = 1u32;
        let known = GetExitCodeProcess(info.hProcess, &mut code).is_ok();
        let _ = CloseHandle(info.hProcess);
        if done && known && code == 0 {
            Ok(())
        } else {
            Err("SERVICE_COMMAND_FAILED".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_made_by_a_user_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        // An elevated process may create folders that belong to the administrators.
        if !is_admin(None) {
            assert!(!trusted_dir(dir.path()));
        }
        assert!(!trusted_dir(&dir.path().join("missing")));
        let common = known_folder(&windows::Win32::UI::Shell::FOLDERID_ProgramData, None).unwrap();
        assert!(trusted_dir(&common));
        assert!(Descriptor::parse(DATA_DIR_ACCESS).is_ok());
    }

    #[test]
    fn a_junction_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        let common = known_folder(&windows::Win32::UI::Shell::FOLDERID_ProgramData, None).unwrap();
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([&link, &common])
            .output()
            .unwrap();
        assert!(made.status.success());
        assert!(!trusted_dir(&link));
        // Removes the junction itself, not what it points to.
        std::fs::remove_dir(&link).unwrap();
    }
}
