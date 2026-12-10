//! The launchd side: installing the agent, and telling whether its session is on screen.

use super::control::{
    ARG_BACKGROUND, ELEVATION_CANCELLED, Owner, SERVICE_COMMAND_FAILED, SERVICE_OTHER_OWNER,
    current_uid, own_program, run_tool,
};
use super::launchd::{LABEL, agent_plist, elevated_script, plist_owner};
use parking_lot::Mutex;
use std::ffi::{CStr, c_char, c_void};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PLIST_FILE: &str = "/Library/LaunchAgents/app.omnidesk.agent.plist";
/// Holds the copy of the app that launchd starts. Everybody who administers the computer can
/// change `/Applications`; the login screen's agent runs as root and needs a safer place.
const PROGRAM_DIR: &str = "/Library/Application Support/OmniDesk";
pub const LOGIN_STATE_DIR: &str = "/var/run/omnidesk-login";
pub const LOG_DIR: &str = "/Library/Logs/OmniDesk";
/// Where the desktop app keeps its data, below the home folder.
pub const DATA_DIR_IN_HOME: &str = "Library/Application Support/com.omnidesk.OmniDesk";

pub fn installed_owner() -> Option<u32> {
    plist_owner(&std::fs::read_to_string(PLIST_FILE).ok()?)
}

/// Whether launchd keeps the agent in the owner's session. The user can switch it off under
/// "Login Items" in System Settings.
pub fn is_running(owner: u32) -> bool {
    static LAST: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
    let mut last = LAST.lock();
    if let Some((asked, running)) = *last
        && asked.elapsed() < Duration::from_secs(2)
    {
        return running;
    }
    let running = run_tool("launchctl", &["print", &format!("gui/{owner}/{LABEL}")]).is_ok();
    *last = Some((Instant::now(), running));
    running
}

pub fn run_elevated(args: &[&str]) -> Result<(), String> {
    let program = own_program()?;
    let program = program.to_str().ok_or("this program has no valid name")?;
    let words: Vec<&str> = std::iter::once(program)
        .chain(args.iter().copied())
        .collect();
    let output = Command::new("osascript")
        .arg("-e")
        .arg(elevated_script(&words))
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    tracing::error!(status = %output.status, %reason, "Service command failed");
    // AppleScript's "User canceled."
    Err(if reason.contains("(-128)") {
        ELEVATION_CANCELLED
    } else if reason.contains(SERVICE_OTHER_OWNER) {
        SERVICE_OTHER_OWNER
    } else {
        SERVICE_COMMAND_FAILED
    }
    .to_owned())
}

pub fn install(owner: &Owner) -> Result<(), String> {
    let program = copy_program()?;
    let plist = agent_plist(&program, owner.user.uid, &owner.data_dir);
    std::fs::write(PLIST_FILE, plist).map_err(|e| format!("{PLIST_FILE}: {e}"))?;
    run_tool("chown", &["root:wheel", PLIST_FILE])?;
    run_tool("chmod", &["644", PLIST_FILE])?;

    let domain = format!("gui/{}", owner.user.uid);
    let job = format!("{domain}/{LABEL}");
    let _ = run_tool("launchctl", &["bootout", &job]);
    let _ = run_tool("launchctl", &["enable", &job]);
    // The old job takes a moment to end; until then launchd refuses the new one.
    let mut result = Ok(());
    for _ in 0..20 {
        result = run_tool("launchctl", &["bootstrap", &domain, PLIST_FILE]);
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    result
}

pub fn uninstall() -> Result<(), String> {
    if let Some(owner) = installed_owner() {
        let _ = run_tool("launchctl", &["bootout", &format!("gui/{owner}/{LABEL}")]);
    }
    let gone = |result: std::io::Result<()>, what: &str| match result {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{what}: {e}")),
        _ => Ok(()),
    };
    gone(std::fs::remove_file(PLIST_FILE), PLIST_FILE)?;
    gone(std::fs::remove_dir_all(LOGIN_STATE_DIR), LOGIN_STATE_DIR)?;
    gone(std::fs::remove_dir_all(PROGRAM_DIR), PROGRAM_DIR)
}

/// Ends the owner's agent; launchd starts it again.
pub fn restart_agent() -> Result<(), String> {
    let job = format!("gui/{}/{LABEL}", current_uid());
    run_tool("launchctl", &["kickstart", "-k", &job])
}

/// Copies this app to a folder only root can change and returns the program inside the copy.
/// The copy has the same bundle ID and signature, so permissions granted to the app hold for it.
fn copy_program() -> Result<PathBuf, String> {
    let program = own_program()?;
    let bundle = program
        .ancestors()
        .find(|path| path.extension().is_some_and(|ext| ext == "app"));
    let source = bundle.unwrap_or(&program);
    let name = source.file_name().ok_or("this program has no name")?;
    let copy = Path::new(PROGRAM_DIR).join(name);
    let installed = match bundle {
        Some(bundle) => copy.join(program.strip_prefix(bundle).map_err(|e| e.to_string())?),
        None => copy.clone(),
    };
    // Already the copy: the service is being repaired from itself.
    if source == copy {
        return Ok(installed);
    }
    let staged = Path::new(PROGRAM_DIR).join("new");
    let text = |path: &Path| path.to_str().map(str::to_owned).ok_or("invalid path");
    std::fs::create_dir_all(PROGRAM_DIR).map_err(|e| format!("{PROGRAM_DIR}: {e}"))?;
    run_tool("rm", &["-rf", &text(&staged)?])?;
    run_tool("ditto", &[&text(source)?, &text(&staged)?])?;
    run_tool("rm", &["-rf", &text(&copy)?])?;
    std::fs::rename(&staged, &copy).map_err(|e| format!("{}: {e}", copy.display()))?;
    run_tool("chown", &["-R", "root:wheel", PROGRAM_DIR])?;
    run_tool("chmod", &["-R", "go-w", PROGRAM_DIR])?;
    Ok(installed)
}

/// Starts the app on its own, not as a part of the agent's job.
pub fn start_app_command(program: &Path) -> Command {
    let bundle = program
        .ancestors()
        .find(|path| path.extension().is_some_and(|ext| ext == "app"))
        .unwrap_or(program);
    let mut command = Command::new("open");
    command
        .args(["-g", "-j", "-a"])
        .arg(bundle)
        .args(["--args", ARG_BACKGROUND]);
    command
}

/// Whether this process belongs to the session on the computer's screen. With fast user
/// switching the sessions of other users go on in the background.
pub fn session_on_screen() -> bool {
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> *const c_void;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            allocator: *const c_void,
            text: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFDictionaryGetValue(dictionary: *const c_void, key: *const c_void) -> *const c_void;
        fn CFBooleanGetValue(boolean: *const c_void) -> u8;
        fn CFRelease(object: *const c_void);
    }
    const UTF8: u32 = 0x0800_0100;
    const KEY: &CStr = c"kCGSSessionOnConsoleKey";

    // SAFETY: both created objects are checked and released after their last use; the value
    // belongs to the dictionary and is a boolean by definition of the key.
    unsafe {
        let session = CGSessionCopyCurrentDictionary();
        // Without a window server there is nothing to be in the background of.
        if session.is_null() {
            return true;
        }
        let key = CFStringCreateWithCString(std::ptr::null(), KEY.as_ptr(), UTF8);
        let value = if key.is_null() {
            std::ptr::null()
        } else {
            CFDictionaryGetValue(session, key)
        };
        let on_screen = value.is_null() || CFBooleanGetValue(value) != 0;
        if !key.is_null() {
            CFRelease(key);
        }
        CFRelease(session);
        on_screen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepts(program: &str, args: &[&str]) {
        run_tool(program, args).unwrap();
    }

    #[test]
    fn macos_accepts_the_list_and_the_script() {
        let dir = tempfile::tempdir().unwrap();
        let plist = dir.path().join("agent.plist");
        std::fs::write(
            &plist,
            agent_plist(Path::new("/A & B/omnidesk"), 501, Path::new("/Users/a b")),
        )
        .unwrap();
        accepts("plutil", &["-lint", plist.to_str().unwrap()]);

        let script = elevated_script(&["/A B/it's", "\"x\""]);
        let compiled = dir.path().join("script.scpt");
        accepts(
            "osacompile",
            &["-e", &script, "-o", compiled.to_str().unwrap()],
        );
    }

    /// The answers depend on the computer; what matters is that the system calls work.
    #[test]
    fn the_session_and_permissions_can_be_asked_for() {
        let _ = session_on_screen();
        let access = crate::capture_access::current();
        assert_eq!(access.kind, "macos");
    }
}
