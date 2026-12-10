//! Windows sessions, tokens, impersonation and starting processes in another session.

use std::fs::File;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use windows::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, ImpersonateLoggedOnUser, IsWellKnownSid, RevertToSelf,
    SECURITY_ATTRIBUTES, SecurityImpersonation, SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_QUERY,
    TOKEN_USER, TokenPrimary, TokenSessionId, TokenUser, WinLocalSystemSid,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSGetActiveConsoleSessionId, WTSQueryUserToken,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetCurrentProcessId, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::{GUID, PCWSTR, PWSTR};

fn raw(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

/// SAFETY: `handle` must be open and owned by nobody else.
unsafe fn owned(handle: HANDLE) -> OwnedHandle {
    // SAFETY: forwarded to the caller.
    unsafe { OwnedHandle::from_raw_handle(handle.0) }
}

pub fn current_session() -> u32 {
    let mut session = 0;
    // SAFETY: plain query about this process.
    let _ = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    session
}

/// The session a person is looking at: the console when somebody uses it, otherwise an active
/// Remote Desktop session, otherwise the console's login screen.
pub fn active_session() -> Option<u32> {
    // SAFETY: no arguments.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    let console = (console != u32::MAX && console != 0).then_some(console);
    let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: on success `list` points at `count` entries until WTSFreeMemory.
    let active: Vec<u32> = unsafe {
        if WTSEnumerateSessionsW(None, 0, 1, &mut list, &mut count).is_err() || list.is_null() {
            return console;
        }
        let active = std::slice::from_raw_parts(list, count as usize)
            .iter()
            .filter(|s| s.State == WTSActive && s.SessionId != 0)
            .map(|s| s.SessionId)
            .collect();
        WTSFreeMemory(list.cast());
        active
    };
    pick_session(console, &active)
}

fn pick_session(console: Option<u32>, active: &[u32]) -> Option<u32> {
    match console {
        Some(id) if active.contains(&id) => Some(id),
        _ => active.first().copied().or(console),
    }
}

/// This process's own token, moved to `session`. Needs the SYSTEM account.
pub fn system_token(session: u32) -> Result<OwnedHandle, String> {
    // SAFETY: handles come from successful calls and are wrapped right away.
    unsafe {
        let mut own = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own)
            .map_err(|e| format!("OpenProcessToken: {e}"))?;
        let own = owned(own);
        let mut copy = HANDLE::default();
        DuplicateTokenEx(
            raw(&own),
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut copy,
        )
        .map_err(|e| format!("DuplicateTokenEx: {e}"))?;
        let copy = owned(copy);
        SetTokenInformation(
            raw(&copy),
            TokenSessionId,
            std::ptr::from_ref(&session).cast(),
            size_of::<u32>() as u32,
        )
        .map_err(|e| format!("SetTokenInformation: {e}"))?;
        Ok(copy)
    }
}

/// The token of whoever is logged in to `session`. Needs the SYSTEM account.
pub fn user_token(session: u32) -> Result<OwnedHandle, String> {
    let mut token = HANDLE::default();
    // SAFETY: the returned handle is ours and wrapped right away.
    unsafe {
        WTSQueryUserToken(session, &mut token)
            .map_err(|_| "被控端当前没有用户登录，登录后才能使用文件和终端".to_owned())?;
        Ok(owned(token))
    }
}

/// While it lives, this thread acts as another user. It stays on its thread.
pub struct Impersonation {
    _not_send: std::marker::PhantomData<*const ()>,
}

impl Impersonation {
    pub fn of(token: &OwnedHandle) -> Result<Self, String> {
        // SAFETY: `token` is open.
        unsafe { ImpersonateLoggedOnUser(raw(token)) }
            .map_err(|e| format!("ImpersonateLoggedOnUser: {e}"))?;
        Ok(Self {
            _not_send: std::marker::PhantomData,
        })
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: no arguments.
        if unsafe { RevertToSelf() }.is_err() {
            // Going on with the wrong identity would be worse than a restart.
            std::process::abort();
        }
    }
}

/// Whether this process runs as LocalSystem.
pub fn is_system() -> bool {
    // SAFETY: the buffer is pointer-aligned and large enough for TOKEN_USER and any SID.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let token = owned(token);
        let mut buf = [0usize; 32];
        let mut len = 0;
        GetTokenInformation(
            raw(&token),
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            size_of_val(&buf) as u32,
            &mut len,
        )
        .is_ok()
            && IsWellKnownSid(
                (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                WinLocalSystemSid,
            )
            .as_bool()
    }
}

static AGENT_SESSION: OnceLock<u32> = OnceLock::new();

/// Marks this process as the agent of its session.
pub fn become_agent() {
    let _ = AGENT_SESSION.set(current_session());
}

pub fn agent_user_token() -> Result<OwnedHandle, String> {
    user_token(*AGENT_SESSION.get().ok_or("not a session agent")?)
}

/// `omnidesk_fs` access scope of the agent.
pub fn enter_user() -> Result<omnidesk_fs::AccessGuard, String> {
    Ok(Box::new(Impersonation::of(&agent_user_token()?)?))
}

/// In the agent, the logged-in user's folder for received files: the same one the desktop app
/// uses. `None` elsewhere and while nobody is logged in.
pub(crate) fn user_receive_dir() -> Option<PathBuf> {
    AGENT_SESSION.get()?;
    let token = agent_user_token().ok()?;
    known_folder(&FOLDERID_LocalAppData, Some(&token))
        .ok()
        .map(|dir| dir.join(r"omnidesk\OmniDesk\data\received-files"))
}

pub fn known_folder(id: &GUID, user: Option<&OwnedHandle>) -> Result<PathBuf, String> {
    // SAFETY: the returned string is copied, then freed once.
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, user.map(raw))
            .map_err(|e| format!("SHGetKnownFolderPath: {e}"))?;
        let copy = std::ffi::OsString::from_wide(path.as_wide());
        CoTaskMemFree(Some(path.as_ptr().cast()));
        Ok(PathBuf::from(copy))
    }
}

/// The variables a fresh login of `user` would have.
struct Environment(*mut core::ffi::c_void);

impl Environment {
    fn of(user: &OwnedHandle) -> Result<Self, String> {
        let mut block = std::ptr::null_mut();
        // SAFETY: the block is released in Drop.
        unsafe { CreateEnvironmentBlock(&mut block, Some(raw(user)), false) }
            .map_err(|e| format!("CreateEnvironmentBlock: {e}"))?;
        Ok(Self(block))
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: created by CreateEnvironmentBlock and released once.
        let _ = unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

/// A process started under another token, connected by its standard input and output.
pub struct TokenProcess {
    process: OwnedHandle,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
}

impl TokenProcess {
    /// Starts `exe args…` as `token` on the visible desktop of the token's session.
    pub fn spawn(token: &OwnedHandle, exe: &Path, args: &[&str]) -> Result<Self, String> {
        let (child_in, our_in) = inheritable_pipe(true)?;
        let (child_out, our_out) = inheritable_pipe(false)?;
        let environment = Environment::of(token)?;
        let mut command: Vec<u16> = super::wide(&command_line(exe, args));
        let mut desktop = super::wide(r"winsta0\default");

        // Only the two pipe ends go to the child, not every inheritable handle of this process.
        let inherited = [raw(&child_in), raw(&child_out)];
        let mut size = 0usize;
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: all buffers outlive the calls that use them. The attribute list is initialised
        // in `list`, which has the size Windows asked for and pointer alignment.
        unsafe {
            let _ = InitializeProcThreadAttributeList(None, 1, None, &mut size);
            let mut list = vec![0usize; size.div_ceil(size_of::<usize>())];
            let attributes = LPPROC_THREAD_ATTRIBUTE_LIST(list.as_mut_ptr().cast());
            InitializeProcThreadAttributeList(Some(attributes), 1, None, &mut size)
                .map_err(|e| format!("InitializeProcThreadAttributeList: {e}"))?;
            let mut startup = STARTUPINFOEXW::default();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.StartupInfo.lpDesktop = PWSTR(desktop.as_mut_ptr());
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = raw(&child_in);
            startup.StartupInfo.hStdOutput = raw(&child_out);
            startup.StartupInfo.hStdError = raw(&child_out);
            startup.lpAttributeList = attributes;
            let result = UpdateProcThreadAttribute(
                attributes,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(inherited.as_ptr().cast()),
                size_of_val(&inherited),
                None,
                None,
            )
            .and_then(|()| {
                CreateProcessAsUserW(
                    Some(raw(token)),
                    PCWSTR::null(),
                    Some(PWSTR(command.as_mut_ptr())),
                    None,
                    None,
                    true,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                    Some(environment.0),
                    PCWSTR::null(),
                    &startup.StartupInfo,
                    &mut info,
                )
            });
            DeleteProcThreadAttributeList(attributes);
            result.map_err(|e| format!("starting {}: {e}", exe.display()))?;
            drop(owned(info.hThread));
            Ok(Self {
                process: owned(info.hProcess),
                stdin: Some(File::from(our_in)),
                stdout: Some(File::from(our_out)),
            })
        }
    }

    pub fn is_running(&self) -> bool {
        !self.wait(Duration::ZERO)
    }

    /// Waits for the process to end and returns whether it did.
    pub fn wait(&self, timeout: Duration) -> bool {
        let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: the process handle is open.
        unsafe { WaitForSingleObject(raw(&self.process), millis) == WAIT_OBJECT_0 }
    }

    pub fn kill(&self) {
        // SAFETY: the process handle is open.
        let _ = unsafe { TerminateProcess(raw(&self.process), 1) };
    }

    /// Closes the process's standard input, its signal to stop, and kills it if it lingers.
    pub fn stop(&mut self, grace: Duration) {
        self.stdin = None;
        if !self.wait(grace) {
            self.kill();
            self.wait(Duration::from_secs(2));
        }
    }
}

/// A pipe whose child end is inheritable: `(child end, our end)`.
fn inheritable_pipe(child_reads: bool) -> Result<(OwnedHandle, OwnedHandle), String> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        bInheritHandle: true.into(),
        ..Default::default()
    };
    let (mut read, mut write) = (HANDLE::default(), HANDLE::default());
    // SAFETY: both handles come from a successful CreatePipe and are wrapped right away.
    unsafe {
        CreatePipe(&mut read, &mut write, Some(&attributes), 0)
            .map_err(|e| format!("CreatePipe: {e}"))?;
        let (read, write) = (owned(read), owned(write));
        let (child, ours) = if child_reads {
            (read, write)
        } else {
            (write, read)
        };
        SetHandleInformation(raw(&ours), HANDLE_FLAG_INHERIT.0, Default::default())
            .map_err(|e| format!("SetHandleInformation: {e}"))?;
        Ok((child, ours))
    }
}

/// Joins a command line the way `CommandLineToArgvW` takes it apart.
pub fn command_line(exe: &Path, args: &[&str]) -> String {
    let mut line = quote(&exe.to_string_lossy());
    for arg in args {
        line.push(' ');
        line.push_str(&quote(arg));
    }
    line
}

fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                // Backslashes before a quote count double, and the quote needs one more.
                out.extend(std::iter::repeat_n('\\', backslashes + 1));
                backslashes = 0;
            }
            _ => backslashes = 0,
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', backslashes));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

    fn own_token() -> OwnedHandle {
        let mut token = HANDLE::default();
        // SAFETY: the handle is wrapped right away.
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token).unwrap();
            owned(token)
        }
    }

    #[test]
    fn the_console_wins_only_while_somebody_uses_it() {
        assert_eq!(pick_session(Some(1), &[1]), Some(1));
        assert_eq!(pick_session(Some(1), &[3, 1]), Some(1));
        // Somebody works over RDP, the console shows its login screen.
        assert_eq!(pick_session(Some(1), &[3]), Some(3));
        // Nobody is logged in.
        assert_eq!(pick_session(Some(1), &[]), Some(1));
        assert_eq!(pick_session(None, &[]), None);
    }

    #[test]
    fn arguments_survive_the_command_line() {
        assert_eq!(quote("plain"), "plain");
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote(r"C:\Program Files\x"), r#""C:\Program Files\x""#);
        assert_eq!(quote(r"ends with\ "), r#""ends with\ ""#);
        assert_eq!(quote(r"a b\"), r#""a b\\""#);
        assert_eq!(quote(r#"a "b""#), r#""a \"b\"""#);
    }

    #[test]
    fn a_process_started_with_a_token_talks_over_its_pipes() {
        let cmd = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\findstr.exe");
        // findstr copies matching input lines and ends when its input closes.
        let mut child = TokenProcess::spawn(&own_token(), &cmd, &["hello"]).unwrap();
        assert!(child.is_running());
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"skip\r\nhello there\r\n")
            .unwrap();
        child.stdin = None;
        let mut out = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out.trim(), "hello there");
        assert!(child.wait(Duration::from_secs(5)));
    }

    #[test]
    fn impersonation_ends_with_its_guard() {
        use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
        let impersonating = || {
            let mut token = HANDLE::default();
            // SAFETY: the handle is wrapped if the call succeeds.
            unsafe {
                OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token)
                    .map(|()| drop(owned(token)))
                    .is_ok()
            }
        };
        assert!(!impersonating());
        {
            let _user = Impersonation::of(&own_token()).unwrap();
            assert!(impersonating());
        }
        assert!(!impersonating());
    }
}
