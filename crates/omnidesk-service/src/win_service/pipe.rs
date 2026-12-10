//! The agent's local control pipe. Windows tells the agent who calls, so there is no token:
//! only the session on screen may talk to it, and protected settings need administrator rights.

use super::process::{TokenProcess, agent_user_token, current_session};
use crate::host_runtime::HostRuntimeState;
use omnidesk_net::{DaemonIpcEnvelope, DaemonIpcRequest, DaemonIpcResponse};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows::Win32::Foundation::{FILETIME, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, PSECURITY_DESCRIPTOR, PSID,
    RevertToSelf, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TokenSessionId,
    WinBuiltinAdministratorsSid,
};
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows::Win32::System::Threading::{
    GetCurrentThread, GetProcessTimes, OpenProcess, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::{BOOL, PCWSTR};

/// Full control for SYSTEM and administrators. People logged in at this computer may read and
/// write, but not add an instance of the pipe (0x4) and so cannot pose as the agent.
const PIPE_ACCESS: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";
const MAX_REQUEST: u64 = 1024 * 1024;

/// A security descriptor made from SDDL.
pub struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub fn parse(sddl: &str) -> Result<Self, String> {
        let text = super::wide(sddl);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `text` is zero-terminated; the result is freed in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(text.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|e| format!("security descriptor: {e}"))?;
        Ok(Self(descriptor))
    }

    pub fn as_raw(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion above and freed once.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// Who is at the other end of a pipe connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PipeCaller {
    pid: u32,
    session: u32,
    /// The process runs with administrator rights.
    elevated: bool,
}

/// Whether `token` has administrator rights in force. `None` asks about this thread.
pub fn is_admin(token: Option<HANDLE>) -> bool {
    let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut len = SECURITY_MAX_SID_SIZE;
    let mut member = BOOL(0);
    // SAFETY: `sid` has the maximum size of a SID.
    unsafe {
        let sid = PSID(sid.as_mut_ptr().cast());
        CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(sid), &mut len)
            .and_then(|()| CheckTokenMembership(token, sid, &mut member))
            .is_ok()
            && member.as_bool()
    }
}

impl PipeCaller {
    /// Call after the first request was read: Windows does not know the caller before that.
    fn identify(pipe: &NamedPipeServer) -> Result<Self, String> {
        let pipe = HANDLE(pipe.as_raw_handle());
        // SAFETY: `pipe` is connected. The thread goes back to its own identity right after the
        // token is open, with no await point in between.
        unsafe {
            let mut pid = 0;
            GetNamedPipeClientProcessId(pipe, &mut pid).map_err(|e| e.to_string())?;
            ImpersonateNamedPipeClient(pipe).map_err(|e| e.to_string())?;
            let mut token = HANDLE::default();
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token);
            if RevertToSelf().is_err() {
                // Going on with the wrong identity would be worse than a restart.
                std::process::abort();
            }
            opened.map_err(|e| e.to_string())?;
            let _close = OwnedHandle::from_raw_handle(token.0);
            let mut session = 0u32;
            let mut len = 0;
            GetTokenInformation(
                token,
                TokenSessionId,
                Some(std::ptr::from_mut(&mut session).cast()),
                size_of::<u32>() as u32,
                &mut len,
            )
            .map_err(|e| e.to_string())?;
            Ok(Self {
                pid,
                session,
                elevated: is_admin(Some(token)),
            })
        }
    }
}

/// Processes whose user confirmed a UAC prompt. A grant ends with its process: it is bound to
/// the start time, so a later process with the same ID does not get it.
#[derive(Default)]
struct GrantTable(Mutex<HashMap<u32, u64>>);

impl GrantTable {
    fn grant(&self, pid: u32) -> bool {
        let Some(started) = process_start(pid) else {
            return false;
        };
        let mut grants = self.0.lock();
        grants.retain(|&pid, &mut started| process_start(pid) == Some(started));
        grants.insert(pid, started);
        true
    }

    fn covers(&self, pid: u32) -> bool {
        let granted = self.0.lock().get(&pid).copied();
        granted.is_some() && granted == process_start(pid)
    }
}

static GRANTS: LazyLock<GrantTable> = LazyLock::new(GrantTable::default);

fn process_start(pid: u32) -> Option<u64> {
    // SAFETY: the handle is wrapped right away and the output values are plain data.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let _close = OwnedHandle::from_raw_handle(process.0);
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        GetProcessTimes(process, created, exited, kernel, user).ok()?;
        // A finished process can stay queryable while somebody holds a handle to it.
        (exited.dwHighDateTime == 0 && exited.dwLowDateTime == 0)
            .then_some(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
    }
}

type Handler = Arc<dyn Fn(DaemonIpcRequest, bool) -> DaemonIpcResponse + Send + Sync>;

/// Serves the host runtime on the agent pipe until the task is dropped.
pub async fn serve(name: String, runtime: Arc<HostRuntimeState>) {
    let handler: Handler = {
        let runtime = Arc::clone(&runtime);
        Arc::new(move |req, admin| {
            if matches!(req, DaemonIpcRequest::GetStatus) {
                crate::indicator::app_asked();
            }
            runtime.handle_ipc(req, admin)
        })
    };
    tokio::join!(
        serve_with(name, PIPE_ACCESS, handler),
        crate::indicator::watch(&runtime, start_app)
    );
}

fn start_app() -> Result<bool, String> {
    // At the login screen there is nobody to start it for.
    let Ok(user) = agent_user_token() else {
        return Ok(false);
    };
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    TokenProcess::spawn(&user, &exe, &[super::ARG_BACKGROUND]).map(|_| true)
}

async fn serve_with(name: String, access: &str, handler: Handler) {
    // After a reload the old instances may take a moment to close. The first instance is
    // created exclusively, so no other program can already own the name.
    let mut server = create_when_possible(&name, access, true).await;
    tracing::info!(pipe = %name, "Agent control pipe listening");
    loop {
        if let Err(e) = server.connect().await {
            tracing::warn!(error = %e, "Agent pipe connect failed");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let next = create_when_possible(&name, access, false).await;
        let connection = std::mem::replace(&mut server, next);
        tokio::spawn(answer(connection, Arc::clone(&handler)));
    }
}

async fn create_when_possible(name: &str, access: &str, first: bool) -> NamedPipeServer {
    let mut warned = false;
    loop {
        match create(name, access, first) {
            Ok(server) => return server,
            Err(e) => {
                if !warned {
                    tracing::warn!(pipe = %name, error = %e, "Cannot create the agent pipe yet");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

fn create(name: &str, access: &str, first: bool) -> Result<NamedPipeServer, String> {
    let descriptor = Descriptor::parse(access)?;
    let mut attributes = descriptor.attributes();
    // SAFETY: `attributes` and its descriptor live until the call returns.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, std::ptr::from_mut(&mut attributes).cast())
    }
    .map_err(|e| e.to_string())
}

async fn answer(pipe: NamedPipeServer, handler: Handler) {
    let mut reader = BufReader::new(pipe);
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(2), async {
        (&mut reader).take(MAX_REQUEST).read_line(&mut line).await
    })
    .await;
    if !matches!(read, Ok(Ok(1..))) {
        return;
    }
    let response = respond(reader.get_ref(), &line, &handler);
    if let Ok(text) = serde_json::to_string(&response) {
        let _ = reader
            .get_mut()
            .write_all(format!("{text}\n").as_bytes())
            .await;
        // Closing first could drop the answer before the client has read it.
        let _ = tokio::time::timeout(Duration::from_secs(1), reader.read_u8()).await;
    }
}

fn respond(pipe: &NamedPipeServer, line: &str, handler: &Handler) -> DaemonIpcResponse {
    let error = |message: String| DaemonIpcResponse::Error { message };
    let caller = match PipeCaller::identify(pipe) {
        Ok(caller) => caller,
        Err(e) => return error(format!("unknown caller: {e}")),
    };
    if caller.session != current_session() {
        return error("only the session on screen may control the host".to_owned());
    }
    let request = match serde_json::from_str::<DaemonIpcEnvelope>(line.trim()) {
        Ok(envelope) => envelope.request,
        Err(e) => return error(format!("invalid IPC request envelope: {e}")),
    };
    if let DaemonIpcRequest::GrantAdmin { pid } = request {
        // A grant does not let a process hand out further grants.
        return if !caller.elevated {
            error(omnidesk_net::IPC_ELEVATION_REQUIRED.to_owned())
        } else if GRANTS.grant(pid) {
            tracing::info!(pid, "Granted access to protected settings");
            DaemonIpcResponse::Done
        } else {
            error("no such process".to_owned())
        };
    }
    handler(request, caller.elevated || GRANTS.covers(caller.pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_ends_with_its_process() {
        let grants = GrantTable::default();
        let own = std::process::id();
        assert!(!grants.covers(own));
        assert!(grants.grant(own));
        assert!(grants.covers(own));

        let mut child = std::process::Command::new("cmd")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert!(grants.grant(child.id()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!grants.covers(child.id()));
        assert!(!grants.grant(child.id()));
    }

    /// As `PIPE_ACCESS`, plus the owner, so the tests can serve it without being SYSTEM.
    const TEST_ACCESS: &str = "D:P(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)";

    /// The rights of an ordinary user are enough to talk to the agent, but not to stand in
    /// for it.
    #[tokio::test]
    async fn ordinary_users_may_connect() {
        let name = format!(r"\\.\pipe\omnidesk-test-user-{}", std::process::id());
        let pipe = create(&name, PIPE_ACCESS, true).unwrap();
        let client = tokio::spawn({
            let name = name.clone();
            async move {
                let req = DaemonIpcRequest::GetStatus;
                omnidesk_net::send_agent_ipc_request(&name, &req, true).await
            }
        });
        pipe.connect().await.unwrap();
        let handler: Handler = Arc::new(|_, _| DaemonIpcResponse::Done);
        answer(pipe, handler).await;
        let response = client.await.unwrap();
        assert!(
            matches!(response, Ok(Some(DaemonIpcResponse::Done))),
            "{response:?}"
        );
    }

    #[tokio::test]
    async fn the_pipe_knows_its_callers() {
        let name = format!(r"\\.\pipe\omnidesk-test-{}", std::process::id());
        let ask = async |req: DaemonIpcRequest| {
            omnidesk_net::send_agent_ipc_request(&name, &req, true).await
        };
        assert!(matches!(ask(DaemonIpcRequest::GetStatus).await, Ok(None)));

        // Answers with the rights the caller has.
        let handler: Handler = Arc::new(|_, admin| DaemonIpcResponse::Error {
            message: admin.to_string(),
        });
        let server = tokio::spawn(serve_with(name.clone(), TEST_ACCESS, handler));
        let answer = loop {
            if let Some(response) = ask(DaemonIpcRequest::GetStatus).await.unwrap() {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        // The test may run with or without administrator rights.
        let elevated = is_admin(None);
        assert!(
            matches!(&answer, DaemonIpcResponse::Error { message } if *message == elevated.to_string()),
            "{answer:?}"
        );

        let pid = std::process::id();
        let granted = ask(DaemonIpcRequest::GrantAdmin { pid }).await.unwrap();
        assert_eq!(matches!(granted, Some(DaemonIpcResponse::Done)), elevated);

        // A pipe that does not belong to the system is not trusted as the agent.
        if !elevated {
            let req = DaemonIpcRequest::GetStatus;
            let result = omnidesk_net::send_agent_ipc_request(&name, &req, false).await;
            assert!(result.is_err());
        }
        // Nobody can put a second pipe of that name in front of it.
        assert!(create(&name, TEST_ACCESS, true).is_err());
        server.abort();
    }
}
