//! Cross-platform local IPC protocol & client for sharing a single persistent `omnidesk-service`
//! background daemon with the `omnidesk-desktop` GUI (Unix Domain Socket on Linux/macOS,
//! loopback TCP on Windows).

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Named pipe of the Windows session agent, created by SYSTEM. It identifies its callers, so it
/// needs no token.
pub const WINDOWS_AGENT_PIPE: &str = r"\\.\pipe\omnidesk-agent";
/// The agent's answer when a change needs administrator rights.
pub const IPC_ELEVATION_REQUIRED: &str = "ELEVATION_REQUIRED";
/// Windows localhost-only IPC port of the host embedded in the desktop app.
pub const DEFAULT_WINDOWS_IPC_ADDR: &str = "127.0.0.1:36589";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonControllerInfo {
    pub session_id: String,
    pub peer_device_id: String,
    pub transport_path: String,
    pub auth_method: String,
    pub width: u32,
    pub height: u32,
    pub rtt_ms: f64,
    pub connected_at_ms: u64,
    pub privacy_active: bool,
    /// How the controller reaches this host (LAN / direct / relay).
    #[serde(default)]
    pub link: Option<crate::SessionLinkSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonTransferInfo {
    pub transfer_id: String,
    pub session_id: String,
    pub peer_device_id: String,
    pub direction: String,
    pub file_name: String,
    pub source_path: String,
    pub target_path: String,
    pub bytes_total: u64,
    pub bytes_transferred: u64,
    pub status: String,
    pub started_at_ms: u64,
}

/// One chat message of a controlled session, as shown on the host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DaemonChatMessage {
    pub session_id: String,
    /// Device ID of the author: the controller's, or this host's own for local replies.
    pub sender: String,
    /// `true` for messages from the controller, `false` for replies typed on this host.
    pub incoming: bool,
    pub text: String,
    pub sent_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonPendingConsent {
    pub request_id: String,
    pub peer_device_id: String,
    pub auth_method: String,
    pub requested_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonStatusSnapshot {
    pub device_id: String,
    pub access_code: String,
    pub allow_incoming_control: bool,
    pub allow_same_account_direct: bool,
    pub allow_remote_input: bool,
    pub allow_clipboard_sync: bool,
    #[serde(flatten)]
    pub features: crate::HostFeatures,
    pub signal_server: String,
    pub observed_public_addr: Option<String>,
    pub controllers: Vec<DaemonControllerInfo>,
    pub transfers: Vec<DaemonTransferInfo>,
    pub uptime_secs: u64,
    #[serde(default)]
    pub pending_consent: Option<DaemonPendingConsent>,
    #[serde(default)]
    pub has_permanent_password: bool,
    #[serde(default)]
    pub require_2fa: bool,
    /// Chat with the connected controllers, oldest first.
    #[serde(default)]
    pub chats: Vec<DaemonChatMessage>,
    /// Set when the host is the system service, not the desktop app itself.
    #[serde(default)]
    pub service: Option<DaemonServiceInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonServiceInfo {
    pub version: String,
    /// Whether a desktop app has handed over its identity and settings yet.
    pub set_up: bool,
    pub console_url: String,
    /// The account the device is bound to; `None` when it is not bound.
    pub account: Option<String>,
    pub policy: DaemonServicePolicy,
}

/// Settings in force in the service, beyond those the status always carries. The app shows
/// these instead of its own, which belong to one Windows user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonServicePolicy {
    pub auto_lock_on_disconnect: bool,
    pub require_2fa: bool,
    pub access_code_mode: String,
    pub temp_code_rotation: String,
    pub peer_relay_assist: bool,
    pub max_peer_relay_mbps: u32,
    pub enable_ipv6: bool,
    pub enable_upnp: bool,
}

/// The state a desktop app hands over when its host moves into the system service, so the
/// device keeps its ID, passwords and account.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStateBundle {
    pub identity_seed_hex: String,
    pub access_code: Option<String>,
    pub fixed_password: Option<crate::FixedPassword>,
    pub totp_secret_b32: Option<String>,
    /// `host_policy.json` as written by the host.
    pub policy_json: Option<String>,
    pub account: HostAccount,
}

impl std::fmt::Debug for HostStateBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostStateBundle(..)")
    }
}

/// The Console and account a service host works for.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostAccount {
    pub console_url: String,
    /// Shown in the settings.
    pub account: Option<String>,
    /// Proves membership of the account to its other devices. `None` when not signed in.
    pub group_hash_hex: Option<String>,
}

impl std::fmt::Debug for HostAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostAccount")
            .field("console_url", &self.console_url)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonIpcRequest {
    GetStatus,
    RotateAccessCode,
    UpdatePolicy {
        allow_incoming_control: Option<bool>,
        allow_same_account_direct: Option<bool>,
        allow_remote_input: Option<bool>,
        allow_clipboard_sync: Option<bool>,
        /// Both file permissions at once, for versions from before they were separate.
        /// Ignored when one of those is given.
        allow_file_transfer: Option<bool>,
        #[serde(default)]
        allow_file_read: Option<bool>,
        #[serde(default)]
        allow_file_write: Option<bool>,
        #[serde(default)]
        terminal_access: Option<crate::FeatureAccess>,
        #[serde(default)]
        local_tunnel_access: Option<crate::FeatureAccess>,
        #[serde(default)]
        lan_tunnel_access: Option<crate::FeatureAccess>,
        #[serde(default)]
        lan_tunnel_targets: Option<Vec<String>>,
        #[serde(default)]
        auto_lock_on_disconnect: Option<bool>,
        #[serde(default)]
        require_2fa: Option<bool>,
        #[serde(default)]
        peer_relay_assist: Option<bool>,
        #[serde(default)]
        max_peer_relay_mbps: Option<u32>,
        #[serde(default)]
        require_manual_consent: Option<bool>,
        #[serde(default)]
        access_code_mode: Option<String>,
        #[serde(default)]
        temp_code_rotation: Option<String>,
        #[serde(default)]
        enable_ipv6: Option<bool>,
        #[serde(default)]
        enable_upnp: Option<bool>,
    },
    /// Answers a connection request. The permissions hold for that session and only narrow the
    /// host's settings.
    RespondConsent {
        request_id: String,
        accepted: bool,
        #[serde(default = "default_true_ipc")]
        allow_input: bool,
        #[serde(default = "default_true_ipc")]
        allow_clipboard: bool,
        #[serde(default = "default_true_ipc")]
        allow_file_transfer: bool,
        #[serde(default)]
        allow_terminal: bool,
        #[serde(default)]
        allow_tunnel: bool,
    },
    SetPermanentPassword {
        password: Option<String>,
    },
    ConfigureTotp {
        secret_b32: Option<String>,
        enabled: bool,
    },
    DisconnectSession {
        session_id: String,
    },
    DisconnectAll,
    /// Sends a chat message from the host's user to a connected controller.
    SendChat {
        session_id: String,
        text: String,
    },
    /// Lists the OmniDesk machines found on the LAN; `probe` asks them all to answer now.
    ListLanPeers {
        #[serde(default)]
        probe: bool,
    },
    /// Service only: lets the process `pid` change protected settings until it exits. Sent by
    /// an elevated helper after the user agreed to the UAC prompt.
    GrantAdmin {
        pid: u32,
    },
    /// Service only: binds the device to an account, or unbinds it.
    SetHostAccount {
        account: HostAccount,
    },
    /// Service only: takes over identity and settings from the desktop app.
    ImportHostState {
        state: Box<HostStateBundle>,
    },
    /// Asks whether the system lets the host see and control the desktop.
    GetCaptureAccess,
    /// Lets the system ask the person at this computer for what is missing.
    RequestCaptureAccess,
}

/// What the operating system allows the host process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonCaptureAccess {
    /// `macos`, `portal` (Wayland) or `none` when the system asks for no permission.
    pub kind: String,
    pub screen: bool,
    pub control: bool,
    /// `GSTREAMER_MISSING` or `ASKS_EVERY_TIME`.
    pub problem: Option<String>,
}

/// A machine found by LAN discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLanPeer {
    pub device_id: String,
    pub hostname: String,
    pub platform: String,
    /// The peer's LAN-direct listener, `ip:port`.
    pub addr: String,
    pub mac_address: Option<String>,
    pub last_seen_ms: u64,
}

/// Health of LAN discovery on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonLanStatus {
    pub discovery_port: u16,
    /// False when another program holds the discovery port.
    pub discovery_port_ok: bool,
    pub ipv6: bool,
    pub direct_port: u16,
    /// False when the LAN-direct listener runs on a fallback port.
    pub direct_port_ok: bool,
    pub error: Option<String>,
}

fn default_true_ipc() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonIpcEnvelope {
    pub auth_token: String,
    pub request: DaemonIpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonIpcResponse {
    Status {
        snapshot: DaemonStatusSnapshot,
    },
    AccessCode {
        code: String,
    },
    PolicyUpdated {
        snapshot: DaemonStatusSnapshot,
    },
    Disconnected {
        count: usize,
    },
    ChatSent,
    /// A service request was carried out.
    Done,
    /// The account changed. The proof lets the account's owner register this device.
    HostAccountSet {
        device_id: String,
        identity_pubkey_hex: String,
        device_proof: String,
    },
    LanPeers {
        peers: Vec<DaemonLanPeer>,
        discovery: Option<DaemonLanStatus>,
    },
    CaptureAccess {
        access: DaemonCaptureAccess,
    },
    Error {
        message: String,
    },
}

/// Resolves the per-user local IPC authentication token file path.
pub fn default_ipc_token_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("OMNIDESK_IPC_TOKEN_FILE") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(windows)]
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data)
            .join("OmniDesk")
            .join("ipc.token");
    }
    #[cfg(unix)]
    if let Ok(xdg_runtime) = std::env::var("XDG_RUNTIME_DIR") {
        return PathBuf::from(xdg_runtime)
            .join("omnidesk")
            .join("ipc.token");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("omnidesk")
            .join("ipc.token");
    }
    std::env::temp_dir().join("omnidesk-ipc.token")
}

/// Loads or creates a 256-bit hex IPC authentication token with strict owner-only permissions.
pub fn load_or_generate_ipc_token() -> Result<String, String> {
    if let Ok(env_tok) = std::env::var("OMNIDESK_IPC_TOKEN") {
        let trimmed = env_tok.trim();
        if trimmed.len() >= 16 {
            return Ok(trimmed.to_owned());
        }
    }
    let path = default_ipc_token_path();
    if let Ok(raw) = std::fs::read_to_string(&path) {
        let trimmed = raw.trim();
        if trimmed.len() >= 32 {
            return Ok(trimmed.to_owned());
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut token = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(token, "{b:02x}");
    }
    std::fs::write(&path, format!("{token}\n")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(token)
}

/// Reads the existing local IPC authentication token for client requests.
pub fn read_ipc_token() -> Option<String> {
    if let Ok(env_tok) = std::env::var("OMNIDESK_IPC_TOKEN") {
        let trimmed = env_tok.trim();
        if trimmed.len() >= 16 {
            return Some(trimmed.to_owned());
        }
    }
    let path = default_ipc_token_path();
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| s.len() >= 32)
}

/// Constant-time verification of an incoming IPC authentication token.
pub fn verify_ipc_token(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// The socket of this user's host, next to the token: only this user can create files there, so
/// no other program can stand in for the host.
#[cfg(unix)]
pub fn unix_ipc_socket_path() -> PathBuf {
    match std::env::var("OMNIDESK_IPC_SOCKET") {
        Ok(explicit) if !explicit.trim().is_empty() => PathBuf::from(explicit.trim()),
        _ => default_ipc_token_path().with_file_name("daemon.sock"),
    }
}

/// Sends a request and reads the answer on an open connection.
async fn exchange<S>(mut stream: S, line: &str) -> Result<DaemonIpcResponse, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout(
        Duration::from_millis(800),
        stream.write_all(line.as_bytes()),
    )
    .await
    .map_err(|_| "IPC write timed out".to_owned())?
    .map_err(|e| format!("IPC write failed: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    tokio::time::timeout(
        Duration::from_millis(1500),
        reader.read_line(&mut resp_line),
    )
    .await
    .map_err(|_| "IPC read timed out".to_owned())?
    .map_err(|e| format!("IPC read failed: {e}"))?;
    serde_json::from_str::<DaemonIpcResponse>(resp_line.trim())
        .map_err(|e| format!("invalid daemon IPC response: {e}"))
}

fn request_line(req: &DaemonIpcRequest, auth_token: String) -> Result<String, String> {
    let envelope = DaemonIpcEnvelope {
        auth_token,
        request: req.clone(),
    };
    let payload = serde_json::to_string(&envelope).map_err(|e| e.to_string())?;
    Ok(format!("{payload}\n"))
}

/// Sends a request to the Windows session agent. `Ok(None)` means no agent is running.
/// Unless `trust_any_owner` is set, the pipe must belong to SYSTEM or the administrators, so
/// another program cannot stand in for the agent.
#[cfg(windows)]
pub async fn send_agent_ipc_request(
    pipe: &str,
    req: &DaemonIpcRequest,
    trust_any_owner: bool,
) -> Result<Option<DaemonIpcResponse>, String> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::{AsRawHandle as _, IntoRawHandle as _};
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};

    // Reading and writing without `GENERIC_WRITE`, which would also ask for the right to create
    // pipe instances. The agent denies that right.
    const ACCESS: u32 = 0x0012_019B;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    // Lets the agent see who we are, not act as us.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
    let client = loop {
        let opened = std::fs::OpenOptions::new()
            .access_mode(ACCESS)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pipe);
        match opened {
            Ok(client) => break client,
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.0 as i32) => return Ok(None),
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(e) => return Err(format!("opening the agent pipe failed: {e}")),
        }
    };
    if !trust_any_owner && !pipe_owned_by_system(client.as_raw_handle()) {
        return Err("the agent pipe does not belong to the system".to_owned());
    }
    // SAFETY: the handle is an open named pipe in overlapped mode, owned by nobody else.
    let client = unsafe {
        tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(client.into_raw_handle())
    }
    .map_err(|e| format!("using the agent pipe failed: {e}"))?;
    exchange(client, &request_line(req, String::new())?)
        .await
        .map(Some)
}

#[cfg(windows)]
fn pipe_owned_by_system(pipe: std::os::windows::io::RawHandle) -> bool {
    use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows::Win32::Security::{
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `pipe` is open for the whole call. `owner` points into `descriptor`, which is
    // freed only after the last use.
    unsafe {
        let status = GetSecurityInfo(
            HANDLE(pipe),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        );
        let trusted = status.is_ok()
            && !owner.is_invalid()
            && (IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool());
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        trusted
    }
}

/// Sends a single request to the local host: the system service if there is one, otherwise the
/// host embedded in the desktop app.
pub async fn send_daemon_ipc_request(req: &DaemonIpcRequest) -> Result<DaemonIpcResponse, String> {
    #[cfg(windows)]
    if let Some(response) = send_agent_ipc_request(WINDOWS_AGENT_PIPE, req, false).await? {
        return Ok(response);
    }
    let line = request_line(req, read_ipc_token().unwrap_or_default())?;

    #[cfg(unix)]
    {
        use tokio::net::UnixStream;
        let path = unix_ipc_socket_path();
        match tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(&path)).await {
            Ok(Ok(stream)) => exchange(stream, &line).await,
            Ok(Err(e)) => Err(format!("connect {} failed: {e}", path.display())),
            Err(_) => Err(format!("connect {} timed out", path.display())),
        }
    }

    #[cfg(not(unix))]
    {
        use tokio::net::TcpStream;
        let addr = std::env::var("OMNIDESK_IPC_ADDR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_WINDOWS_IPC_ADDR.to_owned());
        let stream = tokio::time::timeout(Duration::from_millis(350), TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("connect {addr} timed out"))?
            .map_err(|e| format!("connect {addr} failed: {e}"))?;
        exchange(stream, &line).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_messages_roundtrip_json() {
        let req = DaemonIpcRequest::UpdatePolicy {
            allow_incoming_control: Some(false),
            allow_same_account_direct: Some(true),
            allow_remote_input: None,
            allow_clipboard_sync: None,
            allow_file_transfer: None,
            allow_file_read: None,
            allow_file_write: None,
            terminal_access: Some(crate::FeatureAccess::SameAccount),
            local_tunnel_access: None,
            lan_tunnel_access: None,
            lan_tunnel_targets: None,
            auto_lock_on_disconnect: Some(true),
            require_2fa: None,
            peer_relay_assist: Some(true),
            max_peer_relay_mbps: Some(8),
            require_manual_consent: Some(true),
            access_code_mode: Some("temp_and_fixed".to_owned()),
            temp_code_rotation: Some("hourly".to_owned()),
            enable_ipv6: Some(true),
            enable_upnp: Some(true),
        };
        let raw = serde_json::to_string(&req).expect("serialize");
        let parsed: DaemonIpcRequest = serde_json::from_str(&raw).expect("deserialize");
        assert!(matches!(
            parsed,
            DaemonIpcRequest::UpdatePolicy {
                allow_incoming_control: Some(false),
                allow_same_account_direct: Some(true),
                ..
            }
        ));
    }
}
