//! Cross-platform local IPC protocol & client for sharing a single persistent `omnidesk-service`
//! background daemon with the `omnidesk-desktop` GUI (Unix Domain Socket on Linux/macOS,
//! loopback TCP on Windows).

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Default Unix Domain Socket path for the system-wide `omnidesk-service --host` daemon.
pub const DEFAULT_UNIX_IPC_SOCKET: &str = "/run/omnidesk/daemon.sock";
/// Fallback Unix Domain Socket path when running unprivileged without `/run/omnidesk`.
pub const FALLBACK_UNIX_IPC_SOCKET: &str = "/tmp/omnidesk-daemon.sock";
/// Default Windows localhost-only IPC port for the `omnidesk-service --host` daemon.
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
    pub allow_file_transfer: bool,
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
        allow_file_transfer: Option<bool>,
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
    RespondConsent {
        request_id: String,
        accepted: bool,
        #[serde(default = "default_true_ipc")]
        allow_input: bool,
        #[serde(default = "default_true_ipc")]
        allow_clipboard: bool,
        #[serde(default = "default_true_ipc")]
        allow_file_transfer: bool,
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
    LanPeers {
        peers: Vec<DaemonLanPeer>,
        discovery: Option<DaemonLanStatus>,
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

/// Resolves the preferred Unix socket path to connect to (`OMNIDESK_IPC_SOCKET`, then system socket, then fallback).
pub fn candidate_unix_socket_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(env_path) = std::env::var("OMNIDESK_IPC_SOCKET") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            out.push(PathBuf::from(trimmed));
        }
    }
    out.push(PathBuf::from(DEFAULT_UNIX_IPC_SOCKET));
    out.push(PathBuf::from(FALLBACK_UNIX_IPC_SOCKET));
    out
}

/// Sends a single authenticated JSON-RPC request to the local `omnidesk-service` daemon.
pub async fn send_daemon_ipc_request(req: &DaemonIpcRequest) -> Result<DaemonIpcResponse, String> {
    let auth_token = read_ipc_token().unwrap_or_default();
    let envelope = DaemonIpcEnvelope {
        auth_token,
        request: req.clone(),
    };
    let payload = serde_json::to_string(&envelope).map_err(|e| e.to_string())?;
    let line = format!("{payload}\n");

    #[cfg(unix)]
    {
        use tokio::net::UnixStream;
        let mut last_err = "daemon socket not found".to_owned();
        for path in candidate_unix_socket_paths() {
            if !path.exists() {
                continue;
            }
            match tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(&path)).await
            {
                Ok(Ok(mut stream)) => {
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
                        Duration::from_millis(1000),
                        reader.read_line(&mut resp_line),
                    )
                    .await
                    .map_err(|_| "IPC read timed out".to_owned())?
                    .map_err(|e| format!("IPC read failed: {e}"))?;
                    return serde_json::from_str::<DaemonIpcResponse>(resp_line.trim())
                        .map_err(|e| format!("invalid daemon IPC response: {e}"));
                }
                Ok(Err(e)) => last_err = format!("connect {} failed: {e}", path.display()),
                Err(_) => last_err = format!("connect {} timed out", path.display()),
            }
        }
        Err(last_err)
    }

    #[cfg(not(unix))]
    {
        use tokio::net::TcpStream;
        let addr = std::env::var("OMNIDESK_IPC_ADDR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_WINDOWS_IPC_ADDR.to_owned());
        let mut stream =
            tokio::time::timeout(Duration::from_millis(350), TcpStream::connect(&addr))
                .await
                .map_err(|_| format!("connect {addr} timed out"))?
                .map_err(|e| format!("connect {addr} failed: {e}"))?;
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
            Duration::from_millis(1000),
            reader.read_line(&mut resp_line),
        )
        .await
        .map_err(|_| "IPC read timed out".to_owned())?
        .map_err(|e| format!("IPC read failed: {e}"))?;
        serde_json::from_str::<DaemonIpcResponse>(resp_line.trim())
            .map_err(|e| format!("invalid daemon IPC response: {e}"))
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
