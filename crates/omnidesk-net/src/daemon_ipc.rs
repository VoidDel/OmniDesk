//! Cross-platform local IPC protocol & client for sharing a single persistent `omnidesk-service`
//! background daemon with the `omnidesk-desktop` GUI (Unix Domain Socket on Linux/macOS,
//! loopback TCP on Windows).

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
    },
    DisconnectSession {
        session_id: String,
    },
    DisconnectAll,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonIpcResponse {
    Status { snapshot: DaemonStatusSnapshot },
    AccessCode { code: String },
    PolicyUpdated { snapshot: DaemonStatusSnapshot },
    Disconnected { count: usize },
    Error { message: String },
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

/// Sends a single JSON-RPC request to the local `omnidesk-service` daemon with a short timeout.
pub async fn send_daemon_ipc_request(req: &DaemonIpcRequest) -> Result<DaemonIpcResponse, String> {
    let payload = serde_json::to_string(req).map_err(|e| e.to_string())?;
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
                    tokio::time::timeout(Duration::from_millis(800), stream.write_all(line.as_bytes()))
                        .await
                        .map_err(|_| "IPC write timed out".to_owned())?
                        .map_err(|e| format!("IPC write failed: {e}"))?;
                    let mut reader = BufReader::new(stream);
                    let mut resp_line = String::new();
                    tokio::time::timeout(Duration::from_millis(1000), reader.read_line(&mut resp_line))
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
        tokio::time::timeout(Duration::from_millis(800), stream.write_all(line.as_bytes()))
            .await
            .map_err(|_| "IPC write timed out".to_owned())?
            .map_err(|e| format!("IPC write failed: {e}"))?;
        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        tokio::time::timeout(Duration::from_millis(1000), reader.read_line(&mut resp_line))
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
