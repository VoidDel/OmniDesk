//! Local, remote (P2P) and SSH terminals.

use super::connect::{open_remote_session, parse_nine_digit_device_id};
use super::session::ActiveRemoteSession;
use super::tunnel::bind_local_p2p_tunnel_listener;
use super::{
    Controller, SavedAccount, SharedPtyBuffer, SshMonitorEntry, SshTunnelLease,
    abort_ssh_tunnel_attempt, cleanup_session_resources, enqueue_session_cmd, now_epoch_ms,
    release_ssh_tunnel_lease,
};
use crate::AuditKind;
use omnidesk_proto::SessionMessage;
use omnidesk_ssh::{HostKeyPolicy, KnownHostsStore, SshCredentials};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

fn known_hosts_path(data_dir: &Path) -> PathBuf {
    data_dir.join("known_hosts.json")
}

pub(super) fn load_known_hosts_store(data_dir: &Path) -> Arc<KnownHostsStore> {
    let map = std::fs::read_to_string(known_hosts_path(data_dir))
        .ok()
        .and_then(|raw| serde_json::from_str::<HashMap<String, String>>(&raw).ok())
        .unwrap_or_default();
    Arc::new(KnownHostsStore::from_map(map))
}

fn persist_known_hosts_store(data_dir: &Path, store: &KnownHostsStore) {
    let path = known_hosts_path(data_dir);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&store.snapshot_map()) {
        let _ = std::fs::write(path, json);
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyChunkPayload {
    pub text: String,
    pub next_cursor: u64,
}

pub async fn open_pty_session(
    state: &Arc<Controller>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let app_state = Arc::clone(state);
    let id =
        tokio::task::spawn_blocking(move || app_state.pty_manager.spawn_shell(cols, rows, None))
            .await
            .map_err(|e| format!("failed to join PTY spawn task: {e}"))?
            .map_err(|e| e.to_string())?;
    state.ssh_records.lock().insert(
        id.clone(),
        SshMonitorEntry {
            pty_id: id.clone(),
            target: "local-shell".to_owned(),
            command: "interactive shell".to_owned(),
            cols,
            rows,
            active: true,
            started_at_ms: now_epoch_ms(),
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &id,
        format!("Opened local persistent PTY session ({cols}x{rows})"),
    );
    Ok(id)
}

/// Opens a zero-port-22 remote interactive persistent PTY over an authenticated E2EE P2P session.
pub async fn open_remote_pty_session(
    state: &Arc<Controller>,
    p2p_session_id: String,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let handle = state
        .sessions
        .lock()
        .get(&p2p_session_id)
        .cloned()
        .ok_or_else(|| "P2P session not found for remote terminal".to_owned())?;
    let peer_label = state
        .session_meta
        .lock()
        .get(&p2p_session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| p2p_session_id.clone());

    let remote_term_id = format!("term-{p2p_session_id}");
    let (shell_name, pty_buf) = {
        let mut guard = handle.lock().await;
        let ActiveRemoteSession::P2p(live) = &mut *guard else {
            return Err("Remote P2P PTY requires an active OmniDesk P2P session".to_owned());
        };
        let pty_buf = live
            .pty_buffers
            .entry(remote_term_id.clone())
            .or_insert_with(|| Arc::new(SharedPtyBuffer::new()))
            .clone();
        live.session
            .send_message(&SessionMessage::PtyOpen {
                terminal_id: remote_term_id.clone(),
                cols,
                rows,
                shell: None,
            })
            .await?;
        let resp = live
            .recv_matching(
                &p2p_session_id,
                &state.session_chats,
                Duration::from_secs(6),
                |m| {
                    matches!(
                        m,
                        SessionMessage::PtyOpened { terminal_id, .. } if *terminal_id == remote_term_id
                    )
                },
            )
            .await?;
        let shell_name = match resp {
            SessionMessage::PtyOpened { shell, error, .. } => {
                if let Some(err) = error {
                    return Err(err);
                }
                shell
            }
            _ => "remote-shell".to_owned(),
        };
        (shell_name, pty_buf)
    };

    let local_pty_handle_id = format!("p2p-pty-{}", Uuid::new_v4());
    state.remote_pty_map.lock().insert(
        local_pty_handle_id.clone(),
        (p2p_session_id, remote_term_id),
    );
    state
        .remote_pty_rings
        .lock()
        .insert(local_pty_handle_id.clone(), pty_buf);
    state.ssh_records.lock().insert(
        local_pty_handle_id.clone(),
        SshMonitorEntry {
            pty_id: local_pty_handle_id.clone(),
            target: format!("p2p://{peer_label}"),
            command: shell_name.clone(),
            cols,
            rows,
            active: true,
            started_at_ms: now_epoch_ms(),
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &peer_label,
        format!("Opened zero-port-22 E2EE P2P remote PTY ({shell_name}, {cols}x{rows})"),
    );
    Ok(local_pty_handle_id)
}

/// Connects a pure-Rust `russh` SSHv2 interactive PTY + multiplexed SFTP client (Direct TCP or P2P-tunneled).
#[allow(clippy::too_many_arguments)]
pub async fn open_ssh_session(
    state: &Arc<Controller>,
    host: String,
    port: u16,
    username: String,
    auth_kind: String,
    secret: String,
    passphrase: Option<String>,
    strict_host_key: Option<bool>,
    via_session_id: Option<String>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let creds = if auth_kind == "private_key" {
        SshCredentials::PrivateKeyPem {
            pem: secret,
            passphrase: passphrase.filter(|p| !p.is_empty()),
        }
    } else {
        SshCredentials::Password(secret)
    };
    let policy = if strict_host_key.unwrap_or(false) {
        HostKeyPolicy::StrictKnownHosts
    } else {
        HostKeyPolicy::TrustOnFirstUse
    };

    let device_id_opt = parse_nine_digit_device_id(&host);
    // A device id names a peer. Do not send it through whatever remote-control
    // session happens to be open, and do not DNS-resolve the digits.
    let explicit_via = if device_id_opt.is_some() {
        None
    } else {
        via_session_id.filter(|s| !s.trim().is_empty())
    };
    if let Some(ref dev_id) = device_id_opt
        && dev_id == &state.device_id
    {
        return Err(
            "不能通过本机设备号发起 SSH。请填写 127.0.0.1，或其他远程设备的 9 位设备号。"
                .to_owned(),
        );
    }

    // Reuse a live session to that peer, or open one with the signed-in account,
    // then SSH to its localhost over the tunnel.
    let _dial_guard = if device_id_opt.is_some() {
        Some(state.ssh_dial.lock().await)
    } else {
        None
    };
    let mut auto_opened_p2p_sid: Option<String> = None;
    let matched_p2p_sid = if let Some(sid) = explicit_via {
        Some(sid)
    } else if let Some(ref dev_id) = device_id_opt {
        if let Some(existing) = state
            .session_meta
            .lock()
            .values()
            .find(|m| m.peer_device_id == *dev_id)
            .map(|m| m.session_id.clone())
        {
            Some(existing)
        } else {
            let SavedAccount {
                console_url,
                access_token,
                group_hash,
            } = state.frontend.account();
            let group_hash_hex = group_hash.map(|bytes| {
                bytes.iter().fold(String::with_capacity(64), |mut acc, b| {
                    use std::fmt::Write as _;
                    let _ = write!(acc, "{b:02x}");
                    acc
                })
            });
            let new_sid = open_remote_session(
                state,
                dev_id,
                None,
                Some(console_url).filter(|u| !u.trim().is_empty()),
                access_token,
                group_hash_hex,
                None,
                None,
            )
            .await?;
            auto_opened_p2p_sid = Some(new_sid.clone());
            Some(new_sid)
        }
    } else {
        None
    };
    drop(_dial_guard);

    let (connect_host, connect_port, label_override, bound_tunnel_port) =
        if let Some(p2p_sid) = matched_p2p_sid.as_deref() {
            let remote_host = if device_id_opt.is_some() {
                "127.0.0.1".to_owned()
            } else {
                host.clone()
            };
            let local_port =
                match bind_local_p2p_tunnel_listener(state, p2p_sid, remote_host, port, 0).await {
                    Ok(bound) => bound,
                    Err(err) => {
                        if let Some(ref auto_sid) = auto_opened_p2p_sid {
                            cleanup_session_resources(state, auto_sid);
                        }
                        return Err(err);
                    }
                };
            let label_host = device_id_opt.clone().unwrap_or_else(|| host.clone());
            (
                "127.0.0.1".to_owned(),
                local_port,
                Some(format!("p2p://{label_host}:{port}")),
                Some(local_port),
            )
        } else {
            (host.clone(), port, None, None)
        };

    let ssh_sid = match state
        .ssh_manager
        .connect_tcp(
            &connect_host,
            connect_port,
            label_override.as_deref(),
            &username,
            &creds,
            policy,
            cols,
            rows,
        )
        .await
    {
        Ok(id) => id,
        Err(err) => {
            if let Some(local_port) = bound_tunnel_port {
                abort_ssh_tunnel_attempt(state, local_port, &auto_opened_p2p_sid);
            }
            let msg = err.to_string();
            let hint = if bound_tunnel_port.is_some()
                && (msg.contains("TCP connect failed")
                    || msg.contains("timed out")
                    || msg.contains("Connection refused"))
            {
                format!(
                    "（已通过设备号建立 E2EE P2P 隧道，但对方本机 {port} 没有接受 SSH 连接，请确认 sshd 已开启）"
                )
            } else {
                String::new()
            };
            return Err(format!("{msg}{hint}"));
        }
    };

    if let (Some(local_port), Some(p2p_sid)) = (bound_tunnel_port, matched_p2p_sid) {
        if auto_opened_p2p_sid.is_some() {
            state.ssh_created_p2p.lock().insert(p2p_sid.clone());
        }
        state.ssh_tunnel_leases.lock().insert(
            ssh_sid.clone(),
            SshTunnelLease {
                local_port,
                p2p_session_id: p2p_sid,
            },
        );
    }

    persist_known_hosts_store(&state.data_dir, state.ssh_manager.known_hosts());

    let target_desc = label_override.unwrap_or_else(|| format!("{username}@{host}:{port}"));
    state.ssh_records.lock().insert(
        ssh_sid.clone(),
        SshMonitorEntry {
            pty_id: ssh_sid.clone(),
            target: target_desc.clone(),
            command: "russh SSHv2 PTY + SFTP".to_owned(),
            cols,
            rows,
            active: true,
            started_at_ms: now_epoch_ms(),
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &target_desc,
        format!("Connected pure-Rust russh SSHv2 session ({cols}x{rows})"),
    );
    Ok(ssh_sid)
}

pub async fn write_pty_input(
    state: &Arc<Controller>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    if session_id.starts_with("ssh-") {
        return state
            .ssh_manager
            .write_input(&session_id, data.as_bytes())
            .map_err(|e| e.to_string());
    }
    if session_id.starts_with("p2p-pty-") {
        let mapping = state.remote_pty_map.lock().get(&session_id).cloned();
        let Some((p2p_sid, term_id)) = mapping else {
            return Err("remote P2P PTY session not found".to_owned());
        };
        return enqueue_session_cmd(
            state,
            &p2p_sid,
            SessionMessage::PtyInput {
                terminal_id: term_id,
                data: data.into_bytes(),
            },
        );
    }

    let trimmed = data.trim();
    if trimmed.starts_with("ssh ")
        && let Some(rec) = state.ssh_records.lock().get_mut(&session_id)
    {
        rec.command = trimmed.to_owned();
        if let Some(host_token) = trimmed.split_whitespace().last() {
            rec.target = host_token.to_owned();
        }
    }
    state
        .pty_manager
        .write_input(&session_id, data.as_bytes())
        .map_err(|e| e.to_string())
}

pub async fn read_pty_output(
    state: &Arc<Controller>,
    session_id: String,
    cursor: u64,
) -> Result<PtyChunkPayload, String> {
    if session_id.starts_with("ssh-") {
        let (bytes, next_cursor, _active) = state
            .ssh_manager
            .read_output(&session_id, cursor)
            .map_err(|e| e.to_string())?;
        return Ok(PtyChunkPayload {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            next_cursor,
        });
    }
    if session_id.starts_with("p2p-pty-") {
        let mapping = state.remote_pty_map.lock().get(&session_id).cloned();
        let ring = state.remote_pty_rings.lock().get(&session_id).cloned();
        let Some((p2p_sid, term_id)) = mapping else {
            return Err("remote P2P PTY session not found".to_owned());
        };
        let Some(buf) = ring else {
            return Ok(PtyChunkPayload {
                text: String::new(),
                next_cursor: cursor,
            });
        };
        let host_cur = buf.ring.lock().read_since(u64::MAX).1;
        let should_poll = {
            let mut sent = buf.read_sent_at.lock();
            let due = sent.is_none_or(|at| at.elapsed() >= Duration::from_millis(200));
            if due {
                *sent = Some(Instant::now());
            }
            due
        };
        if should_poll {
            let _ = enqueue_session_cmd(
                state,
                &p2p_sid,
                SessionMessage::PtyRead {
                    terminal_id: term_id,
                    cursor: host_cur,
                },
            );
        }
        // If the frame pump isn't already receiving, drain the queue ourselves.
        // Clone the handle first so the session map lock is not held across the await.
        let handle = state.sessions.lock().get(&p2p_sid).cloned();
        if let Some(handle) = handle
            && let Ok(mut guard) = handle.try_lock()
            && let ActiveRemoteSession::P2p(live) = &mut *guard
        {
            let _ = live
                .recv_matching(
                    &p2p_sid,
                    &state.session_chats,
                    Duration::from_millis(20),
                    |_| false,
                )
                .await;
        }
        let (bytes, next_cursor) = buf.ring.lock().read_since(cursor);
        return Ok(PtyChunkPayload {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            next_cursor,
        });
    }

    let (bytes, next_cursor) = state
        .pty_manager
        .read_output(&session_id, cursor)
        .map_err(|e| e.to_string())?;
    Ok(PtyChunkPayload {
        text: String::from_utf8_lossy(&bytes).into_owned(),
        next_cursor,
    })
}

pub async fn resize_pty_session(
    state: &Arc<Controller>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    if let Some(rec) = state.ssh_records.lock().get_mut(&session_id) {
        rec.cols = cols;
        rec.rows = rows;
    }
    if session_id.starts_with("ssh-") {
        return state
            .ssh_manager
            .resize(&session_id, cols, rows)
            .map_err(|e| e.to_string());
    }
    if session_id.starts_with("p2p-pty-") {
        let mapping = state.remote_pty_map.lock().get(&session_id).cloned();
        if let Some((p2p_sid, term_id)) = mapping {
            let _ = enqueue_session_cmd(
                state,
                &p2p_sid,
                SessionMessage::PtyResize {
                    terminal_id: term_id,
                    cols,
                    rows,
                },
            );
        }
        return Ok(());
    }
    state
        .pty_manager
        .resize_with_redraw(&session_id, cols, rows)
        .map_err(|e| e.to_string())
}

pub async fn close_pty_session(
    state: &Arc<Controller>,
    session_id: String,
) -> Result<bool, String> {
    if let Some(rec) = state.ssh_records.lock().get_mut(&session_id) {
        rec.active = false;
    }
    if session_id.starts_with("ssh-") {
        let closed = state.ssh_manager.close_session(&session_id).await;
        release_ssh_tunnel_lease(state, &session_id);
        return Ok(closed);
    }
    if session_id.starts_with("p2p-pty-") {
        state.remote_pty_rings.lock().remove(&session_id);
        let removed = state.remote_pty_map.lock().remove(&session_id);
        if let Some((p2p_sid, term_id)) = removed {
            let _ = enqueue_session_cmd(
                state,
                &p2p_sid,
                SessionMessage::PtyClose {
                    terminal_id: term_id,
                },
            );
            return Ok(true);
        }
        return Ok(false);
    }
    Ok(state.pty_manager.close_session(&session_id))
}
