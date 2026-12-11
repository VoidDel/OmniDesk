//! Local, remote (P2P) and SSH terminals.

use super::connect::{open_remote_session, parse_nine_digit_device_id};
use super::session::ActiveRemoteSession;
use super::tunnel::bind_local_p2p_tunnel_listener;
use super::{
    Controller, SavedAccount, SharedPtyBuffer, SshMonitorEntry, SshTunnelLease,
    abort_ssh_tunnel_attempt, cleanup_session_resources, enqueue_session_cmd, now_epoch_ms, pins,
    release_ssh_tunnel_lease,
};
use crate::AuditKind;
use omnidesk_proto::SessionMessage;
use omnidesk_ssh::{HostKeyPolicy, SshClientError, SshCredentials};
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Error code for an SSH server whose key the user has to accept first, followed by
/// `<key type>|<presented fingerprint>|<trusted fingerprint or empty>`.
const SSH_HOST_KEY_UNTRUSTED: &str = "SSH_HOST_KEY_UNTRUSTED:";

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
///
/// Fails with [`SSH_HOST_KEY_UNTRUSTED`] before sending `secret` to a server whose key the user
/// has not accepted, or whose key has changed. `accepted_host_key` is the fingerprint they accept.
#[allow(clippy::too_many_arguments)]
pub async fn open_ssh_session(
    state: &Arc<Controller>,
    host: String,
    port: u16,
    username: String,
    auth_kind: String,
    secret: String,
    passphrase: Option<String>,
    accepted_host_key: Option<String>,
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

    // A device's own SSH server is reached over the tunnel that already authenticated it; any
    // other server has to show the key the user accepted for it.
    let policy = if device_id_opt.is_some() {
        HostKeyPolicy::AuthenticatedTunnel
    } else {
        let via_device = matched_p2p_sid.as_deref().map(|sid| state.peer_of(sid));
        let server = pins::server_key(via_device.as_deref(), &host, port);
        if let Some(fingerprint) = &accepted_host_key {
            pins::trust(&state.data_dir, pins::SSH_HOST_KEYS, &server, fingerprint);
        }
        HostKeyPolicy::Pinned(
            accepted_host_key
                .or_else(|| pins::trusted(&state.data_dir, pins::SSH_HOST_KEYS, &server)),
        )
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
            if let SshClientError::HostKeyUntrusted {
                key_type,
                presented,
                expected,
            } = &err
            {
                return Err(format!(
                    "{SSH_HOST_KEY_UNTRUSTED}{key_type}|{presented}|{}",
                    expected.as_deref().unwrap_or_default()
                ));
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

#[cfg(test)]
mod tests {
    use super::super::tests::Headless;
    use super::*;
    use parking_lot::Mutex;
    use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
    use russh::{Channel, ChannelId, Pty};

    /// An SSH server that lets everybody in and notes the passwords it was given.
    #[derive(Clone, Default)]
    struct Server(Arc<Mutex<Vec<String>>>);

    impl russh::server::Server for Server {
        type Handler = Self;

        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl russh::server::Handler for Server {
        type Error = russh::Error;

        async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
            self.0.lock().push(password.to_owned());
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: Channel<Msg>,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: ChannelId,
            _: &str,
            _: u32,
            _: u32,
            _: u32,
            _: u32,
            _: &[(Pty, u32)],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)
        }
    }

    /// Serves on `port` (0: any) with a new host key until the returned task is aborted.
    async fn serve(port: u16, server: &Server) -> (u16, tokio::task::JoinHandle<()>) {
        let pem = omnidesk_ssh::generate_ed25519_private_key_pem().expect("host key");
        let config = Arc::new(russh::server::Config {
            keys: vec![russh::keys::decode_secret_key(&pem, None).expect("host key")],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let mut server = server.clone();
        let task = tokio::spawn(async move {
            let _ = server.run_on_socket(config, &listener).await;
        });
        (port, task)
    }

    /// The presented and the trusted fingerprint of a refusal.
    fn untrusted(result: Result<String, String>) -> (String, String) {
        let error = result.expect_err("the key is not trusted");
        let details = error.strip_prefix(SSH_HOST_KEY_UNTRUSTED).expect("code");
        let parts: Vec<_> = details.split('|').collect();
        assert_eq!(parts[0], "ssh-ed25519");
        assert!(parts[1].starts_with("SHA256:"));
        (parts[1].to_owned(), parts[2].to_owned())
    }

    #[tokio::test]
    async fn ssh_password_waits_until_the_host_key_is_accepted() {
        let dir = tempfile::tempdir().expect("temp dir");
        let controller = Arc::new(Controller::new(
            "123456789".to_owned(),
            dir.path().to_owned(),
            tokio::runtime::Handle::current(),
            Box::new(Headless(Arc::default())),
        ));
        let server = Server::default();
        let passwords = Arc::clone(&server.0);
        let (port, task) = serve(0, &server).await;
        let connect = |accepted: Option<&str>| {
            open_ssh_session(
                &controller,
                "127.0.0.1".to_owned(),
                port,
                "root".to_owned(),
                "password".to_owned(),
                "secret".to_owned(),
                None,
                accepted.map(str::to_owned),
                None,
                80,
                24,
            )
        };

        // First contact, also when tried again without an answer.
        let (first, trusted) = untrusted(connect(None).await);
        assert_eq!(trusted, "");
        assert_eq!(untrusted(connect(None).await), (first.clone(), trusted));
        assert!(passwords.lock().is_empty());

        // Accepted once, it is not asked about again.
        for accepted in [Some(first.as_str()), None] {
            let id = connect(accepted).await.expect("accepted key");
            close_pty_session(&controller, id).await.expect("close");
        }
        assert_eq!(passwords.lock().len(), 2);

        // The server comes back with another key.
        task.abort();
        let _ = task.await;
        let (_, _task) = serve(port, &server).await;
        let (second, trusted) = untrusted(connect(None).await);
        assert_ne!(second, first);
        assert_eq!(trusted, first);
        // Accepting one key does not let another one in.
        assert_eq!(untrusted(connect(Some(&first)).await).0, second);
        assert_eq!(passwords.lock().len(), 2);

        let id = connect(Some(&second)).await.expect("new key accepted");
        close_pty_session(&controller, id).await.expect("close");
        let id = connect(None).await.expect("new key remembered");
        close_pty_session(&controller, id).await.expect("close");
    }
}
