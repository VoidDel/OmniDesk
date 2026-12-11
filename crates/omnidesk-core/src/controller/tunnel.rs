//! Local TCP ports forwarded through a P2P session, and RDP on top of them.

use super::connect::{open_remote_session, parse_nine_digit_device_id};
use super::session::{ActiveRemoteSession, LiveP2pGuiSession, LiveRdpGuiSession};
use super::{Controller, SessionMonitorEntry, cleanup_session_resources, now_epoch_ms};
use crate::AuditKind;
use omnidesk_net::{HOST_DENIED, SessionLinkSummary as SessionLinkInfo};
use omnidesk_proto::SessionMessage;
use omnidesk_rdp::{
    INITIAL_CHANNEL_CREDITS, IronRdpClientSession, IronRdpConnectOptions, MuxFrame, RdpCertPolicy,
    RdpClientError, RdpSessionProfile, RdpTransportMode, generate_rdp_launch_config,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

fn parse_user_host_port(raw: &str, default_port: u16) -> (Option<String>, String, u16) {
    let trimmed = raw
        .trim()
        .trim_start_matches("rdp://")
        .trim_start_matches("ssh://")
        .trim_start_matches("sftp://");
    let (user_opt, host_port) = match trimmed.rsplit_once('@') {
        Some((u, hp)) if !u.is_empty() => (Some(u.to_owned()), hp),
        _ => (None, trimmed),
    };
    if let Some((h, p_str)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        return (user_opt, h.to_owned(), p);
    }
    (user_opt, host_port.to_owned(), default_port)
}

/// Opens one forwarded connection and returns its channel with what the other end sends.
async fn open_channel(
    state: &Controller,
    session: &tokio::sync::Mutex<ActiveRemoteSession>,
    session_id: &str,
    target_host: &str,
    target_port: u16,
) -> Result<(u32, mpsc::UnboundedReceiver<Vec<u8>>), String> {
    let (in_tx, in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (ack_tx, ack_rx) = oneshot::channel::<Result<(), String>>();
    let channel_id = {
        let mut guard = session.lock().await;
        let ActiveRemoteSession::P2p(live) = &mut *guard else {
            return Err("port forwarding needs a session with an OmniDesk device".to_owned());
        };
        let (cid, _) = live
            .mux
            .open_channel(target_host.to_owned(), target_port)
            .map_err(|e| e.to_string())?;
        live.tunnel_inbound.insert(cid, in_tx);
        live.tunnel_open_acks.insert(cid, ack_tx);
        let sent = live
            .session
            .send_message(&SessionMessage::TunnelOpenHost {
                channel_id: cid,
                target_host: target_host.to_owned(),
                target_port,
                initial_credits: INITIAL_CHANNEL_CREDITS,
            })
            .await;
        if let Err(e) = sent {
            forget_channel(live, cid);
            return Err(e);
        }
        // Pump until TunnelOpenAck arrives if wgpu render pump isn't actively polling
        if !state.frontend.drives_frames(session_id) {
            let _ = live
                .recv_matching(
                    session_id,
                    &state.session_chats,
                    Duration::from_secs(6),
                    |m| {
                        matches!(m, SessionMessage::TunnelOpenAck { channel_id, .. }
                            if *channel_id == cid)
                    },
                )
                .await;
        }
        cid
    };
    let opened = match tokio::time::timeout(Duration::from_secs(7), ack_rx).await {
        Ok(Ok(result)) => result,
        _ => Err("the remote device did not answer the port forwarding request".to_owned()),
    };
    if let Err(e) = opened {
        if let ActiveRemoteSession::P2p(live) = &mut *session.lock().await {
            forget_channel(live, channel_id);
        }
        return Err(e);
    }
    Ok((channel_id, in_rx))
}

fn forget_channel(live: &mut LiveP2pGuiSession, channel_id: u32) {
    live.mux.close_channel(channel_id);
    live.tunnel_inbound.remove(&channel_id);
    live.tunnel_open_acks.remove(&channel_id);
}

/// Binds a local `127.0.0.1:<port>` TCP listener multiplexed over `PortForwardMux` on an active E2EE P2P session.
pub(super) async fn bind_local_p2p_tunnel_listener(
    state: &Arc<Controller>,
    p2p_session_id: &str,
    target_host: String,
    target_port: u16,
    local_port: u16,
) -> Result<u16, String> {
    let session_arc = state
        .sessions
        .lock()
        .get(p2p_session_id)
        .cloned()
        .ok_or_else(|| "P2P session for port forwarding not found".to_owned())?;

    // Asked once up front: the program that will connect to the local port could not tell why
    // the host turns it away. A target that is merely down may still come up later.
    match open_channel(
        state,
        &session_arc,
        p2p_session_id,
        &target_host,
        target_port,
    )
    .await
    {
        Ok((channel_id, _)) => {
            if let ActiveRemoteSession::P2p(live) = &mut *session_arc.lock().await {
                forget_channel(live, channel_id);
                let _ = live
                    .session
                    .send_message(&SessionMessage::TunnelClose { channel_id })
                    .await;
            }
        }
        Err(reason) if reason.starts_with(HOST_DENIED) => return Err(reason),
        Err(reason) => tracing::info!(%reason, "The target of the tunnel does not answer yet"),
    }

    let listener = TcpListener::bind(("127.0.0.1", local_port))
        .await
        .map_err(|e| format!("failed binding local tunnel 127.0.0.1:{local_port}: {e}"))?;
    let bound_port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let state_clone = Arc::clone(state);
    let sid_owned = p2p_session_id.to_owned();
    let join = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let _ = tcp.set_nodelay(true);
            let arc = Arc::clone(&session_arc);
            let st = Arc::clone(&state_clone);
            let sid = sid_owned.clone();
            let thost = target_host.clone();
            tokio::spawn(async move {
                let Ok((channel_id, mut in_rx)) =
                    open_channel(&st, &arc, &sid, &thost, target_port).await
                else {
                    return;
                };

                let (mut rd, mut wr) = tcp.into_split();
                let writer_task = tokio::spawn(async move {
                    while let Some(chunk) = in_rx.recv().await {
                        if wr.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = wr.shutdown().await;
                });

                let arc_pump = Arc::clone(&arc);
                let st_pump = Arc::clone(&st);
                let sid_pump = sid.clone();
                let idle_rx_pump = tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        if st_pump.frontend.drives_frames(&sid_pump) {
                            continue;
                        }
                        let mut guard = arc_pump.lock().await;
                        let ActiveRemoteSession::P2p(live) = &mut *guard else {
                            break;
                        };
                        if !live.tunnel_inbound.contains_key(&channel_id) {
                            break;
                        }
                        let _ = live
                            .recv_matching(
                                &sid_pump,
                                &st_pump.session_chats,
                                Duration::from_millis(8),
                                |_| false,
                            )
                            .await;
                    }
                });

                let mut buf = vec![0u8; 8192];
                let mut seq: u32 = 0;
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            seq = seq.wrapping_add(1);
                            let mut guard = arc.lock().await;
                            let ActiveRemoteSession::P2p(live) = &mut *guard else {
                                break;
                            };
                            if let Ok(MuxFrame::Data { payload, .. }) =
                                live.mux.send_data(channel_id, buf[..n].to_vec())
                            {
                                if live
                                    .session
                                    .send_message(&SessionMessage::TunnelData {
                                        channel_id,
                                        seq,
                                        payload,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            } else if live
                                .session
                                .send_message(&SessionMessage::TunnelData {
                                    channel_id,
                                    seq,
                                    payload: buf[..n].to_vec(),
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }

                idle_rx_pump.abort();
                writer_task.abort();
                let mut guard = arc.lock().await;
                if let ActiveRemoteSession::P2p(live) = &mut *guard {
                    forget_channel(live, channel_id);
                    let _ = live
                        .session
                        .send_message(&SessionMessage::TunnelClose { channel_id })
                        .await;
                }
            });
        }
    });

    state.tunnel_listeners.lock().insert(bound_port, join);
    Ok(bound_port)
}

pub async fn open_p2p_tcp_tunnel(
    state: &Arc<Controller>,
    session_id: String,
    target_host: String,
    target_port: u16,
    local_port: Option<u16>,
) -> Result<u16, String> {
    let port = bind_local_p2p_tunnel_listener(
        state,
        &session_id,
        target_host.clone(),
        target_port,
        local_port.unwrap_or(0),
    )
    .await?;
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &session_id,
        format!("Bound multiplexed P2P TCP tunnel 127.0.0.1:{port} -> {target_host}:{target_port}"),
    );
    Ok(port)
}

/// Error code for a server whose certificate the user has to accept first, followed by
/// `<presented sha256>|<pinned sha256 or empty>|<nla or tls>`.
const RDP_CERT_UNTRUSTED: &str = "RDP_CERT_UNTRUSTED:";

/// Serialises changes to the pinned RDP certificates.
static RDP_PINS_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

fn rdp_pins_path(data_dir: &Path) -> PathBuf {
    data_dir.join("rdp_known_hosts.json")
}

fn load_rdp_pins(data_dir: &Path) -> BTreeMap<String, String> {
    let path = rdp_pins_path(data_dir);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_else(|e| {
        tracing::warn!(path = %path.display(), error = %e, "Pinned RDP certificates are unreadable");
        BTreeMap::new()
    })
}

/// Remembers the certificate a server completed a session with.
fn pin_rdp_cert(data_dir: &Path, server: &str, cert_sha256: &str) {
    let _guard = RDP_PINS_LOCK.lock();
    let mut pins = load_rdp_pins(data_dir);
    if pins.get(server).is_some_and(|known| known == cert_sha256) {
        return;
    }
    pins.insert(server.to_owned(), cert_sha256.to_owned());
    let path = rdp_pins_path(data_dir);
    let saved = serde_json::to_string_pretty(&pins)
        .map_err(|e| e.to_string())
        .and_then(|json| std::fs::write(&path, json).map_err(|e| e.to_string()));
    if let Err(e) = saved {
        tracing::warn!(path = %path.display(), error = %e, "Could not pin the RDP certificate");
    }
}

/// The name a server's certificate is pinned under. Private addresses repeat across networks, so
/// one reached through a device is kept apart from the same address reached directly.
fn rdp_pin_key(via_device: Option<&str>, host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    match via_device {
        Some(device) => format!("{device}/{host}:{port}"),
        None => format!("{host}:{port}"),
    }
}

/// What [`launch_rdp_session`] started.
pub enum RdpLaunch {
    /// A session in this process, to be shown in a session window.
    Embedded { session_id: String, title: String },
    /// The system's own client, or a profile for it; the text says which.
    External(String),
}

#[allow(clippy::too_many_arguments)]
pub async fn launch_rdp_session(
    state: &Arc<Controller>,
    target: String,
    username: Option<String>,
    password: Option<String>,
    domain: Option<String>,
    via_session_id: Option<String>,
    use_native_client: Option<bool>,
    access_code: Option<String>,
    console_url: Option<String>,
    access_token: Option<String>,
    group_hash_hex: Option<String>,
    connection_mode: Option<omnidesk_proto::ConnectionMode>,
    accepted_cert_sha256: Option<String>,
) -> Result<RdpLaunch, String> {
    let (parsed_user, host, port) = parse_user_host_port(&target, 3389);
    let effective_user = username
        .filter(|s| !s.trim().is_empty())
        .or(parsed_user)
        .unwrap_or_else(|| "Administrator".to_owned());

    let device_id_opt = parse_nine_digit_device_id(&host);
    if let Some(ref dev_id) = device_id_opt
        && dev_id == &state.device_id
    {
        return Err(
            "不能通过本机设备 ID 发起远程桌面 (RDP) 连接（Windows 不支持本机回环 RDP）；请输入其他远程设备的 9 位 ID，或填写目标服务器 IP / 域名。"
                .to_owned(),
        );
    }

    let mut auto_opened_p2p_sid: Option<String> = None;
    let matched_p2p_sid = if let Some(sid) = via_session_id.filter(|s| !s.trim().is_empty()) {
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
            // Automatically establish a background E2EE P2P tunnel session to the 9-digit device ID!
            let new_sid = open_remote_session(
                state,
                dev_id,
                access_code,
                console_url,
                access_token,
                group_hash_hex,
                connection_mode,
                None,
            )
            .await?;
            auto_opened_p2p_sid = Some(new_sid.clone());
            Some(new_sid)
        }
    } else {
        None
    };

    let (connect_host, connect_port, bound_tunnel_port, transport_mode) =
        if let Some(p2p_sid) = matched_p2p_sid.as_deref() {
            let remote_host = if device_id_opt.is_some() {
                "127.0.0.1".to_owned()
            } else {
                host.clone()
            };
            let local_port =
                match bind_local_p2p_tunnel_listener(state, p2p_sid, remote_host, port, 0).await {
                    Ok(p) => p,
                    Err(e) => {
                        if let Some(ref auto_sid) = auto_opened_p2p_sid {
                            cleanup_session_resources(state, auto_sid);
                        }
                        return Err(e);
                    }
                };
            (
                "127.0.0.1".to_owned(),
                local_port,
                Some(local_port),
                RdpTransportMode::P2pTunnel {
                    peer_device_id: device_id_opt.clone().unwrap_or_else(|| host.clone()),
                    remote_port: port,
                },
            )
        } else {
            (
                host.clone(),
                port,
                None,
                RdpTransportMode::DirectLan {
                    host: host.clone(),
                    port,
                },
            )
        };

    let pw_opt = password.filter(|p| !p.is_empty());
    if let Some(pw) = pw_opt
        && !use_native_client.unwrap_or(false)
    {
        // A device's own RDP service is reached over the tunnel that already authenticated it;
        // any other server has to show the certificate pinned for it.
        let pin_key = device_id_opt.is_none().then(|| {
            let via_device = matched_p2p_sid.as_deref().map(|sid| {
                state
                    .session_meta
                    .lock()
                    .get(sid)
                    .map_or_else(|| sid.to_owned(), |m| m.peer_device_id.clone())
            });
            rdp_pin_key(via_device.as_deref(), &host, port)
        });
        let cert_policy = match &pin_key {
            None => RdpCertPolicy::AuthenticatedTunnel,
            Some(key) => RdpCertPolicy::Pinned(
                accepted_cert_sha256.or_else(|| load_rdp_pins(&state.data_dir).remove(key)),
            ),
        };
        let opts = IronRdpConnectOptions {
            host: connect_host.clone(),
            port: connect_port,
            server_name_override: Some(host.clone()),
            username: effective_user.clone(),
            password: pw,
            domain: domain.clone(),
            width: 1600,
            height: 900,
            cert_policy,
        };
        let rdp_client = match IronRdpClientSession::connect(opts).await {
            Ok(c) => c,
            Err(e) => {
                if let Some(tp) = bound_tunnel_port
                    && let Some(abort) = state.tunnel_listeners.lock().remove(&tp)
                {
                    abort.abort();
                }
                if let Some(ref auto_sid) = auto_opened_p2p_sid {
                    cleanup_session_resources(state, auto_sid);
                }
                if let RdpClientError::CertificateUntrusted {
                    presented,
                    expected,
                    nla,
                } = &e
                {
                    return Err(format!(
                        "{RDP_CERT_UNTRUSTED}{presented}|{}|{}",
                        expected.as_deref().unwrap_or_default(),
                        if *nla { "nla" } else { "tls" }
                    ));
                }
                let hint = if bound_tunnel_port.is_some() {
                    "（已建立 E2EE P2P 隧道，但目标设备本机 3389 远程桌面服务连接失败，请确认对方已开启 Windows 远程桌面且凭据正确）"
                } else {
                    ""
                };
                return Err(format!("IronRDP connection failed: {e}{hint}"));
            }
        };
        if let Some(key) = &pin_key {
            pin_rdp_cert(&state.data_dir, key, rdp_client.cert_sha256());
        }
        let (rw, rh) = rdp_client.dimensions();
        let rdp_session_id = format!("rdp-{}", Uuid::new_v4());
        let path_label = match bound_tunnel_port {
            Some(lp) => format!("IronRDP over E2EE P2P Mux (127.0.0.1:{lp})"),
            None => format!("IronRDP Direct ({host}:{port})"),
        };

        state.sessions.lock().insert(
            rdp_session_id.clone(),
            Arc::new(tokio::sync::Mutex::new(ActiveRemoteSession::Rdp(Box::new(
                LiveRdpGuiSession {
                    client: rdp_client,
                    width: u32::from(rw),
                    height: u32::from(rh),
                    seq: 0,
                    last_frame_at: Instant::now(),
                    tunnel_port: bound_tunnel_port,
                    owned_p2p_session_id: auto_opened_p2p_sid,
                },
            )))),
        );
        state.session_meta.lock().insert(
            rdp_session_id.clone(),
            SessionMonitorEntry {
                session_id: rdp_session_id.clone(),
                peer_device_id: format!("rdp://{host}:{port}"),
                transport_path: path_label.clone(),
                width: u32::from(rw),
                height: u32::from(rh),
                rtt_ms: 1.5,
                connected_at_ms: now_epoch_ms(),
                privacy_active: false,
                link: match bound_tunnel_port {
                    Some(_) => None,
                    None => Some(SessionLinkInfo {
                        kind: "rdp".to_owned(),
                        transport: "TCP".to_owned(),
                        endpoint: Some(format!("{host}:{port}")),
                    }),
                },
                link_via: bound_tunnel_port.and(matched_p2p_sid.clone()),
                incoming: false,
            },
        );
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionAccepted,
            &host,
            format!("Opened embedded pure-Rust IronRDP session ({path_label})"),
        );

        return Ok(RdpLaunch::Embedded {
            session_id: rdp_session_id,
            title: format!("RDP · {host}"),
        });
    }

    let profile = RdpSessionProfile {
        title: format!("OmniDesk RDP - {host}"),
        username: effective_user,
        domain,
        transport: transport_mode,
        dynamic_resolution: true,
        clipboard_redirect: true,
        audio_redirect: true,
    };
    let rdp_content = generate_rdp_launch_config(&profile, bound_tunnel_port);
    let rdp_dir = state.data_dir.join("rdp-profiles");
    let _ = std::fs::create_dir_all(&rdp_dir);
    let safe_name: String = host
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let rdp_file = rdp_dir.join(format!("{safe_name}_{connect_port}.rdp"));
    std::fs::write(&rdp_file, rdp_content)
        .map_err(|e| format!("failed writing .rdp launch profile: {e}"))?;

    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("mstsc")
            .arg(&rdp_file)
            .spawn()
            .map_err(|e| format!("failed to launch mstsc: {e}"))?;
        Ok(RdpLaunch::External(format!(
            "Launched mstsc ({}:{})",
            connect_host, connect_port
        )))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(RdpLaunch::External(format!(
            "RDP profile generated at {} ({}:{})",
            rdp_file.display(),
            connect_host,
            connect_port
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rdp_certificates_are_pinned_per_server() {
        let dir = tempfile::tempdir().expect("temp dir");
        let direct = rdp_pin_key(None, "HOST.lan", 3389);
        let via_device = rdp_pin_key(Some("829401552"), "host.lan", 3389);
        assert_eq!(direct, "host.lan:3389");
        assert_ne!(direct, via_device);

        pin_rdp_cert(dir.path(), &direct, "aa");
        pin_rdp_cert(dir.path(), &via_device, "bb");
        // The user accepted a renewed certificate.
        pin_rdp_cert(dir.path(), &direct, "cc");
        let pins = load_rdp_pins(dir.path());
        assert_eq!(pins.get(&direct).map(String::as_str), Some("cc"));
        assert_eq!(pins.get(&via_device).map(String::as_str), Some("bb"));
    }
}
