//! Opens and closes remote sessions: over the LAN first, then through the signal server.

use super::clipboard::spawn_clipboard_watch;
use super::lan::lan_peer_addr;
use super::session::{ActiveRemoteSession, LiveP2pGuiSession, p2p_link_info, spawn_p2p_keepalive};
use super::video_order::VideoSeqTracker;
use super::{
    ClipboardSync, Controller, SessionMonitorEntry, cleanup_session_resources, now_epoch_ms,
};
use crate::bulk_link::{BulkLink, relay_screen_kbps};
use crate::{AuditKind, EncryptedSessionPipeline};
use omnidesk_input::KeyboardMode;
use omnidesk_media::{
    OpusAudioDecoder, SystemAudioPlayer, UnifiedVideoDecoder, VideoQosController,
};
use omnidesk_net::{
    BulkUdpLane, BulkUdpRouteKind, ConsoleNetClient, EncryptedUdpPeerSession, P2pTransportPath,
    SessionLinkSummary as SessionLinkInfo, authenticate_client_session,
    load_or_generate_device_identity, local_ip_facing_peer, plan_dual_plane_routes,
    resolve_peer_bulk_addr,
};
use omnidesk_proto::{ChromaSubsampling, CodecFormat, SessionMessage};
use omnidesk_rdp::PortForwardMux;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use uuid::Uuid;

pub(super) fn parse_nine_digit_device_id(host: &str) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || c.is_ascii_whitespace())
    {
        return None;
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    (digits.len() == 9).then_some(digits)
}

/// Opens a session to a 9-digit device ID and returns its session ID. Without an access code the
/// account in `access_token` and `group_hash_hex` must give access.
#[allow(clippy::too_many_arguments)]
pub async fn open_remote_session(
    state: &Arc<Controller>,
    target_id: &str,
    access_code: Option<String>,
    console_url: Option<String>,
    access_token: Option<String>,
    group_hash_hex: Option<String>,
    connection_mode: Option<omnidesk_proto::ConnectionMode>,
    preferred_node_id: Option<String>,
) -> Result<String, String> {
    let trimmed = target_id.trim();
    let session_id = Uuid::new_v4().to_string();

    if trimmed.eq_ignore_ascii_case("demo") || trimmed.eq_ignore_ascii_case("loopback") {
        let pipeline = EncryptedSessionPipeline::establish_loopback(640, 360)?;
        state.sessions.lock().insert(
            session_id.clone(),
            Arc::new(tokio::sync::Mutex::new(ActiveRemoteSession::Loopback(
                Box::new(pipeline),
            ))),
        );
        state.session_meta.lock().insert(
            session_id.clone(),
            SessionMonitorEntry {
                session_id: session_id.clone(),
                peer_device_id: "loopback".to_owned(),
                transport_path: "Local Loopback (E2EE)".to_owned(),
                width: 640,
                height: 360,
                rtt_ms: 1.0,
                connected_at_ms: now_epoch_ms(),
                privacy_active: false,
                link: Some(SessionLinkInfo {
                    kind: "loopback".to_owned(),
                    transport: "E2EE".to_owned(),
                    endpoint: None,
                }),
                link_via: None,
                incoming: false,
            },
        );
        return Ok(session_id);
    }

    let Some(clean_target) = parse_nine_digit_device_id(trimmed) else {
        return Err("请输入有效的 9 位设备识别码（例如 176878045）".to_owned());
    };

    let code_opt = access_code
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let effective_console = console_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| state.frontend.network().console_url.clone());

    let data_dir = state.data_dir.clone();
    let (sk, _, _) = load_or_generate_device_identity(&data_dir)?;

    // LAN first: a target found by LAN discovery is reached straight over the LAN, with no
    // signal server involved (works offline). Anything short of an explicit auth answer falls
    // through to the normal signalled path.
    let lan_mode = connection_mode.unwrap_or(state.frontend.network().connection_mode);
    let lan_group_hash = access_token
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .and_then(|_| parse_group_hash_hex(group_hash_hex.as_deref()));
    let lan_attempt = if lan_mode != omnidesk_proto::ConnectionMode::ForceRelay
        && (code_opt.is_some() || lan_group_hash.is_some())
    {
        try_lan_session(
            state,
            &clean_target,
            &sk,
            code_opt.as_deref(),
            lan_group_hash,
        )
        .await?
    } else {
        None
    };
    let (mut p2p, displays) = 'connect: {
        if let Some(lan) = lan_attempt {
            if let Some(tok) = access_token.clone().filter(|t| !t.trim().is_empty()) {
                let console = effective_console.clone();
                let target = clean_target.clone();
                tokio::spawn(async move {
                    if let Ok(c) = ConsoleNetClient::new(&console) {
                        let _ = c
                            .report_session_event(
                                &tok,
                                &target,
                                "session.connected",
                                Some("quic_direct_udp"),
                                "Desktop controller connected directly over the LAN",
                            )
                            .await;
                    }
                });
            }
            break 'connect lan;
        }
        let client = ConsoleNetClient::new(&effective_console)?;
        let root_vk = client.fetch_or_pin_root_vk(&data_dir).await;
        let cache_path = data_dir.join("netmap.cache.bin");
        let audit_token = access_token.clone().filter(|t| !t.trim().is_empty());

        let active_token = access_token.clone().filter(|t| !t.trim().is_empty());
        let (netmap, group_hash) = if let Some(tok) = access_token.filter(|t| !t.trim().is_empty())
        {
            let nm = match client.fetch_account_netmap(&tok).await {
                Ok(nm) => nm,
                Err(_) => match client.fetch_public_netmap().await {
                    Ok(nm) => nm,
                    Err(err) => ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref())
                        .ok_or(err)?,
                },
            };
            (nm, parse_group_hash_hex(group_hash_hex.as_deref()))
        } else if let (Ok(u), Ok(p)) = (
            std::env::var("OMNIDESK_USERNAME"),
            std::env::var("OMNIDESK_PASSWORD"),
        ) {
            let auth = client.login(&u, &p, "OmniDesk-Desktop").await?;
            let nm = client.fetch_account_netmap(&auth.access_token).await?;
            (nm, auth.group_hash)
        } else {
            let nm = match client.fetch_public_netmap().await {
                Ok(nm) => nm,
                Err(err) => ConsoleNetClient::load_cached_netmap(&cache_path, root_vk.as_ref())
                    .ok_or(err)?,
            };
            (nm, None)
        };

        // If neither access code nor account session is available, prompt immediately before punching.
        if code_opt.is_none() && group_hash.is_none() {
            return Err("AUTH_REQUIRED:请输入对方设备的验证码或访问密码".to_owned());
        }

        let mut sched = state.scheduler.lock().clone();
        let (primary_node, backup_node, probes) = ConsoleNetClient::probe_and_select_nodes(
            &netmap,
            root_vk.as_ref(),
            Some(&cache_path),
            &mut sched,
        )
        .await?;
        *state.scheduler.lock() = sched;
        let candidate_nodes = ConsoleNetClient::rank_candidate_nodes(
            &netmap,
            &primary_node,
            backup_node.as_ref(),
            &probes,
            preferred_node_id.as_deref(),
        );
        let (preferred_mode, mut net_options) = {
            let net = &state.frontend.network();
            (
                connection_mode.unwrap_or(net.connection_mode),
                omnidesk_net::P2pNetworkOptions {
                    enable_ipv6: net.enable_ipv6,
                    enable_upnp: net.enable_upnp,
                    vip_relay_ticket: None,
                },
            )
        };
        if preferred_mode == omnidesk_proto::ConnectionMode::ForceRelay
            && let Some(ref tok) = active_token
            && let Ok(ticket) = client.request_vip_relay_ticket(tok).await
        {
            net_options.vip_relay_ticket = Some(ticket);
        }
        let (mut p2p, node) = match omnidesk_net::connect_to_remote_host_across_nodes_with_options(
            &candidate_nodes,
            &sk,
            &clean_target,
            group_hash,
            preferred_mode,
            net_options.clone(),
        )
        .await
        {
            Ok(v) => v,
            Err(err) if err.contains("PEER_OFFLINE") => {
                // Right after a previous session ends the host needs ~1-3s to re-register on its
                // signal nodes; retry once before reporting the target as offline.
                tracing::info!(
                    target = %clean_target,
                    "Target reported offline; retrying once after host re-registration window"
                );
                tokio::time::sleep(Duration::from_millis(3000)).await;
                omnidesk_net::connect_to_remote_host_across_nodes_with_options(
                    &candidate_nodes,
                    &sk,
                    &clean_target,
                    group_hash,
                    preferred_mode,
                    net_options,
                )
                .await?
            }
            Err(err) => return Err(err),
        };
        let is_retriable_auth_transport_err = |err: &str| -> bool {
            let is_explicit_auth = err.starts_with("AUTH_REQUIRED:")
                || err.starts_with("AUTH_REJECTED:")
                || err.starts_with("CONTROL_DISABLED:")
                || err.starts_with("AUTH_2FA_REQUIRED:");
            !is_explicit_auth
                && (err.contains("超时")
                    || err.contains("timed out")
                    || err.contains("connection lost")
                    || err.contains("QUIC")
                    || err.contains("closed")
                    || err.contains("reset"))
        };
        let displays = match authenticate_client_session(&mut p2p, code_opt.as_deref(), group_hash)
            .await
        {
            Ok(d) => d,
            Err(auth_err)
                if !p2p.is_ws_bridged()
                    && preferred_mode != omnidesk_proto::ConnectionMode::ForceDirect
                    && is_retriable_auth_transport_err(&auth_err) =>
            {
                tracing::warn!(
                    target = %clean_target,
                    node_id = %node.node_id,
                    error = %auth_err,
                    "UDP post-handshake authentication timed out; retrying over TCP WebSocket /ws/session relay"
                );
                // Tell the host to abort its pending auth wait immediately (older v0.2.0 hosts
                // honor SessionClose too) so it re-registers before our TCP retry arrives.
                let _ = p2p.send_message(&SessionMessage::SessionClose).await;
                let _ = p2p.send_message(&SessionMessage::SessionClose).await;
                drop(p2p);
                tokio::time::sleep(Duration::from_millis(800)).await;
                p2p = omnidesk_net::connect_to_remote_host_via_tcp_ws(
                    &node,
                    &sk,
                    &clean_target,
                    group_hash,
                )
                .await?;
                authenticate_client_session(&mut p2p, code_opt.as_deref(), group_hash).await?
            }
            Err(auth_err) => return Err(auth_err),
        };
        if let Some(tok) = audit_token {
            let transport_str = match (&p2p.path, p2p.is_ws_bridged(), p2p.is_quic()) {
                (P2pTransportPath::DirectUdp(_), _, true) => "quic_direct_udp",
                (P2pTransportPath::DirectUdp(_), _, false) => "direct_udp",
                (P2pTransportPath::BlindRelay { .. }, true, true) => "quic_tcp_ws_relay",
                (P2pTransportPath::BlindRelay { .. }, true, false) => "tcp_ws_relay",
                (P2pTransportPath::BlindRelay { .. }, false, true) => "quic_blind_relay",
                (P2pTransportPath::BlindRelay { .. }, false, false) => "blind_relay",
            };
            let _ = client
                .report_session_event(
                    &tok,
                    &clean_target,
                    "session.connected",
                    Some(transport_str),
                    &format!("Desktop controller connected via {}", node.node_id),
                )
                .await;
        }
        (p2p, displays)
    };
    let (init_w, init_h) = displays
        .first()
        .map_or((1280, 720), |d| (d.width.max(320), d.height.max(200)));
    let path_prefix = if p2p.is_quic() { "QUIC " } else { "" };
    let path_desc = if p2p.is_ws_bridged() {
        format!("{path_prefix}{:?} (TCP-WS)", p2p.path)
    } else {
        format!("{path_prefix}{:?}", p2p.path)
    };
    let handshake_rtt = p2p.quic_rtt_ms().unwrap_or(p2p.handshake_rtt_ms as f64);
    let initial_link = p2p_link_info(&p2p);

    // Native QUIC sessions multiplex Bulk-Plane transfers natively over independent QUIC Bi-Streams.
    // Only negotiate legacy auxiliary Bulk-UDP sockets for non-QUIC (v0.2.3) peers on DirectUdp!
    let can_use_raw_bulk_udp = !p2p.is_quic() && matches!(p2p.path, P2pTransportPath::DirectUdp(_));
    let mut bulk_lane = None;
    if can_use_raw_bulk_udp && let Some((bulk_token, bulk_cipher)) = p2p.take_bulk_cipher() {
        let (direct_peer, direct_opt, relay_opt, peer_hint) = match p2p.path {
            P2pTransportPath::DirectUdp(addr) => (Some(addr), Some((addr, 0.0)), None, addr),
            P2pTransportPath::BlindRelay {
                relay_addr,
                session_tag,
                ..
            } => (None, None, Some((relay_addr, session_tag)), relay_addr),
        };
        if let Ok(lane) = BulkUdpLane::bind_for_peer(peer_hint, bulk_token, bulk_cipher, None).await
        {
            let client_bulk_addr = lane.local_addr().ok().map(|la| {
                if let Some(peer) = direct_peer
                    && let Some(my_ip) = local_ip_facing_peer(peer)
                {
                    std::net::SocketAddr::new(my_ip, la.port())
                } else {
                    la
                }
            });
            let _ = p2p
                .send_message(&SessionMessage::BulkPlaneBind {
                    bulk_token,
                    client_bulk_addr,
                })
                .await;
            let bind_deadline = Instant::now() + Duration::from_millis(750);
            let mut ready_host_addr = None;
            while Instant::now() < bind_deadline {
                let rem = bind_deadline.saturating_duration_since(Instant::now());
                match p2p.recv_message(rem).await {
                    Ok(SessionMessage::BulkPlaneReady {
                        bulk_token: ready_tok,
                        host_bulk_addr,
                    }) if ready_tok == bulk_token => {
                        ready_host_addr = Some(host_bulk_addr);
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
            if let Some(raw_host_bulk) = ready_host_addr {
                let host_bulk_addr = resolve_peer_bulk_addr(direct_peer, raw_host_bulk);
                let target_bulk_addr = if let Some(routes) = plan_dual_plane_routes(
                    direct_opt,
                    relay_opt,
                    None,
                    Some(host_bulk_addr),
                    bulk_token,
                ) {
                    match routes.bulk_udp_plane {
                        BulkUdpRouteKind::DedicatedBulkUdpSocket(a)
                        | BulkUdpRouteKind::OpportunisticDirectUdp(a) => a,
                        BulkUdpRouteKind::PeerRelayBulkUdp { .. } => host_bulk_addr,
                    }
                } else {
                    host_bulk_addr
                };
                lane.set_peer_addr(target_bulk_addr);
                // Punch/verify bidirectional NAT & stateful Windows Firewall pinholes on `BulkUdpLane`
                let mut lane_verified = false;
                for _ in 0..2 {
                    let _ = lane
                        .send_message(&SessionMessage::BulkPlaneBind {
                            bulk_token,
                            client_bulk_addr: None,
                        })
                        .await;
                    if let Ok(SessionMessage::BulkPlaneReady {
                        bulk_token: rtok, ..
                    }) = lane.recv_message(Duration::from_millis(140)).await
                        && rtok == bulk_token
                    {
                        lane_verified = true;
                        break;
                    }
                }
                while let Ok(SessionMessage::BulkPlaneReady { .. }) =
                    lane.recv_message(Duration::from_millis(8)).await
                {}
                if lane_verified {
                    bulk_lane = Some(Arc::new(lane));
                }
            }
        }
    }

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    // LAN keeps the resolution-based bitrate; relayed / public paths start at 1.5 Mbps so the
    // first keyframe is ~3x smaller (fewer UDP chunks to lose) and are capped below link limits.
    let is_lan = p2p.is_lan_path();
    let is_relay = matches!(p2p.path, P2pTransportPath::BlindRelay { .. });
    // 60 fps is the "Balanced" preset the toolbar shows by default. Allowing up to 144 spread
    // the same bitrate over more than twice as many frames, so each moving frame was blurrier.
    let mut qos = VideoQosController::new(init_w, init_h, 60).with_path_profile(is_lan, is_relay);
    qos.set_path_cap_kbps(relay_screen_kbps(&p2p.path));
    let initial_bitrate_kbps = qos.current_bitrate_kbps();
    state
        .session_cmd_tx
        .lock()
        .insert(session_id.clone(), cmd_tx);
    state
        .session_kb_modes
        .lock()
        .insert(session_id.clone(), KeyboardMode::Auto);
    let clipboard = Arc::new(ClipboardSync::default());
    state
        .clipboard_syncs
        .lock()
        .insert(session_id.clone(), Arc::clone(&clipboard));
    let bulk_link = Arc::new(BulkLink::new(
        p2p.quic_peer(),
        &p2p.path,
        initial_bitrate_kbps,
        Arc::clone(&state.transfer_speed),
    ));
    {
        let mut links = state.bulk_links.lock();
        links.retain(|_, link| link.strong_count() > 0);
        links.insert(session_id.clone(), Arc::downgrade(&bulk_link));
    }
    state.sessions.lock().insert(
        session_id.clone(),
        Arc::new(tokio::sync::Mutex::new(ActiveRemoteSession::P2p(Box::new(
            LiveP2pGuiSession {
                session: p2p,
                decoder: None,
                video_decoder: UnifiedVideoDecoder::new(),
                audio_decoder: OpusAudioDecoder::new().ok(),
                audio_player: SystemAudioPlayer::start().ok(),
                audio_muted: false,
                qos,
                displays,
                active_display_id: 0,
                width: init_w,
                height: init_h,
                seq: 0,
                seq_tracker: VideoSeqTracker::default(),
                force_keyframe: true,
                inflight_frame_requests: 0,
                request_sent_at: std::collections::VecDeque::new(),
                last_target_fps: 30,
                last_queuing_delay_ms: 0.0,
                last_sent_bitrate_kbps: initial_bitrate_kbps,
                last_bitrate_push_at: Instant::now(),
                consecutive_frame_timeouts: 0,
                consecutive_decode_errors: 0,
                awaiting_keyframe: false,
                codec_fallback_stage: 0,
                keyframe_requested_at: None,
                net_rtt_ms: handshake_rtt,
                last_probe_at: None,
                last_frame_at: Instant::now(),
                negotiated_codec: CodecFormat::H264,
                requested_codec: CodecFormat::H264,
                stale_codec_frames: 0,
                requested_codec_confirmed: true,
                host_hw_encoders: None,
                codec_user_chosen: false,
                remote_closed: false,
                end_reason: None,
                last_rx_at: Instant::now(),
                chroma: ChromaSubsampling::Yuv420,
                keyboard_mode: KeyboardMode::Auto,
                mux: Arc::new(PortForwardMux::new()),
                cmd_rx,
                tunnel_inbound: HashMap::new(),
                tunnel_open_acks: HashMap::new(),
                pty_buffers: HashMap::new(),
                bulk_lane,
                bulk_link,
                cursor_shapes: HashMap::new(),
                cursor_state: None,
                remote_privacy_active: None,
                last_target_bitrate_kbps: initial_bitrate_kbps,
                windows_sessions: Vec::new(),
                windows_session_id: 0,
                windows_session_ok: true,
                windows_session_detail: None,
                clipboard: Arc::clone(&clipboard),
                recorder: None,
            },
        )))),
    );
    state.session_meta.lock().insert(
        session_id.clone(),
        SessionMonitorEntry {
            session_id: session_id.clone(),
            peer_device_id: clean_target.clone(),
            transport_path: path_desc.clone(),
            width: init_w,
            height: init_h,
            rtt_ms: handshake_rtt,
            connected_at_ms: now_epoch_ms(),
            privacy_active: false,
            link: Some(initial_link),
            link_via: None,
            incoming: false,
        },
    );
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &clean_target,
        format!("Established real E2EE P2P session ({session_id}) via {path_desc}"),
    );
    spawn_p2p_keepalive(Arc::clone(state), session_id.clone());
    spawn_clipboard_watch(Arc::clone(state), session_id.clone(), clipboard);
    Ok(session_id)
}

/// Parses the 64-hex-digit account group hash.
fn parse_group_hash_hex(hex: Option<&str>) -> Option<[u8; 32]> {
    let h = hex?.trim();
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(h.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Errors that are the host's answer to the credentials; retrying elsewhere cannot help.
fn is_explicit_auth_error(err: &str) -> bool {
    [
        "AUTH_REQUIRED:",
        "AUTH_REJECTED:",
        "CONTROL_DISABLED:",
        "AUTH_2FA_REQUIRED:",
    ]
    .iter()
    .any(|p| err.contains(p))
}

/// Connects and authenticates over the LAN when `target` is a discovered LAN peer.
/// `Ok(None)` means "not on the LAN or not reachable there": use the signalled path.
async fn try_lan_session(
    state: &Arc<Controller>,
    target: &str,
    sk: &ed25519_dalek::SigningKey,
    code: Option<&str>,
    group_hash: Option<[u8; 32]>,
) -> Result<
    Option<(
        EncryptedUdpPeerSession,
        Vec<omnidesk_proto::DisplayInfoWire>,
    )>,
    String,
> {
    let Some(addr) = lan_peer_addr(state, target).await else {
        return Ok(None);
    };
    let mut p2p = match omnidesk_net::connect_lan_direct(
        addr,
        sk,
        target,
        Duration::from_millis(1200),
    )
    .await
    {
        Ok(p2p) => p2p,
        Err(err) => {
            tracing::info!(target = %target, lan_addr = %addr, error = %err, "LAN direct connect failed; using the server");
            return Ok(None);
        }
    };
    match authenticate_client_session(&mut p2p, code, group_hash).await {
        Ok(displays) => {
            tracing::info!(target = %target, lan_addr = %addr, "Connected directly over the LAN");
            Ok(Some((p2p, displays)))
        }
        Err(err) if is_explicit_auth_error(&err) => Err(err),
        Err(err) => {
            tracing::warn!(target = %target, error = %err, "LAN session authentication failed; using the server");
            let _ = p2p.send_message(&SessionMessage::SessionClose).await;
            Ok(None)
        }
    }
}

pub fn close_remote_session(state: &Arc<Controller>, session_id: String) {
    cleanup_session_resources(state, &session_id);
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionEnded,
        &session_id,
        "Closed E2EE remote session and restored display state",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_nine_digit_device_id_distinguishes_ids_from_ipv4() {
        assert_eq!(
            parse_nine_digit_device_id("254 302 511").as_deref(),
            Some("254302511")
        );
        assert_eq!(
            parse_nine_digit_device_id("715779457").as_deref(),
            Some("715779457")
        );
        assert_eq!(parse_nine_digit_device_id("192.168.1.10"), None);
        assert_eq!(parse_nine_digit_device_id("10.0.10.120"), None);
        assert_eq!(parse_nine_digit_device_id("rdp.example.com"), None);
    }
}
