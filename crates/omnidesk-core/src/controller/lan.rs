//! Devices found on the local network, and Wake-on-LAN.

use super::{Controller, now_epoch_ms};
use crate::{AuditKind, lan_interfaces, parse_mac_address, send_wol_magic_packet};
use omnidesk_net::{
    DaemonIpcRequest, DaemonIpcResponse, DaemonLanPeer, DaemonLanStatus, send_daemon_ipc_request,
};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// LAN discovery result for the Discovery page.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanPeersSnapshot {
    peers: Vec<DaemonLanPeer>,
    /// `None` when the host runtime is not reachable (still starting, or an older service).
    discovery: Option<DaemonLanStatus>,
    error: Option<String>,
}

/// Discovery runs inside the host runtime (embedded in this app or the standalone service),
/// which owns the beacon port; the GUI reads its peer list over local IPC.
async fn fetch_lan_peers(
    probe: bool,
) -> Result<(Vec<DaemonLanPeer>, Option<DaemonLanStatus>), String> {
    let req = DaemonIpcRequest::ListLanPeers { probe };
    match tokio::time::timeout(Duration::from_millis(1500), send_daemon_ipc_request(&req)).await {
        Err(_) => Err("host runtime did not answer".to_owned()),
        Ok(Err(err)) => Err(err),
        Ok(Ok(DaemonIpcResponse::LanPeers { peers, discovery })) => Ok((peers, discovery)),
        Ok(Ok(DaemonIpcResponse::Error { message })) => Err(message),
        Ok(Ok(_)) => Err("unexpected host runtime response".to_owned()),
    }
}

pub async fn list_lan_peers(
    state: &Arc<Controller>,
    probe: Option<bool>,
) -> Result<LanPeersSnapshot, String> {
    Ok(match fetch_lan_peers(probe.unwrap_or(false)).await {
        Ok((peers, discovery)) => {
            *state.lan_peers.write() = peers.clone();
            LanPeersSnapshot {
                peers,
                discovery,
                error: None,
            }
        }
        Err(err) => LanPeersSnapshot {
            peers: state.lan_peers.read().clone(),
            discovery: None,
            error: Some(err),
        },
    })
}

/// LAN-direct address of `device_id` when it was discovered on this LAN.
pub(super) async fn lan_peer_addr(state: &Arc<Controller>, device_id: &str) -> Option<SocketAddr> {
    let peers = match fetch_lan_peers(false).await {
        Ok((peers, _)) => {
            *state.lan_peers.write() = peers.clone();
            peers
        }
        Err(_) => state.lan_peers.read().clone(),
    };
    peers
        .iter()
        .find(|p| p.device_id.replace(' ', "") == device_id)
        .and_then(|p| p.addr.parse().ok())
}

pub async fn send_wake_on_lan(
    state: &Arc<Controller>,
    mac_address: String,
    broadcast_addr: String,
) -> Result<usize, String> {
    let mac = parse_mac_address(&mac_address).map_err(|e| e.to_string())?;
    let addr: SocketAddr = broadcast_addr
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let sent = send_wol_magic_packet(mac, addr)
        .await
        .map_err(|e| e.to_string())?;
    // `255.255.255.255` leaves on one adapter only; repeat on every local subnet so the packet
    // reaches the sleeping machine's LAN on multi-adapter PCs (VPN, Hyper-V, WSL, Docker).
    let mut targets = vec![addr.to_string()];
    if addr.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
        for iface in lan_interfaces() {
            let directed = SocketAddr::from((iface.broadcast, addr.port()));
            if send_wol_magic_packet(mac, directed).await.is_ok() {
                targets.push(directed.to_string());
            }
        }
    }
    state.audit.record(
        now_epoch_ms(),
        AuditKind::WakeOnLanSent,
        &mac_address,
        format!("Sent 102-byte WoL magic packet to {}", targets.join(", ")),
    );
    Ok(sent)
}
