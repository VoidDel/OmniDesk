//! Async UDP signaling client: STUN RTT probing, PoP-authenticated `RegisterPeer`,
//! signed `ConnectIntent` candidate resolution, and `PeerRelay` slot allocation.

use ed25519_dalek::SigningKey;
use omnidesk_crypto::{derive_device_id, sign_connect_intent, sign_register_pop};
use omnidesk_proto::{
    ConnectionMode, HostCertificateWire, NatProfile, NodeTelemetry, SignalEnvelope,
    SignedPeerRelayGrant, decode_frame, encode_frame,
};
use rand::RngCore;
use rand::rngs::OsRng;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct StunProbeResult {
    pub server_addr: SocketAddr,
    pub observed_addr: SocketAddr,
    pub rtt_ms: f64,
    pub telemetry: NodeTelemetry,
}

#[derive(Debug, Clone)]
pub struct RegistrationResult {
    pub observed_addr: SocketAddr,
    pub host_cert: HostCertificateWire,
    pub netmap_revision: u64,
}

#[derive(Debug, Clone)]
pub struct PeerCandidateResolution {
    pub session_id: Uuid,
    pub target_device_id: String,
    pub host_profile: NatProfile,
    pub host_cert: HostCertificateWire,
}

#[derive(Debug, Clone)]
pub struct RelayAllocation {
    pub session_id: Uuid,
    pub relay_addr: SocketAddr,
    pub session_tag: [u8; 16],
    pub grant: SignedPeerRelayGrant,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(0))
        .unwrap_or(0)
}

async fn bind_for(target: SocketAddr) -> Result<UdpSocket, String> {
    let bind_addr: SocketAddr = if target.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    UdpSocket::bind(bind_addr).await.map_err(|e| e.to_string())
}

/// Sends a real `StunEchoRequest` to `server_addr`, measuring round-trip latency and external mapped address.
pub async fn probe_stun_node(
    server_addr: SocketAddr,
    timeout: Duration,
) -> Result<StunProbeResult, String> {
    let sock = bind_for(server_addr).await?;
    let mut tx_id = [0u8; 12];
    OsRng.fill_bytes(&mut tx_id);
    let req = SignalEnvelope::StunEchoRequest {
        tx_id,
        sent_at_us: now_us(),
    };
    let wire = encode_frame(&req).map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    sock.send_to(&wire, server_addr)
        .await
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "STUN probe timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let (env, _): (SignalEnvelope, usize) = decode_frame(&buf[..n]).map_err(|e| e.to_string())?;
    match env {
        SignalEnvelope::StunEchoResponse {
            tx_id: rx_id,
            observed_addr,
            telemetry,
            ..
        } if rx_id == tx_id => Ok(StunProbeResult {
            server_addr,
            observed_addr,
            rtt_ms,
            telemetry,
        }),
        SignalEnvelope::Error { code, message } => Err(format!("{code}: {message}")),
        _ => Err("unexpected STUN response".to_owned()),
    }
}

/// Registers this host with `omnidesk-server` using an Ed25519 proof-of-possession signature.
pub async fn register_peer_authenticated(
    server_addr: SocketAddr,
    identity_sk: &SigningKey,
    nat_profile: NatProfile,
    peer_relay_assist: bool,
    max_relay_kbps: u32,
    group_hash: Option<[u8; 32]>,
    timeout: Duration,
) -> Result<RegistrationResult, String> {
    let sock = bind_for(server_addr).await?;
    let identity_pubkey = identity_sk.verifying_key().to_bytes();
    let device_id = derive_device_id(&identity_pubkey);
    let issued_at_unix = now_unix();
    let pop_signature = sign_register_pop(identity_sk, &device_id, issued_at_unix);

    let req = SignalEnvelope::RegisterPeer {
        device_id,
        identity_pubkey,
        issued_at_unix,
        pop_signature,
        nat_profile,
        peer_relay_assist,
        max_relay_kbps,
        group_hash,
    };
    let wire = encode_frame(&req).map_err(|e| e.to_string())?;
    sock.send_to(&wire, server_addr)
        .await
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "signaling registration timed out".to_owned())?
        .map_err(|e| e.to_string())?;

    let (env, _): (SignalEnvelope, usize) = decode_frame(&buf[..n]).map_err(|e| e.to_string())?;
    match env {
        SignalEnvelope::RegisterAck {
            observed_addr,
            host_cert,
            netmap_revision,
        } => Ok(RegistrationResult {
            observed_addr,
            host_cert,
            netmap_revision,
        }),
        SignalEnvelope::Error { code, message } => Err(format!("{code}: {message}")),
        _ => Err("unexpected RegisterAck envelope".to_owned()),
    }
}

/// Resolves a remote 9-digit `target_device_id`'s network candidates and host certificate via `omnidesk-server`.
pub async fn resolve_peer_candidates(
    server_addr: SocketAddr,
    client_sk: &SigningKey,
    target_device_id: &str,
    mode: ConnectionMode,
    controller_profile: NatProfile,
    group_hash: Option<[u8; 32]>,
    timeout: Duration,
) -> Result<PeerCandidateResolution, String> {
    let sock = bind_for(server_addr).await?;
    let from_pubkey = client_sk.verifying_key().to_bytes();
    let from_device_id = derive_device_id(&from_pubkey);
    let session_id = Uuid::new_v4();
    let intent_signature =
        sign_connect_intent(client_sk, session_id, &from_device_id, target_device_id);

    let req = SignalEnvelope::ConnectIntent {
        session_id,
        from_device_id,
        from_pubkey,
        intent_signature,
        target_device_id: target_device_id.to_owned(),
        mode,
        controller_profile,
        group_hash,
    };
    let wire = encode_frame(&req).map_err(|e| e.to_string())?;
    sock.send_to(&wire, server_addr)
        .await
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; 8192];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "peer lookup timed out".to_owned())?
        .map_err(|e| e.to_string())?;

    let (env, _): (SignalEnvelope, usize) = decode_frame(&buf[..n]).map_err(|e| e.to_string())?;
    match env {
        SignalEnvelope::HostCandidatesAck {
            session_id,
            target_device_id,
            host_profile,
            host_cert,
        } => Ok(PeerCandidateResolution {
            session_id,
            target_device_id,
            host_profile,
            host_cert,
        }),
        SignalEnvelope::Error { code, message } => Err(format!("{code}: {message}")),
        _ => Err("unexpected ConnectIntent response".to_owned()),
    }
}

/// Requests a blind UDP relay slot from `omnidesk-server`.
pub async fn request_relay_slot(
    server_addr: SocketAddr,
    requester_device_id: &str,
    target_device_id: &str,
    group_hash: Option<[u8; 32]>,
    timeout: Duration,
) -> Result<RelayAllocation, String> {
    let sock = bind_for(server_addr).await?;
    let session_id = Uuid::new_v4();
    let req = SignalEnvelope::PeerRelayRequest {
        session_id,
        requester_device_id: requester_device_id.to_owned(),
        target_device_id: target_device_id.to_owned(),
        group_hash,
    };
    let wire = encode_frame(&req).map_err(|e| e.to_string())?;
    sock.send_to(&wire, server_addr)
        .await
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "relay request timed out".to_owned())?
        .map_err(|e| e.to_string())?;

    let (env, _): (SignalEnvelope, usize) = decode_frame(&buf[..n]).map_err(|e| e.to_string())?;
    match env {
        SignalEnvelope::PeerRelayReady {
            session_id,
            relay_addr,
            session_tag,
            grant,
        } => Ok(RelayAllocation {
            session_id,
            relay_addr,
            session_tag,
            grant,
        }),
        SignalEnvelope::Error { code, message } => Err(format!("{code}: {message}")),
        _ => Err("unexpected PeerRelayRequest response".to_owned()),
    }
}
