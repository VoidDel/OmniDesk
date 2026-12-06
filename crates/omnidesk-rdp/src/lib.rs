//! Dual-mode RDP connector (`ironrdp`) and multiplexed P2P port-forwarding tunnel (`PortForwardMux`).

pub mod client;
pub mod mux;

use serde::{Deserialize, Serialize};

/// Maximum concurrent multiplexed channels per P2P port-forwarding tunnel.
pub const MAX_MUX_CHANNELS: usize = 256;

pub use client::{
    IronRdpClientSession, IronRdpConnectOptions, RdpClientError, RdpDirtyRect, RdpFrameOutcome,
    build_connector_config, encode_initial_x224_connection_request,
    extract_subject_public_key_from_der_cert,
};
pub use mux::{INITIAL_CHANNEL_CREDITS, MuxError, MuxFrame, PortForwardMux};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RdpTransportMode {
    /// Direct TCP/UDP LAN connection to `:3389`.
    DirectLan { host: String, port: u16 },
    /// Tunneled through OmniDesk's E2EE P2P `PortForwardMux` without exposing `:3389` to WAN.
    P2pTunnel {
        peer_device_id: String,
        remote_port: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpSessionProfile {
    pub title: String,
    pub username: String,
    pub domain: Option<String>,
    pub transport: RdpTransportMode,
    pub dynamic_resolution: bool,
    pub clipboard_redirect: bool,
    pub audio_redirect: bool,
}

/// Generates a standards-compliant `.rdp` profile pointing at a direct host or local P2P tunnel port.
pub fn generate_rdp_launch_config(
    profile: &RdpSessionProfile,
    bound_local_port: Option<u16>,
) -> String {
    let address = match (&profile.transport, bound_local_port) {
        (RdpTransportMode::DirectLan { host, port }, _) => format!("{host}:{port}"),
        (RdpTransportMode::P2pTunnel { .. }, Some(local_port)) => {
            format!("127.0.0.1:{local_port}")
        }
        (RdpTransportMode::P2pTunnel { remote_port, .. }, None) => {
            format!("127.0.0.1:{remote_port}")
        }
    };
    let clip = if profile.clipboard_redirect { 1 } else { 0 };
    let dyn_res = if profile.dynamic_resolution { 1 } else { 0 };
    let audio = if profile.audio_redirect { 0 } else { 2 };

    let mut out = format!(
        "full address:s:{address}\n\
username:s:{}\n\
redirectclipboard:i:{clip}\n\
dynamic resolution:i:{dyn_res}\n\
audiomode:i:{audio}\n\
authentication level:i:2\n",
        profile.username
    );
    if let Some(domain) = &profile.domain
        && !domain.is_empty()
    {
        out.push_str(&format!("domain:s:{domain}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mux_channels_capacity() {
        assert_eq!(MAX_MUX_CHANNELS, 256);
    }

    #[test]
    fn generates_tunneled_rdp_launch_config() {
        let cfg = generate_rdp_launch_config(
            &RdpSessionProfile {
                title: "Corp Workstation".to_owned(),
                username: "Administrator".to_owned(),
                domain: Some("CORP".to_owned()),
                transport: RdpTransportMode::P2pTunnel {
                    peer_device_id: "829401552".to_owned(),
                    remote_port: 3389,
                },
                dynamic_resolution: true,
                clipboard_redirect: true,
                audio_redirect: true,
            },
            Some(53389),
        );
        assert!(cfg.contains("full address:s:127.0.0.1:53389"));
        assert!(cfg.contains("domain:s:CORP"));
    }
}
