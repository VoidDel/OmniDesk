//! Credit-based multiplexed P2P TCP port-forwarding tunnel (`PortForwardMux`) for RDP & internal services.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, Ordering};
use thiserror::Error;

use crate::MAX_MUX_CHANNELS;

pub const INITIAL_CHANNEL_CREDITS: u32 = 262_144;

#[derive(Debug, Error)]
pub enum MuxError {
    #[error("maximum concurrent mux channels ({MAX_MUX_CHANNELS}) reached")]
    ChannelLimitReached,
    #[error("mux channel {0} does not exist")]
    ChannelNotFound(u32),
    #[error(
        "insufficient flow-control credits on channel {channel_id}: requested {requested}, available {available}"
    )]
    InsufficientCredits {
        channel_id: u32,
        requested: u32,
        available: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxFrame {
    Open {
        channel_id: u32,
        target_host: String,
        target_port: u16,
        initial_credits: u32,
    },
    OpenAck {
        channel_id: u32,
        accepted: bool,
    },
    Data {
        channel_id: u32,
        payload: Vec<u8>,
    },
    WindowUpdate {
        channel_id: u32,
        delta_credits: u32,
    },
    Close {
        channel_id: u32,
    },
}

#[derive(Debug, Clone)]
struct ChannelState {
    target_host: String,
    target_port: u16,
    tx_credits: u32,
    rx_consumed_unacked: u32,
}

/// Multiplexes up to 256 independent TCP streams (e.g., RDP `:3389`, SSH `:22`, internal HTTP)
/// over an E2EE P2P session with per-channel credit flow control to eliminate head-of-line stalls.
pub struct PortForwardMux {
    next_id: AtomicU32,
    channels: DashMap<u32, ChannelState>,
}

impl Default for PortForwardMux {
    fn default() -> Self {
        Self::new()
    }
}

impl PortForwardMux {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU32::new(1),
            channels: DashMap::new(),
        }
    }

    pub fn active_count(&self) -> usize {
        self.channels.len()
    }

    pub fn open_channel(
        &self,
        target_host: impl Into<String>,
        target_port: u16,
    ) -> Result<(u32, MuxFrame), MuxError> {
        if self.channels.len() >= MAX_MUX_CHANNELS {
            return Err(MuxError::ChannelLimitReached);
        }
        let cid = self.next_id.fetch_add(1, Ordering::Relaxed);
        let host = target_host.into();
        self.channels.insert(
            cid,
            ChannelState {
                target_host: host.clone(),
                target_port,
                tx_credits: INITIAL_CHANNEL_CREDITS,
                rx_consumed_unacked: 0,
            },
        );
        Ok((
            cid,
            MuxFrame::Open {
                channel_id: cid,
                target_host: host,
                target_port,
                initial_credits: INITIAL_CHANNEL_CREDITS,
            },
        ))
    }

    pub fn accept_remote_open(&self, frame: &MuxFrame) -> Result<MuxFrame, MuxError> {
        let MuxFrame::Open {
            channel_id,
            target_host,
            target_port,
            initial_credits,
        } = frame
        else {
            return Err(MuxError::ChannelNotFound(0));
        };
        if self.channels.len() >= MAX_MUX_CHANNELS {
            return Ok(MuxFrame::OpenAck {
                channel_id: *channel_id,
                accepted: false,
            });
        }
        self.channels.insert(
            *channel_id,
            ChannelState {
                target_host: target_host.clone(),
                target_port: *target_port,
                tx_credits: *initial_credits,
                rx_consumed_unacked: 0,
            },
        );
        Ok(MuxFrame::OpenAck {
            channel_id: *channel_id,
            accepted: true,
        })
    }

    pub fn send_data(&self, channel_id: u32, payload: Vec<u8>) -> Result<MuxFrame, MuxError> {
        let needed = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let mut entry = self
            .channels
            .get_mut(&channel_id)
            .ok_or(MuxError::ChannelNotFound(channel_id))?;
        if entry.tx_credits < needed {
            return Err(MuxError::InsufficientCredits {
                channel_id,
                requested: needed,
                available: entry.tx_credits,
            });
        }
        entry.tx_credits -= needed;
        Ok(MuxFrame::Data {
            channel_id,
            payload,
        })
    }

    /// Records bytes drained by local TCP socket and emits a `WindowUpdate` once >= 64 KiB is freed.
    pub fn on_rx_drained(
        &self,
        channel_id: u32,
        bytes_drained: u32,
    ) -> Result<Option<MuxFrame>, MuxError> {
        let mut entry = self
            .channels
            .get_mut(&channel_id)
            .ok_or(MuxError::ChannelNotFound(channel_id))?;
        entry.rx_consumed_unacked = entry.rx_consumed_unacked.saturating_add(bytes_drained);
        if entry.rx_consumed_unacked >= 65_536 {
            let delta = entry.rx_consumed_unacked;
            entry.rx_consumed_unacked = 0;
            return Ok(Some(MuxFrame::WindowUpdate {
                channel_id,
                delta_credits: delta,
            }));
        }
        Ok(None)
    }

    pub fn apply_window_update(
        &self,
        channel_id: u32,
        delta_credits: u32,
    ) -> Result<u32, MuxError> {
        let mut entry = self
            .channels
            .get_mut(&channel_id)
            .ok_or(MuxError::ChannelNotFound(channel_id))?;
        entry.tx_credits = entry.tx_credits.saturating_add(delta_credits);
        Ok(entry.tx_credits)
    }

    pub fn close_channel(&self, channel_id: u32) -> Option<(String, u16)> {
        self.channels
            .remove(&channel_id)
            .map(|(_, st)| (st.target_host, st.target_port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mux_enforces_per_channel_credits_without_blocking_other_channels() {
        let mux = PortForwardMux::new();
        let (rdp_ch, _) = mux.open_channel("127.0.0.1", 3389).expect("open rdp");
        let (ssh_ch, _) = mux.open_channel("127.0.0.1", 22).expect("open ssh");

        // Exhaust rdp_ch credits completely.
        mux.send_data(rdp_ch, vec![0u8; INITIAL_CHANNEL_CREDITS as usize])
            .expect("exhaust rdp window");
        assert!(matches!(
            mux.send_data(rdp_ch, vec![1, 2, 3]),
            Err(MuxError::InsufficientCredits { .. })
        ));

        // Independent ssh_ch still transmits immediately with zero head-of-line blocking!
        mux.send_data(ssh_ch, b"ssh-keepalive".to_vec())
            .expect("ssh unaffected");

        // Applying a WindowUpdate unblocks rdp_ch.
        let win = mux
            .on_rx_drained(rdp_ch, 131_072)
            .expect("drain")
            .expect("window update emitted");
        if let MuxFrame::WindowUpdate {
            channel_id,
            delta_credits,
        } = win
        {
            mux.apply_window_update(channel_id, delta_credits)
                .expect("apply update");
        }
        mux.send_data(rdp_ch, vec![9u8; 4096])
            .expect("rdp unblocked");
    }
}
