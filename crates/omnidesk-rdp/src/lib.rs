//! Dual-mode RDP connector and multiplexed P2P port-forwarding tunnel.

/// Maximum concurrent multiplexed channels per P2P port-forwarding tunnel.
pub const MAX_MUX_CHANNELS: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mux_channels_capacity() {
        assert_eq!(MAX_MUX_CHANNELS, 256);
    }
}
