//! UI-agnostic mobile and embedded FFI contracts for OmniDesk.

use omnidesk_proto::ConnectionMode;

/// External hardware video decoder sink reserved for mobile targets (MediaCodec / VideoToolbox).
pub trait ExternalVideoSink: Send + Sync {
    fn on_encoded_packet(&self, pts_us: i64, is_keyframe: bool, payload: &[u8]);
    fn on_cursor_moved(&self, x: i32, y: i32);
}

/// Mobile network roaming and app lifecycle hooks.
pub trait MobileLifecycleHooks: Send + Sync {
    fn on_network_changed(&self, is_cellular: bool, interface_ips: &[String]);
    fn on_app_backgrounded(&self);
    fn on_app_foregrounded(&self);
}

/// C-ABI version query for mobile bridge smoke checks.
#[unsafe(no_mangle)]
pub extern "C" fn omnidesk_ffi_abi_version() -> u32 {
    let _ = ConnectionMode::Auto;
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_abi_version_is_one() {
        assert_eq!(omnidesk_ffi_abi_version(), 1);
    }
}
