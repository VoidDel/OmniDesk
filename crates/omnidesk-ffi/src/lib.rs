//! UI-agnostic mobile (Android JNI / iOS Swift) and embedded C-ABI / trait contracts for OmniDesk.

use ed25519_dalek::VerifyingKey;
use omnidesk_core::derive_device_id;
use omnidesk_crypto::generate_identity_keypair;
use omnidesk_input::VirtualTrackpadState;
use omnidesk_net::NetMapStore;
use omnidesk_proto::{ConnectionMode, MouseButtonWire, SessionMessage, SignedNetMap};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::slice;

/// External hardware video decoder sink reserved for mobile targets (`MediaCodec` / `VideoToolbox`).
pub trait ExternalVideoSink: Send + Sync {
    fn on_encoded_packet(&self, pts_us: i64, is_keyframe: bool, payload: &[u8]);
    fn on_cursor_moved(&self, x: i32, y: i32);
    fn on_display_resized(&self, width: u32, height: u32);
}

/// Mobile network roaming (Wi-Fi <-> 5G) and foreground/background lifecycle hooks.
pub trait MobileLifecycleHooks: Send + Sync {
    fn on_network_changed(&self, is_cellular: bool, interface_ips: &[String]);
    fn on_app_backgrounded(&self);
    fn on_app_foregrounded(&self);
}

/// High-level mobile touch gestures translated into standard remote `SessionMessage` events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TouchGestureEvent {
    SingleTap { x: i32, y: i32 },
    TwoFingerRightClick { x: i32, y: i32 },
    TrackpadDrag { delta_x: i32, delta_y: i32 },
    TwoFingerScroll { delta_x: i32, delta_y: i32 },
}

pub struct OmniDeskMobileClient {
    device_id: String,
    mode: Mutex<ConnectionMode>,
    netmap_store: NetMapStore,
    trackpad: Mutex<VirtualTrackpadState>,
    roaming_generations: Mutex<u64>,
    backgrounded: Mutex<bool>,
}

impl OmniDeskMobileClient {
    pub fn new(root_pubkey_bytes: [u8; 32]) -> Result<Self, String> {
        let root_vk = VerifyingKey::from_bytes(&root_pubkey_bytes).map_err(|e| e.to_string())?;
        let (_, host_vk) = generate_identity_keypair();
        Ok(Self {
            device_id: derive_device_id(host_vk.as_bytes()),
            mode: Mutex::new(ConnectionMode::Auto),
            netmap_store: NetMapStore::new(root_vk),
            trackpad: Mutex::new(VirtualTrackpadState::new(1920, 1080)),
            roaming_generations: Mutex::new(0),
            backgrounded: Mutex::new(false),
        })
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn set_connection_mode(&self, mode: ConnectionMode) {
        *self.mode.lock() = mode;
    }

    pub fn apply_signed_netmap(&self, signed: SignedNetMap, now_unix: i64) -> Result<u64, String> {
        self.netmap_store
            .apply_update(signed, now_unix)
            .map_err(|e| e.to_string())?;
        Ok(self.netmap_store.revision())
    }

    pub fn translate_gesture(&self, gesture: TouchGestureEvent) -> Vec<SessionMessage> {
        match gesture {
            TouchGestureEvent::SingleTap { x, y } => vec![
                SessionMessage::PointerMove {
                    x,
                    y,
                    relative: false,
                },
                SessionMessage::PointerButton {
                    button: MouseButtonWire::Left,
                    pressed: true,
                },
                SessionMessage::PointerButton {
                    button: MouseButtonWire::Left,
                    pressed: false,
                },
            ],
            TouchGestureEvent::TwoFingerRightClick { x, y } => vec![
                SessionMessage::PointerMove {
                    x,
                    y,
                    relative: false,
                },
                SessionMessage::PointerButton {
                    button: MouseButtonWire::Right,
                    pressed: true,
                },
                SessionMessage::PointerButton {
                    button: MouseButtonWire::Right,
                    pressed: false,
                },
            ],
            TouchGestureEvent::TrackpadDrag { delta_x, delta_y } => {
                let (x, y) = self.trackpad.lock().apply_pan_delta(delta_x, delta_y);
                vec![SessionMessage::PointerMove {
                    x,
                    y,
                    relative: false,
                }]
            }
            TouchGestureEvent::TwoFingerScroll { delta_x, delta_y } => {
                vec![SessionMessage::PointerWheel { delta_x, delta_y }]
            }
        }
    }
}

impl MobileLifecycleHooks for OmniDeskMobileClient {
    fn on_network_changed(&self, _is_cellular: bool, _interface_ips: &[String]) {
        *self.roaming_generations.lock() += 1;
    }

    fn on_app_backgrounded(&self) {
        *self.backgrounded.lock() = true;
    }

    fn on_app_foregrounded(&self) {
        *self.backgrounded.lock() = false;
    }
}

/// C-ABI version query for mobile bridge compatibility checks.
#[unsafe(no_mangle)]
pub extern "C" fn omnidesk_ffi_abi_version() -> u32 {
    1
}

/// Allocates a new opaque `OmniDeskMobileClient` from a 32-byte `Ed25519` root public key.
///
/// # Safety
/// `root_pubkey_ptr` must be non-null and point to at least 32 valid readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn omnidesk_client_create(
    root_pubkey_ptr: *const u8,
) -> *mut OmniDeskMobileClient {
    if root_pubkey_ptr.is_null() {
        return std::ptr::null_mut();
    }
    let slice = unsafe { slice::from_raw_parts(root_pubkey_ptr, 32) };
    let mut key = [0u8; 32];
    key.copy_from_slice(slice);
    match OmniDeskMobileClient::new(key) {
        Ok(client) => Box::into_raw(Box::new(client)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Applies a JSON-serialized `SignedNetMap` onto an initialized mobile client handle.
/// Returns `0` on success or a negative error code on invalid signature/rollback/JSON.
///
/// # Safety
/// `client` must be a valid pointer returned by `omnidesk_client_create`, and `json_ptr`
/// must point to `json_len` valid UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn omnidesk_client_apply_netmap_json(
    client: *mut OmniDeskMobileClient,
    json_ptr: *const u8,
    json_len: usize,
    now_unix: i64,
) -> i32 {
    if client.is_null() || json_ptr.is_null() {
        return -1;
    }
    let handle = unsafe { &*client };
    let raw = unsafe { slice::from_raw_parts(json_ptr, json_len) };
    let Ok(signed) = serde_json::from_slice::<SignedNetMap>(raw) else {
        return -2;
    };
    match handle.apply_signed_netmap(signed, now_unix) {
        Ok(_) => 0,
        Err(_) => -3,
    }
}

/// Notifies the client that mobile network interfaces changed (e.g. Wi-Fi <-> 5G roaming).
///
/// # Safety
/// `client` must be null or a valid pointer returned by `omnidesk_client_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn omnidesk_client_notify_roaming(
    client: *mut OmniDeskMobileClient,
    is_cellular: bool,
) -> u64 {
    if client.is_null() {
        return 0;
    }
    let handle = unsafe { &*client };
    handle.on_network_changed(is_cellular, &[]);
    *handle.roaming_generations.lock()
}

/// Frees an `OmniDeskMobileClient` previously created by `omnidesk_client_create`.
///
/// # Safety
/// `client` must be null or a pointer returned by `omnidesk_client_create` that has not yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn omnidesk_client_destroy(client: *mut OmniDeskMobileClient) {
    if !client.is_null() {
        unsafe {
            drop(Box::from_raw(client));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_crypto::sign_netmap;
    use omnidesk_proto::NetMapPayload;

    #[test]
    fn ffi_abi_version_is_one() {
        assert_eq!(omnidesk_ffi_abi_version(), 1);
    }

    #[test]
    fn mobile_ffi_lifecycle_netmap_and_touch_gestures_work_end_to_end() {
        let (root_sk, root_vk) = generate_identity_keypair();
        let pk_bytes = root_vk.to_bytes();

        let ptr = unsafe { omnidesk_client_create(pk_bytes.as_ptr()) };
        assert!(!ptr.is_null());

        let signed = sign_netmap(
            &root_sk,
            NetMapPayload {
                revision: 7,
                issued_at_unix: 1_750_000_000,
                expires_at_unix: 1_750_086_400,
                signal_nodes: vec![],
            },
        )
        .expect("sign netmap");
        let json = serde_json::to_vec(&signed).unwrap();

        let rc = unsafe {
            omnidesk_client_apply_netmap_json(ptr, json.as_ptr(), json.len(), 1_750_000_100)
        };
        assert_eq!(rc, 0);

        let generation = unsafe { omnidesk_client_notify_roaming(ptr, true) };
        assert_eq!(generation, 1);

        let handle = unsafe { &*ptr };
        assert_eq!(handle.device_id().len(), 9);
        let events =
            handle.translate_gesture(TouchGestureEvent::TwoFingerRightClick { x: 400, y: 300 });
        assert_eq!(events.len(), 3);

        unsafe {
            omnidesk_client_destroy(ptr);
        }
    }
}
