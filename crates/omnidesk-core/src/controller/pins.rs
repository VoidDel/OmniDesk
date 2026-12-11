//! Identities of the RDP and SSH servers the user trusts.

use std::collections::BTreeMap;
use std::path::Path;

/// SHA-256 of RDP certificates, as lowercase hex.
pub(super) const RDP_CERTS: &str = "rdp_known_hosts.json";
/// Fingerprints of SSH host keys, written like OpenSSH does.
pub(super) const SSH_HOST_KEYS: &str = "known_hosts.json";

/// Serialises changes to the files.
static WRITE_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

fn load(path: &Path) -> BTreeMap<String, String> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_else(|e| {
        tracing::warn!(path = %path.display(), error = %e, "Trusted servers are unreadable");
        BTreeMap::new()
    })
}

/// The fingerprint trusted for `server` (see [`server_key`]).
pub(super) fn trusted(data_dir: &Path, file: &str, server: &str) -> Option<String> {
    load(&data_dir.join(file)).remove(server)
}

/// Trusts `fingerprint` for `server` from now on, in place of any earlier one.
pub(super) fn trust(data_dir: &Path, file: &str, server: &str, fingerprint: &str) {
    let path = data_dir.join(file);
    let _guard = WRITE_LOCK.lock();
    let mut pins = load(&path);
    if pins.get(server).is_some_and(|known| known == fingerprint) {
        return;
    }
    pins.insert(server.to_owned(), fingerprint.to_owned());
    let saved = serde_json::to_string_pretty(&pins)
        .map_err(|e| e.to_string())
        .and_then(|json| std::fs::write(&path, json).map_err(|e| e.to_string()));
    if let Err(e) = saved {
        tracing::warn!(path = %path.display(), error = %e, "Could not save the trusted server");
    }
}

/// The name a server is remembered under. Private addresses repeat across networks, so one
/// reached through a device is kept apart from the same address reached directly.
pub(super) fn server_key(via_device: Option<&str>, host: &str, port: u16) -> String {
    let host = host.trim().to_ascii_lowercase();
    match via_device {
        Some(device) => format!("{device}/{host}:{port}"),
        None => format!("{host}:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_kept_per_server() {
        let dir = tempfile::tempdir().expect("temp dir");
        let direct = server_key(None, "HOST.lan", 3389);
        let via_device = server_key(Some("829401552"), "host.lan", 3389);
        assert_eq!(direct, "host.lan:3389");
        assert_ne!(direct, via_device);

        trust(dir.path(), RDP_CERTS, &direct, "aa");
        trust(dir.path(), RDP_CERTS, &via_device, "bb");
        // The user accepted a renewed certificate.
        trust(dir.path(), RDP_CERTS, &direct, "cc");
        let known = |file, server: &str| trusted(dir.path(), file, server);
        assert_eq!(known(RDP_CERTS, &direct).as_deref(), Some("cc"));
        assert_eq!(known(RDP_CERTS, &via_device).as_deref(), Some("bb"));
        assert_eq!(known(SSH_HOST_KEYS, &direct), None);
    }
}
